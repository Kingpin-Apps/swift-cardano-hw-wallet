import Foundation
import SwiftCardanoCore
import CardanoHWKit

/// A ``HardwareSigner`` for Trezor devices. Speaks the Cardano protobuf dialogue over a
/// ``TrezorTransport`` — either the legacy Codec-v1 framing (``TrezorV1Transport`` over a
/// ``HardwarePacketLink``) or the encrypted THP v2 channel (``TrezorTHPSession``). Trezor returns each
/// witness's public key alongside its signature, so no local key derivation is needed. Each key is
/// compared with the key hash the transaction names, and each signature is verified, before the
/// witness set is assembled.
public actor TrezorSignSession: HardwareSigner {
    public nonisolated let deviceKind = HardwareDeviceKind.trezor

    private let transport: TrezorTransport
    private let network: TrezorNetwork
    private let options: TrezorSigningOptions

    /// Run over a raw packet link with legacy Codec-v1 framing (pre-THP firmware). `onButtonRequest`
    /// is called whenever the device waits for the user to confirm on its screen.
    public init(
        link: HardwarePacketLink,
        network: TrezorNetwork,
        options: TrezorSigningOptions = .init(),
        onButtonRequest: (@Sendable () -> Void)? = nil
    ) {
        self.transport = TrezorV1Transport(link: link, onButtonRequest: onButtonRequest)
        self.network = network
        self.options = options
    }

    /// Run over any transport — e.g. a ``TrezorTHPSession`` for the encrypted THP v2 channel.
    public init(transport: TrezorTransport, network: TrezorNetwork, options: TrezorSigningOptions = .init()) {
        self.transport = transport
        self.network = network
        self.options = options
    }

    // MARK: - Import

    public func importAccount(network netId: NetworkId, accountIndex: Int) async throws -> HardwareAccountModel {
        try await transport.open()
        let request = try TrezorAccountImport.getPublicKeyMessage(accountIndex: accountIndex, derivationType: options.derivationType)
        let response = try await exchange(request)
        try expect(response.type, TrezorMessageType.cardanoPublicKey)
        return try TrezorAccountImport.parsePublicKey(payload: response.payload, accountIndex: accountIndex, network: netId)
    }

    // MARK: - Sign

    public func sign(_ request: HardwareSignRequest) async throws -> String {
        // Settle what has to be signed before the device is touched.
        let signers = try request.signers()
        let witnessPaths = try signers.map { try TrezorBIP32Path.parse($0.path) }

        try await transport.open()

        // Init → ItemAck.
        let initMessage = try TrezorCardanoSerializer.initMessage(
            request.unsigned, witnessCount: witnessPaths.count, network: network, options: options,
            certificateCount: request.certificates.count, withdrawalCount: request.withdrawals.count
        )
        try expect(try await exchange(initMessage).type, TrezorMessageType.cardanoTxItemAck)

        // Each body item → ItemAck.
        let bodyItems = try TrezorCardanoSerializer.bodyItemMessages(
            request.unsigned, certificates: request.certificates, withdrawals: request.withdrawals
        )
        for item in bodyItems {
            try expect(try await exchange(item).type, TrezorMessageType.cardanoTxItemAck)
        }

        // Each witness request → WitnessResponse (carries pub_key + signature).
        var replies: [(publicKey: Data, signature: Data)] = []
        for path in witnessPaths {
            let response = try await exchange(TrezorCardanoSerializer.witnessRequestMessage(path: path))
            try expect(response.type, TrezorMessageType.cardanoTxWitnessResponse)
            replies.append(try witnessReply(response.payload))
        }

        // HostAck → BodyHash (verify it matches our body), HostAck → Finished.
        let bodyHashResponse = try await exchange(TrezorCardanoSerializer.hostAckMessage())
        try expect(bodyHashResponse.type, TrezorMessageType.cardanoTxBodyHash)
        let bodyHash = try verifyBodyHash(bodyHashResponse.payload, against: request.unsigned)

        // Every reply has to come from the key its input, certificate or withdrawal names. The signers'
        // key hashes are distinct, so a witness the device repeats for another path is refused as well.
        let witnesses = try zip(signers, replies).map { signer, reply in
            try VerificationKeyWitness.checked(publicKey: reply.publicKey, signature: reply.signature, signer: signer, bodyHash: bodyHash)
        }

        let finished = try await exchange(TrezorCardanoSerializer.hostAckMessage())
        try expect(finished.type, TrezorMessageType.cardanoSignTxFinished)

        let set = TransactionWitnessSet(vkeyWitnesses: .nonEmptyOrderedSet(NonEmptyOrderedSet(witnesses)))
        do {
            return try set.toCBORHex()
        } catch {
            throw TrezorError.malformedResponse("Could not encode the assembled witness set: \(error)")
        }
    }

    // MARK: - Wire exchange

    /// Send one message and read one response over the configured transport (Codec-v1 or THP).
    private func exchange(_ message: TrezorMessage) async throws -> (type: UInt16, payload: Data) {
        try await transport.exchange(message)
    }

    private func expect(_ got: UInt16, _ want: UInt16) throws {
        guard got == want else { throw TrezorError.unexpectedMessage(type: got) }
    }

    // MARK: - Internals

    /// The `pub_key` (field 2) and `signature` (field 3) of a `CardanoTxWitnessResponse`.
    private func witnessReply(_ payload: Data) throws -> (publicKey: Data, signature: Data) {
        let reader = try ProtobufReader(payload)
        guard let pubKey = reader.bytes(2), let signature = reader.bytes(3) else {
            throw TrezorError.malformedResponse("Witness response missing pub_key or signature.")
        }
        guard pubKey.count == 32, signature.count == 64 else {
            throw TrezorError.malformedResponse("Unexpected witness sizes: pub_key \(pubKey.count), signature \(signature.count).")
        }
        return (Data(pubKey), Data(signature))
    }

    private func verifyBodyHash(_ payload: Data, against unsigned: Transaction) throws -> Data {
        let reader = try ProtobufReader(payload)
        guard let deviceHash = reader.bytes(1) else {
            throw TrezorError.malformedResponse("CardanoTxBodyHash missing tx_hash.")
        }
        let expected = try unsigned.transactionBody.hash()
        guard deviceHash == expected else {
            throw TrezorError.malformedResponse(
                "Device tx hash \(deviceHash.toHex) ≠ expected \(expected.toHex) — serialization mismatch (check tagCborSets)."
            )
        }
        return expected
    }
}

extension TrezorSignSession: HardwareAddressVerifier {
    /// Asks the Trezor to derive and display the base address, and checks it equals `expectedAddress`.
    /// The device shows the address while it answers, so the user confirms it on the device screen.
    public func verifyAddress(_ expectedAddress: String, account: HardwareAccountModel, role: UInt32 = 0, index: UInt32 = 0, stakeIndex: UInt32 = 0) async throws {
        try await transport.open()
        let message = try TrezorAddressDerivation.getAddressMessage(
            spendingPath: "\(account.accountPath)/\(role)/\(index)",
            stakingPath: "\(account.accountPath)/2/\(stakeIndex)",
            network: network, derivationType: options.derivationType, showDisplay: true
        )
        let response = try await transport.exchange(message)
        guard response.type == TrezorMessageType.cardanoAddress else {
            throw TrezorError.malformedResponse("Expected CardanoAddress, got message type \(response.type).")
        }
        let deviceAddress = try TrezorAddressDerivation.parseAddress(payload: response.payload)
        guard deviceAddress == expectedAddress else {
            throw HardwareWalletError.addressMismatch(expected: expectedAddress, device: deviceAddress)
        }
    }
}
