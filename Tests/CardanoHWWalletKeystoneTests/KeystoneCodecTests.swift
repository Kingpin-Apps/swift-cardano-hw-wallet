// Keystone support is iOS-only: its URRegistryFFI XCFramework ships no macOS slice.
#if canImport(KeystoneSDK)
import Testing
import Foundation
import SwiftCardanoCore
@testable import CardanoHWKit
import URKit
@testable import CardanoHWWalletKeystone

@Suite("Keystone sign-request codec")
struct KeystoneCodecTests {
    private let address = "addr_test1qq8ac7qqy0vtulyl7wntmsxc6wex80gvcyjy33qffrhm7sh927ysx5sftuw0dlft05dz3c7revpf7jx0xnlcjz3g69mqkt5dmn"
    private let path = "m/1852'/1815'/0'/0/0"

    private func request(
        addressPaths: [String: String]? = nil,
        certificates: [HardwareCertificate] = [],
        withdrawals: [HardwareWithdrawal] = [],
        change: (inout TransactionBody) throws -> Void = { _ in }
    ) throws -> HardwareSignRequest {
        let addr = try Address.fromBech32(address)
        let input = TransactionInput(transactionId: TransactionId(payload: Data(repeating: 0x11, count: 32)), index: 0)
        let output = TransactionOutput(address: addr, amount: Value(coin: 5_000_000))
        let utxo = UTxO(input: input, output: output)
        var body = TransactionBody(inputs: .list([input]), outputs: [output], fee: 200_000)
        try change(&body)
        let unsigned = Transaction(transactionBody: body, transactionWitnessSet: TransactionWitnessSet())
        return HardwareSignRequest(
            requestId: "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
            unsigned: unsigned,
            spentUTxOs: [utxo],
            addressPaths: addressPaths ?? [address: path],
            masterFingerprint: Data([0xde, 0xad, 0xbe, 0xef]),
            origin: "HardwareTest",
            certificates: certificates,
            withdrawals: withdrawals
        )
    }

    @Test("The full encode path produces animated UR frames")
    func encodePath() throws {
        // Exercises the whole chain: our field mapping → Keystone's Rust FFI
        // (generate_cardano_sign_request) → UR fountain encoding.
        let encoder = try KeystoneSignRequestCodec.encoder(for: try request())
        #expect(encoder.seqLen >= 1)
        let part = encoder.nextPart()
        #expect(part.lowercased().hasPrefix("ur:"))
        #expect(part.lowercased().contains("cardano"))
    }

    @Test("A spent input with no known derivation path is rejected")
    func missingPath() throws {
        #expect(throws: HardwareWalletError.self) {
            _ = try KeystoneSignRequestCodec.cardanoSignRequest(from: try request(addressPaths: ["addr_test1other": path]))
        }
    }

    // MARK: - Scope and stake keys (2026-12-28 audit)

    @Test("Features the other devices refuse are refused here too")
    func scopeGuard() throws {
        let minting = try request { $0.mint = MultiAsset([:]) }
        #expect(throws: HardwareWalletError.self) { _ = try KeystoneSignRequestCodec.cardanoSignRequest(from: minting) }
        let donating = try request { $0.treasuryDonation = try PositiveCoin(1) }
        #expect(throws: HardwareWalletError.self) { _ = try KeystoneSignRequestCodec.cardanoSignRequest(from: donating) }
        // Keystone is sent the metadata and shows it.
        let withMetadata = try request { $0.auxiliaryDataHash = AuxiliaryDataHash(payload: Data(count: 32)) }
        _ = try KeystoneSignRequestCodec.cardanoSignRequest(from: withMetadata)
    }

    @Test("The stake key of a withdrawal is part of the request the device gets")
    func stakeKeysAreSent() throws {
        let keyHash = Data(repeating: 0x7E, count: 28)
        let account = Data([0xE0]) + keyHash
        let withdrawal = HardwareWithdrawal(stakePath: "m/1852'/1815'/0'/2/0", rewardAccountHex: account.toHex, amount: 9)
        let withStake = try request(withdrawals: [withdrawal]) { $0.withdrawals = Withdrawals([account: 9]) }

        let encoder = try KeystoneSignRequestCodec.encoder(for: withStake)
        let decoder = KeystoneURDecoder()
        var ur: UR?
        for _ in 0..<(encoder.seqLen * 3) where ur == nil { ur = try decoder.receive(encoder.nextPart()) }
        // The transaction names the reward account once; the signer entry names the key a second time.
        let payload = try #require(ur).cbor.cborData
        #expect(payload.ranges(of: keyHash).count == 2)

        // The body withdraws, but the request does not say which key signs for it.
        let withoutStake = try request { $0.withdrawals = Withdrawals([account: 9]) }
        #expect(throws: HardwareWalletError.self) { _ = try KeystoneSignRequestCodec.encoder(for: withoutStake) }
    }

    // MARK: - Signature

    @Test("The device's answer is matched to the request whatever the case of the id")
    func requestIdCase() throws {
        // keystone-sdk-ios, KeystoneCardanoSDKTests.testParseSignature
        let hex = "a201d825509b1deb4d3b7d4bad9bdd2b0d7b3dcb6d0258cda100828258207233f4cd5f24fa554e1ea4ed9251e39f4e18b2e0efd909b27ca01333c22ac49a5840725d8d98bab67eec8bf2704153f725f35ff7b0c9fabee135d97cf6c6b0885b14aa8748d9ba236abd19560b43afb0c5ac6d03359a1ef71b0712fc300d73e23e07825820c4af2472a9b27acad95967b1f5ff224cf3065824f6f1f0df7dbf4b52b819b1e85840c1ba75df625c7f657633f85f07d0bfd67f4e8ffb6b81b4b65a0ab186b459c4434971c25191b2725bff3f29bb9c1d247aabd60e63f0ea6ba53db0624ae1bcc101"
        let ur = try UR(type: "cardano-signature", cbor: CBOR(hex.hexStringToData))
        let id = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
        for expected in [id, id.uppercased()] {
            #expect(try KeystoneSignatureCodec.witnessSetHex(from: ur, expectedRequestId: expected).hasPrefix("a10082"))
        }
        #expect(throws: HardwareWalletError.self) {
            try KeystoneSignatureCodec.witnessSetHex(from: ur, expectedRequestId: UUID().uuidString)
        }
    }

    // MARK: - Decoder

    @Test("A multi-part payload that would trap in the CBOR decoder is refused")
    func hostileMultipart() throws {
        let decoder = KeystoneURDecoder()
        #expect(throws: (any Error).self) { try decoder.receive("ur:bytes/1-1/lpadadascygmissbjogahpzmzmzmzmzmzmzmzmjkfmtbzs") }
        #expect(try decoder.receive("ur:bytes/1-2/lpadaoascygmissbjofehpzmzmzmzmtaiaaagy") == nil)
        #expect(throws: (any Error).self) { try decoder.receive("ur:bytes/2-2/lpaoaoascygmissbjofezmzmzmzmaebtosylgy") }
        #expect(decoder.progress == 0)
    }

    @Test("Deep nesting is refused in single and multi-part URs")
    func hostileNesting() throws {
        let nested = Data(repeating: 0x81, count: 20_000) + [0x00]
        #expect(throws: (any Error).self) { try KeystoneURDecoder().receive("ur:bytes/" + Bytewords.encode(nested, style: .minimal)) }
        let fountain = FountainEncoder(message: nested, maxFragmentLen: 200)
        let decoder = KeystoneURDecoder()
        #expect(throws: (any Error).self) {
            for _ in 0..<fountain.seqLen {
                let part = fountain.nextPart()
                let ur = try decoder.receive("ur:bytes/\(part.seqNum)-\(part.seqLen)/" + Bytewords.encode(part.cbor, style: .minimal))
                #expect(ur == nil)
            }
        }
    }

    @Test("A refused QR does not stick: the next one is read from the start")
    @MainActor
    func refusedPayloadResets() throws {
        let session = try KeystoneQRSession(request: try request())
        let wrong = try UR(type: "bytes", cbor: CBOR(Data([0x41, 0x01])))
        for _ in 0..<2 {
            #expect(throws: HardwareWalletError.self) { try session.ingest(scanned: wrong.string) }
            #expect(session.progress == 0)
        }
        let importer = KeystoneAccountImportSession(network: .testnet)
        #expect(throws: HardwareWalletError.self) { try importer.ingest(scanned: wrong.string) }
        #expect(importer.progress == 0)
        // The first frame of another animated QR is accepted again.
        let encoder = try KeystoneSignRequestCodec.encoder(for: try request())
        if encoder.seqLen > 1 { #expect(try importer.ingest(scanned: encoder.nextPart()) == nil) }
    }
}
#endif
