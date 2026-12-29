import Foundation
import SwiftCardanoCore

/// A key that has to witness a transaction: where the device finds it, and the hash the transaction
/// names it by.
package struct HardwareRequestSigner: Sendable, Equatable {
    /// The key's CIP-1852 derivation path.
    package let path: String
    /// The 28-byte key hash that the spent address, certificate or withdrawal carries.
    package let keyHash: Data
    /// Whether the key signs only for certificates and withdrawals, and not for a spent UTxO.
    package let isStakeKey: Bool
}

extension HardwareSignRequest {

    /// Every key the device has to sign with, once each and in order: the payment keys of the spent
    /// UTxOs, then the stake keys of the certificates and withdrawals.
    ///
    /// The hashes come from the transaction itself, so an adapter can compare the key a device answers
    /// with to the key the ledger will ask for.
    /// - Throws: ``HardwareWalletError/invalidRequest(_:)`` when a spent address has no path or no key
    ///   hash, or when the request's UTxOs, certificates and withdrawals are not the transaction's.
    package func signers() throws -> [HardwareRequestSigner] {
        var signers: [HardwareRequestSigner] = []
        func add(path: String, keyHash: Data, isStakeKey: Bool) throws {
            if let known = signers.first(where: { $0.path == path || $0.keyHash == keyHash }) {
                guard known.keyHash == keyHash else {
                    throw HardwareWalletError.invalidRequest("Path \(path) is given for two different keys.")
                }
                return
            }
            signers.append(HardwareRequestSigner(path: path, keyHash: keyHash, isStakeKey: isStakeKey))
        }

        // An input the request leaves out would go unsigned.
        guard Set(spentUTxOs.map(\.input)) == Set(unsigned.transactionBody.inputs.asArray) else {
            throw HardwareWalletError.invalidRequest("The request's spent UTxOs are not the inputs of the transaction.")
        }

        for utxo in spentUTxOs {
            let address = utxo.output.address
            let text: String
            do { text = try address.toBech32() } catch {
                throw HardwareWalletError.invalidRequest("A spent UTxO has an unencodable address: \(error)")
            }
            guard let path = addressPaths[text] else {
                throw HardwareWalletError.invalidRequest("No derivation path for input address \(text).")
            }
            guard case .verificationKeyHash(let hash)? = address.paymentPart else {
                throw HardwareWalletError.invalidRequest("Input address \(text) is not locked by a key.")
            }
            try add(path: path, keyHash: hash.payload, isStakeKey: false)
        }

        let bodyCertificates = unsigned.transactionBody.certificates?.asList ?? []
        guard bodyCertificates.count == certificates.count else {
            throw HardwareWalletError.invalidRequest(
                "The transaction has \(bodyCertificates.count) certificate(s), but the request describes \(certificates.count)."
            )
        }
        for (index, (described, actual)) in zip(certificates, bodyCertificates).enumerated() {
            let credential: StakeCredential
            switch (described, actual) {
            case (.stakeRegistrationConway, .register(let c)): credential = c.stakeCredential
            case (.stakeDeregistrationConway, .unregister(let c)): credential = c.stakeCredential
            case (.stakeDelegation, .stakeDelegation(let c)): credential = c.stakeCredential
            case (.voteDelegation, .voteDelegate(let c)): credential = c.stakeCredential
            default:
                throw HardwareWalletError.invalidRequest("Certificate \(index) in the transaction is not the one the request describes.")
            }
            guard case .verificationKeyHash(let hash) = credential.credential else {
                throw HardwareWalletError.invalidRequest("Certificate \(index) is not signed by a key.")
            }
            try add(path: described.stakePath, keyHash: hash.payload, isStakeKey: true)
        }

        let bodyWithdrawals = unsigned.transactionBody.withdrawals?.data ?? [:]
        guard bodyWithdrawals.count == withdrawals.count else {
            throw HardwareWalletError.invalidRequest(
                "The transaction has \(bodyWithdrawals.count) withdrawal(s), but the request describes \(withdrawals.count)."
            )
        }
        var described = Set<Data>()
        for withdrawal in withdrawals {
            guard let account = Data(hexString: withdrawal.rewardAccountHex), account.count == 29,
                  bodyWithdrawals[account] == Coin(withdrawal.amount), described.insert(account).inserted else {
                throw HardwareWalletError.invalidRequest("The transaction has no withdrawal of \(withdrawal.amount) from \(withdrawal.rewardAccountHex).")
            }
            // Header 0b1110 is a reward account held by a key, 0b1111 one held by a script.
            guard account[account.startIndex] >> 4 == 0b1110 else {
                throw HardwareWalletError.invalidRequest("Reward account \(withdrawal.rewardAccountHex) is not held by a key.")
            }
            try add(path: withdrawal.stakePath, keyHash: Data(account.dropFirst()), isStakeKey: true)
        }

        guard !signers.isEmpty else { throw HardwareWalletError.invalidRequest("Sign request has no keys to witness.") }
        return signers
    }
}

extension VerificationKeyWitness {

    /// A witness made of a public key and a device's signature, once both are checked: the key must be
    /// the one `signer` names, and the signature must be that key's over `bodyHash`.
    /// - Throws: ``HardwareWalletError/invalidWitness(_:)`` when either check fails.
    package static func checked(
        publicKey: Data, signature: Data, signer: HardwareRequestSigner, bodyHash: Data
    ) throws -> VerificationKeyWitness {
        guard publicKey.count == 32, signature.count == 64 else {
            throw HardwareWalletError.invalidWitness("Unexpected witness sizes: key \(publicKey.count), signature \(signature.count).")
        }
        let keyHash = try PaymentVerificationKey(payload: publicKey, type: nil, description: nil).hash().payload
        guard keyHash == signer.keyHash else {
            throw HardwareWalletError.invalidWitness("The key at \(signer.path) is not the one the transaction needs.")
        }
        do {
            _ = try BIP32ED25519PublicKey(publicKey: publicKey, chainCode: Data()).verify(signature: signature, message: bodyHash)
        } catch {
            throw HardwareWalletError.invalidWitness("The device's signature for \(signer.path) does not verify.")
        }
        return VerificationKeyWitness(vkey: try VerificationKeyType(from: .bytes(publicKey)), signature: signature)
    }
}
