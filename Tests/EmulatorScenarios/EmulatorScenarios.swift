import CardanoHWKit
import Foundation
import SwiftCardanoCore

/// A transaction for a device emulator to sign, with the keys that have to witness it.
///
/// The devices rebuild the transaction from the fields they are sent and sign their own bytes. The
/// sign sessions compare the device's hash with `transactionBody.hash()`, so a scenario that signs
/// proves the device and `swift-cardano-core` agree on every byte of it.
public struct EmulatorScenario: Sendable, CustomStringConvertible {
    public let name: String
    public var description: String { name }
    /// Whether the sets in the body carry CBOR tag 258; the session's `tagCborSets` has to match.
    public let tagsSets: Bool
    /// Role and index of each key that has to sign.
    public let keys: [[UInt32]]
    let build: @Sendable (PublicHDDerivation) throws -> (TransactionBody, [UTxO], [HardwareCertificate], [HardwareWithdrawal])

    public func request(_ derivation: PublicHDDerivation) throws -> HardwareSignRequest {
        let (body, spent, certificates, withdrawals) = try build(derivation)
        return HardwareSignRequest(
            requestId: name, unsigned: Transaction(transactionBody: body, transactionWitnessSet: TransactionWitnessSet()),
            spentUTxOs: spent, addressPaths: try derivation.deriveAddressTable(gapLimit: 5),
            masterFingerprint: Data(count: 4), origin: "emulator", certificates: certificates, withdrawals: withdrawals
        )
    }

    /// The public keys in `witnessSetHex` that are missing or not expected, and signatures that do not
    /// verify over the body hash. Empty when the witness set is right.
    public func problems(in witnessSetHex: String, for request: HardwareSignRequest, _ derivation: PublicHDDerivation) throws -> [String] {
        let witnesses = try TransactionWitnessSet.fromCBORHex(witnessSetHex).vkeyWitnesses?.asList ?? []
        let hash = try request.unsigned.transactionBody.hash()
        let expected = Set(try keys.map { key in
            key[0] == 2 ? try derivation.stakeVerificationKey(index: key[1]).payload
                : try derivation.paymentVerificationKey(role: key[0], index: key[1]).payload
        })
        var problems: [String] = []
        if Set(witnesses.map(\.vkey.payload)) != expected || witnesses.count != expected.count {
            problems.append("The witnesses are not from the expected keys.")
        }
        for witness in witnesses {
            let key = BIP32ED25519PublicKey(publicKey: witness.vkey.payload, chainCode: Data())
            if (try? key.verify(signature: witness.signature, message: hash)) == nil {
                problems.append("The signature of \(witness.vkey.payload.toHex) does not verify.")
            }
        }
        return problems
    }
}


extension EmulatorScenario {
    static let stakePath = "m/1852'/1815'/0'/2/0"

    public static let all: [EmulatorScenario] = [
        EmulatorScenario(name: "tokens of two policies in both output formats", tagsSets: false, keys: [[0, 0]]) { wallet in
            var (body, spent) = try base(wallet)
            // Names of different lengths, an empty one too: canonical order is by length first.
            let tokens = try MultiAsset(from: [
                String(repeating: "9a", count: 28): ["746f6b656e": 7, "": 1, "ff": 9_000_000_000, "0a0b": 3],
                String(repeating: "1b", count: 28): ["000de14074657374": 1],
            ])
            let address = try Address.fromBech32(wallet.address(role: 0, index: 0))
            body.outputs = [false, true].map {
                TransactionOutput(address: address, amount: Value(coin: 2_000_000, multiAsset: tokens), postAlonzo: $0)
            }
            return (body, spent, [], [])
        },
        EmulatorScenario(name: "Byron outputs", tagsSets: false, keys: [[0, 0]]) { wallet in
            var (body, spent) = try base(wallet)
            body.outputs += try [
                "Ae2tdPwUPEZFRbyhz3cpfC2CumGzNkFBN2L42rcUc2yjQpEkxDbkPodpMAi",
                "DdzFFzCqrht8QHTQXbWy2qoyPaqTN8BjyfKygGmpy9dtot1tvkBfCaVTnR22XCaaDVn3M1U6aiMShoCLzw6VWSwzQKhhJrM3YjYp3wyy",
            ].map { TransactionOutput(address: try Address(from: .string($0)), amount: Value(coin: 1_000_000)) }
            return (body, spent, [], [])
        },
        EmulatorScenario(name: "three inputs, one a change address, with a validity start", tagsSets: false, keys: [[0, 0], [0, 1], [1, 2]]) { wallet in
            var (body, spent) = try base(wallet, keys: [[0, 0], [0, 1], [1, 2]])
            body.validityStart = 100_000
            body.networkId = 1
            return (body, spent, [], [])
        },
        EmulatorScenario(name: "stake registration, delegation and vote for a DRep", tagsSets: false, keys: [[0, 0], [2, 0]]) { wallet in
            var (body, spent) = try base(wallet)
            let stake = try stakeCredential(wallet)
            body.certificates = .list([
                .register(try Register(stakeCredential: stake, coin: 2_000_000)),
                .stakeDelegation(try StakeDelegation(stakeCredential: stake, poolKeyHash: PoolKeyHash(payload: Data(repeating: 0xAB, count: 28)))),
                .voteDelegate(try VoteDelegate(stakeCredential: stake, drep: DRep(credential: .verificationKeyHash(
                    VerificationKeyHash(payload: Data(repeating: 0xCD, count: 28)))))),
            ])
            return (body, spent, [
                .stakeRegistrationConway(stakePath: stakePath, deposit: 2_000_000),
                .stakeDelegation(stakePath: stakePath, poolKeyHashHex: String(repeating: "ab", count: 28)),
                .voteDelegation(stakePath: stakePath, drep: .keyHash(String(repeating: "cd", count: 28))),
            ], [])
        },
        EmulatorScenario(name: "votes for a script DRep, abstain and no confidence", tagsSets: false, keys: [[0, 0], [2, 0]]) { wallet in
            var (body, spent) = try base(wallet)
            let stake = try stakeCredential(wallet)
            let choices: [(DRepType, HardwareDRepKind)] = [
                (.scriptHash(ScriptHash(payload: Data(repeating: 0xEF, count: 28))), .scriptHash(String(repeating: "ef", count: 28))),
                (.alwaysAbstain, .abstain), (.alwaysNoConfidence, .noConfidence),
            ]
            body.certificates = .list(try choices.map {
                .voteDelegate(try VoteDelegate(stakeCredential: stake, drep: DRep(credential: $0.0)))
            })
            return (body, spent, choices.map { .voteDelegation(stakePath: stakePath, drep: $0.1) }, [])
        },
        EmulatorScenario(name: "tagged sets, with a delegation and a withdrawal", tagsSets: true, keys: [[0, 0], [2, 0]]) { wallet in
            var (body, spent) = try base(wallet)
            let stake = try stakeCredential(wallet)
            guard case .verificationKeyHash(let hash) = stake.credential else { throw HardwareWalletError.invalidRequest("stake") }
            let account = Data([0xE1]) + hash.payload
            body.inputs = .orderedSet(try OrderedSet(spent.map(\.input)))
            body.certificates = .nonEmptyOrderedSet(NonEmptyOrderedSet([
                .stakeDelegation(try StakeDelegation(stakeCredential: stake, poolKeyHash: PoolKeyHash(payload: Data(repeating: 0xAB, count: 28)))),
            ]))
            body.withdrawals = Withdrawals([account: 1_500_000])
            return (body, spent, [
                .stakeDelegation(stakePath: stakePath, poolKeyHashHex: String(repeating: "ab", count: 28)),
            ], [HardwareWithdrawal(stakePath: stakePath, rewardAccountHex: account.toHex, amount: 1_500_000)])
        },
    ]

    private static func stakeCredential(_ wallet: PublicHDDerivation) throws -> StakeCredential {
        StakeCredential(credential: .verificationKeyHash(try wallet.stakeVerificationKey(index: 0).hash()))
    }

    private static func base(_ wallet: PublicHDDerivation, keys: [[UInt32]] = [[0, 0]]) throws -> (TransactionBody, [UTxO]) {
        let spent = try keys.enumerated().map { offset, key in
            UTxO(
                input: TransactionInput(transactionId: TransactionId(payload: Data(repeating: 0xAB, count: 32)), index: UInt16(offset)),
                output: TransactionOutput(address: try Address.fromBech32(wallet.address(role: key[0], index: key[1])), amount: Value(coin: 9_000_000))
            )
        }
        var body = TransactionBody(
            inputs: .list(spent.map(\.input)),
            outputs: [TransactionOutput(address: spent[0].output.address, amount: Value(coin: 1_000_000))], fee: 170_000
        )
        body.ttl = 500_000
        return (body, spent)
    }
}
