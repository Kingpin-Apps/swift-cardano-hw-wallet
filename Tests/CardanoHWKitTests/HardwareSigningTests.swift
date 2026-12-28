import Testing
import Foundation
import SwiftCardanoCore
@testable import CardanoHWKit

/// What the device adapters share: the supported transaction features, the keys a request needs, and
/// the check on each witness a device returns.
@Suite("Hardware signing scope and signers")
struct HardwareSigningTests {
    private let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private let accountPath = "m/1852'/1815'/0'"

    private func wallet() throws -> (PublicHDDerivation, HDWallet) {
        let root = try HDWallet.fromMnemonic(mnemonic: mnemonic)
        let account = try root.derive(fromPath: accountPath)
        let xpub = Data(account.publicKey) + Data(account.chainCode)
        return (try PublicHDDerivation(accountXPub: xpub, accountPath: accountPath, network: .testnet), root)
    }

    private func body(_ engine: PublicHDDerivation, indices: [UInt32] = [0]) throws -> (TransactionBody, [UTxO]) {
        let utxos = try indices.enumerated().map { offset, index in
            UTxO(
                input: TransactionInput(transactionId: TransactionId(payload: Data(repeating: 0x11, count: 32)), index: UInt16(offset)),
                output: TransactionOutput(address: try Address.fromBech32(engine.address(role: 0, index: index)), amount: Value(coin: 5_000_000))
            )
        }
        let output = TransactionOutput(address: utxos[0].output.address, amount: Value(coin: 1_500_000))
        return (TransactionBody(inputs: .list(utxos.map(\.input)), outputs: [output], fee: 200_000), utxos)
    }

    private func request(
        _ body: TransactionBody, _ utxos: [UTxO], paths: [String: String],
        certificates: [HardwareCertificate] = [], withdrawals: [HardwareWithdrawal] = []
    ) -> HardwareSignRequest {
        HardwareSignRequest(
            requestId: "r", unsigned: Transaction(transactionBody: body, transactionWitnessSet: TransactionWitnessSet()),
            spentUTxOs: utxos, addressPaths: paths, masterFingerprint: Data(count: 4), origin: "t",
            certificates: certificates, withdrawals: withdrawals
        )
    }

    // MARK: - Scope

    @Test("A plain send is in scope, and each unsupported field is named")
    func scope() throws {
        let (engine, _) = try wallet()
        let (plain, utxos) = try body(engine)
        #expect(HardwareSigningScope.unsupportedFeature(in: plain) == nil)

        func feature(_ change: (inout TransactionBody) throws -> Void) rethrows -> String? {
            var changed = plain
            try change(&changed)
            return HardwareSigningScope.unsupportedFeature(in: changed)
        }
        let input = utxos[0].input
        #expect(feature { $0.mint = MultiAsset([:]) } == "minting")
        #expect(feature { $0.collateral = .list([input]) } == "collateral")
        #expect(feature { $0.collateralReturn = $0.outputs[0] } == "collateral")
        #expect(feature { $0.totalCollateral = 1 } == "collateral")
        #expect(feature { $0.referenceInputs = .list([input]) } == "reference inputs")
        #expect(feature { $0.requiredSigners = .list([VerificationKeyHash(payload: Data(count: 28))]) } == "required signers")
        #expect(feature { $0.scriptDataHash = ScriptDataHash(payload: Data(count: 32)) } == "a script data hash")
        #expect(feature { $0.currentTreasuryAmount = 1 } == "treasury operations")
        #expect(feature { $0.votingProcedures = VotingProcedures([:]) } == "voting procedures")
        #expect(try feature { $0.treasuryDonation = try PositiveCoin(1) } == "treasury operations")
        #expect(feature { $0.outputs[0].script = .nativeScript(.invalidBefore(BeforeScript(slot: 1))) } == "reference scripts in outputs")
        #expect(feature { $0.outputs[0].datumHash = DatumHash(payload: Data(count: 32)) } == "output datums")
    }

    @Test("Metadata is refused unless the device shows it")
    func metadata() throws {
        let (engine, _) = try wallet()
        var (changed, _) = try body(engine)
        changed.auxiliaryDataHash = AuxiliaryDataHash(payload: Data(count: 32))
        #expect(HardwareSigningScope.unsupportedFeature(in: changed) == "transaction metadata")
        #expect(HardwareSigningScope.unsupportedFeature(in: changed, allowsMetadata: true) == nil)
    }

    // MARK: - Signers

    @Test("Signers are the distinct payment keys, then the stake key of a certificate and a withdrawal")
    func signers() throws {
        let (engine, _) = try wallet()
        var (tx, utxos) = try body(engine, indices: [0, 1, 0])
        let stakeHash = try engine.stakeVerificationKey().hash()
        let account = Data([0xE0]) + stakeHash.payload
        tx.certificates = .list([.stakeDelegation(try StakeDelegation(
            stakeCredential: StakeCredential(credential: .verificationKeyHash(stakeHash)),
            poolKeyHash: PoolKeyHash(payload: Data(repeating: 0xAB, count: 28))
        ))])
        tx.withdrawals = Withdrawals([account: 7])
        let stakePath = "\(accountPath)/2/0"
        let delegation = HardwareCertificate.stakeDelegation(stakePath: stakePath, poolKeyHashHex: String(repeating: "ab", count: 28))
        let withdrawal = HardwareWithdrawal(stakePath: stakePath, rewardAccountHex: account.toHex, amount: 7)
        let paths = try engine.deriveAddressTable(gapLimit: 2)

        let signers = try request(tx, utxos, paths: paths, certificates: [delegation], withdrawals: [withdrawal]).signers()
        #expect(signers.map(\.path) == ["\(accountPath)/0/0", "\(accountPath)/0/1", stakePath])
        #expect(signers.map(\.isStakeKey) == [false, false, true])
        #expect(signers.last?.keyHash == stakeHash.payload)

        // A certificate or withdrawal the request leaves out would go unsigned; one it makes up is not in the body.
        #expect(throws: HardwareWalletError.self) { try request(tx, utxos, paths: paths, withdrawals: [withdrawal]).signers() }
        #expect(throws: HardwareWalletError.self) { try request(tx, utxos, paths: paths, certificates: [delegation]).signers() }
        let vote = HardwareCertificate.voteDelegation(stakePath: stakePath, drep: .abstain)
        #expect(throws: HardwareWalletError.self) {
            try request(tx, utxos, paths: paths, certificates: [vote], withdrawals: [withdrawal]).signers()
        }
        let otherAmount = HardwareWithdrawal(stakePath: stakePath, rewardAccountHex: account.toHex, amount: 8)
        #expect(throws: HardwareWalletError.self) {
            try request(tx, utxos, paths: paths, certificates: [delegation], withdrawals: [otherAmount]).signers()
        }
    }

    @Test("A request has to list exactly the inputs of its transaction")
    func spentInputs() throws {
        let (engine, _) = try wallet()
        let (tx, utxos) = try body(engine, indices: [0, 1])
        let paths = try engine.deriveAddressTable(gapLimit: 2)
        #expect(try request(tx, utxos, paths: paths).signers().count == 2)
        #expect(throws: HardwareWalletError.self) { try request(tx, [utxos[0]], paths: paths).signers() }
        let (one, _) = try body(engine)
        #expect(throws: HardwareWalletError.self) { try request(one, utxos, paths: paths).signers() }
    }

    @Test("One path given for two addresses is refused")
    func onePathTwoKeys() throws {
        let (engine, _) = try wallet()
        let (tx, utxos) = try body(engine, indices: [0, 1])
        let same = "\(accountPath)/0/0"
        let paths = [try engine.address(index: 0): same, try engine.address(index: 1): same]
        #expect(throws: HardwareWalletError.self) { try request(tx, utxos, paths: paths).signers() }
    }

    // MARK: - Witnesses

    @Test("A witness needs the named key and that key's signature")
    func checkedWitness() throws {
        let (engine, root) = try wallet()
        let hash = Data(repeating: 0x5A, count: 32)
        func leaf(_ index: UInt32) throws -> (key: Data, signature: Data) {
            let node = try root.derive(fromPath: "\(accountPath)/0/\(index)")
            let key = try BIP32ED25519PrivateKey(privateKey: Data(node.xPrivateKey), chainCode: Data(node.chainCode))
            return (Data(node.publicKey), try key.sign(message: hash))
        }
        let (mine, other) = (try leaf(0), try leaf(1))
        let signer = HardwareRequestSigner(
            path: "\(accountPath)/0/0", keyHash: try engine.paymentVerificationKey(index: 0).hash().payload, isStakeKey: false
        )
        func check(_ key: Data, _ signature: Data, _ message: Data = hash) throws -> VerificationKeyWitness {
            try .checked(publicKey: key, signature: signature, signer: signer, bodyHash: message)
        }
        #expect(try check(mine.key, mine.signature).signature == mine.signature)
        #expect(throws: HardwareWalletError.self) { try check(other.key, other.signature) }           // valid, wrong key
        #expect(throws: HardwareWalletError.self) { try check(mine.key, other.signature) }
        #expect(throws: HardwareWalletError.self) { try check(mine.key, Data(repeating: 0xAB, count: 64)) }
        #expect(throws: HardwareWalletError.self) { try check(mine.key, mine.signature, Data(count: 32)) }
        // A shorter signature must not borrow bytes from the message.
        #expect(throws: HardwareWalletError.self) { try check(mine.key, Data(mine.signature.dropLast())) }
    }
}
