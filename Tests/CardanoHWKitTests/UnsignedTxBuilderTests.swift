import Testing
import Foundation
import SwiftCardanoCore
import SwiftCardanoChain
@testable import CardanoHWKit

/// A chain with today's fee parameters and nothing else.
private struct FeeContext: ChainContext {
    let name = "FeeContext"
    let type: ContextType = .offline
    let networkId = NetworkId.testnet
    let parameters: ProtocolParameters

    init() throws { parameters = try JSONDecoder().decode(ProtocolParameters.self, from: Data(Self.json.utf8)) }

    func protocolParameters() async throws -> ProtocolParameters { parameters }
    func epoch() async throws -> Int { 300 }
    func era() async throws -> Era? { .conway }
    func lastBlockSlot() async throws -> Int { 2000 }
    func genesisParameters() async throws -> GenesisParameters {
        GenesisParameters(
            activeSlotsCoefficient: UnitInterval(numerator: 1, denominator: 20), epochLength: 21600, maxKesEvolutions: 90,
            maxLovelaceSupply: 45_000_000_000, networkId: "testnet", networkMagic: 42, securityParam: 2160, slotLength: 1,
            slotsPerKesPeriod: 1_200, systemStart: Date(timeIntervalSince1970: 1_506_203_091), updateQuorum: 5
        )
    }

    private static let json = """
    {"collateralPercentage": 150, "committeeMaxTermLength": 146, "committeeMinSize": 7, "costModels": {"PlutusV1": [], "PlutusV2": [], "PlutusV3": []},
     "dRepActivity": 20, "dRepDeposit": 500000000,
     "dRepVotingThresholds": {"committeeNoConfidence": 0.6, "committeeNormal": 0.67, "hardForkInitiation": 0.6, "motionNoConfidence": 0.67, "ppEconomicGroup": 0.67, "ppGovGroup": 0.75, "ppNetworkGroup": 0.67, "ppTechnicalGroup": 0.67, "treasuryWithdrawal": 0.67, "updateToConstitution": 0.75},
     "executionUnitPrices": {"priceMemory": 0.0577, "priceSteps": 7.21e-05}, "govActionDeposit": 100000000000, "govActionLifetime": 6,
     "maxBlockBodySize": 90112, "maxBlockExecutionUnits": {"memory": 62000000, "steps": 20000000000}, "maxBlockHeaderSize": 1100, "maxCollateralInputs": 3,
     "maxReferenceScriptsSize": 204800, "maxTxExecutionUnits": {"memory": 10000000, "steps": 10000000000}, "maxTxSize": 16384, "maxValueSize": 5000,
     "minFeeRefScriptCostPerByte": 15, "minFeeReferenceScripts": {"base": 44, "multiplier": 1.2, "range": 25600}, "minPoolCost": 170000000,
     "monetaryExpansion": 0.003, "poolPledgeInfluence": 0.3, "poolRetireMaxEpoch": 18,
     "poolVotingThresholds": {"committeeNoConfidence": 0.51, "committeeNormal": 0.51, "hardForkInitiation": 0.51, "motionNoConfidence": 0.51, "ppSecurityGroup": 0.51},
     "protocolVersion": {"major": 10, "minor": 0}, "stakeAddressDeposit": 2000000, "stakePoolDeposit": 500000000, "stakePoolTargetNum": 500,
     "treasuryCut": 0.2, "txFeeFixed": 155381, "txFeePerByte": 44, "utxoCostPerByte": 4310}
    """
}

@Suite("Unsigned transaction builder")
struct UnsignedTxBuilderTests {
    private let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private let accountPath = "m/1852'/1815'/0'"

    private func wallet() throws -> (PublicHDDerivation, HDWallet) {
        let root = try HDWallet.fromMnemonic(mnemonic: mnemonic)
        let account = try root.derive(fromPath: accountPath)
        return (try PublicHDDerivation(accountXPub: Data(account.publicKey) + Data(account.chainCode), accountPath: accountPath, network: .testnet), root)
    }

    /// One UTxO of 2 ada on each of `count` addresses.
    private func utxos(_ engine: PublicHDDerivation, count: UInt32) throws -> [UTxO] {
        try (0..<count).map { index in
            UTxO(
                input: TransactionInput(transactionId: TransactionId(payload: Data(repeating: UInt8(index + 1), count: 32)), index: 0),
                output: TransactionOutput(address: try Address.fromBech32(engine.address(role: 0, index: index)), amount: Value(coin: 2_000_000))
            )
        }
    }

    /// The fee the ledger asks for once every spending key has signed.
    private func minimumFee(_ build: UnsignedBuildResult, _ root: HDWallet, keys: Int) throws -> UInt64 {
        let hash = try build.transaction.transactionBody.hash()
        let witnesses = try (0..<keys).map { index in
            let leaf = try root.derive(fromPath: "\(accountPath)/0/\(index)")
            let key = try BIP32ED25519PrivateKey(privateKey: Data(leaf.xPrivateKey), chainCode: Data(leaf.chainCode))
            return VerificationKeyWitness(
                vkey: .verificationKey(VerificationKey(payload: Data(leaf.publicKey), type: nil, description: nil)),
                signature: try key.sign(message: hash)
            )
        }
        let signed = Transaction(
            transactionBody: build.transaction.transactionBody,
            transactionWitnessSet: TransactionWitnessSet(vkeyWitnesses: .nonEmptyOrderedSet(NonEmptyOrderedSet(witnesses)))
        )
        // The ledger leaves the validity flag, one byte, out of the size it charges for.
        return 155_381 + 44 * UInt64(try signed.toCBORData().count - 1)
    }

    @Test("The fee covers a signature for every key behind the inputs")
    func feeCoversEverySigner() async throws {
        let (engine, root) = try wallet()
        let address = try Address.fromBech32(engine.address(role: 0, index: 0))
        func build(signerCount: Int?) async throws -> UnsignedBuildResult {
            try await UnsignedTxBuilder.buildUnsigned(
                context: try FeeContext(), candidateUTxOs: try utxos(engine, count: 5),
                outputs: [TransactionOutput(address: address, amount: Value(coin: 8_000_000))],
                changeAddress: address, signerCount: signerCount
            )
        }
        let result = try await build(signerCount: nil)
        #expect(result.spentUTxOs.count == 5)
        #expect(try UInt64(result.transaction.transactionBody.fee) == minimumFee(result, root, keys: 5))
        // What the old default of one signer led to.
        let single = try await build(signerCount: 1)
        #expect(try UInt64(single.transaction.transactionBody.fee) < minimumFee(single, root, keys: 5))
    }

    @Test("Each key counts once, and scripts not at all")
    func requiredWitnesses() throws {
        let (engine, _) = try wallet()
        let two = try utxos(engine, count: 2)
        #expect(UnsignedTxBuilder.requiredWitnesses(spending: two + two, certificates: nil, withdrawals: nil) == 2)

        let stakeHash = Data(repeating: 0x7E, count: 28)
        let credential = StakeCredential(credential: .verificationKeyHash(VerificationKeyHash(payload: stakeHash)))
        let certificate = Certificate.unregister(try Unregister(stakeCredential: credential, coin: 2_000_000))
        #expect(UnsignedTxBuilder.requiredWitnesses(spending: two, certificates: [certificate], withdrawals: nil) == 3)
        // The same stake key withdraws, and a script does too.
        let withdrawals = Withdrawals([Data([0xE0]) + stakeHash: 1, Data([0xF0]) + Data(repeating: 1, count: 28): 1])
        #expect(UnsignedTxBuilder.requiredWitnesses(spending: two, certificates: [certificate], withdrawals: withdrawals) == 3)
        #expect(UnsignedTxBuilder.requiredWitnesses(spending: [], certificates: nil, withdrawals: nil) == 1)
    }
}
