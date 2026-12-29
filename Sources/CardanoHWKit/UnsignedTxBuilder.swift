import BigInt
import Foundation
import SwiftCardanoCore
import SwiftCardanoChain
import SwiftCardanoTxBuilder

/// The unsigned transaction plus the UTxOs coin-selection actually chose to spend. A hardware sign
/// request needs both: the tx to sign, and the spent inputs (with their addresses / paths) so the
/// device knows which keys to sign with.
public struct UnsignedBuildResult: Sendable {
    public let transaction: Transaction
    public let spentUTxOs: [UTxO]

    public init(transaction: Transaction, spentUTxOs: [UTxO]) {
        self.transaction = transaction
        self.spentUTxOs = spentUTxOs
    }
}

/// Keyless unsigned-transaction build — device-neutral and iOS-safe. Mirrors the SDK's
/// `HardwareWallet.prepareSend` (`witnessOverride`, `potentialInputs`, `addOutput`, `build`,
/// `buildWitnessSet`) but takes candidate UTxOs explicitly and works with any `ChainContext`
/// (Koios/Blockfrost), so it runs on iOS with no `#if HARDWARE` / cardano-hw-cli dependency.
public enum UnsignedTxBuilder {

    /// Build an unsigned transaction spending from `candidateUTxOs` to `outputs`, returning change to
    /// `changeAddress`.
    ///
    /// - Parameter signerCount: The number of witnesses the fee pays for. Leave it `nil` to count the
    ///   distinct keys behind the inputs that coin selection chose, the stake certificates and the
    ///   withdrawals. DRep, pool and committee keys are not counted. A number that is too low gives a fee the ledger refuses once every key has signed.
    public static func buildUnsigned(
        context: any ChainContext,
        candidateUTxOs: [UTxO],
        outputs: [TransactionOutput],
        changeAddress: Address,
        signerCount: Int? = nil,
        ttl: SlotNumber? = nil,
        auxiliaryData: AuxiliaryData? = nil,
        certificates: [Certificate]? = nil,
        withdrawals: Withdrawals? = nil
    ) async throws -> UnsignedBuildResult {
        guard !candidateUTxOs.isEmpty else {
            throw HardwareWalletError.buildFailed("The account has no UTxOs to spend.")
        }
        // A staking-only transaction (certificate / withdrawal) can have no explicit outputs — change
        // covers the balance. Outputs are only required when there are no certs/withdrawals.
        let hasStakeActions = (certificates?.isEmpty == false) || (withdrawals != nil)
        guard !outputs.isEmpty || hasStakeActions else {
            throw HardwareWalletError.invalidRequest("A transaction needs at least one output.")
        }

        // A higher fee can make coin selection take another input, and with it another key, so build
        // again until the fee covers every signer. The count only ever rises, and the keys behind the
        // candidates bound it.
        var witnesses = max(1, signerCount ?? 1)
        while true {
            let result = try await build(
                context: context, candidateUTxOs: candidateUTxOs, outputs: outputs, changeAddress: changeAddress,
                witnesses: witnesses, ttl: ttl, auxiliaryData: auxiliaryData, certificates: certificates, withdrawals: withdrawals
            )
            guard signerCount == nil else { return result }
            let needed = requiredWitnesses(spending: result.spentUTxOs, certificates: certificates, withdrawals: withdrawals)
            guard needed > witnesses else { return result }
            witnesses = needed
        }
    }

    /// The number of distinct keys that have to sign: the payment keys of the inputs and the stake keys
    /// of the certificates and withdrawals. Script credentials need no key.
    static func requiredWitnesses(spending utxos: [UTxO], certificates: [Certificate]?, withdrawals: Withdrawals?) -> Int {
        var keys = Set<Data>()
        for utxo in utxos {
            if case .verificationKeyHash(let hash)? = utxo.output.address.paymentPart { keys.insert(hash.payload) }
        }
        for certificate in certificates ?? [] {
            let credential: StakeCredential? = switch certificate {
            case .stakeDeregistration(let c): c.stakeCredential
            case .stakeDelegation(let c): c.stakeCredential
            case .register(let c): c.stakeCredential
            case .unregister(let c): c.stakeCredential
            case .voteDelegate(let c): c.stakeCredential
            case .stakeVoteDelegate(let c): c.stakeCredential
            case .stakeRegisterDelegate(let c): c.stakeCredential
            case .voteRegisterDelegate(let c): c.stakeCredential
            case .stakeVoteRegisterDelegate(let c): c.stakeCredential
            default: nil
            }
            if case .verificationKeyHash(let hash)? = credential?.credential { keys.insert(hash.payload) }
        }
        for account in withdrawals?.data.keys ?? [] where account.count == 29 && account[account.startIndex] >> 4 == 0b1110 {
            keys.insert(Data(account.dropFirst()))
        }
        return max(1, keys.count)
    }

    private static func build(
        context: any ChainContext,
        candidateUTxOs: [UTxO],
        outputs: [TransactionOutput],
        changeAddress: Address,
        witnesses: Int,
        ttl: SlotNumber?,
        auxiliaryData: AuxiliaryData?,
        certificates: [Certificate]?,
        withdrawals: Withdrawals?
    ) async throws -> UnsignedBuildResult {
        let builder = TxBuilder(context: context)
        builder.witnessOverride = witnesses
        builder.potentialInputs = candidateUTxOs
        do {
            for output in outputs { _ = try builder.addOutput(output) }
        } catch {
            throw HardwareWalletError.invalidRequest("Invalid output: \(error)")
        }
        if let ttl { builder.ttl = ttl }
        builder.auxiliaryData = auxiliaryData
        builder.certificates = certificates
        builder.withdrawals = withdrawals

        let body: TransactionBody
        do {
            body = try await builder.build(changeAddress: changeAddress)
        } catch {
            let total = candidateUTxOs.reduce(BigInt(0)) { $0 + $1.output.amount.coin }
            let required = outputs.reduce(BigInt(0)) { $0 + $1.amount.coin }
            if total < required {
                throw HardwareWalletError.buildFailed("Not enough funds: need \(required), have \(total).")
            }
            throw HardwareWalletError.buildFailed("\(error)")
        }

        let witnessSet: TransactionWitnessSet
        do {
            witnessSet = try builder.buildWitnessSet()
        } catch {
            throw HardwareWalletError.buildFailed("witness set: \(error)")
        }

        let unsigned = Transaction(
            transactionBody: body,
            transactionWitnessSet: witnessSet,
            auxiliaryData: builder.auxiliaryData
        )

        let spent = spentUTxOs(chosenInputs: body.inputs.asArray, candidates: candidateUTxOs)
        return UnsignedBuildResult(transaction: unsigned, spentUTxOs: spent)
    }

    /// Resolve the chosen `TransactionInput`s back to their full `UTxO`s from the candidate set,
    /// preserving the transaction's input order.
    static func spentUTxOs(chosenInputs: [TransactionInput], candidates: [UTxO]) -> [UTxO] {
        let byInput: [TransactionInput: UTxO] = candidates.reduce(into: [:]) { $0[$1.input] = $1 }
        return chosenInputs.compactMap { byInput[$0] }
    }
}
