import Foundation
import SwiftCardanoCore

/// The transaction features the device adapters can present for signing. One list for every device, so
/// a field that one adapter refuses cannot slip through another.
package enum HardwareSigningScope {

    /// The name of the first feature in `body` that hardware signing does not support yet, or `nil`
    /// when every field is supported.
    ///
    /// Certificates and withdrawals are supported. The adapters emit them from the request's
    /// device-neutral descriptions, and ``HardwareSignRequest/signers()`` compares those with the body.
    ///
    /// - Parameter allowsMetadata: Whether the device receives and shows the transaction's auxiliary
    ///   data. Keystone does, because it is sent the whole transaction.
    package static func unsupportedFeature(in body: TransactionBody, allowsMetadata: Bool = false) -> String? {
        if body.mint != nil { return "minting" }
        if (body.collateral?.count ?? 0) > 0 || body.collateralReturn != nil || body.totalCollateral != nil {
            return "collateral"
        }
        if (body.requiredSigners?.count ?? 0) > 0 { return "required signers" }
        if (body.referenceInputs?.count ?? 0) > 0 { return "reference inputs" }
        if body.scriptDataHash != nil { return "a script data hash" }
        if body.update != nil { return "protocol parameter updates" }
        if body.votingProcedures != nil { return "voting procedures" }
        if body.proposalProcedures != nil { return "proposal procedures" }
        if body.currentTreasuryAmount != nil || body.treasuryDonation != nil { return "treasury operations" }
        if !allowsMetadata, body.auxiliaryDataHash != nil { return "transaction metadata" }
        for output in body.outputs {
            if output.datumHash != nil || output.datumOption != nil { return "output datums" }
            if output.script != nil { return "reference scripts in outputs" }
        }
        return nil
    }

    /// The message an adapter puts in its own error type for an unsupported feature.
    package static func message(for feature: String) -> String {
        "Hardware signing does not yet support \(feature)."
    }
}
