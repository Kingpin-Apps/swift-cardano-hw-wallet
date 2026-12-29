// Keystone support is iOS-only: its URRegistryFFI XCFramework ships no macOS slice.
#if canImport(KeystoneSDK)
import Foundation
import SwiftCardanoCore
import CardanoHWKit
import URKit

/// Accumulates a scanned Keystone **account-export** animated QR (multi-part `crypto-multi-accounts`
/// UR) and yields a device-neutral ``HardwareAccountModel`` once complete. `@MainActor` — owns a
/// non-`Sendable` UR decoder; hides `UR` from the app UI.
@MainActor
public final class KeystoneAccountImportSession {
    private let decoder = KeystoneURDecoder()
    private let network: NetworkId
    public var progress: Int { decoder.progress }

    public init(network: NetworkId) {
        self.network = network
    }

    /// Feed a scanned QR frame. Returns `nil` while more frames are needed, or the imported account
    /// once the multi-part export is whole.
    public func ingest(scanned: String) throws -> HardwareAccountModel? {
        let ur: UR?
        do {
            ur = try decoder.receive(scanned)
        } catch {
            throw HardwareWalletError.invalidAccountKey("Could not decode the scanned QR: \(error)")
        }
        guard let ur else { return nil }
        do {
            return try KeystoneAccountImportCodec.account(from: ur, network: network)
        } catch {
            // The wrong QR, read in full. Start over, so that the right one can still be scanned.
            decoder.reset()
            throw error
        }
    }

    /// Discard a partial scan (e.g. the user re-aims the camera).
    public func reset() {
        decoder.reset()
    }
}
#endif
