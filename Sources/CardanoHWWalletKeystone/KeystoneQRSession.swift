// Keystone support is iOS-only: its URRegistryFFI XCFramework ships no macOS slice.
#if canImport(KeystoneSDK)
import Foundation
import CardanoHWKit
import URKit

/// The Keystone air-gapped signing session: presents the sign request as animated-QR frames and
/// accumulates the device's multi-part signature response. `@MainActor` — the UR encoder/decoder are
/// not `Sendable`, and the app drives this from the camera / QR display.
@MainActor
public final class KeystoneQRSession: HardwareSignSession {
    public nonisolated let deviceKind: HardwareDeviceKind = .keystone

    private let encoder: UREncoder
    private let decoder = KeystoneURDecoder()     // joins the multi-part inbound response
    private let expectedRequestId: String
    public var progress: Int { decoder.progress }

    /// The number of fountain frames in the outbound sign request (informational; the encoder cycles
    /// indefinitely for animated display).
    public var outboundFrameCount: Int { encoder.seqLen }

    public init(request: HardwareSignRequest) throws {
        self.encoder = try KeystoneSignRequestCodec.encoder(for: request)
        self.expectedRequestId = request.requestId
    }

    /// The next outbound animated-QR frame. Call on a timer to animate the request QR.
    public func nextFrame() -> String {
        encoder.nextPart()
    }

    /// Feed a scanned response frame. Returns `.needMore` until the multipart signature UR is whole,
    /// then `.complete` with the witness-set CBOR hex ready for ``WitnessMerge``.
    public func ingest(scanned: String) throws -> SignIngestResult {
        let ur: UR?
        do {
            ur = try decoder.receive(scanned)
        } catch {
            throw HardwareWalletError.witnessDecodeFailed("Could not decode the scanned QR frame: \(error)")
        }
        guard let ur else { return .needMore }
        do {
            return .complete(witnessSetHex: try KeystoneSignatureCodec.witnessSetHex(from: ur, expectedRequestId: expectedRequestId))
        } catch {
            // The wrong QR, read in full. Start over, so that the right one can still be scanned.
            decoder.reset()
            throw error
        }
    }

    /// Discard any partially-scanned response (e.g. the user restarts the scan).
    public func resetScan() {
        decoder.reset()
    }
}
#endif
