// Keystone support is iOS-only: its URRegistryFFI XCFramework ships no macOS slice.
#if canImport(KeystoneSDK)
import Foundation
import URKit

/// Joins the frames of an animated Keystone QR into one `UR`.
///
/// This takes the place of `KeystoneSDK.decodeQR`, which hands the joined payload straight to a CBOR
/// decoder that traps on hostile input and offers no way to look at it first. Here each frame passes
/// ``KeystoneQRFrameGuard``, and so does the joined payload.
final class KeystoneURDecoder {
    enum DecodingError: Error { case notAUR, unexpectedFrame, incompletePayload }

    private var fountain = FountainDecoder()
    private var expectedType: String?
    private var completed: UR?

    /// How much of the animated QR has been read, in percent.
    private(set) var progress = 0

    /// Feed one scanned frame. Returns `nil` while more frames are needed. Once the UR is whole, every
    /// further frame returns it again until ``reset()``. A frame that is refused discards the scan.
    func receive(_ scanned: String) throws -> UR? {
        if let completed { return completed }
        do {
            try KeystoneQRFrameGuard.validate(scanned)
            guard let ur = try decode(scanned) else {
                progress = Int(fountain.estimatedPercentComplete * 100)
                return nil
            }
            completed = ur
            progress = 100
            return ur
        } catch {
            reset()
            throw error
        }
    }

    func reset() {
        fountain = FountainDecoder()
        expectedType = nil
        completed = nil
        progress = 0
    }

    private func decode(_ scanned: String) throws -> UR? {
        let lowered = scanned.lowercased()
        guard lowered.hasPrefix("ur:") else { throw DecodingError.notAUR }
        let components = lowered.dropFirst(3).split(separator: "/").map(String.init)
        guard components.count == 2 || components.count == 3 else { throw DecodingError.notAUR }
        let type = components[0]
        guard expectedType == nil || expectedType == type else { throw DecodingError.unexpectedFrame }
        expectedType = type

        let body = try Bytewords.decode(components[components.count - 1], style: .minimal)
        if components.count == 2 { return try UR(type: type, cbor: CBOR(body)) }

        guard fountain.receivePart(try FountainEncoder.Part(cbor: body)) else { throw DecodingError.unexpectedFrame }
        guard let result = fountain.result else { return nil }
        let message = try result.get()
        try KeystoneQRFrameGuard.screenPayload([UInt8](message))
        return try UR(type: type, cbor: CBOR(message))
    }
}
#endif
