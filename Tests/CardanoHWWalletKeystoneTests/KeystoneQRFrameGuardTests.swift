import Testing
import Foundation
@testable import CardanoHWWalletKeystone

/// Regression tests for the 2026-11-07 security audit: multi-part UR frames whose fountain header
/// would trap inside URKit are rejected before they reach the decoder. Runs on every platform; the
/// guard itself has no KeystoneSDK dependency.
@Suite("Keystone QR frame guard")
struct KeystoneQRFrameGuardTests {
    @Test("Crafted fountain headers are rejected", arguments: [
        "ur:crypto-multi-accounts/1-1/lpadadcsieaefpaeckieglmd",                 // messageLen beyond the fragments
        "ur:crypto-multi-accounts/4294967296-2/lpcwaeaeaeadaeaeaeaeaoadaefpaefllpjedt",  // seqNum > UInt32.max
        "ur:crypto-multi-accounts/1-2/lpadaoadcwaeaeaeadaeaeaeaefpaebavdiazs",   // checksum > UInt32.max
        "ur:crypto-multi-accounts/1-2/lpadcwlaaeaeaeaeaeaeaeadaefpaegobdsrcf",   // huge seqLen
    ])
    func rejectsCraftedFrames(frame: String) {
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.validate(frame) }
    }

    @Test("A well-formed fountain frame and non-multipart strings pass through")
    func acceptsValidFrames() {
        #expect(throws: Never.self) { try KeystoneQRFrameGuard.validate("ur:crypto-multi-accounts/1-2/lpadaoaoaefpaereredwcl") }
        #expect(throws: Never.self) { try KeystoneQRFrameGuard.validate("hello") }
    }

    @Test("Bad Bytewords and mismatched sequence components are rejected")
    func rejectsBadEncoding() {
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.validate("ur:crypto-multi-accounts/not-a-ur") }
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.validate("ur:x/1-2/zzzzzzzzzzzzzzzz") }
        // Same body as the valid frame, but the URI says 2-2.
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.validate("ur:crypto-multi-accounts/2-2/lpadaoaoaefpaereredwcl") }
    }

    // MARK: - Payload (2026-12-28 audit)

    @Test("Single-part payloads that would trap in the CBOR decoder are rejected", arguments: [
        "ur:bytes/hpzmzmzmzmzmzmzmzmgmissbjo",   // byte string of 2^64-1 bytes
        "ur:bytes/kgzmzmzmzmzmzmzmzmtinlgate",   // text string of 2^64-1 bytes
    ])
    func rejectsHugeLengths(frame: String) {
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.validate(frame) }
    }

    @Test("Lengths beyond the data, bad heads and trailing bytes are rejected", arguments: [
        [],
        [0x58, 0xFF],                                                          // 255-byte string, no data
        [0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],                // array of 2^64-1
        [0xBB, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00],    // map whose doubled count overflows
        [0x82, 0x01],                                                          // array one item short
        [0xC1],                                                                // tag without content
        [0x5F, 0xFF],                                                          // indefinite length
        [0xF9, 0x3C, 0x00],                                                    // floating point
        [0x01, 0x01],                                                          // trailing byte
    ] as [[UInt8]])
    func rejectsBadPayloads(payload: [UInt8]) {
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.screenPayload(payload) }
    }

    @Test("Nesting is bounded, however long the payload")
    func boundsNesting() {
        func nested(_ depth: Int, _ head: UInt8) -> [UInt8] { Array(repeating: head, count: depth) + [0x00] }
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.screenPayload(nested(20_000, 0x81)) }
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.screenPayload(nested(20_000, 0xC1)) }
        #expect(throws: KeystoneQRFrameGuard.RejectedFrame.self) { try KeystoneQRFrameGuard.screenPayload(nested(33, 0x81)) }
        #expect(throws: Never.self) { try KeystoneQRFrameGuard.screenPayload(nested(32, 0x81)) }
    }

    @Test("Well-formed payloads pass", arguments: [
        [0x00], [0x40], [0x80], [0xA0], [0xF5],
        [0x82, 0x80, 0xA1, 0x01, 0x82, 0x02, 0x03],                            // empty and nested containers
        [0xA2, 0x01, 0xC2, 0x42, 0x00, 0x01, 0x02, 0x63, 0x61, 0x62, 0x63],    // tag, bytes and text
        [0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],                // a large negative number is no length
    ] as [[UInt8]])
    func acceptsPayloads(payload: [UInt8]) {
        #expect(throws: Never.self) { try KeystoneQRFrameGuard.screenPayload(payload) }
    }
}
