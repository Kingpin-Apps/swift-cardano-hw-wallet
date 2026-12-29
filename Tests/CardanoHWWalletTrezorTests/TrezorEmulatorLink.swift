#if os(macOS)
import Foundation
@testable import CardanoHWKit
@testable import CardanoHWWalletTrezor

/// The emulator's raw 64-byte packets as a ``HardwarePacketLink``, so that the library's own framing
/// (Codec v1, THP) runs against real firmware. ``TrezorEmulatorBridge`` cannot do that: the bridge
/// does the framing itself. Runs `Tools/emulator/relay.py` in the trezor-user-env container.
///
/// `close()` leaves the relay running and keeps what the emulator still sends, as a USB device would:
/// a reply that comes late is there for the next `open()` to deal with. Call ``shutDown()`` at the end.
final class TrezorEmulatorLink: HardwarePacketLink, @unchecked Sendable {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let packets = HIDReportQueue()
    private let codes = HIDReportQueue()

    init() throws {
        let relay = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../Tools/emulator/relay.py")
        process.executableURL = URL(filePath: "/usr/bin/env")
        process.arguments = [
            "docker", "exec", "-i", "trezor-user-env", "/trezor-user-env/.venv/bin/python", "-u", "-c",
            try String(contentsOf: relay, encoding: .utf8),
        ]
        process.standardInput = input
        process.standardOutput = output
        try process.run()
        Thread.detachNewThread { [self] in pump() }
    }

    private func pump() {
        let handle = output.fileHandleForReading
        while let frame = try? handle.read(upToCount: 65), frame.count == 65 {
            (frame.first == UInt8(ascii: "C") ? codes : packets).deliver(Data(frame.dropFirst()))
        }
        packets.fail(TrezorError.transport("The relay ended."))
        codes.fail(TrezorError.transport("The relay ended."))
    }

    private func send(_ kind: Character, _ body: Data = Data()) throws {
        try input.fileHandleForWriting.write(contentsOf: Data([kind.asciiValue!]) + body + Data(count: 64 - body.count))
    }

    func open() async throws {}
    func write(_ packet: Data) async throws { try send("P", packet) }
    func read() async throws -> Data { try await packets.next(timeout: .seconds(30)) }
    func close() async {}

    func pressYes() { try? send("Y") }

    func pairingCode() async throws -> String {
        try send("C")
        return String(decoding: try await codes.next(timeout: .seconds(20)).prefix { $0 != 0 }, as: UTF8.self)
    }

    func shutDown() { try? input.fileHandleForWriting.close() }
}
#endif
