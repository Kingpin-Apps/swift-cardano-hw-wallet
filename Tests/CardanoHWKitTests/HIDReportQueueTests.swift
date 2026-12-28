import Testing
import Foundation
@testable import CardanoHWKit

/// The waits of the USB transport, without a device (2026-12-28 audit): each of them has to end.
@Suite("HID report queue", .timeLimit(.minutes(1)))
struct HIDReportQueueTests {

    /// Starts a read and gives it time to wait. The outcome is the same if it has not started to.
    private func waitingRead(_ queue: HIDReportQueue, timeout: Duration? = nil) async throws -> Task<Data, Error> {
        let task = Task { try await queue.next(timeout: timeout) }
        try await Task.sleep(for: .milliseconds(50))
        return task
    }

    @Test("Reports come out in order, whether they arrive before or after the read")
    func order() async throws {
        let queue = HIDReportQueue()
        queue.deliver(Data([1])); queue.deliver(Data([2]))
        #expect(try await queue.next() == Data([1]))
        #expect(try await queue.next() == Data([2]))
        let read = try await waitingRead(queue)
        queue.deliver(Data([3]))
        #expect(try await read.value == Data([3]))
    }

    @Test("Cancelling a read ends it, and it takes no report with it")
    func cancellation() async throws {
        let queue = HIDReportQueue()
        let read = try await waitingRead(queue)
        read.cancel()
        await #expect(throws: CancellationError.self) { try await read.value }
        queue.deliver(Data([1]))
        #expect(try await queue.next() == Data([1]))
    }

    @Test("A read in a task that is already cancelled does not wait")
    func alreadyCancelled() async {
        let queue = HIDReportQueue()
        let read = Task {
            while !Task.isCancelled { await Task.yield() }
            return try await queue.next()
        }
        read.cancel()
        await #expect(throws: CancellationError.self) { try await read.value }
    }

    @Test("Unplugging the device ends every read until it is opened again")
    func removal() async throws {
        let queue = HIDReportQueue()
        let (first, second) = (try await waitingRead(queue), try await waitingRead(queue))
        queue.fail(HardwareWalletError.derivationFailed("unplugged"))
        await #expect(throws: HardwareWalletError.self) { try await first.value }
        await #expect(throws: HardwareWalletError.self) { try await second.value }
        await #expect(throws: HardwareWalletError.self) { try await queue.next() }
        queue.restart()
        queue.deliver(Data([1]))
        #expect(try await queue.next() == Data([1]))
    }

    @Test("A silent device runs into the timeout")
    func timeout() async throws {
        let queue = HIDReportQueue()
        await #expect(throws: HardwareWalletError.self) { try await queue.next(timeout: .milliseconds(20)) }
        // A timeout that passes later than the report does nothing.
        queue.deliver(Data([1]))
        #expect(try await queue.next(timeout: .milliseconds(20)) == Data([1]))
        try await Task.sleep(for: .milliseconds(40))
        queue.deliver(Data([2]))
        #expect(try await queue.next() == Data([2]))
    }

    @Test("A device that floods the queue is cut off")
    func overflow() async {
        let queue = HIDReportQueue()
        for _ in 0...HIDReportQueue.capacity { queue.deliver(Data([0])) }
        #expect(queue.hasFailed)
        await #expect(throws: HardwareWalletError.self) { try await queue.next() }
    }
}
