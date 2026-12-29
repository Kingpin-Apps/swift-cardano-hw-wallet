import Foundation

/// The input reports of a USB-HID device on their way from the IOKit callback to the tasks that read
/// them. Every wait ends: with a report, or with an error when the device goes away, the task is
/// cancelled or the timeout passes.
///
/// Kept apart from ``USBHIDDevice`` so that this can be tested without a device.
final class HIDReportQueue: @unchecked Sendable {
    /// The most reports kept for a reader that has not asked for them yet.
    static let capacity = 4096

    private let lock = NSLock()
    private var reports: [Data] = []
    private var waiters: [(id: UInt64, continuation: CheckedContinuation<Data, Error>)] = []
    private var lastID: UInt64 = 0
    private var failure: Error?

    /// Whether the queue has failed and hands out no more reports until ``restart()``.
    var hasFailed: Bool { lock.withLock { failure != nil } }

    /// Drop every report and failure of the previous connection.
    func restart() {
        lock.withLock {
            reports.removeAll()
            failure = nil
        }
    }

    func deliver(_ report: Data) {
        let overflowed = lock.withLock {
            guard failure == nil else { return false }
            if !waiters.isEmpty {
                waiters.removeFirst().continuation.resume(returning: report)
                return false
            }
            guard reports.count < Self.capacity else { return true }
            reports.append(report)
            return false
        }
        if overflowed { fail(HardwareWalletError.derivationFailed("The USB device sent more reports than were asked for.")) }
    }

    /// End every wait with `error`, and every later one until ``restart()``.
    func fail(_ error: Error) {
        lock.withLock {
            failure = error
            reports.removeAll()
            for waiter in waiters { waiter.continuation.resume(throwing: error) }
            waiters.removeAll()
        }
    }

    /// The next report. Reports are handed out in order, to readers in the order they asked.
    /// - Parameter timeout: How long to wait for it, or `nil` for as long as it takes.
    func next(timeout: Duration? = nil) async throws -> Data {
        let id = lock.withLock { () -> UInt64 in
            lastID += 1
            return lastID
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                lock.lock(); defer { lock.unlock() }
                // A task cancelled before this point has already run its handler, which found no waiter.
                if Task.isCancelled { continuation.resume(throwing: CancellationError()); return }
                if let failure { continuation.resume(throwing: failure); return }
                if !reports.isEmpty { continuation.resume(returning: reports.removeFirst()); return }
                waiters.append((id, continuation))
                guard let timeout else { return }
                let (seconds, attoseconds) = timeout.components
                DispatchQueue.global().asyncAfter(deadline: .now() + Double(seconds) + Double(attoseconds) / 1e18) { [weak self] in
                    self?.end(id, with: HardwareWalletError.derivationFailed("The USB device did not answer in time."))
                }
            }
        } onCancel: {
            end(id, with: CancellationError())
        }
    }

    private func end(_ id: UInt64, with error: Error) {
        lock.withLock {
            guard let index = waiters.firstIndex(where: { $0.id == id }) else { return }
            waiters.remove(at: index).continuation.resume(throwing: error)
        }
    }
}
