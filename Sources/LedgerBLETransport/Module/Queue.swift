//
//  Queue.swift
//  BleTransport
//
//  Created by Dante Puglisi on 8/5/22.
//

import Foundation
import CoreBluetooth

/// Run `work` on the main thread, where all state of this module lives: at once when already there.
func onMain(_ work: @escaping () -> Void) {
    if Thread.isMainThread {
        work()
    } else {
        DispatchQueue.main.async(execute: work)
    }
}

/// Runs one operation at a time. The next one starts when the first calls its `finished`. An operation on
/// a connected peripheral has a deadline as well, since the peripheral decides whether it ever finishes.
///
/// Main thread only.
class Queue {
    private(set) var queue = [TaskOperation]()
    
    /// Called when the operation at the head of the queue has run into its deadline.
    var onDeadline: EmptyResponse?
    
    /// Tests shorten the deadlines with this.
    var deadlineScale = 1.0
    
    private var deadline: DispatchWorkItem?
    
    var isEmpty: Bool {
        queue.isEmpty
    }
    
    /// The operation that is running.
    var first: TaskOperation? {
        queue.first
    }
    
    func add(_ operation: TaskOperation) {
        operation.finished = { [weak self, weak operation] in
            guard let operation else { return }
            // Not at once: the operation may finish inside its own `start()`.
            DispatchQueue.main.async { self?.remove(operation) }
        }
        queue.append(operation)
        if queue.count == 1 { startFirst() }
    }
    
    /// Take `operation` out, and start the next one if it was running.
    func remove(_ operation: TaskOperation) {
        guard let index = queue.firstIndex(where: { $0 === operation }) else { return }
        operation.finished = nil
        queue.remove(at: index)
        if index == 0 { startFirst() }
    }
    
    func operationsOfType<T: TaskOperation>(_ operationType: T.Type) -> [T] {
        queue.compactMap { $0 as? T }
    }
    
    /// End every operation on a peripheral that is gone. Each of them reports `error`.
    func dropGATTOperations(error: Error) {
        let running = queue.first
        let dropped = queue.compactMap { $0 as? GATTOperation }
        queue.removeAll { $0 is GATTOperation }
        dropped.forEach { $0.finished = nil }
        if running is GATTOperation { startFirst() }
        dropped.forEach { $0.complete(withError: error) }
    }
    
    private func startFirst() {
        deadline?.cancel()
        deadline = nil
        guard let operation = queue.first else { return }
        if let operation = operation as? GATTOperation {
            let work = DispatchWorkItem { [weak self, weak operation] in
                guard let self, let operation, self.queue.first === operation else { return }
                self.onDeadline?()
            }
            deadline = work
            DispatchQueue.main.asyncAfter(deadline: .now() + operation.deadline * deadlineScale, execute: work)
        }
        operation.start()
    }
}
