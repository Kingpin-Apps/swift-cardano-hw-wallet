//
//  Connect.swift
//  BleTransport
//
//  Created by Dante Puglisi on 8/2/22.
//

import Foundation
import CoreBluetooth

/// Types of connection time outs. Can specify a time out in seconds, or no time out.
public enum Timeout {
    /// Specify a timeout with a duration in seconds.
    case seconds(TimeInterval)
    /// Specify there is no timeout.
    case none
}

public enum ConnectionError: LocalizedError {
    case timedOut
    case unexpectedDisconnect
    case peripheralCantBeRetrievedFromCentralManager
    
    public var errorDescription: String? {
        switch self {
        case .timedOut:
            return "Connection timed out."
        case .unexpectedDisconnect:
            return "Unexpected disconnect while connecting."
        case .peripheralCantBeRetrievedFromCentralManager:
            return "Central Manager can't retrieve the peripheral."
        }
    }
}

public class Connect: TaskOperation {
    
    var finished: EmptyResponse?
    
    private let peripheralIdentifier: PeripheralIdentifier
    
    /// The peripheral this operation is for, once it has started.
    private(set) var peripheral: CBPeripheral?
    
    /// The manager responsible for this operation.
    let manager: CBCentralManager
    
    /// Callback for the connection attempt.
    var callback: ((ConnectionResult) -> Void)?
    
    private var connectionTimer: Timer?
    private let timeout: Timeout?
    
    init(peripheralIdentifier: PeripheralIdentifier, manager: CBCentralManager, timeout: Timeout, callback: @escaping (ConnectionResult) -> Void) {
        
        self.manager = manager
        self.timeout = timeout
        self.callback = callback
        self.peripheralIdentifier = peripheralIdentifier
    }
    
    func start() {
        // Looked up here and not in `init`, where completing could not yet advance the queue.
        guard let peripheral = manager.retrievePeripherals(withIdentifiers: [peripheralIdentifier.uuid]).first else {
            complete(.failure(ConnectionError.peripheralCantBeRetrievedFromCentralManager))
            return
        }
        self.peripheral = peripheral
        manager.connect(peripheral)
        
        cancelTimer()
        
        if let timeOut = timeout, case let .seconds(timeoutInterval) = timeOut {
            connectionTimer = Timer.scheduledTimer(withTimeInterval: timeoutInterval, repeats: false) { [weak self] _ in
                guard let weakSelf = self else {
                    return
                }
                
                weakSelf.timedOut()
            }
        }
    }
    
    /// Whether the outcome is still open.
    var isRunning: Bool { callback != nil }
    
    /// Ask for the link once more, within the same time limit.
    func tryAgain() {
        guard isRunning, let peripheral else { return }
        manager.connect(peripheral)
    }
    
    func cancel() {
        guard isRunning else { return }
        // CoreBluetooth keeps trying until told otherwise.
        if let peripheral { manager.cancelPeripheralConnection(peripheral) }
        complete(.failure(ConnectionError.unexpectedDisconnect))
    }
    
    func complete(_ result: ConnectionResult) {
        guard isRunning else { return }
        cancelTimer()
        let callback = self.callback
        self.callback = nil
        callback?(result)
        finished?()
    }
    
    func didConnectPeripheral() {
        guard let peripheral else { return }
        complete(.success(peripheral))
    }
    
    func didDisconnectPeripheral(error: Error?) {
        if let error = error {
            complete(.failure(error))
        } else {
            complete(.failure(ConnectionError.unexpectedDisconnect))
        }
    }
    
    private func cancelTimer() {
        connectionTimer?.invalidate()
        connectionTimer = nil
    }
    
    @objc private func timedOut() {
        // CoreBluetooth keeps trying until told otherwise.
        if let peripheral { manager.cancelPeripheralConnection(peripheral) }
        complete(.failure(ConnectionError.timedOut))
    }
}
