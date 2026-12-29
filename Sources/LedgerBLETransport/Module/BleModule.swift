//
//  BleModule.swift
//  BleTransport
//
//  Created by Dante Puglisi on 8/2/22.
//

import Foundation
import CoreBluetooth

enum BleModuleError: LocalizedError {
    case selfIsNil
    case notConnected
    case timedOut
    
    var errorDescription: String? {
        switch self {
        case .selfIsNil:
            return "Self is nil."
        case .notConnected:
            return "Attempted to perform an action when there's no device connected."
        case .timedOut:
            return "The device did not answer in time."
        }
    }
}

protocol BleModuleDelegate: AnyObject {
    func bluetoothAvailable(_ available: Bool)
    func bluetoothState(_ state: CBManagerState)
    func disconnected(from peripheral: PeripheralIdentifier)
}

protocol TaskOperation: AnyObject {
    var finished: EmptyResponse? { get set }
    
    func start()
}

/// An operation on a connected peripheral. It ends with the link at the latest.
protocol GATTOperation: TaskOperation {
    /// How long the peripheral may take to answer.
    var deadline: TimeInterval { get }
    
    /// End the operation and report the outcome. Only the first call does so.
    func complete(withError error: Error?)
}

protocol WriteOperation: GATTOperation {
    func didWriteValue(for characteristic: CBUUID, error: Error?)
}

/// What ``BleTransport`` needs from the Bluetooth stack. Everything here is called on the main thread and
/// calls back there. Each `callback` and `completion` of a single operation is called once.
protocol BleModuleInterface: AnyObject {
    var isBluetoothAvailable: Bool { get }
    var bluetoothState: CBManagerState { get }
    
    func start(delegate: BleModuleDelegate)
    func scan(duration: TimeInterval,
              throttleRSSIDelta: Int,
              serviceIdentifiers: [ServiceIdentifier],
              discovery: @escaping (ScanDiscovery, [ScanDiscovery]) -> ScanAction,
              expired: ((ScanDiscovery, [ScanDiscovery]) -> ScanAction)?,
              stopped: @escaping ([ScanDiscovery], Error?, Bool) -> Void)
    func stopScanning()
    func connect(to peripheral: PeripheralIdentifier, timeout: Timeout, callback: @escaping (Result<PeripheralIdentifier, Error>) -> Void)
    /// Give up every connection attempt. Each of them reports a failure.
    func cancelConnecting()
    func write<S: Sendable>(to characteristicIdentifier: CharacteristicIdentifier, value: S, type: CBCharacteristicWriteType, completion: @escaping (WriteResult) -> Void)
    /// Either `setupFinished` is called, or `completion` with the error that prevented it. After the
    /// former, `completion` is called with each value.
    func listen<R: Receivable>(to characteristicIdentifier: CharacteristicIdentifier, completion: @escaping (ReadResult<R>) -> Void, setupFinished: EmptyResponse?)
    func disconnect(completion: ((DisconnectionResult) -> Void)?)
}

public class BleModule: NSObject, BleModuleInterface {
    private var cbCentralManager: CBCentralManager!
    
    private weak var delegate: BleModuleDelegate!
    
    private var operationsQueue = Queue()
    
    private var connectedPeripheral: Peripheral?
    
    /// The disconnection in progress. It runs beside the queue, which a silent peripheral can hold up.
    private var pendingDisconnect: Disconnect?
    
    private var listeners: [CharacteristicIdentifier: (ReadResult<Data?>) -> Void?] = [:]
    
    public var isBluetoothAvailable: Bool {
        if cbCentralManager == nil {
            return false
        } else {
            return cbCentralManager.state == .poweredOn
        }
    }
    
    public var bluetoothState: CBManagerState {
        return cbCentralManager.state
    }
    
    func start(delegate: BleModuleDelegate) {
        self.delegate = delegate
        self.operationsQueue.onDeadline = { [weak self] in
            guard let self else { return }
            let peripheral = self.connectedPeripheral
            self.operationsQueue.dropGATTOperations(error: BleModuleError.timedOut)
            if let peripheral { self.cbCentralManager.cancelPeripheralConnection(peripheral.cbPeripheral) }
        }
        self.cbCentralManager = CBCentralManager(delegate: self, queue: nil)
    }
    
    /// The link to `peripheral` is gone.
    private func linkEnded(with peripheral: PeripheralIdentifier) {
        // An attempt that is still going on has no link yet, so this is the end of the one before it. The
        // cancellation that ended that one may have ended the attempt as well.
        if let connect = operationsQueue.first as? Connect, connect.peripheral?.identifier == peripheral.uuid {
            connect.tryAgain()
        }
        guard connectedPeripheral?.identifier == peripheral else { return }
        connectedPeripheral = nil
        listeners = [:]
        let disconnect = pendingDisconnect
        pendingDisconnect = nil
        delegate.disconnected(from: peripheral)
        disconnect?.didDisconnectPeripheral(peripheral: peripheral)
        operationsQueue.dropGATTOperations(error: BleModuleError.notConnected)
    }
}

// MARK: - Scan
extension BleModule {
    public func scan(duration: TimeInterval,
              throttleRSSIDelta: Int = 5,
              serviceIdentifiers: [ServiceIdentifier],
              discovery: @escaping (ScanDiscovery, [ScanDiscovery]) -> ScanAction,
              expired: ((ScanDiscovery, [ScanDiscovery]) -> ScanAction)? = nil,
              stopped: @escaping ([ScanDiscovery], Error?, Bool) -> Void) {
        operationsQueue.add(Scan(duration: duration, throttleRSSIDelta: throttleRSSIDelta, serviceIdentifiers: serviceIdentifiers, discovery: discovery, expired: expired, stopped: stopped, manager: cbCentralManager))
    }
    
    func stopScanning() {
        for scan in operationsQueue.operationsOfType(Scan.self) {
            scan.stopScanning()
            // Also when it has not started yet.
            operationsQueue.remove(scan)
        }
    }
}

// MARK: - Connect
extension BleModule {
    func connect(to peripheral: PeripheralIdentifier, timeout: Timeout, callback: @escaping (Result<PeripheralIdentifier, Error>) -> Void) {
        operationsQueue.add(Connect(peripheralIdentifier: peripheral, manager: cbCentralManager, timeout: timeout) { [weak self] result in
            guard let self = self else { callback(.failure(BleModuleError.selfIsNil)); return }
            switch result {
            case .success(let cbPeripheral):
                let connected = Peripheral(delegate: self, cbPeripheral: cbPeripheral)
                self.connectedPeripheral = connected
                callback(.success(connected.identifier))
            case .failure(let error):
                callback(.failure(error))
            }
        })
    }
    
    func cancelConnecting() {
        operationsQueue.operationsOfType(Connect.self).forEach { $0.cancel() }
    }
}

// MARK: - Write
extension BleModule {
    func write<S: Sendable>(
        to characteristicIdentifier: CharacteristicIdentifier,
        value: S,
        type: CBCharacteristicWriteType = .withResponse,
        completion: @escaping (WriteResult) -> Void) {
            prepare(characteristicIdentifier, failure: { completion(.failure($0)) }) { peripheral in
                Write(characteristicIdentifier: characteristicIdentifier, peripheral: peripheral.cbPeripheral, value: value, writeType: type, callback: completion)
            }
        }
    
    /// Discover the characteristic on the connected peripheral, then queue the operation on it.
    private func prepare(_ characteristicIdentifier: CharacteristicIdentifier, failure: @escaping (Error) -> Void, operation: @escaping (Peripheral) -> GATTOperation) {
        guard let peripheral = connectedPeripheral else {
            failure(BleModuleError.notConnected)
            return
        }
        Task { @MainActor in
            do {
                try await peripheral.prepareForCharacteristic(characteristicIdentifier)
                self.requestStartOperation(operation(peripheral), on: peripheral)
            } catch {
                failure(error)
            }
        }
    }
}

// MARK: - Listen
extension BleModule {
    func listen<R: Receivable>(
        to characteristicIdentifier: CharacteristicIdentifier,
        completion: @escaping (ReadResult<R>) -> Void,
        setupFinished: EmptyResponse?) {
            prepare(characteristicIdentifier, failure: { completion(.failure($0)) }) { [self] peripheral in
                Listen(characteristicIdentifier: characteristicIdentifier, peripheral: peripheral.cbPeripheral, value: true) { [weak self] result in
                    guard let self = self else { completion(.failure(BleModuleError.selfIsNil)); return }
                    switch result {
                    case .success:
                        self.listeners[characteristicIdentifier] = ({ dataResult in
                            completion(ReadResult<R>(dataResult: dataResult))
                        })
                        setupFinished?()
                    case .failure(let error):
                        completion(.failure(error))
                    }
                }
            }
        }
}

// MARK: - Disconnect
extension BleModule {
    public func disconnect(completion: ((DisconnectionResult) -> Void)? = nil) {
        guard let connectedPeripheral else { completion?(.failure(BleModuleError.notConnected)); return }
        let previous = pendingDisconnect
        let disconnect = Disconnect(peripheral: connectedPeripheral.cbPeripheral, manager: cbCentralManager) { result in
            previous?.complete(result)
            completion?(result)
        }
        pendingDisconnect = disconnect
        disconnect.start()
    }
}

extension BleModule: CBCentralManagerDelegate {
    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        delegate.bluetoothAvailable(central.state == .poweredOn)
        delegate.bluetoothState(central.state)
        guard central.state != .poweredOn else { return }
        // CoreBluetooth reports nothing more about the links and attempts that end with this.
        if let connected = connectedPeripheral?.identifier { linkEnded(with: connected) }
        (operationsQueue.first as? Connect)?.didDisconnectPeripheral(error: BleTransportError.bluetoothNotAvailable)
    }
    
    public func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral, advertisementData: [String: Any], rssi RSSI: NSNumber) {
        (operationsQueue.first as? Scan)?.discoveredPeripheral(cbPeripheral: peripheral, advertisementData: advertisementData, rssi: RSSI)
    }
    
    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard let connect = operationsQueue.first as? Connect, connect.isRunning, connect.peripheral === peripheral else {
            // An attempt that was given up a moment ago. Nobody would close this link.
            if connectedPeripheral?.cbPeripheral !== peripheral { central.cancelPeripheralConnection(peripheral) }
            return
        }
        connect.didConnectPeripheral()
    }
    
    public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        /// We ignore `error` because an error thrown here wouldn't mean that `disconnect` failed but rather that we got disconnected unexpectedly (which happens for example every time the device disconnect because of opening/quitting an app on it)
        linkEnded(with: PeripheralIdentifier(uuid: peripheral.identifier, name: peripheral.name))
    }
    
    /**
     This mostly happens when either the Bluetooth device or the Core Bluetooth stack somehow only partially completes the negotiation of a connection.
     */
    public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        guard let connect = operationsQueue.first as? Connect, connect.peripheral === peripheral else { return }
        connect.didDisconnectPeripheral(error: error)
    }
}

extension BleModule: PeripheralDelegate {
    func requestStartOperation(_ operation: GATTOperation, on peripheral: Peripheral) {
        onMain {
            // The link may have ended, or been replaced, since the caller got hold of the peripheral.
            guard self.connectedPeripheral === peripheral else {
                operation.complete(withError: BleModuleError.notConnected)
                return
            }
            self.operationsQueue.add(operation)
        }
    }
    
    func didDiscoverServices() {
        (operationsQueue.first as? DiscoverService)?.didDiscoverServices()
    }
    
    func didDiscoverCharacteristics() {
        (operationsQueue.first as? DiscoverCharacteristic)?.didDiscoverCharacteristics()
    }
    
    func didUpdateNotificationState(for characteristic: CBCharacteristic, error: Error?) {
        guard let listen = operationsQueue.first as? Listen, listen.characteristicIdentifier.uuid == characteristic.uuid else { return }
        listen.didUpdateCharacteristicNotificationState(error: error)
    }
    
    func didWriteValue(for characteristic: CBCharacteristic, error: Error?) {
        (operationsQueue.first as? WriteOperation)?.didWriteValue(for: characteristic.uuid, error: error)
    }
    
    func didUpdateValueFor(characteristic: CBCharacteristic, error: Error?) {
        guard let characteristicIdentifier = CharacteristicIdentifier(characteristic) else {
            print("Received value update for characteristic (\(characteristic.uuid.uuidString) without a valid service. Update will be ignored")
            return
        }
        
        guard let listenCallback = listeners[characteristicIdentifier] else { return }
        if let error = error {
            listenCallback(.failure(error))
        } else {
            listenCallback(.success(characteristic.value))
        }
    }
}

extension CBPeripheral {
    public func service(with uuid: CBUUID) -> CBService? {
        return services?.first { $0.uuid == uuid }
    }
}

extension CBService {
    public func characteristic(with uuid: CBUUID) -> CBCharacteristic? {
        return characteristics?.first { $0.uuid == uuid }
    }
}
