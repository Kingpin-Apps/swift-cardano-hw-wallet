//
//  BleTransport.swift
//  BleTransport
//
//  Created by Dante Puglisi on 5/11/22.
//

import Foundation
import CoreBluetooth

/// Errors thrown when scanning/sending/receiving/connecting
public enum BleTransportError: LocalizedError {
    case pendingActionOnDevice
    case userRefusedOnDevice
    case scanningTimedOut
    case bluetoothNotAvailable
    case connectError(description: String)
    case currentConnectedError(description: String)
    case writeError(description: String)
    case readError(description: String)
    case listenError(description: String)
    case scanError(description: String)
    case pairingError(description: String)
    case lowerLevelError(description: String)
    
    public var errorDescription: String? {
        switch self {
        case .pendingActionOnDevice:
            return "Pending action on device"
        case .userRefusedOnDevice:
            return "User refused on device"
        case .scanningTimedOut:
            /// https://github.com/LedgerHQ/ledger-live/blob/acdd59af6dcfcda1d136ccbfc8fdf49311485a32/libs/ledgerjs/packages/hw-transport/src/Transport.ts#L261
            return "No Ledger device found (timeout)"
        case .bluetoothNotAvailable:
            return "Bluetooth is not available"
        case .connectError(let description):
            return "Connect error: \(description)"
        case .currentConnectedError(let description):
            return "Current connected error: \(description)"
        case .writeError(let description):
            return "Write error: \(description)"
        case .readError(let description):
            return "Read error: \(description)"
        case .listenError(let description):
            return "Listen error: \(description)"
        case .scanError(let description):
            return "Scan error: \(description)"
        case .pairingError(let description):
            return "Pairing error: \(description)"
        case .lowerLevelError(let description):
            return "Lower level error: \(description)"
        }
    }
    
    /// `id` is defined by what the JS bindings are returning and using for error handling
    public var id: String? {
        switch self {
        case .pendingActionOnDevice:
            return "TransportRaceCondition"
        case .userRefusedOnDevice:
            return nil
        case .scanningTimedOut:
            /// https://github.com/LedgerHQ/ledger-live/blob/acdd59af6dcfcda1d136ccbfc8fdf49311485a32/libs/ledgerjs/packages/hw-transport/src/Transport.ts#L261
            return "ListenTimeout"
        case .bluetoothNotAvailable:
            return nil
        case .connectError(_):
            return nil
        case .currentConnectedError(_):
            return nil
        case .writeError(_):
            return nil
        case .readError(_):
            return nil
        case .listenError(_):
            return nil
        case .scanError(_):
            return nil
        case .pairingError(_):
            return nil
        case .lowerLevelError(_):
            return nil
        }
    }
}

/// Errors received as `status` sent in a message from a device
public enum BleStatusError: LocalizedError, Hashable {
    case userRejected(status: String)
    case appNotAvailableInDevice(status: String)
    case formatNotSupported(status: String)
    case couldNotParseResponseData(status: String)
    case unknown(status: String)
    case noStatus
    
    public var errorDescription: String? {
        switch self {
        case .userRejected(_):
            return "User rejected action"
        case .appNotAvailableInDevice(_):
            return "App is not available in device"
        case .formatNotSupported(_):
            return "Format is not supported"
        case .couldNotParseResponseData(_):
            return "Could not parse response data"
        case .unknown(let status):
            return "Unknown error. Status received: \(status)"
        case .noStatus:
            return "No status received from device"
        }
    }
    
    public var status: String? {
        switch self {
        case .userRejected(let status):
            return status
        case .appNotAvailableInDevice(let status):
            return status
        case .formatNotSupported(let status):
            return status
        case .couldNotParseResponseData(let status):
            return status
        case .unknown(let status):
            return status
        case .noStatus:
            return nil
        }
    }
}

extension BleTransport: BleModuleDelegate {
    func disconnected(from peripheral: PeripheralIdentifier) {
        clearConnection()
    }
    
    func bluetoothAvailable(_ available: Bool) {
        bluetoothAvailabilityCompletion?(available)
        if !available {
            clearConnection()
            failPendingConnect(.bluetoothNotAvailable)
        }
    }
    
    func bluetoothState(_ state: CBManagerState) {
        bluetoothStateCompletion?(state)
    }
}

/// Lets the async methods give up on what they started. Main thread only.
private final class Cancellation: @unchecked Swift.Sendable {
    private var isCancelled = false
    private var action: EmptyResponse?
    
    /// Run `action` on cancellation, or return `false` if that has already happened.
    func begin(_ action: @escaping EmptyResponse) -> Bool {
        guard !isCancelled else { return false }
        self.action = action
        return true
    }
    
    func cancel() {
        isCancelled = true
        action?()
        action = nil
    }
}

/// All state lives on the main thread. Every method can be called from any thread, and moves there first.
@objc public class BleTransport: NSObject, BleTransportProtocol, @unchecked Swift.Sendable {
    
    /// How long the phases that depend on the device may take, in seconds.
    struct Timeouts {
        /// Finding a given peripheral before connecting to it.
        var search: TimeInterval = 3
        /// Opening the link.
        var connect: TimeInterval = 5
        /// From the open link to the MTU reply. The user may have to answer the system's pairing prompt.
        var setup: TimeInterval = 60
        /// Dropping the link after the device has agreed to open or close an app.
        var relaunch: TimeInterval = 10
        /// Finding the device again after that.
        var relaunchSearch: TimeInterval = 15
    }
    
    /// A connection attempt, from the call to `connect` until its one outcome is reported.
    private struct PendingConnect {
        let id: Int
        let success: PeripheralResponse
        let failure: BleErrorResponse
        /// Set while the previous link is still closing: how to go on once it has.
        var start: EmptyResponse?
        var isSearching = false
        var isOpeningLink = false
        var isWaitingForMTU = false
        var deadline: DispatchWorkItem?
    }
    
    /// The device has agreed to open or close an app, and is about to drop the link for it.
    private struct Relaunch {
        /// Goes on without a new link when the device keeps this one.
        let keptLink: DispatchWorkItem
        let reconnect: EmptyResponse
        let failure: ErrorResponse
    }
    
    public static var shared: BleTransportProtocol = BleTransport(configuration: nil, debugMode: false)
    
    private let bleModule: BleModuleInterface
    
    private let debugMode: Bool
    
    private let configuration: BleTransportConfiguration
    private let timeouts: Timeouts
    private var disconnectedCallback: EmptyResponse?
    
    private var scanDuration: TimeInterval = 5.0 /// `scanDuration` will be overriden every time a value gets passed to `create`
    
    private var peripheralsServicesTuple = [PeripheralInfoTuple]()
    private var bluetoothAvailabilityCompletion: ((Bool)->())?
    private var bluetoothStateCompletion: ((CBManagerState)->())?
    private var notifyDisconnectedCompletion: EmptyResponse?
    
    /// The peripheral the link is open to, also while the connection is still being set up.
    private var connected: PeripheralInfoTuple? {
        get { connectedLock.lock(); defer { connectedLock.unlock() }; return _connected }
        set { connectedLock.lock(); defer { connectedLock.unlock() }; _connected = newValue }
    }
    private var _connected: PeripheralInfoTuple?
    private let connectedLock = NSLock() /// `isConnected` can be read from any thread
    
    private var pendingConnect: PendingConnect?
    private var relaunch: Relaunch?
    private var lastID = 0
    
    /// The callers of `disconnect` that wait for the link to end. Not empty means that it has been asked to.
    private var disconnectCompletions: [EmptyResponse] = []
    private var isDisconnecting = false
    
    /// Exchange handling
    private var exchangeCallback: ((Result<String, BleTransportError>) -> Void)?
    private var exchangeID = 0
    private var frames = BleFrameAccumulator()
    
    @objc
    public var isBluetoothAvailable: Bool {
        bleModule.isBluetoothAvailable
    }
    
    @objc
    public var isConnected: Bool {
        connected != nil
    }
    
    // MARK: - Initialization
    
    init(configuration: BleTransportConfiguration?, debugMode: Bool, module: BleModuleInterface = BleModule(), timeouts: Timeouts = Timeouts()) {
        self.bleModule = module
        self.configuration = configuration ?? BleTransportConfiguration.defaultConfig()
        self.debugMode = debugMode
        self.timeouts = timeouts
        
        super.init()

        self.bleModule.start(delegate: self)
    }
    
    // MARK: - Public Methods
    
    public func scan(duration: TimeInterval, callback: @escaping PeripheralsWithServicesResponse, stopped: @escaping OptionalBleErrorResponse) {
        onMain { [self] in
            self.peripheralsServicesTuple = [] /// We clean `peripheralsServicesTuple` at the start of each scan so the changes can be properly propagated and not before because it has info needed for connecting to peripherals
            var foundAny = false
            
            self.bleModule.scan(duration: duration, throttleRSSIDelta: 5, serviceIdentifiers: self.configuration.services.map({ $0.service }), discovery: { [weak self] discovery, discoveries in
                guard let self = self else { return .continue }
                foundAny = true
                if self.updatePeripheralsServicesTuple(discoveries: discoveries) {
                    callback(self.peripheralsServicesTuple)
                }
                return .continue
            }, expired: { [weak self] discovery, discoveries in
                guard let self = self else { return .continue }
                if self.updatePeripheralsServicesTuple(discoveries: discoveries) {
                    callback(self.peripheralsServicesTuple)
                }
                return .continue
            }, stopped: { [weak self] discoveries, error, timedOut in
                self?.updatePeripheralsServicesTuple(discoveries: discoveries)
                if let error = error {
                    print("Stopped scanning with error: \(error)")
                    stopped(.scanError(description: error.localizedDescription))
                } else if timedOut && !foundAny {
                    stopped(.scanningTimedOut)
                } else {
                    stopped(nil)
                }
            })
        }
    }
    
    @objc
    public func stopScanning() {
        onMain {
            self.bleModule.stopScanning()
        }
    }
    
    public func create(scanDuration: TimeInterval, disconnectedCallback: EmptyResponse?, success: @escaping PeripheralResponse, failure: @escaping BleErrorResponse) {
        onMain {
            guard self.isBluetoothAvailable else { failure(.bluetoothNotAvailable); return }
            
            self.scanDuration = scanDuration
            
            var connecting = false
            
            self.scan(duration: scanDuration) { discoveries in
                guard let firstDiscovery = discoveries.first, !connecting else { return }
                connecting = true
                self.connect(toPeripheralID: firstDiscovery.peripheral, disconnectedCallback: disconnectedCallback, success: success, failure: failure)
            } stopped: { error in
                /// Connecting stops the scan, and reports its own outcome.
                if !connecting {
                    failure(error ?? .scanError(description: "Scan was stopped"))
                }
            }
        }
    }
    
    public func exchange(apdu apduToSend: APDU, callback: @escaping (Result<String, BleTransportError>) -> Void) {
        exchange(apdu: apduToSend, cancellation: nil, callback: callback)
    }
    
    private func exchange(apdu apduToSend: APDU, cancellation: Cancellation?, callback: @escaping (Result<String, BleTransportError>) -> Void) {
        onMain {
            /// During the setup, the next reply is the one about the MTU.
            guard self.exchangeCallback == nil, self.pendingConnect == nil else {
                callback(.failure(.pendingActionOnDevice))
                return
            }
            guard self.isConnected, !self.isDisconnecting else {
                callback(.failure(.currentConnectedError(description: "Not connected")))
                return
            }
            self.lastID += 1
            let id = self.lastID
            /// The device may still answer, and that would be taken for the reply to the next APDU. So giving up on an exchange ends the link.
            if let cancellation, !cancellation.begin({ if self.exchangeID == id, self.exchangeCallback != nil { self.disconnect(completion: nil) } }) {
                callback(.failure(.writeError(description: "Cancelled")))
                return
            }
            
            print("Sending -> \(apduToSend.data.hexEncodedString())")
            self.exchangeCallback = callback
            self.exchangeID = id
            self.frames.reset()
            self.writeAPDU(apduToSend, exchange: id)
        }
    }
    
    public func send(apdu: APDU, success: @escaping EmptyResponse, failure: @escaping BleErrorResponse) {
        onMain {
            self.send(value: apdu, success: success, failure: failure)
        }
    }
    
    /// The inner implementation of `send`
    /// - Parameters:
    ///   - value: APDU to send
    ///   - retryWithResponse: Used internally in the function if `writeWithoutResponse` fails the first time
    ///   - success: The success callback
    ///   - failure: The failue callback
    fileprivate func send<S: Sendable>(value: S, retryWithResponse: Bool = false, success: @escaping EmptyResponse, failure: @escaping BleErrorResponse) {
        guard let connected else { failure(.currentConnectedError(description: "Not connected")); return }
        guard let peripheralService = configuration.serviceMatching(serviceUUID: connected.serviceUUID) else { failure(.currentConnectedError(description: "No matching peripheralService")); return }
        
        let withoutResponse = connected.canWriteWithoutResponse ?? !retryWithResponse
        let writeCharacteristic = peripheralService.writeCharacteristic(canWriteWithoutResponse: withoutResponse)
        self.bleModule.write(to: writeCharacteristic, value: value, type: withoutResponse ? .withoutResponse : .withResponse) { [weak self] result in
            guard let self = self else { failure(.writeError(description: "Self got deallocated")); return }
            switch result {
            case .success:
                if self.connected?.peripheral == connected.peripheral {
                    self.connected?.canWriteWithoutResponse = withoutResponse
                }
                success()
            case .failure(let error):
                if connected.canWriteWithoutResponse == nil, !retryWithResponse {
                    self.send(value: value, retryWithResponse: true, success: success, failure: failure)
                } else {
                    print(error.localizedDescription)
                    failure(.writeError(description: error.localizedDescription))
                }
            }
        }
    }
    
    /// Ends the link at once. An exchange or a connection attempt that is still going on fails.
    public func disconnect(completion: OptionalBleErrorResponse?) {
        onMain {
            if let relaunch = self.takeRelaunch() {
                /// Without this, the link would come back.
                relaunch.failure(BleTransportError.connectError(description: "Disconnected while the device was restarting"))
            }
            if !self.isConnected {
                self.failPendingConnect(.connectError(description: "Disconnected while connecting"))
                completion?(nil)
                return
            }
            self.closeLink { completion?(nil) }
            self.failPendingConnect(.connectError(description: "Disconnected while connecting"))
            self.finishExchange(.failure(.listenError(description: "Disconnected during exchange")))
        }
    }
    
    public func connect(toPeripheralID peripheral: PeripheralIdentifier, disconnectedCallback: EmptyResponse?, success: @escaping PeripheralResponse, failure: @escaping BleErrorResponse) {
        connect(toPeripheralID: peripheral, searchTimeout: nil, cancellation: nil, disconnectedCallback: disconnectedCallback, success: success, failure: failure)
    }
    
    /// - Parameter searchTimeout: Look for the peripheral first, for this long. When `nil`, look only if it is not known from the last scan.
    private func connect(toPeripheralID peripheral: PeripheralIdentifier, searchTimeout: TimeInterval?, cancellation: Cancellation?, disconnectedCallback: EmptyResponse?, success: @escaping PeripheralResponse, failure: @escaping BleErrorResponse) {
        onMain {
            guard !self.isConnected || self.isDisconnecting else { failure(.connectError(description: "Already connected to a peripheral")); return }
            guard self.pendingConnect == nil else { failure(.connectError(description: "Already connecting to a peripheral")); return }
            guard self.isBluetoothAvailable else { failure(.bluetoothNotAvailable); return }
            
            self.lastID += 1
            let id = self.lastID
            if let cancellation, !cancellation.begin({ if self.pendingConnect?.id == id { self.disconnect(completion: nil) } }) {
                failure(.connectError(description: "Cancelled"))
                return
            }
            
            self.pendingConnect = PendingConnect(id: id, success: success, failure: failure)
            let start = {
                guard self.isBluetoothAvailable else { self.failPendingConnect(.bluetoothNotAvailable); return }
                self.disconnectedCallback = disconnectedCallback
                self.stopScanning()
                
                if searchTimeout == nil, let known = self.peripheralsServicesTuple.first(where: { $0.peripheral == peripheral }) {
                    self.openLink(to: known, id: id)
                } else {
                    self.search(for: peripheral, timeout: searchTimeout ?? self.timeouts.search, id: id)
                }
            }
            if self.isConnected {
                /// The previous link has been told to close, and that takes a moment.
                self.pendingConnect?.start = start
                self.setConnectDeadline(self.timeouts.connect, id: id, error: .connectError(description: "The previous connection did not close in time"))
            } else {
                start()
            }
        }
    }
    
    public func bluetoothAvailabilityCallback(completion: @escaping ((Bool)->())) {
        onMain {
            completion(self.isBluetoothAvailable)
            self.bluetoothAvailabilityCompletion = completion
        }
    }
    
    public func bluetoothStateCallback(completion: @escaping ((CBManagerState)->())) {
        onMain {
            completion(self.bleModule.bluetoothState)
            self.bluetoothStateCompletion = completion
        }
    }
    
    public func notifyDisconnected(completion: @escaping EmptyResponse) {
        onMain {
            if !self.isConnected {
                completion()
            } else {
                self.notifyDisconnectedCompletion = completion
            }
        }
    }
    
    public func getAppAndVersion(success: @escaping ((AppInfo)->()), failure: @escaping ErrorResponse) {
        let apdu = APDU(data: [0xb0, 0x01, 0x00, 0x00])
        exchange(apdu: apdu) { result in
            switch result {
            case .success(let string):
                do {
                    success(try AppInfo(response: string.UInt8Array()))
                } catch {
                    failure(error)
                }
            case .failure(let error):
                failure(error)
            }
        }
    }
    
    public func openAppIfNeeded(_ name: String, completion: @escaping (Result<Void, Error>) -> Void) {
        Task() {
            do {
                try await openAppIfNeeded(name)
                completion(.success(()))
            } catch {
                completion(.failure(error))
            }
        }
    }
    
    
    // MARK: - Private methods
    
    /// Updates the current list of peripherals matching them with their service.
    ///
    /// - Parameter discoveries: All the current peripherals.
    /// - Returns: A boolean indicating whether the last changed since the last update.
    @discardableResult
    fileprivate func updatePeripheralsServicesTuple(discoveries: [ScanDiscovery]) -> Bool {
        var auxPeripherals = [PeripheralInfoTuple]()
        for discovery in discoveries {
            if let services = discovery.advertisementPacket["kCBAdvDataServiceUUIDs"] as? [CBUUID], let firstService = services.first {
                auxPeripherals.append((peripheral: discovery.peripheralIdentifier, rssi: discovery.rssi, serviceUUID: firstService, canWriteWithoutResponse: nil))
            }
        }
        
        let somethingChanged = auxPeripherals.map({ $0.peripheral }) != peripheralsServicesTuple.map({ $0.peripheral })
        
        peripheralsServicesTuple = auxPeripherals
        
        return somethingChanged
    }
    
    // MARK: Connecting
    
    /// Fail the attempt `id` with `error` unless it moves on within `timeout`.
    private func setConnectDeadline(_ timeout: TimeInterval, id: Int, error: BleTransportError) {
        pendingConnect?.deadline?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.pendingConnect?.id == id else { return }
            self.failPendingConnect(error)
        }
        pendingConnect?.deadline = work
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout, execute: work)
    }
    
    private func search(for peripheral: PeripheralIdentifier, timeout: TimeInterval, id: Int) {
        /// Finding other peripherals does not extend this.
        setConnectDeadline(timeout, id: id, error: .connectError(description: "Couldn't find peripheral when scanning, timed out"))
        pendingConnect?.isSearching = true
        scan(duration: timeout) { [weak self] discoveries in
            guard let self, self.pendingConnect?.id == id, self.pendingConnect?.isSearching == true,
                  let found = discoveries.first(where: { $0.peripheral == peripheral }) else { return }
            self.pendingConnect?.isSearching = false
            self.stopScanning()
            self.openLink(to: found, id: id)
        } stopped: { [weak self] error in
            guard let self, let error, self.pendingConnect?.id == id, self.pendingConnect?.isSearching == true else { return }
            self.failPendingConnect(.connectError(description: "Couldn't find peripheral when scanning because of error: \(error.localizedDescription)"))
        }
    }
    
    private func openLink(to info: PeripheralInfoTuple, id: Int) {
        /// The operation has its own timeout. This one covers a queue that does not get to it.
        setConnectDeadline(timeouts.connect * 2, id: id, error: .connectError(description: "Connection timed out."))
        pendingConnect?.isOpeningLink = true
        bleModule.connect(to: info.peripheral, timeout: .seconds(timeouts.connect)) { [weak self] result in
            guard let self else { return }
            guard self.pendingConnect?.id == id else {
                /// Given up in the meantime: nobody would use or close the link.
                if case .success = result { self.bleModule.disconnect(completion: nil) }
                return
            }
            self.pendingConnect?.isOpeningLink = false
            switch result {
            case .success(let peripheral):
                self.connected = (peripheral: peripheral, rssi: info.rssi, serviceUUID: info.serviceUUID, canWriteWithoutResponse: nil)
                self.setConnectDeadline(self.timeouts.setup, id: id, error: .connectError(description: "The device did not finish the connection setup in time"))
                self.startListening(id: id)
            case .failure(let error):
                self.failPendingConnect(.connectError(description: error.localizedDescription))
            }
        }
    }
    
    private func takePendingConnect() -> PendingConnect? {
        defer { pendingConnect = nil }
        pendingConnect?.deadline?.cancel()
        return pendingConnect
    }
    
    /// Report that the connection attempt failed. If its link is open, close that first, so that the caller can try again.
    fileprivate func failPendingConnect(_ error: BleTransportError) {
        guard let pending = takePendingConnect() else { return }
        if pending.isSearching { stopScanning() }
        /// Otherwise the attempt goes on, and the next one has to wait for it.
        if pending.isOpeningLink { bleModule.cancelConnecting() }
        if isConnected, pending.start == nil {
            closeLink { pending.failure(error) }
        } else {
            pending.failure(error)
        }
    }
    
    // MARK: Exchanging
    
    /**
     * Write the next ble frame to the peripheral, only triggered from the exchange method.
     **/
    fileprivate func writeAPDU(_ apdu: APDU, exchange id: Int) {
        guard !apdu.isEmpty else { self.finishExchange(.failure(.writeError(description: "APDU is empty"))); return }
        send(value: apdu) {
            guard self.exchangeID == id, self.exchangeCallback != nil else { return }
            apdu.next()
            if !apdu.isEmpty {
                self.writeAPDU(apdu, exchange: id)
            }
        } failure: { error in
            guard self.exchangeID == id else { return }
            self.abortExchange(.writeError(description: error.localizedDescription))
        }
        
    }
    
    /// - Parameter id: The connection attempt this is part of.
    private func startListening(id: Int) {
        guard let connected, let peripheralService = configuration.serviceMatching(serviceUUID: connected.serviceUUID) else {
            failPendingConnect(.currentConnectedError(description: "No matching peripheralService"))
            return
        }
        bleModule.listen(to: peripheralService.notify, completion: { [weak self] (result: ReadResult<APDU>) in
            guard let self else { return }
            switch result {
            case .success(let apdu):
                self.received(apdu)
            case .failure(let error):
                if self.pendingConnect?.id == id {
                    self.failPendingConnect(Self.listenError(error))
                } else {
                    self.abortExchange(Self.listenError(error))
                }
            }
        }, setupFinished: { [weak self] in
            guard let self, self.pendingConnect?.id == id else { return }
            self.pendingConnect?.isWaitingForMTU = true
            self.send(value: APDU.inferMTU, success: {}) { [weak self] error in
                guard let self, self.pendingConnect?.id == id else { return }
                self.failPendingConnect(.connectError(description: "Error inferring MTU: \(error.localizedDescription)"))
            }
        })
    }
    
    private static func listenError(_ error: Error) -> BleTransportError {
        let nsError = error as NSError
        if nsError.domain == CBATTErrorDomain, nsError.code == CBATTError.insufficientEncryption.rawValue {
            return .pairingError(description: error.localizedDescription)
        }
        return .listenError(description: error.localizedDescription)
    }
    
    private func received(_ apdu: APDU) {
        if pendingConnect?.isWaitingForMTU == true, let connected {
            // A short or tiny MTU reply would make frame chunking trap; fall back to the default.
            APDU.mtuSize = APDU.mtu(fromInferReply: apdu.data) ?? APDU.defaultMTUSize
            takePendingConnect()?.success(connected.peripheral)
            return
        }
        // Drop notifications that arrive when no exchange is waiting for them.
        guard exchangeCallback != nil else { return }
        do {
            if let response = try frames.push(apdu.data) {
                finishExchange(.success(response.hexEncodedString()))
            }
        } catch {
            abortExchange(.listenError(description: "Malformed BLE frame: \(error)"))
        }
    }
    
    /// Completes the pending exchange exactly once: the callback is cleared before it runs, so a late
    /// or unsolicited notification can never resume the caller a second time.
    fileprivate func finishExchange(_ result: Result<String, BleTransportError>) {
        let callback = exchangeCallback
        exchangeCallback = nil
        frames.reset()
        callback?(result)
    }
    
    /// Fail the exchange, and close the link: what the device still sends would be taken for the reply to the next APDU.
    private func abortExchange(_ error: BleTransportError) {
        guard let callback = exchangeCallback else { return }
        exchangeCallback = nil
        frames.reset()
        if isConnected { closeLink {} }
        callback(.failure(error))
    }
    
    private func takeRelaunch() -> Relaunch? {
        defer { relaunch = nil }
        relaunch?.keptLink.cancel()
        return relaunch
    }
    
    // MARK: Disconnecting
    
    /// Ask for the link to be closed, once, and call `completion` when it is.
    private func closeLink(completion: @escaping EmptyResponse) {
        disconnectCompletions.append(completion)
        guard !isDisconnecting else { return }
        isDisconnecting = true
        bleModule.disconnect { [weak self] result in
            /// It only fails when there is no link any more. The normal case is reported by `disconnected(from:)`.
            if case .failure = result { self?.clearConnection() }
        }
    }

    /// The link is gone: tell everybody who waits for something on it, once each.
    fileprivate func clearConnection() {
        guard isConnected else { return }
        connected = nil
        isDisconnecting = false
        let completions = disconnectCompletions
        disconnectCompletions = []
        let notifyDisconnected = notifyDisconnectedCompletion
        notifyDisconnectedCompletion = nil /// We call `notifyDisconnectedCompletion` only once since it's used to be notified about the next disconnection not all of them
        let disconnectedCallback = self.disconnectedCallback
        let relaunch = takeRelaunch()
        let start = pendingConnect?.start
        let startID = pendingConnect?.id
        pendingConnect?.start = nil
        
        if start == nil { failPendingConnect(.connectError(description: "Disconnected while connecting")) }
        finishExchange(.failure(.listenError(description: "Disconnected during exchange")))
        completions.forEach { $0() }
        notifyDisconnected?()
        if let relaunch { relaunch.reconnect() } else { disconnectedCallback?() }
        /// Unless one of the callbacks has given it up.
        if pendingConnect?.id == startID { start?() }
    }
    
    // MARK: Opening and closing apps
    
    fileprivate func openApp(_ name: String, cancellation: Cancellation, success: @escaping EmptyResponse, failure: @escaping ErrorResponse) {
        let errorCodes: [BleStatusError: [String]] = [.userRejected(status: ""): ["6985", "5501"], .appNotAvailableInDevice(status: ""): ["6984", "6807"]]
        let nameData = Data(name.utf8)
        var data: [UInt8] = [0xe0, 0xd8, 0x00, 0x00]
        data.append(UInt8(nameData.count))
        data.append(contentsOf: nameData)
        exchangeAndReconnect(apdu: APDU(data: data), errorCodes: errorCodes, cancellation: cancellation, success: success, failure: failure)
    }
    
    /// Never call this method directly since some apps (like Bitcoin) will hang the execution if `getAppAndVersion` is not called right before
    fileprivate func closeApp(cancellation: Cancellation, success: @escaping EmptyResponse, failure: @escaping ErrorResponse) {
        exchangeAndReconnect(apdu: APDU(data: [0xb0, 0xa7, 0x00, 0x00]), errorCodes: [:], cancellation: cancellation, success: success, failure: failure)
    }
    
    /// Send a command after which the device drops the link and starts advertising again, and connect to that same device once more. Another one that advertises in the meantime is not taken for it.
    private func exchangeAndReconnect(apdu: APDU, errorCodes: [BleStatusError: [String]], cancellation: Cancellation, success: @escaping EmptyResponse, failure: @escaping ErrorResponse) {
        onMain {
            guard let peripheral = self.connected?.peripheral else { failure(BleTransportError.currentConnectedError(description: "Not connected")); return }
            let disconnectedCallback = self.disconnectedCallback
            self.exchange(apdu: apdu, cancellation: cancellation) { result in
                switch result {
                case .success(let response):
                    if let error = self.parseStatus(response: response, errorCodes: errorCodes) {
                        failure(error)
                        return
                    }
                    guard cancellation.begin({ if self.relaunch != nil { self.disconnect(completion: nil) } }) else {
                        self.disconnect(completion: nil)
                        failure(BleTransportError.connectError(description: "Cancelled"))
                        return
                    }
                    /// If the device keeps the link up for this long, it is one that can still be used.
                    let keptLink = DispatchWorkItem {
                        guard self.takeRelaunch() != nil else { return }
                        success()
                    }
                    self.relaunch = Relaunch(keptLink: keptLink, reconnect: {
                        self.connect(toPeripheralID: peripheral, searchTimeout: self.timeouts.relaunchSearch, cancellation: cancellation, disconnectedCallback: disconnectedCallback, success: { _ in success() }, failure: failure)
                    }, failure: failure)
                    DispatchQueue.main.asyncAfter(deadline: .now() + self.timeouts.relaunch, execute: keptLink)
                case .failure(let error):
                    failure(error)
                }
            }
        }
    }
    
    fileprivate func parseStatus(response: String, errorCodes: [BleStatusError: [String]]) -> BleStatusError? {
        let status = String(response.suffix(4))
        if status.count == 4 {
            if status == "9000" {
                return nil
            } else {
                if let error = errorCodes.first(where: { $0.value.contains(status) })?.key {
                    /// `error` here is a BleStatusError which we used to group the status codes that match the associated value `status` it has is empty because we didn't know the appropriate status then so we re-generate it here
                    switch error {
                    case .userRejected(_):
                        return .userRejected(status: status)
                    case .appNotAvailableInDevice(_):
                        return .appNotAvailableInDevice(status: status)
                    case .formatNotSupported(_):
                        return .formatNotSupported(status: status)
                    case .couldNotParseResponseData(_):
                        return .couldNotParseResponseData(status: status)
                    case .unknown(_):
                        return .unknown(status: status)
                    case .noStatus:
                        return .noStatus
                    }
                } else {
                    return .unknown(status: status)
                }
            }
        } else {
            return .noStatus
        }
    }
}

/// Async implementations
extension BleTransport {
    public func bluetoothStateCallback() async -> CBManagerState {
        return await withCheckedContinuation { continuation in
            /// Not through the method with the callback, which calls back again on every change.
            onMain { continuation.resume(returning: self.bleModule.bluetoothState) }
        }
    }
    @discardableResult
    public func create(scanDuration: TimeInterval, disconnectedCallback: EmptyResponse?) async throws -> PeripheralIdentifier {
        return try await withCheckedThrowingContinuation { continuation in
            create(scanDuration: scanDuration, disconnectedCallback: disconnectedCallback) { response in
                continuation.resume(returning: response)
            } failure: { error in
                continuation.resume(throwing: error)
            }
        }
    }
    /// Cancelling the task gives up the attempt.
    @discardableResult
    public func connect(toPeripheralID: PeripheralIdentifier, disconnectedCallback: EmptyResponse?) async throws -> PeripheralIdentifier {
        return try await cancellable { cancellation, completion in
            self.connect(toPeripheralID: toPeripheralID, searchTimeout: nil, cancellation: cancellation, disconnectedCallback: disconnectedCallback) { response in
                completion(.success(response))
            } failure: { error in
                completion(.failure(error))
            }
        }
    }
    /// There is no time limit, since the user may have to confirm on the device. Cancelling the task ends the exchange, and the connection with it.
    public func exchange(apdu apduToSend: APDU) async throws -> String {
        return try await cancellable { cancellation, completion in
            self.exchange(apdu: apduToSend, cancellation: cancellation) { completion($0.mapError { $0 }) }
        }
    }
    public func send(apdu: APDU) async throws {
        return try await withCheckedThrowingContinuation { continuation in
            send(apdu: apdu) {
                continuation.resume()
            } failure: { error in
                continuation.resume(throwing: error)
            }
        }
    }
    public func disconnect() async throws {
        return try await withCheckedThrowingContinuation { continuation in
            disconnect() { error in
                if let error = error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }
    public func getAppAndVersion() async throws -> AppInfo {
        try AppInfo(response: try await exchange(apdu: APDU(data: [0xb0, 0x01, 0x00, 0x00])).UInt8Array())
    }
    /// Cancelling the task ends the connection, as with `exchange`.
    public func openAppIfNeeded(_ name: String) async throws {
        let currentAppInfo = try await getAppAndVersion()
        guard currentAppInfo.name != name else { return }
        if currentAppInfo.name != "BOLOS" {
            try await closeApp()
        }
        try await openApp(name)
    }
    fileprivate func openApp(_ name: String) async throws {
        try await cancellable { cancellation, completion in
            self.openApp(name, cancellation: cancellation, success: { completion(.success(())) }, failure: { completion(.failure($0)) })
        }
    }
    fileprivate func closeApp() async throws {
        try await cancellable { cancellation, completion in
            self.closeApp(cancellation: cancellation, success: { completion(.success(())) }, failure: { completion(.failure($0)) })
        }
    }
    
    /// Wait for the one call of the completion. When the task is cancelled, the operation is told and has to end soon.
    private func cancellable<T>(_ operation: @escaping (Cancellation, @escaping (Result<T, Error>) -> Void) -> Void) async throws -> T {
        let cancellation = Cancellation()
        do {
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    operation(cancellation) { continuation.resume(with: $0) }
                }
            } onCancel: {
                DispatchQueue.main.async { cancellation.cancel() }
            }
        } catch {
            try Task.checkCancellation()
            throw error
        }
    }
}

extension AppInfo {
    /// Reads the reply to "get app and version": `01 ‖ length ‖ name ‖ length ‖ version ‖ … ‖ status word`.
    /// The lengths come from the device, so none of them is trusted.
    init(response: [UInt8]) throws {
        guard response.count >= 2 else { throw BleStatusError.noStatus }
        let status = Data(response.suffix(2)).hexEncodedString()
        guard status == "9000" else { throw BleStatusError.unknown(status: status) }
        var rest = response.dropLast(2)
        guard let format = rest.popFirst() else { throw BleStatusError.couldNotParseResponseData(status: status) }
        guard format == 1 else { throw BleStatusError.formatNotSupported(status: status) }
        func text() throws -> String {
            guard let length = rest.popFirst(), rest.count >= Int(length),
                  let text = String(data: Data(rest.prefix(Int(length))), encoding: .ascii) else {
                throw BleStatusError.couldNotParseResponseData(status: status)
            }
            rest = rest.dropFirst(Int(length))
            return text
        }
        self.init(name: try text(), version: try text())
    }
}

/// Printed in debug builds only. Pass one interpolated string: with more arguments, the call goes to `Swift.print`.
func print(_ object: Any) {
    #if DEBUG
    Swift.print("BleTransport", object)
    #endif
}
