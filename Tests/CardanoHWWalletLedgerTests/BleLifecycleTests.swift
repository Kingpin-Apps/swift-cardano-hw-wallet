import Testing
import Foundation
import CoreBluetooth
@testable import LedgerBLETransport

/// Everything here runs on the main queue, which the compiler cannot see through the Swift 5 module.
private func later(_ delay: TimeInterval = 0, _ work: @escaping () -> Void) {
    nonisolated(unsafe) let work = work
    DispatchQueue.main.asyncAfter(deadline: .now() + delay) { work() }
}

/// A Bluetooth stack with scripted devices. It calls back on the main queue, as CoreBluetooth does.
private final class FakeBleModule: BleModuleInterface {
    enum Setup { case works, silent, fails(Error) }

    static var service: CBUUID { CBUUID(string: "13D63400-2C97-0004-0000-4C6564676572") }

    /// What is advertising, in the order in which it is found.
    var advertising: [PeripheralIdentifier] = []
    var listening = Setup.works
    var answersMTU = true
    var failsWrites = false
    var canWriteWithoutResponse = true
    var connectDelay: TimeInterval = 0
    /// The link ends some time after it was asked to.
    var disconnectDelay: TimeInterval = 0
    /// A second frame for each reply that does not belong there.
    var sendsBadFrames = false
    /// The reply to an APDU, or `nil` for silence.
    var reply: ([UInt8]) -> [UInt8]? = { _ in nil }
    /// Whether the device restarts its Bluetooth after answering this APDU.
    var restartsAfter: ([UInt8]) -> Bool = { _ in false }

    private(set) var writes: [CBCharacteristicWriteType] = []
    private(set) var connects: [PeripheralIdentifier] = []
    private(set) var linked: PeripheralIdentifier?
    private weak var delegate: BleModuleDelegate?
    private var scan: (id: Int, discovery: (ScanDiscovery, [ScanDiscovery]) -> ScanAction, stopped: ([ScanDiscovery], Error?, Bool) -> Void)?
    private var scans = 0
    private var attempts = 0
    private var cancelConnect: (() -> Void)?
    private var notify: ((Data) -> Void)?
    private var received = BleFrameAccumulator()

    var isBluetoothAvailable = true
    var bluetoothState: CBManagerState { isBluetoothAvailable ? .poweredOn : .poweredOff }

    func start(delegate: BleModuleDelegate) { self.delegate = delegate }

    func scan(duration: TimeInterval, throttleRSSIDelta: Int, serviceIdentifiers: [ServiceIdentifier],
              discovery: @escaping (ScanDiscovery, [ScanDiscovery]) -> ScanAction,
              expired: ((ScanDiscovery, [ScanDiscovery]) -> ScanAction)?,
              stopped: @escaping ([ScanDiscovery], Error?, Bool) -> Void) {
        #expect(Thread.isMainThread)
        scans += 1
        let id = scans
        scan = (id, discovery, stopped)
        advertise(id: id)
        later(duration) {
            guard let scan = self.scan, scan.id == id else { return }
            self.scan = nil
            scan.stopped(self.discoveries, nil, true)
        }
    }

    private var discoveries: [ScanDiscovery] {
        advertising.map { ScanDiscovery(peripheralIdentifier: $0, advertisementPacket: ["kCBAdvDataServiceUUIDs": [Self.service]], rssi: -40) }
    }

    /// Devices advertise again and again for as long as the scan lasts.
    private func advertise(id: Int) {
        later(0.01) {
            let all = self.discoveries
            for count in all.indices {
                guard let scan = self.scan, scan.id == id else { return }
                _ = scan.discovery(all[count], Array(all[...count]))
            }
            if self.scan?.id == id { self.advertise(id: id) }
        }
    }

    func stopScanning() {
        let stopped = scan?.stopped
        scan = nil
        stopped?(discoveries, nil, false)
    }

    func connect(to peripheral: PeripheralIdentifier, timeout: Timeout, callback: @escaping (Result<PeripheralIdentifier, Error>) -> Void) {
        #expect(Thread.isMainThread)
        attempts += 1
        let attempt = attempts
        cancelConnect = { callback(.failure(ConnectionError.unexpectedDisconnect)) }
        later(connectDelay) {
            guard self.attempts == attempt, self.cancelConnect != nil else { return }
            self.cancelConnect = nil
            guard self.isBluetoothAvailable, self.advertising.contains(peripheral) else { callback(.failure(ConnectionError.timedOut)); return }
            self.connects.append(peripheral)
            self.linked = peripheral
            callback(.success(peripheral))
        }
    }

    func cancelConnecting() {
        let cancel = cancelConnect
        cancelConnect = nil
        cancel?()
    }

    func write<S: LedgerBLETransport.Sendable>(to characteristicIdentifier: CharacteristicIdentifier, value: S, type: CBCharacteristicWriteType, completion: @escaping (WriteResult) -> Void) {
        let data = value.toBluetoothData()
        writes.append(type)
        later {
            guard self.linked != nil, !self.failsWrites, type == .withResponse || self.canWriteWithoutResponse else {
                completion(.failure(BleModuleError.notConnected))
                return
            }
            completion(.success)
            self.answer(data)
        }
    }

    private func answer(_ frame: Data) {
        if frame.first == 0x08 {
            if answersMTU { notify?(Data([0x08, 0, 0, 0, 1, 0x99])) }
            return
        }
        if sendsBadFrames { notify?(Data([0x05, 0, 7, 1, 2])); return }
        guard let apdu = try? received.push(frame), let reply = reply([UInt8](apdu)) else { return }
        notify?(Data([0x05, 0, 0, UInt8(reply.count >> 8), UInt8(reply.count & 0xFF)] + reply))
        if restartsAfter([UInt8](apdu)) { later { self.dropLink() } }
    }

    func listen<R: Receivable>(to characteristicIdentifier: CharacteristicIdentifier, completion: @escaping (ReadResult<R>) -> Void, setupFinished: EmptyResponse?) {
        later {
            switch self.listening {
            case .works:
                self.notify = { completion(ReadResult(dataResult: .success($0))) }
                setupFinished?()
            case .silent: break
            case .fails(let error): completion(.failure(error))
            }
        }
    }

    func disconnect(completion: ((DisconnectionResult) -> Void)?) {
        later(disconnectDelay) {
            guard let linked = self.linked else { completion?(.failure(BleModuleError.notConnected)); return }
            self.dropLink()
            completion?(.disconnected(linked))
        }
    }

    func dropLink() {
        guard let peripheral = linked else { return }
        linked = nil
        notify = nil
        received.reset()
        delegate?.disconnected(from: peripheral)
    }

    func turnOff() {
        isBluetoothAvailable = false
        linked = nil
        delegate?.bluetoothAvailable(false)
        delegate?.bluetoothState(.poweredOff)
    }

    func turnOn() {
        isBluetoothAvailable = true
        delegate?.bluetoothAvailable(true)
        delegate?.bluetoothState(.poweredOn)
    }
}

/// Every operation of the Bluetooth transport has to end, whatever the device does or leaves undone
/// (2026-12-28 audit).
@Suite("Ledger Bluetooth lifecycle", .timeLimit(.minutes(1)), .serialized)
@MainActor
struct BleLifecycleTests {
    private let ledger = PeripheralIdentifier(uuid: UUID(), name: "Nano X")
    private let other = PeripheralIdentifier(uuid: UUID(), name: "Other")
    private let module = FakeBleModule()
    private let transport: BleTransport

    init() {
        transport = BleTransport(
            configuration: nil, debugMode: false, module: module,
            timeouts: .init(search: 2, connect: 2, setup: 2, relaunch: 2, relaunchSearch: 4)   // wide enough for a slow CI machine
        )
        module.advertising = [ledger]
    }

    private func connect() async throws {
        _ = try await transport.connect(toPeripheralID: ledger, disconnectedCallback: nil)
    }

    private func ping() async throws -> String {
        try await transport.exchange(apdu: APDU(data: [0xD7, 0x00, 0x00, 0x00]))
    }

    /// Lets everything that is queued on the main queue so far happen.
    private func settle() async throws { try await Task.sleep(for: .milliseconds(50)) }

    // MARK: Connecting

    @Test("Connect and exchange, with either kind of write", arguments: [true, false])
    func roundTrip(withoutResponse: Bool) async throws {
        module.canWriteWithoutResponse = withoutResponse
        module.reply = { $0 + [0x90, 0x00] }
        try await connect()
        #expect(try await ping() == "d70000009000")
        #expect(try await transport.exchange(apdu: APDU(data: [0xD7, 0x01, 0x00, 0x00])) == "d70100009000")
        #expect(module.writes.last == (withoutResponse ? .withoutResponse : .withResponse))
        // Only the first write had to find out which kind works.
        #expect(module.writes.count == (withoutResponse ? 3 : 4))
    }

    @Test("A connect from a background task ends although another device keeps advertising")
    func searchLimit() async throws {
        module.advertising = [other]
        let (transport, ledger) = (transport, ledger)
        await #expect(throws: BleTransportError.self) {
            try await Task.detached { _ = try await transport.connect(toPeripheralID: ledger, disconnectedCallback: nil) }.value
        }
        #expect(module.connects.isEmpty)
        // Nothing is left behind that would stop the next attempt.
        module.advertising = [other, ledger]
        try await connect()
        #expect(module.connects == [ledger])
    }

    @Test("A setup that fails or stalls ends the attempt and the link", arguments: 0..<5)
    func setupFailures(kind: Int) async throws {
        switch kind {
        case 0: module.answersMTU = false
        case 1: module.listening = .silent
        case 2: module.listening = .fails(DiscoverServiceError.missingService)
        case 3: module.listening = .fails(NSError(domain: CBATTErrorDomain, code: CBATTError.insufficientEncryption.rawValue))
        default: module.failsWrites = true
        }
        // The continuation traps when it is resumed twice, so this also covers "once".
        do {
            try await connect()
            Issue.record("connected")
        } catch let error as BleTransportError {
            if case .pairingError = error { #expect(kind == 3) } else { #expect(kind != 3) }
        }
        #expect(!transport.isConnected && module.linked == nil)
        // Without response, then once more with response.
        if kind == 4 { #expect(module.writes == [.withoutResponse, .withResponse]) }

        module.answersMTU = true
        module.listening = .works
        module.failsWrites = false
        try await connect()
        #expect(transport.isConnected)
    }

    @Test("A device that drops the link during the setup ends the attempt")
    func dropDuringSetup() async throws {
        module.answersMTU = false
        later(0.15) { module.dropLink() }
        let start = ContinuousClock.now
        await #expect(throws: BleTransportError.self) { try await connect() }
        #expect(ContinuousClock.now - start < .milliseconds(1800))
    }

    @Test("A second connect does not disturb the first")
    func overlappingConnects() async throws {
        async let first: Void = connect()
        async let second: Void = connect()
        var outcomes: [Bool] = []
        do { try await first; outcomes.append(true) } catch { outcomes.append(false) }
        do { try await second; outcomes.append(true) } catch { outcomes.append(false) }
        #expect(outcomes.filter { $0 }.count == 1)
        #expect(transport.isConnected && module.connects.count == 1)
    }

    // MARK: Ending an exchange

    @Test("Disconnect ends an exchange the device leaves unanswered, for every caller")
    func disconnectDuringExchange() async throws {
        try await connect()
        let exchange = Task { try await ping() }
        try await settle()
        let first = Task { try await transport.disconnect() }
        let second = Task { try await transport.disconnect() }
        try await first.value
        try await second.value
        await #expect(throws: BleTransportError.self) { try await exchange.value }
        #expect(!transport.isConnected)

        // Nothing of it reaches the next connection.
        module.reply = { _ in [0x90, 0x00] }
        try await connect()
        try await settle()
        #expect(transport.isConnected)
        #expect(try await ping() == "9000")
    }

    @Test("Cancelling the task ends the exchange and the link")
    func cancelledExchange() async throws {
        try await connect()
        module.disconnectDelay = 1   // wide enough for a slow CI machine
        let exchange = Task { try await ping() }
        try await settle()
        exchange.cancel()
        await #expect(throws: CancellationError.self) { try await exchange.value }
        // The old link is still closing. A new connection waits for that, and is not closed with it.
        #expect(transport.isConnected)
        module.reply = { _ in [0x90, 0x00] }
        try await connect()
        #expect(module.connects.count == 2)
        #expect(try await ping() == "9000")
    }

    @Test("Disconnect also ends a connection attempt that waits for the previous link to close")
    func disconnectWhileWaiting() async throws {
        try await connect()
        module.disconnectDelay = 1   // wide enough for a slow CI machine
        let first = Task { try await transport.disconnect() }
        try await Task.sleep(for: .milliseconds(100))
        let attempt = Task { try await connect() }
        try await Task.sleep(for: .milliseconds(100))
        try await transport.disconnect()
        await #expect(throws: BleTransportError.self) { try await attempt.value }
        try await first.value
        try await settle()
        #expect(!transport.isConnected && module.connects.count == 1)
    }

    @Test("A malformed frame ends the link, so that its late reply answers nothing")
    func malformedFrame() async throws {
        try await connect()
        module.sendsBadFrames = true
        await #expect(throws: BleTransportError.self) { try await ping() }
        try await settle()
        #expect(!transport.isConnected && module.linked == nil)
    }

    @Test("Cancelling the task ends the connection attempt")
    func cancelledConnect() async throws {
        module.answersMTU = false
        let start = ContinuousClock.now
        let attempt = Task { try await connect() }
        try await settle()
        attempt.cancel()
        await #expect(throws: CancellationError.self) { try await attempt.value }
        // Before the time limit of the setup would have ended it.
        #expect(ContinuousClock.now - start < .milliseconds(1800))
        try await settle()
        #expect(!transport.isConnected && module.linked == nil)
    }

    @Test("An attempt that is cancelled while the link opens does not hold up the next one")
    func cancelledWhileOpening() async throws {
        module.connectDelay = 1   // wide enough for a slow CI machine
        let attempt = Task { try await connect() }
        try await settle()
        attempt.cancel()
        await #expect(throws: CancellationError.self) { try await attempt.value }
        try await connect()
        #expect(transport.isConnected && module.connects.count == 1)
    }

    @Test("Turning Bluetooth off ends an exchange and a connection attempt")
    func bluetoothOff() async throws {
        try await connect()
        let exchange = Task { try await ping() }
        try await settle()
        module.turnOff()
        await #expect(throws: BleTransportError.self) { try await exchange.value }
        #expect(!transport.isConnected)

        module.turnOn()
        module.advertising = [other]
        let unknown = PeripheralIdentifier(uuid: UUID(), name: "Unknown")
        let attempt = Task { _ = try await transport.connect(toPeripheralID: unknown, disconnectedCallback: nil) }
        try await settle()
        module.turnOff()
        // And not because the search ran out of time.
        do {
            try await attempt.value
            Issue.record("connected")
        } catch BleTransportError.bluetoothNotAvailable {}
    }

    @Test("Asking for the Bluetooth state once is not answered again when it changes")
    func stateOnce() async throws {
        #expect(await transport.bluetoothStateCallback() == .poweredOn)
        module.turnOff()
        module.turnOn()
    }

    // MARK: Scanning

    @Test("A scan reports its end, whether it found a device or not", arguments: [true, false])
    func scanEnds(found: Bool) async throws {
        module.advertising = found ? [ledger] : []
        let error = await withCheckedContinuation { continuation in
            transport.scan(duration: 0.5, callback: { _ in }, stopped: { continuation.resume(returning: $0) })
        }
        #expect((error == nil) == found)
    }

    // MARK: Apps

    @Test("Opening an app reconnects to the same device, without a disconnect callback", arguments: ["BOLOS", "Bitcoin"])
    func openApp(current: String) async throws {
        try await connect()
        // From now on, another device answers first.
        module.advertising = [other, ledger]
        let name = Array(current.utf8)
        module.reply = { apdu in
            apdu.starts(with: [0xB0, 0x01]) ? [0x01, UInt8(name.count)] + name + [0x01, 0x31, 0x90, 0x00] : [0x90, 0x00]
        }
        module.restartsAfter = { $0.starts(with: [0xE0, 0xD8]) || $0.starts(with: [0xB0, 0xA7]) }
        try await transport.openAppIfNeeded("Cardano")
        #expect(module.connects == Array(repeating: ledger, count: current == "BOLOS" ? 2 : 3))
        #expect(transport.isConnected)
    }

    @Test("Ending the connection while the device restarts for an app keeps it ended", arguments: [true, false])
    func endedDuringRestart(cancelling: Bool) async throws {
        try await connect()
        // It agrees to open the app, and has not dropped the link yet.
        module.reply = { apdu in
            apdu.starts(with: [0xB0, 0x01]) ? [0x01, 0x05] + Array("BOLOS".utf8) + [0x01, 0x31, 0x90, 0x00] : [0x90, 0x00]
        }
        let opening = Task { try await transport.openAppIfNeeded("Cardano") }
        try await Task.sleep(for: .milliseconds(100))
        if cancelling { opening.cancel() } else { try await transport.disconnect() }
        await #expect(throws: (any Error).self) { try await opening.value }
        try await Task.sleep(for: .milliseconds(200))
        #expect(!transport.isConnected && module.connects.count == 1)
    }

    @Test("Cancelling ends the wait for a device that does not say which app is open")
    func cancelledAppInfo() async throws {
        try await connect()
        let opening = Task { try await transport.openAppIfNeeded("Cardano") }
        try await settle()
        opening.cancel()
        await #expect(throws: CancellationError.self) { try await opening.value }
    }

    @Test("Opening an app fails when the user refuses")
    func openAppRefused() async throws {
        try await connect()
        module.reply = { apdu in
            apdu.starts(with: [0xB0, 0x01]) ? [0x01, 0x05] + Array("BOLOS".utf8) + [0x01, 0x31, 0x90, 0x00] : [0x55, 0x01]
        }
        await #expect(throws: BleStatusError.userRejected(status: "5501")) { try await transport.openAppIfNeeded("Cardano") }
    }

    @Test("Malformed app-version replies throw", arguments: [
        [], [0x01], [0x90, 0x00], [0x01, 0xFF, 0x90, 0x00], [0x01, 0x01, 0x41, 0x05, 0x31, 0x90, 0x00],
        [0x01, 0x01, 0x41, 0x90, 0x00], [0x02, 0x00, 0x00, 0x90, 0x00], [0x01, 0x01, 0x41, 0x01, 0x31, 0x6E, 0x00],
    ] as [[UInt8]])
    func appVersion(reply: [UInt8]) async throws {
        #expect(throws: BleStatusError.self) { _ = try AppInfo(response: reply) }
        // The same through the transport, which is where it used to crash.
        module.reply = { _ in reply }
        try await connect()
        await #expect(throws: BleStatusError.self) { _ = try await transport.getAppAndVersion() }
        let info = try AppInfo(response: [0x01, 0x01, 0x41, 0x01, 0x31, 0x90, 0x00])
        #expect(info.name == "A" && info.version == "1")
    }
}

/// The queue under the real module, with operations that do not need a peripheral.
@Suite("Ledger Bluetooth queue", .timeLimit(.minutes(1)))
@MainActor
struct BleQueueTests {
    private class Step: TaskOperation {
        var finished: EmptyResponse?
        private(set) var started = 0
        func start() { started += 1 }
    }

    private final class GATTStep: Step, GATTOperation {
        let deadline: TimeInterval = 1
        private(set) var outcomes: [Error?] = []
        func complete(withError error: Error?) {
            outcomes.append(error)
            finished?()
        }
    }

    private let queue = Queue()

    @Test("Operations run one after the other")
    func order() async throws {
        let (first, second) = (GATTStep(), GATTStep())
        queue.add(first); queue.add(second)
        #expect(first.started == 1 && second.started == 0)
        first.complete(withError: nil)
        try await Task.sleep(for: .milliseconds(200))
        #expect(second.started == 1)
        second.complete(withError: nil)
        try await Task.sleep(for: .milliseconds(200))
        #expect(queue.isEmpty)
    }

    @Test("When the link ends, each operation on it reports that once, and the others go on")
    func linkLoss() {
        let (running, waiting, connect) = (GATTStep(), GATTStep(), Step())
        queue.add(running); queue.add(waiting); queue.add(connect)
        queue.dropGATTOperations(error: BleModuleError.notConnected)
        #expect(running.outcomes.count == 1 && waiting.outcomes.count == 1)
        #expect(waiting.started == 0 && connect.started == 1)
        #expect(queue.first === connect)
    }

    @Test("An operation the device does not answer runs into its deadline")
    func deadline() async throws {
        queue.deadlineScale = 0.02
        queue.onDeadline = { [queue] in queue.dropGATTOperations(error: BleModuleError.timedOut) }
        let (stuck, waiting) = (GATTStep(), GATTStep())
        queue.add(stuck); queue.add(waiting)
        try await Task.sleep(for: .milliseconds(200))
        #expect(stuck.outcomes.count == 1 && waiting.outcomes.count == 1 && queue.isEmpty)

        // The deadline of a finished operation does not hit the one after it.
        let (quick, next) = (GATTStep(), Step())
        queue.add(quick); queue.add(next)
        quick.complete(withError: nil)
        try await Task.sleep(for: .milliseconds(200))
        #expect(next.started == 1 && queue.first === next)
    }
}
