import Foundation
// BleTransport predates Swift-6 concurrency annotations (its `.shared` singleton and protocol aren't
// Sendable-annotated); `@preconcurrency` downgrades those to warnings. The vendored copy moves every
// call to the main thread itself, so `BleLedgerTransport` can use it from anywhere.
@preconcurrency import LedgerBLETransport

/// A ``LedgerTransport`` over Bluetooth, wrapping the vendored Ledger BLE SDK (`LedgerBLETransport`). The SDK owns
/// the `0x05`-tag BLE framing and MTU handling; we hand it whole APDUs and it returns the full
/// response hex (payload ‖ 2-byte status word). We check the status word and return just the payload.
///
/// Available on iOS **and** macOS (the SDK supports both). Connection/scanning is driven by the app
/// via ``LedgerBLE``; this type assumes an established connection.
public final class BleLedgerTransport: LedgerTransport {
    public init() {}

    /// Waits for as long as the user takes to confirm on the device. Cancel the task, or call
    /// ``LedgerBLE/disconnect()``, to give up: either one ends the connection as well, so that a late
    /// answer is not taken for the reply to the next APDU.
    public func exchange(_ apdu: Data) async throws -> Data {
        let responseHex: String
        do {
            responseHex = try await BleTransport.shared.exchange(apdu: APDU(data: Array(apdu)))
        } catch let error as CancellationError {
            throw error
        } catch {
            throw LedgerError.transport("BLE exchange failed: \(error)")
        }
        return try Self.payloadCheckingStatus(responseHex)
    }

    /// Decode a full Ledger response hex string and return the payload (status word verified/stripped).
    static func payloadCheckingStatus(_ hex: String) throws -> Data {
        guard let response = Data(ledgerHex: hex) else {
            throw LedgerError.malformedResponse("Non-hex Ledger response: \(hex)")
        }
        return try LedgerStatus.payload(response)
    }
}

/// A Ledger found over Bluetooth: its peripheral id (stable on this host) and advertised name.
public struct LedgerBLEDevice: Swift.Sendable, Hashable, Identifiable {
    public let id: UUID
    public let name: String

    public init(id: UUID, name: String) {
        self.id = id
        self.name = name
    }
}

/// Bluetooth connection helpers for Ledger devices, exposed for the app's connect UI. Thin wrappers
/// over the SDK singleton so the app doesn't import `BleTransport` directly.
public enum LedgerBLE {
    /// Live Bluetooth availability.
    public static var isBluetoothAvailable: Bool { BleTransport.shared.isBluetoothAvailable }

    /// Scan for nearby Ledger devices for `duration` seconds, reporting the discovered set on each
    /// change, and a final completion (with an optional error).
    public static func scan(
        duration: TimeInterval = 5,
        onUpdate: @escaping ([PeripheralIdentifier]) -> Void,
        onStopped: @escaping (BleTransportError?) -> Void
    ) {
        BleTransport.shared.scan(
            duration: duration,
            callback: { infos in onUpdate(infos.map { $0.peripheral }) },
            stopped: { onStopped($0) }
        )
    }

    /// Scan and connect to the first discovered Ledger, returning a ready transport.
    ///
    /// Any nearby peripheral advertising the Ledger service can win this race. Prefer ``scan(duration:onUpdate:onStopped:)``
    /// plus ``connect(to:)`` with a device the user picked, and confirm the first receive address on the
    /// device with ``LedgerSignSession/verifyAddress(_:account:role:index:stakeIndex:)`` after import.
    @available(*, deprecated, message: "Let the user pick a device from scan(...) and use connect(to:); verify an address on the device after import.")
    public static func connectFirst(scanDuration: TimeInterval = 5) async throws -> BleLedgerTransport {
        _ = try await BleTransport.shared.create(scanDuration: scanDuration, disconnectedCallback: nil)
        return BleLedgerTransport()
    }

    /// Connect to a specific discovered peripheral, returning a ready transport.
    public static func connect(to peripheral: PeripheralIdentifier) async throws -> BleLedgerTransport {
        _ = try await BleTransport.shared.connect(toPeripheralID: peripheral, disconnectedCallback: nil)
        return BleLedgerTransport()
    }

    /// ``scan(duration:onUpdate:onStopped:)`` reporting ``LedgerBLEDevice`` values, which apps can
    /// store and show without importing the Bluetooth module.
    public static func scanDevices(
        duration: TimeInterval = 5,
        onUpdate: @escaping @Sendable ([LedgerBLEDevice]) -> Void,
        onStopped: @escaping @Sendable (_ errorDescription: String?) -> Void
    ) {
        scan(
            duration: duration,
            onUpdate: { peripherals in onUpdate(peripherals.map { LedgerBLEDevice(id: $0.uuid, name: $0.name) }) },
            onStopped: { error in onStopped(error.map { String(describing: $0) }) }
        )
    }

    /// Connect to a device the user picked from ``scanDevices(duration:onUpdate:onStopped:)``.
    public static func connect(toDevice device: LedgerBLEDevice) async throws -> BleLedgerTransport {
        try await connect(to: PeripheralIdentifier(uuid: device.id, name: device.name))
    }

    /// Ask the device to open the Cardano app (no-op if already open). The user may have to confirm on the
    /// device. It restarts its Bluetooth for this; the call returns once the same device is connected again.
    /// Cancelling the task, or ``disconnect()``, ends it together with the connection.
    public static func openCardanoApp() async throws {
        try await BleTransport.shared.openAppIfNeeded("Cardano")
    }

    /// End the connection at once, together with an exchange or a connection attempt that is going on.
    public static func disconnect() async throws {
        try await BleTransport.shared.disconnect()
    }
}

extension Data {
    /// Decode an even-length hex string (no `0x`) into bytes; nil on malformed input.
    init?(ledgerHex hex: String) {
        let chars = Array(hex)
        guard chars.count % 2 == 0 else { return nil }
        var bytes = [UInt8](); bytes.reserveCapacity(chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let hi = chars[i].hexDigitValue, let lo = chars[i + 1].hexDigitValue else { return nil }
            bytes.append(UInt8(hi << 4 | lo)); i += 2
        }
        self = Data(bytes)
    }
}
