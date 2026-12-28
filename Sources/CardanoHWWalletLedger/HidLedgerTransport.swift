#if os(macOS)
import Foundation
import CardanoHWKit

/// A ``LedgerTransport`` over USB-HID (macOS), for USB-only Ledgers (e.g. Nano S Plus) or as a wired
/// alternative to BLE. Uses ``LedgerFraming`` (`0x05`-tag chunking with the 2-byte USB channel) over
/// an ``USBHIDDevice``. **macOS-only, device-gated** — validated on hardware.
public final class HidLedgerTransport: LedgerTransport, @unchecked Sendable {
    /// Ledger USB vendor id.
    public static let ledgerVendorID = 0x2C97
    /// The HID usage page of a Ledger's APDU interface. Its other HID
    /// interface is FIDO/U2F (`0xF1D0`), which does not speak APDUs.
    public static let apduUsagePage = 0xFFA0

    private let device: USBHIDDevice
    /// Changes after a failed exchange, so that a late reply to that one can be told apart.
    private var channel: UInt16
    private let channelLock = NSLock()

    /// - Parameters:
    ///   - locationID: Which attached Ledger to use, from ``USBHIDDevice/connectedDevices(vendorID:usagePage:)``.
    ///     Needed only when more than one is attached.
    ///   - readTimeout: How long to wait for the device, including for the user to confirm on it.
    public init(
        channel: UInt16 = LedgerFraming.usbChannel, locationID: Int? = nil,
        readTimeout: Duration? = USBHIDDevice.defaultReadTimeout
    ) {
        self.device = USBHIDDevice(
            vendorID: Self.ledgerVendorID, usagePage: Self.apduUsagePage, reportSize: LedgerFraming.usbPacketSize,
            locationID: locationID, readTimeout: readTimeout
        )
        self.channel = channel
    }

    public func open() throws { try device.open() }
    public func close() { device.close() }

    public func exchange(_ apdu: Data) async throws -> Data {
        try device.open()
        let response: Data
        do {
            response = try await roundTrip(apdu)
        } catch {
            // The Ledger may still answer. The answer must not be read as the next one's.
            device.close()
            channelLock.withLock { channel &+= 1 }
            throw error
        }
        return try LedgerStatus.payload(response)
    }

    private func roundTrip(_ apdu: Data) async throws -> Data {
        let channel = channelLock.withLock { self.channel }
        for packet in LedgerFraming.frame(message: apdu, channel: channel, packetSize: LedgerFraming.usbPacketSize) {
            try device.write(packet)
        }
        var reassembler = LedgerFraming.Reassembler(channelIncluded: true, channel: channel)
        while true {
            if let full = try reassembler.push(try await device.read()) { return full }
        }
    }
}
#endif
