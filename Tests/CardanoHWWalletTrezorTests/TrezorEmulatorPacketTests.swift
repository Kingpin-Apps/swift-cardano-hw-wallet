#if os(macOS)
import CardanoHWKit
import EmulatorScenarios
import Foundation
import SwiftCardanoCore
import Testing
@testable import CardanoHWWalletTrezor

/// **Live** tests of the library's own packet framing against real Trezor firmware. Start the emulator
/// with `node Tools/emulator/bootstrap.mjs direct [T3W1]`, then run with `TREZOR_EMULATOR=v1` (Model T,
/// Codec v1) or `TREZOR_EMULATOR=thp` (Safe 7, encrypted THP).
@Suite("Trezor emulator — packets", .serialized)
struct TrezorEmulatorPacketTests {
    enum Kind: String { case v1, thp }
    static let kind = ProcessInfo.processInfo.environment["TREZOR_EMULATOR"].flatMap(Kind.init)

    /// Keeps what a pairing gives, so that later connections skip it.
    actor Store: TrezorTHPCredentialStore {
        private(set) var saved: [TrezorTHPCredential] = []
        func credentials() -> [TrezorTHPCredential] { saved }
        func save(_ credential: TrezorTHPCredential) { saved.append(credential) }
    }
    static let store = Store()

    /// Whether the emulated user confirms what the screen asks. Off, the device keeps waiting.
    final class User: @unchecked Sendable {
        private let lock = NSLock()
        private var confirms = true
        private var asked = 0
        var isConfirming: Bool { get { lock.withLock { confirms } } set { lock.withLock { confirms = newValue } } }
        var timesAsked: Int { lock.withLock { asked } }
        func ask(_ link: TrezorEmulatorLink) {
            if lock.withLock({ asked += 1; return confirms }) { link.pressYes() }
        }
    }

    private func transport(_ link: TrezorEmulatorLink, user: User = User()) -> any TrezorTransport {
        let onButton: @Sendable () -> Void = { user.ask(link) }
        guard Self.kind == .thp else { return TrezorV1Transport(link: link, onButtonRequest: onButton) }
        return TrezorTHPSession(
            link: link, credentialStore: Self.store,
            pairing: TrezorTHPPairingHandler(hostName: "Mac", appName: "Tests") { try await link.pairingCode() },
            onButtonRequest: onButton
        )
    }

    private func derivation(_ session: TrezorSignSession) async throws -> PublicHDDerivation {
        try PublicHDDerivation(account: await session.importAccount(network: .mainnet, accountIndex: 0))
    }

    @Test("Each transaction signs, and the device agrees on its hash", .enabled(if: kind != nil), arguments: EmulatorScenario.all)
    func signs(_ scenario: EmulatorScenario) async throws {
        let link = try TrezorEmulatorLink()
        defer { link.shutDown() }
        let session = TrezorSignSession(
            transport: transport(link), network: .mainnet, options: TrezorSigningOptions(tagCborSets: scenario.tagsSets)
        )
        let wallet = try await derivation(session)
        let request = try scenario.request(wallet)
        #expect(try scenario.problems(in: await session.sign(request), for: request, wallet) == [])
    }

    @Test("Signing works again after a request the user never answered is given up", .enabled(if: kind != nil))
    func afterGivingUp() async throws {
        let link = try TrezorEmulatorLink()
        defer { link.shutDown() }
        let user = User()
        let session = TrezorSignSession(transport: transport(link, user: user), network: .mainnet)
        let wallet = try await derivation(session)
        let scenario = EmulatorScenario.all[2]
        let request = try scenario.request(wallet)

        user.isConfirming = false
        let before = user.timesAsked
        let waiting = Task { try await session.sign(request) }
        while user.timesAsked == before { try await Task.sleep(for: .milliseconds(50)) }
        try await Task.sleep(for: .milliseconds(500))
        waiting.cancel()
        await #expect(throws: (any Error).self) { try await waiting.value }

        user.isConfirming = true
        #expect(try scenario.problems(in: await session.sign(request), for: request, wallet) == [])
    }

    @Test("A paired Safe 7 is recognized by its credential, and a wrong code is refused", .enabled(if: kind == .thp))
    func pairing() async throws {
        let link = try TrezorEmulatorLink()
        defer { link.shutDown() }
        let wrong = TrezorTHPSession(
            link: link, pairing: TrezorTHPPairingHandler(hostName: "Mac", appName: "Tests") {
                try await link.pairingCode() == "000000" ? "000001" : "000000"
            }, onButtonRequest: { link.pressYes() }
        )
        await #expect(throws: (any Error).self) { try await wrong.open() }
        #expect(await !wrong.deviceAuthenticated)

        let store = Store()
        func session(asks: Bool) -> TrezorTHPSession {
            TrezorTHPSession(link: link, credentialStore: store, pairing: asks ? TrezorTHPPairingHandler(hostName: "Mac", appName: "Tests") {
                try await link.pairingCode()
            } : nil, onButtonRequest: { link.pressYes() })
        }
        let first = session(asks: true)
        try await first.open()
        #expect(await first.pairedThisSession)
        #expect(await store.saved.count == 1)

        let second = session(asks: false)
        try await second.open()
        #expect(await second.deviceAuthenticated)
        #expect(await !second.pairedThisSession)
    }
}
#endif
