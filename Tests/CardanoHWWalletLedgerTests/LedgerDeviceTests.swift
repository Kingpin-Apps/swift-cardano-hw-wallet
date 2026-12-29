#if os(macOS)
import CardanoHWKit
import EmulatorScenarios
import Foundation
import SwiftCardanoCore
import Testing
@testable import CardanoHWWalletLedger

/// Checks on a **real Ledger** over USB, for what no emulator covers: the USB layer, its time limits,
/// and a person at the buttons. See `Tools/ledger-device/README.md`. Nothing is sent to a network, and
/// the transactions spend inputs that do not exist, so what is signed here is of no use to anyone.
@Suite("Ledger device — guided", .serialized)
struct LedgerDeviceTests {
    static var isEnabled: Bool { ProcessInfo.processInfo.environment["LEDGER_DEVICE"] == "1" }

    private func say(_ text: String) { FileHandle.standardError.write(Data("\n>>> \(text)\n".utf8)) }

    private func version(_ transport: HidLedgerTransport) async throws -> String {
        let reply = try await transport.exchange(try LedgerAPDU.command(ins: LedgerAPDU.INS.getVersion, p1: 0, p2: 0, data: Data()))
        return reply.prefix(3).map { String($0) }.joined(separator: ".")
    }

    private func wallet(_ transport: HidLedgerTransport) async throws -> (HardwareAccountModel, PublicHDDerivation) {
        say("If the Ledger asks to export the public key, approve it.")
        let account = try await LedgerSignSession(transport: transport, network: .mainnet).importAccount(network: .mainnet, accountIndex: 0)
        return (account, try PublicHDDerivation(account: account))
    }

    private func session(_ transport: HidLedgerTransport, _ wallet: PublicHDDerivation, tagsSets: Bool = false) -> LedgerSignSession {
        LedgerSignSession(transport: transport, network: .mainnet, options: LedgerSigningOptions(tagCborSets: tagsSets), derivation: wallet)
    }

    @Test("1. Version, account and address", .enabled(if: isEnabled))
    func address() async throws {
        let transport = HidLedgerTransport()
        defer { transport.close() }
        say("Cardano app version \(try await version(transport)) (the emulator tests use 7.3.1).")
        let (account, wallet) = try await wallet(transport)
        let address = try wallet.address(role: 0, index: 0)
        say("Compare the address on the Ledger with this one, then approve:\n    \(address)")
        try await session(transport, wallet).verifyAddress(address, account: account, role: 0, index: 0, stakeIndex: 0)
    }

    @Test("2. Each transaction signs", .enabled(if: isEnabled), arguments: [EmulatorScenario.all[0], EmulatorScenario.all[5]])
    func signs(_ scenario: EmulatorScenario) async throws {
        let transport = HidLedgerTransport()
        defer { transport.close() }
        let (_, wallet) = try await wallet(transport)
        let request = try scenario.request(wallet)
        say("Approve every screen: \(scenario.name).")
        let witnesses = try await session(transport, wallet, tagsSets: scenario.tagsSets).sign(request)
        #expect(try scenario.problems(in: witnesses, for: request, wallet) == [])
    }

    @Test("3. A refusal is reported, and the Ledger answers afterwards", .enabled(if: isEnabled))
    func refusal() async throws {
        let transport = HidLedgerTransport()
        defer { transport.close() }
        let (_, wallet) = try await wallet(transport)
        say("REJECT this transaction on the Ledger.")
        await #expect(throws: LedgerError.self) { try await session(transport, wallet).sign(EmulatorScenario.all[0].request(wallet)) }
        #expect(try await !version(transport).isEmpty)
    }

    @Test("4. An answer that comes after the time limit is not taken for the next one", .enabled(if: isEnabled))
    func lateAnswer() async throws {
        let transport = HidLedgerTransport(readTimeout: .seconds(8))
        defer { transport.close() }
        let (_, wallet) = try await wallet(transport)
        say("DO NOT TOUCH the Ledger until told to (8 seconds).")
        await #expect(throws: (any Error).self) { try await session(transport, wallet).sign(EmulatorScenario.all[0].request(wallet)) }
        say("Now REJECT on the Ledger. You have 15 seconds.")
        try await Task.sleep(for: .seconds(15))
        #expect(try await version(transport).split(separator: ".").count == 3)
    }
}
#endif
