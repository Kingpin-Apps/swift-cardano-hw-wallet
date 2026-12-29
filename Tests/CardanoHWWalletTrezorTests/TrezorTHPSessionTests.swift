import Testing
import Foundation
import Crypto
import CardanoHWKit
@testable import CardanoHWWalletTrezor

/// Drives a real ``TrezorTHPSession`` (host) against a local device responder over a paired in-memory
/// link — proving channel allocation + the Noise XX handshake + the encrypted ABP transport all
/// interoperate end-to-end, without a physical Trezor.
@Suite("Trezor THP session")
struct TrezorTHPSessionTests {

    @Test("A paired Trezor: handshake, end, create session, then an encrypted app message")
    func pairedRoundTrip() async throws {
        let (hostLink, deviceLink) = makeLinks()
        let device = THPDeviceResponder(link: deviceLink, completionState: 0x01)
        async let deviceRun: Void = device.run(channel: 0x0003)

        let session = TrezorTHPSession(link: hostLink, deviceKeyVerifier: .acceptAny)
        try await session.open()
        #expect(await session.handshakeState == 0x01)
        #expect(await session.pairedThisSession == false)

        let response = try await session.exchange(TrezorMessage(type: 313, payload: Data([0xDE, 0xAD, 0xBE, 0xEF])))
        // The responder echoes the payload back under message type 999.
        #expect(response.type == 999)
        #expect(response.payload == Data([0xDE, 0xAD, 0xBE, 0xEF]))
        try await deviceRun
        #expect(await device.createdSession == 1)
        #expect(await device.createdWithCardano)
    }

    @Test("An unpaired Trezor pairs by code entry, issues a credential, and button requests are answered")
    func codeEntryPairing() async throws {
        let (hostLink, deviceLink) = makeLinks()
        let device = THPDeviceResponder(link: deviceLink, completionState: 0x00)
        async let deviceRun: Void = device.run(channel: 0x0004)

        let store = MemoryCredentialStore()
        let buttons = Counter()
        let pairing = TrezorTHPPairingHandler(hostName: "Test Mac", appName: "MansAmana") {
            await device.waitForCode()
        }
        let session = TrezorTHPSession(link: hostLink, credentialStore: store, pairing: pairing,
                                       onButtonRequest: { Task { await buttons.increment() } })
        try await session.open()
        #expect(await session.pairedThisSession)
        #expect(await session.deviceAuthenticated)
        #expect(await device.pairingRequestNames == ["Test Mac", "MansAmana"])

        let saved = await store.credentials()
        #expect(saved.count == 1)
        #expect(saved.first?.trezorStaticPublicKey == (await device.staticPublicKey))
        #expect(saved.first?.credential == (await device.issuedCredential))

        _ = try await session.exchange(TrezorMessage(type: 313, payload: Data([0x01])))
        try await deviceRun
        try await Task.sleep(for: .milliseconds(50))
        #expect(await buttons.value == 1)
    }

    @Test("A wrong pairing code is rejected by the device and never reaches the app layer")
    func wrongCode() async throws {
        let (hostLink, deviceLink) = makeLinks()
        let device = THPDeviceResponder(link: deviceLink, completionState: 0x00)
        Task { try? await device.run(channel: 0x0008) }

        let pairing = TrezorTHPPairingHandler(hostName: "h", appName: "a") {
            let code = await device.waitForCode()
            return code == "000000" ? "000001" : "000000"
        }
        let session = TrezorTHPSession(link: hostLink, pairing: pairing)
        await #expect(throws: TrezorError.self) { try await session.open() }
        #expect(await session.pairedThisSession == false)
        #expect(await session.deviceAuthenticated == false)
        #expect(await session.handshakeState == nil)
    }

    @Test("An unpaired Trezor without a pairing handler needs pairing")
    func pairingRequired() async throws {
        let (hostLink, deviceLink) = makeLinks()
        Task { try? await THPDeviceResponder(link: deviceLink, completionState: 0x00).run(channel: 0x0009) }
        let session = TrezorTHPSession(link: hostLink)
        await #expect(throws: TrezorError.pairingRequired) { try await session.open() }
    }

    @Test("Device properties are parsed for pairing methods")
    func deviceProperties() async throws {
        let (hostLink, deviceLink) = makeLinks()
        async let deviceRun: Void = THPDeviceResponder(link: deviceLink, completionState: 0x01).run(channel: 0x000A)
        let session = TrezorTHPSession(link: hostLink, deviceKeyVerifier: .acceptAny)
        try await session.open()
        #expect(await session.pairingMethods == [2])
        _ = try await session.exchange(TrezorMessage(type: 313, payload: Data()))
        try await deviceRun
    }

    // MARK: - 2026-12-28 audit

    @Test("A device that calls itself paired is refused when nothing vouches for it", arguments: [0x01, 0x02] as [UInt8])
    func pairedByItsOwnWord(state: UInt8) async throws {
        let (hostLink, deviceLink) = makeLinks()
        Task { try? await THPDeviceResponder(link: deviceLink, completionState: state).run(channel: 0x000B) }
        let session = TrezorTHPSession(link: hostLink, credentialStore: MemoryCredentialStore())
        await #expect(throws: TrezorError.self) { try await session.open() }
        #expect(await session.deviceAuthenticated == false)
        #expect(await session.handshakeState == nil)
    }

    @Test("An unknown handshake state is refused, whoever the device is", arguments: [Data(), Data([0x07]), Data([0x01, 0x00])])
    func unknownState(state: Data) async throws {
        let (hostLink, deviceLink) = makeLinks()
        Task { try? await THPDeviceResponder(link: deviceLink, completionPayload: state).run(channel: 0x000C) }
        let session = TrezorTHPSession(link: hostLink, deviceKeyVerifier: .acceptAny)
        await #expect(throws: TrezorError.self) { try await session.open() }
        #expect(await session.deviceAuthenticated == false)
    }

    @Test("A given-up exchange drops the channel, and its late reply answers nothing")
    func lateReply() async throws {
        let (hostLink, deviceLink) = makeLinks()
        let device = THPDeviceResponder(link: deviceLink, completionState: 0x01)
        async let deviceRun: Void = device.runWithLateReply(channel: 0x000D, thenReopenOn: 0x000E)

        let link = InterruptibleLink(hostLink)
        let session = TrezorTHPSession(link: link, deviceKeyVerifier: .acceptAny)
        try await session.open()
        #expect(await session.deviceAuthenticated)

        // The acknowledgement arrives, the reply does not (yet).
        await link.failRead(after: 1)
        await #expect(throws: CancellationError.self) {
            try await session.exchange(TrezorMessage(type: 313, payload: Data([0x01])))
        }
        #expect(await link.closed == 1)
        // Nothing learned on the old channel vouches for the next one.
        #expect(await session.deviceAuthenticated == false)
        #expect(await session.handshakeState == nil)
        #expect(await session.deviceProperties.isEmpty)

        let response = try await session.exchange(TrezorMessage(type: 313, payload: Data([0x02])))
        #expect(response.payload == Data([0x02]))
        #expect(await session.deviceAuthenticated)
        try await deviceRun
    }

    @Test("A Trezor that is busy with another channel gets the same message again")
    func busy() async throws {
        let (hostLink, deviceLink) = makeLinks()
        let device = THPDeviceResponder(link: deviceLink, completionState: 0x01)
        await device.refuseAsBusy(1)
        async let deviceRun: Void = device.run(channel: 0x0012)
        let session = TrezorTHPSession(link: hostLink, deviceKeyVerifier: .acceptAny)
        try await session.open()
        let response = try await session.exchange(TrezorMessage(type: 313, payload: Data([0x03])))
        #expect(response.payload == Data([0x03]))
        try await deviceRun
    }

    @Test("A known Trezor that fails while connecting does not vouch for the next device", arguments: 0..<4)
    func failedOpenWithKnownDevice(reads: Int) async throws {
        let (hostLink, deviceLink) = makeLinks()
        let known = THPDeviceResponder(link: deviceLink, completionState: 0x01)
        let store = MemoryCredentialStore()
        await store.save(TrezorTHPCredential(
            trezorStaticPublicKey: await known.staticPublicKey,
            hostStaticPrivateKey: Curve25519.KeyAgreement.PrivateKey().rawRepresentation, credential: Data([1])
        ))
        Task { try? await known.run(channel: 0x0010) }
        let link = InterruptibleLink(hostLink)
        let session = TrezorTHPSession(link: link, credentialStore: store)
        await link.failRead(after: reads)
        await #expect(throws: CancellationError.self) { try await session.open() }
        #expect(await session.deviceAuthenticated == false)

        let (otherHost, otherDevice) = makeLinks()
        Task { try? await THPDeviceResponder(link: otherDevice, completionState: 0x01).run(channel: 0x0011) }
        await link.replace(with: otherHost)
        await #expect(throws: TrezorError.self) { try await session.open() }
        #expect(await session.deviceAuthenticated == false)
    }

    @Test("An oversized credential is not saved")
    func oversizedCredential() async throws {
        let (hostLink, deviceLink) = makeLinks()
        let device = THPDeviceResponder(link: deviceLink, credentialSize: TrezorTHPSession.maximumCredentialSize + 1)
        Task { try? await device.run(channel: 0x000F) }
        let store = MemoryCredentialStore()
        let pairing = TrezorTHPPairingHandler(hostName: "h", appName: "a") { await device.waitForCode() }
        let session = TrezorTHPSession(link: hostLink, credentialStore: store, pairing: pairing)
        await #expect(throws: TrezorError.self) { try await session.open() }
        #expect(await store.credentials().isEmpty)
    }

    @Test("A stored credential is found by the device's masked key; an oversized one is passed over")
    func credentialLookup() throws {
        let device = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let ephemeral = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let host = Curve25519.KeyAgreement.PrivateKey()
        func stored(_ key: Data, _ size: Int) -> TrezorTHPCredential {
            TrezorTHPCredential(trezorStaticPublicKey: key, hostStaticPrivateKey: host.rawRepresentation, credential: Data(repeating: 1, count: size))
        }
        let masked = try TrezorTHPSession.maskedStaticKey(device, deviceEphemeralKey: ephemeral)
        let limit = TrezorTHPSession.maximumCredentialSize
        func find(_ credentials: [TrezorTHPCredential]) -> Int? {
            TrezorTHPSession.credential(for: masked, deviceEphemeralKey: ephemeral, in: credentials)?.credential.count
        }
        #expect(find([stored(device, limit + 1), stored(device, limit)]) == limit)
        #expect(find([stored(device, 70_000)]) == nil)
        #expect(find([stored(ephemeral, 24)]) == nil)
    }
}

extension TrezorTHPSession.DeviceKeyVerifier {
    /// For devices the test itself plays.
    static let acceptAny = Self { _, _ in true }
}

/// A link whose reads can be made to fail, as when the reading task is cancelled. What the device
/// sends afterwards still arrives.
actor InterruptibleLink: HardwarePacketLink {
    private var link: PairedPacketLink
    private var readsUntilFailure: Int?
    private(set) var closed = 0

    init(_ link: PairedPacketLink) { self.link = link }

    /// Another device answers from here on.
    func replace(with other: PairedPacketLink) { link = other }

    func failRead(after reads: Int) { readsUntilFailure = reads }
    func open() async throws {}
    func write(_ packet: Data) async throws { try await link.write(packet) }
    func close() async { closed += 1 }
    func read() async throws -> Data {
        if let remaining = readsUntilFailure {
            readsUntilFailure = remaining == 0 ? nil : remaining - 1
            if remaining == 0 { throw CancellationError() }
        }
        return try await link.read()
    }
}

func makeLinks() -> (host: PairedPacketLink, device: PairedPacketLink) {
    let hostToDevice = PacketPipe()
    let deviceToHost = PacketPipe()
    return (PairedPacketLink(inbound: deviceToHost, outbound: hostToDevice),
            PairedPacketLink(inbound: hostToDevice, outbound: deviceToHost))
}

actor MemoryCredentialStore: TrezorTHPCredentialStore {
    private var stored: [TrezorTHPCredential] = []
    func credentials() async -> [TrezorTHPCredential] { stored }
    func save(_ credential: TrezorTHPCredential) async { stored.append(credential) }
}

actor Counter {
    private(set) var value = 0
    func increment() { value += 1 }
}

// MARK: - Paired in-memory packet link

/// A one-directional async packet queue.
actor PacketPipe {
    private var buffer: [Data] = []
    private var waiters: [CheckedContinuation<Data, Never>] = []

    func send(_ packet: Data) {
        if waiters.isEmpty { buffer.append(packet) } else { waiters.removeFirst().resume(returning: packet) }
    }

    func receive() async -> Data {
        if !buffer.isEmpty { return buffer.removeFirst() }
        return await withCheckedContinuation { waiters.append($0) }
    }
}

/// A ``HardwarePacketLink`` endpoint over a pair of pipes (writes to `outbound`, reads from `inbound`).
final class PairedPacketLink: HardwarePacketLink, @unchecked Sendable {
    private let inbound: PacketPipe
    private let outbound: PacketPipe
    init(inbound: PacketPipe, outbound: PacketPipe) { self.inbound = inbound; self.outbound = outbound }
    func open() async throws {}
    func write(_ packet: Data) async throws { await outbound.send(packet) }
    func read() async throws -> Data { await inbound.receive() }
    func close() async {}
}

// MARK: - Local THP device responder

/// The device side of THP, following Trezor's `docs/common/thp/specification.md`: channel
/// allocation with `ThpDeviceProperties`, the Noise XX responder with those properties as prologue,
/// Code Entry pairing (with a ButtonRequest on the pairing request), credential issuance, the end of
/// the pairing phase, `ThpCreateNewSession`, then one echoed application message.
///
/// Simplification: the responder presents its static key unmasked; the host treats the device key
/// as opaque except for credential lookup, which this responder doesn't exercise.
actor THPDeviceResponder {
    private let link: PairedPacketLink
    private var channel: UInt16 = 0
    private var deviceSeq = 0
    private var sendCipher: NoiseCipherState?
    private var recvCipher: NoiseCipherState?
    private var handshakeHash = Data()

    private let staticKey: Curve25519.KeyAgreement.PrivateKey
    private let completionPayload: Data
    static let properties: Data = {
        var w = ProtobufWriter()
        w.string(1, "T3W1")
        w.varint(3, 2)
        w.varint(4, 0)
        w.varint(5, 2)   // CodeEntry
        return w.data
    }()

    private(set) var code: String?
    private var codeWaiters: [CheckedContinuation<String, Never>] = []
    private(set) var pairingRequestNames: [String] = []
    private(set) var issuedCredential: Data
    private(set) var createdSession: UInt8?
    private(set) var createdWithCardano = false

    var staticPublicKey: Data { staticKey.publicKey.rawRepresentation }

    init(link: PairedPacketLink, staticKey: Curve25519.KeyAgreement.PrivateKey = .init(), completionState: UInt8 = 0x00,
         completionPayload: Data? = nil, credentialSize: Int = 24) {
        self.link = link
        self.staticKey = staticKey
        self.completionPayload = completionPayload ?? Data([completionState])
        self.issuedCredential = Data((0..<credentialSize).map { _ in UInt8.random(in: 0...255) })
    }

    /// The code the device "displays" — what the user would type into the host.
    func waitForCode() async -> String {
        if let code { return code }
        return await withCheckedContinuation { codeWaiters.append($0) }
    }

    func run(channel cid: UInt16) async throws {
        try await connect(channel: cid)
        try await echoOneAppMessage()
    }

    /// Answers the first message without waiting for the host to acknowledge the answer, then serves a
    /// new connection.
    func runWithLateReply(channel first: UInt16, thenReopenOn second: UInt16) async throws {
        try await connect(channel: first)
        let (session, _, payload) = try await receiveApp()
        guard var send = sendCipher else { throw TrezorError.transport("no channel") }
        let ciphertext = try send.encrypt(plaintext: Data([session, 0x03, 0xE7]) + payload)
        try await writePackets(try TrezorTHP.packets(
            control: TrezorTHP.control(TrezorTHP.Control.encryptedTransport, sequence: deviceSeq), channel: channel, payload: ciphertext
        ))
        try await run(channel: second)
    }

    private func connect(channel cid: UInt16) async throws {
        channel = cid
        deviceSeq = 0
        sendCipher = nil
        recvCipher = nil
        try await allocateChannel()
        try await handshake()
        if completionPayload == Data([0x00]) { try await pair() }
        try await endPairingPhase()
        try await createSession()
    }

    private func allocateChannel() async throws {
        let (control, _, nonce) = try await readMessage()
        #expect(control == TrezorTHP.Control.channelAllocationRequest)
        var payload = Data(nonce.prefix(8))
        payload.append(UInt8(channel >> 8)); payload.append(UInt8(channel & 0xff))
        payload.append(Self.properties)
        try await writePackets(try TrezorTHP.packets(control: TrezorTHP.Control.channelAllocationResponse, channel: TrezorTHP.broadcastChannel, payload: payload))
    }

    private func handshake() async throws {
        let noise = NoiseXXHandshake(role: .responder, staticKey: staticKey, prologue: Self.properties)
        _ = try noise.readMessage1(try await readData().payload)                  // -> e
        try await sendData(control: TrezorTHP.Control.handshakeInitResponse, payload: try noise.writeMessage2(payload: Data()))  // <- e, ee, s, es
        let (_, send, receive) = try noise.readMessage3(try await readData().payload)  // -> s, se
        handshakeHash = noise.handshakeHash
        sendCipher = send
        recvCipher = receive
        var s = send
        let stateCiphertext = try s.encrypt(plaintext: completionPayload)
        sendCipher = s
        try await sendData(control: TrezorTHP.Control.handshakeCompletionResponse, payload: stateCiphertext)
    }

    private func pair() async throws {
        // TP0: pairing request → ButtonRequest/ButtonAck → approved.
        var (_, type, payload) = try await receiveApp()
        #expect(type == TrezorMessageType.thpPairingRequest)
        let request = try ProtobufReader(payload)
        pairingRequestNames = [request.string(1) ?? "", request.string(2) ?? ""]
        try await sendApp(0, TrezorMessageType.buttonRequest, Data())
        (_, type, _) = try await receiveApp()
        #expect(type == TrezorMessageType.buttonAck)
        try await sendApp(0, TrezorMessageType.thpPairingRequestApproved, Data())

        // TP1 → selected CodeEntry: commitment.
        (_, type, payload) = try await receiveApp()
        #expect(type == TrezorMessageType.thpSelectMethod)
        #expect(try ProtobufReader(payload).varint(1) == 2)
        let secret = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        var w = ProtobufWriter(); w.bytes(1, Data(SHA256.hash(data: secret)))
        try await sendApp(0, TrezorMessageType.thpCodeEntryCommitment, w.data)

        // TP2: challenge → code + CPace public key.
        (_, type, payload) = try await receiveApp()
        #expect(type == TrezorMessageType.thpCodeEntryChallenge)
        let challenge = try #require(try ProtobufReader(payload).bytes(1))
        let shown = TrezorTHPPairing.codeString(TrezorTHPPairing.code(handshakeHash: handshakeHash, secret: secret, challenge: Data(challenge)))
        code = shown
        codeWaiters.forEach { $0.resume(returning: shown) }
        codeWaiters = []
        let cpacePrivate = Curve25519.KeyAgreement.PrivateKey()
        let generator = try TrezorTHPPairing.generator(code: shown, handshakeHash: handshakeHash)
        w = ProtobufWriter(); w.bytes(1, try TrezorTHPPairing.x25519(cpacePrivate, generator))
        try await sendApp(0, TrezorMessageType.thpCodeEntryCpaceTrezor, w.data)

        // TP3a: host tag → secret, or Failure on a wrong code.
        (_, type, payload) = try await receiveApp()
        #expect(type == TrezorMessageType.thpCodeEntryCpaceHostTag)
        let hostTag = try ProtobufReader(payload)
        let hostPublic = try #require(hostTag.bytes(1))
        let shared = try TrezorTHPPairing.x25519(cpacePrivate, Data(hostPublic))
        let expectedTag = Data(SHA256.hash(data: shared))
        let receivedTag: Data? = hostTag.bytes(2).map { Data($0) }
        guard receivedTag == expectedTag else {
            var f = ProtobufWriter(); f.varint(1, 99); f.string(2, "Unexpected tag")
            try await sendApp(0, TrezorMessageType.failure, f.data)
            throw TrezorError.pairingFailed("device: wrong tag")
        }
        w = ProtobufWriter(); w.bytes(1, secret)
        try await sendApp(0, TrezorMessageType.thpCodeEntrySecret, w.data)

        // TC1: credential request → response.
        (_, type, payload) = try await receiveApp()
        #expect(type == TrezorMessageType.thpCredentialRequest)
        #expect(try ProtobufReader(payload).bytes(1)?.count == 32)
        w = ProtobufWriter(); w.bytes(1, staticPublicKey); w.bytes(2, issuedCredential)
        try await sendApp(0, TrezorMessageType.thpCredentialResponse, w.data)
    }

    private func endPairingPhase() async throws {
        let (session, type, _) = try await receiveApp()
        #expect(session == 0)
        #expect(type == TrezorMessageType.thpEndRequest)
        try await sendApp(0, TrezorMessageType.thpEndResponse, Data())
    }

    private func createSession() async throws {
        let (session, type, payload) = try await receiveApp()
        #expect(type == TrezorMessageType.thpCreateNewSession)
        createdSession = session
        createdWithCardano = try ProtobufReader(payload).varint(3) == 1
        try await sendApp(session, TrezorMessageType.success, Data())
    }

    private func echoOneAppMessage() async throws {
        let (session, _, payload) = try await receiveApp()
        try await sendApp(session, 999, payload)
    }

    // App layer over the encrypted channel.
    private func receiveApp() async throws -> (session: UInt8, type: UInt16, payload: Data) {
        guard var recv = recvCipher else { throw TrezorError.transport("no channel") }
        let app = try recv.decrypt(ciphertext: try await readData().payload)
        recvCipher = recv
        let b = Array(app)
        return (b[0], (UInt16(b[1]) << 8) | UInt16(b[2]), Data(b[3...]))
    }

    private func sendApp(_ session: UInt8, _ type: UInt16, _ payload: Data) async throws {
        guard var send = sendCipher else { throw TrezorError.transport("no channel") }
        var app = Data([session, UInt8(type >> 8), UInt8(type & 0xff)])
        app.append(payload)
        let ciphertext = try send.encrypt(plaintext: app)
        sendCipher = send
        try await sendData(control: TrezorTHP.Control.encryptedTransport, payload: ciphertext)
    }

    // ABP helpers (device side).
    private func sendData(control base: UInt8, payload: Data) async throws {
        try await writePackets(try TrezorTHP.packets(control: TrezorTHP.control(base, sequence: deviceSeq), channel: channel, payload: payload))
        while true {
            let (control, _, _) = try await readMessage()
            if control & 0xF7 == TrezorTHP.Control.ack, ((control & 0x08) != 0 ? 1 : 0) == deviceSeq { break }
        }
        deviceSeq ^= 1
    }

    /// How many of the next data messages are refused as "busy", as a Trezor does while another channel
    /// is active. Each refusal is sent twice: the second one arrives when the message has been taken.
    private var busyReplies = 0
    func refuseAsBusy(_ count: Int) { busyReplies = count }

    private func readData() async throws -> (control: UInt8, payload: Data) {
        while busyReplies > 0 {
            busyReplies -= 1
            _ = try await readMessage()
            for _ in 0..<2 {
                try await writePackets(try TrezorTHP.packets(control: TrezorTHP.Control.transportError, channel: channel, payload: Data([1])))
            }
            // The host answers both refusals, with the same message.
            _ = try await readMessage()
        }
        let (control, _, payload) = try await readMessage()
        let seq = (control & 0x10) != 0 ? 1 : 0
        try await writePackets(try TrezorTHP.packets(control: TrezorTHP.ackControl(sequence: seq), channel: channel, payload: Data()))
        return (control & 0xE7, payload)
    }

    private func writePackets(_ packets: [Data]) async throws {
        for packet in packets { try await link.write(packet) }
    }

    private func readMessage() async throws -> (control: UInt8, channel: UInt16, payload: Data) {
        var reassembler = TrezorTHP.Reassembler()
        while true {
            if let message = try reassembler.push(try await link.read()) { return message }
        }
    }
}
