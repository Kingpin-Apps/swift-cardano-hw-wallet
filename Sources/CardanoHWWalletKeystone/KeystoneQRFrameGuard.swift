import Foundation

/// Screens a scanned Keystone QR frame before it reaches the UR decoder.
///
/// URKit trusts the fountain-part header of a multi-part UR (`ur:<type>/<n>-<m>/<body>`): it narrows
/// the header's 64-bit numbers with trapping conversions and assumes the message length fits the
/// fragments, so one crafted frame on camera can crash the app. This guard decodes the header itself
/// (Bytewords minimal style, then the 5-element CBOR array `[seqNum, seqLen, messageLen, checksum,
/// fragment]`) and rejects any frame whose values are out of range, so only well-formed headers reach
/// the decoder.
///
/// The CBOR decoder behind URKit trusts lengths and nesting in the same way: a byte string of 2^64-1
/// bytes traps, and a few kilobytes of nested arrays overflow the stack. ``screenPayload(_:maxDepth:)``
/// walks the payload first, without recursion. ``validate(_:)`` applies it to single-part URs; the
/// payload of a multi-part UR is screened by the caller once its fragments are joined.
enum KeystoneQRFrameGuard {
    /// The most fragments a Keystone frame may announce. Real Keystone signature and account-export
    /// QRs use a handful; the cap also bounds the decoder's per-part allocations.
    static let maxSequenceLength: UInt64 = 1024

    struct RejectedFrame: Error, CustomStringConvertible {
        let reason: String
        var description: String { "Rejected QR frame: \(reason)" }
    }

    static func validate(_ scanned: String) throws {
        let lowered = scanned.lowercased()
        guard lowered.hasPrefix("ur:") else { return }   // not a UR; the SDK rejects it
        let components = lowered.dropFirst(3).split(separator: "/").map(String.init)
        if components.count == 2 {                       // single-part: the body is the payload itself
            return try screenPayload(try decodeMinimalBytewords(components[1]))
        }
        guard components.count == 3 else { return }      // malformed; the decoder rejects it
        let sequence = components[1].split(separator: "-", omittingEmptySubsequences: false)
        guard sequence.count == 2, let uriNum = UInt64(sequence[0]), let uriLen = UInt64(sequence[1]) else {
            throw RejectedFrame(reason: "bad sequence component")
        }
        var reader = CBORHeaderReader(bytes: try decodeMinimalBytewords(components[2]))
        guard try reader.arrayCount() == 5 else { throw RejectedFrame(reason: "fountain part is not a 5-element array") }
        let seqNum = try reader.unsigned()
        let seqLen = try reader.unsigned()
        let messageLen = try reader.unsigned()
        let checksum = try reader.unsigned()
        let fragmentLen = UInt64(try reader.byteStringLength())

        guard seqNum >= 1, seqNum <= UInt64(UInt32.max), checksum <= UInt64(UInt32.max) else {
            throw RejectedFrame(reason: "sequence number or checksum out of range")
        }
        guard seqLen >= 1, seqLen <= maxSequenceLength else {
            throw RejectedFrame(reason: "sequence length out of range")
        }
        guard fragmentLen >= 1 else { throw RejectedFrame(reason: "empty fragment") }
        // The encoder splits a message into seqLen fragments of fragmentLen bytes, padding only the last.
        guard messageLen > (seqLen - 1) * fragmentLen, messageLen <= seqLen * fragmentLen else {
            throw RejectedFrame(reason: "message length does not match the fragments")
        }
        guard uriNum == seqNum, uriLen == seqLen else {
            throw RejectedFrame(reason: "sequence component does not match the fountain header")
        }
    }

    // MARK: - Payload

    /// How deeply a payload may nest. A Keystone account export, the deepest payload in use, needs
    /// about ten levels.
    static let maxPayloadDepth = 32

    /// Checks that `bytes` is exactly one CBOR item whose lengths fit the data and which nests at most
    /// `maxDepth` levels deep, so that a decoder that trusts both can read it.
    static func screenPayload(_ bytes: [UInt8], maxDepth: Int = maxPayloadDepth) throws {
        var reader = CBORHeaderReader(bytes: bytes)
        var open: [UInt64] = []      // items still to come in each enclosing array, map or tag
        repeat {
            let (majorType, value) = try reader.head()
            let remaining = UInt64(reader.remaining)
            var children: UInt64 = 0
            switch majorType {
            case 0, 1:
                break
            case 2, 3:
                guard value <= remaining else { throw RejectedFrame(reason: "string overruns the payload") }
                reader.index += Int(value)
            case 4:
                guard value <= remaining else { throw RejectedFrame(reason: "array overruns the payload") }
                children = value
            case 5:
                guard value <= remaining / 2 else { throw RejectedFrame(reason: "map overruns the payload") }
                children = value * 2
            case 6:
                children = 1
            default:
                // false, true and null. Keystone payloads carry no floating-point numbers.
                guard (20...22).contains(value) else { throw RejectedFrame(reason: "unsupported simple value") }
            }
            if children > 0 {
                guard open.count < maxDepth else { throw RejectedFrame(reason: "payload nests too deeply") }
                open.append(children)
                continue
            }
            // This item is complete, and so is every container it was the last item of.
            while let last = open.last {
                if last > 1 { open[open.count - 1] = last - 1; break }
                open.removeLast()
            }
        } while !open.isEmpty
        guard reader.remaining == 0 else { throw RejectedFrame(reason: "trailing bytes after the payload") }
    }

    // MARK: - Bytewords (minimal style: first and last letter of each word)

    private static let minimalIndex: [String: UInt8] = {
        let chars = Array(words)
        var index: [String: UInt8] = [:]
        for i in 0..<256 { index[String([chars[i * 4], chars[i * 4 + 3]])] = UInt8(i) }
        return index
    }()

    /// Decodes minimal Bytewords and drops the trailing 4-byte CRC (URKit verifies it later).
    static func decodeMinimalBytewords(_ body: String) throws -> [UInt8] {
        let chars = Array(body)
        guard chars.count % 2 == 0, chars.count >= 10 else { throw RejectedFrame(reason: "bad Bytewords length") }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let value = minimalIndex[String(chars[i...i + 1])] else { throw RejectedFrame(reason: "invalid Bytewords") }
            bytes.append(value)
            i += 2
        }
        return Array(bytes.dropLast(4))
    }

    /// The 256 Bytewords (BCR-2020-012), four letters each, in byte order.
    private static let words =
        "ableacidalsoapexaquaarchatomauntawayaxisbackbaldbarnbeltbetabias" +
        "bluebodybragbrewbulbbuzzcalmcashcatschefcityclawcodecolacookcost" +
        "cruxcurlcuspcyandarkdatadaysdelidicedietdoordowndrawdropdrumdull" +
        "dutyeacheasyechoedgeepicevenexamexiteyesfactfairfernfigsfilmfish" +
        "fizzflapflewfluxfoxyfreefrogfuelfundgalagamegeargemsgiftgirlglow" +
        "goodgraygrimgurugushgyrohalfhanghardhawkheathelphighhillholyhope" +
        "hornhutsicedideaidleinchinkyintoirisironitemjadejazzjoinjoltjowl" +
        "judojugsjumpjunkjurykeepkenokeptkeyskickkilnkingkitekiwiknoblamb" +
        "lavalazyleaflegsliarlimplionlistlogoloudloveluaulucklungmainmany" +
        "mathmazememomenumeowmildmintmissmonknailnavyneednewsnextnoonnote" +
        "numbobeyoboeomitonyxopenovalowlspaidpartpeckplaypluspoempoolpose" +
        "puffpumapurrquadquizraceramprealredorichroadrockroofrubyruinruns" +
        "rustsafesagascarsetssilkskewslotsoapsolosongstubsurfswantacotask" +
        "taxitenttiedtimetinytoiltombtoystriptunatwinuglyundouniturgeuser" +
        "vastveryvetovialvibeviewvisavoidvowswallwandwarmwaspwavewaxywebs" +
        "whatwhenwhizwolfworkyankyawnyellyogayurtzapszerozestzinczonezoom"

    // MARK: - Minimal CBOR header reader

    private struct CBORHeaderReader {
        let bytes: [UInt8]
        var index = 0

        var remaining: Int { bytes.count - index }

        private mutating func head(majorType: UInt8) throws -> UInt64 {
            let (type, value) = try head()
            guard type == majorType else { throw RejectedFrame(reason: "unexpected CBOR type") }
            return value
        }

        mutating func head() throws -> (majorType: UInt8, value: UInt64) {
            guard index < bytes.count else { throw RejectedFrame(reason: "truncated CBOR") }
            let initial = bytes[index]; index += 1
            let majorType = initial >> 5
            let info = initial & 0x1f
            let width: Int
            switch info {
            case 0..<24: return (majorType, UInt64(info))
            case 24: width = 1
            case 25: width = 2
            case 26: width = 4
            case 27: width = 8
            default: throw RejectedFrame(reason: "unsupported CBOR length")
            }
            guard bytes.count - index >= width else { throw RejectedFrame(reason: "truncated CBOR") }
            var value: UInt64 = 0
            for _ in 0..<width { value = value << 8 | UInt64(bytes[index]); index += 1 }
            return (majorType, value)
        }

        mutating func arrayCount() throws -> UInt64 { try head(majorType: 4) }
        mutating func unsigned() throws -> UInt64 { try head(majorType: 0) }

        mutating func byteStringLength() throws -> Int {
            let length = try head(majorType: 2)
            guard length <= UInt64(bytes.count - index) else { throw RejectedFrame(reason: "fragment overruns the frame") }
            return Int(length)
        }
    }
}
