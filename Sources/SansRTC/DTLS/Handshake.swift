/// Handshake messages: header, fragmentation and reassembly (RFC 6347 section 4.2).
enum HandshakeType {
    static let clientHello: UInt8 = 1
    static let serverHello: UInt8 = 2
    static let helloVerifyRequest: UInt8 = 3
    static let certificate: UInt8 = 11
    static let serverKeyExchange: UInt8 = 12
    static let certificateRequest: UInt8 = 13
    static let serverHelloDone: UInt8 = 14
    static let certificateVerify: UInt8 = 15
    static let clientKeyExchange: UInt8 = 16
    static let finished: UInt8 = 20
}

struct HandshakeMessage: Equatable {
    static let headerLength = 12

    var type: UInt8
    var sequence: UInt16
    var body: [UInt8]

    /// As it goes into the transcript hash: unfragmented.
    var transcriptBytes: [UInt8] { fragment(offset: 0, length: body.count) }

    func fragment(offset: Int, length: Int) -> [UInt8] {
        var out: [UInt8] = []
        out.put8(type)
        out.put24(body.count)
        out.put16(sequence)
        out.put24(offset)
        out.put24(length)
        out.append(contentsOf: body[offset..<(offset + length)])
        return out
    }
}

struct HandshakeFragment {
    var type: UInt8
    var length: Int
    var sequence: UInt16
    var offset: Int
    var data: [UInt8]

    /// All fragments of one record; nil if the record is damaged.
    static func parse(_ record: [UInt8]) -> [HandshakeFragment]? {
        var reader = ByteReader(record)
        var out: [HandshakeFragment] = []
        while !reader.isAtEnd {
            guard out.count < 16, let type = reader.u8(), let length = reader.u24(), let sequence = reader.u16(),
                  let offset = reader.u24(), let data = reader.vector24(), offset + data.count <= length else { return nil }
            out.append(HandshakeFragment(type: type, length: length, sequence: sequence, offset: offset, data: data))
        }
        return out
    }
}

/// Collects fragments, in any order, for the next few messages.
struct HandshakeReassembler {
    static let maxMessageLength = 16 * 1024
    static let window = 8

    private struct Partial {
        var type: UInt8
        var body: [UInt8]
        var have: [Bool]
        var missing: Int
    }

    private var partials: [UInt16: Partial] = [:]

    mutating func add(_ fragment: HandshakeFragment, expected: UInt16) {
        let ahead = fragment.sequence &- expected
        guard ahead < Self.window, fragment.length <= Self.maxMessageLength,
              fragment.offset >= 0, fragment.offset + fragment.data.count <= fragment.length else { return }
        var partial = partials[fragment.sequence] ?? Partial(
            type: fragment.type, body: [UInt8](repeating: 0, count: fragment.length),
            have: [Bool](repeating: false, count: fragment.length), missing: fragment.length)
        guard partial.type == fragment.type, partial.body.count == fragment.length else { return }
        for (i, byte) in fragment.data.enumerated() where !partial.have[fragment.offset + i] {
            partial.have[fragment.offset + i] = true
            partial.body[fragment.offset + i] = byte
            partial.missing -= 1
        }
        partials[fragment.sequence] = partial
    }

    /// The message with this sequence number, once it is complete.
    mutating func take(_ sequence: UInt16) -> HandshakeMessage? {
        guard let partial = partials[sequence], partial.missing == 0 else { return nil }
        partials[sequence] = nil
        return HandshakeMessage(type: partial.type, sequence: sequence, body: partial.body)
    }

    /// The complete message of this type with the lowest sequence number, wherever it is.
    mutating func takeAny(type: UInt8) -> HandshakeMessage? {
        guard let sequence = partials.filter({ $0.value.type == type && $0.value.missing == 0 }).keys.min() else { return nil }
        return take(sequence)
    }

    mutating func discard(before sequence: UInt16) {
        partials = partials.filter { $0.key &- sequence < Self.window }
    }
}
