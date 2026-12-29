/// The wire format of SCTP (RFC 9260 section 3).
struct SCTPChunk: Equatable {
    enum Kind {
        static let data: UInt8 = 0
        static let initiation: UInt8 = 1
        static let initiationAck: UInt8 = 2
        static let sack: UInt8 = 3
        static let heartbeat: UInt8 = 4
        static let heartbeatAck: UInt8 = 5
        static let abort: UInt8 = 6
        static let shutdown: UInt8 = 7
        static let shutdownAck: UInt8 = 8
        static let error: UInt8 = 9
        static let cookieEcho: UInt8 = 10
        static let cookieAck: UInt8 = 11
        static let shutdownComplete: UInt8 = 14
        static let reconfig: UInt8 = 130
        static let forwardTSN: UInt8 = 192
    }

    var type: UInt8
    var flags: UInt8 = 0
    var value: [UInt8] = []

    var wireLength: Int { 4 + (value.count + 3) / 4 * 4 }
}

struct SCTPPacket: Equatable {
    static let maxChunks = 64

    var sourcePort: UInt16
    var destinationPort: UInt16
    var verificationTag: UInt32
    var chunks: [SCTPChunk]

    func encode() -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(12 + chunks.reduce(0) { $0 + $1.wireLength })
        out.put16(sourcePort)
        out.put16(destinationPort)
        out.put32(verificationTag)
        out.put32(0)
        for chunk in chunks {
            out.put8(chunk.type)
            out.put8(chunk.flags)
            out.put16(UInt16(truncatingIfNeeded: 4 + chunk.value.count))
            out.append(contentsOf: chunk.value)
            out.padTo4()
        }
        let checksum = CRC32.castagnoli.checksum(out)
        // The checksum goes out least significant byte first (appendix A).
        for i in 0..<4 { out[8 + i] = UInt8(truncatingIfNeeded: checksum >> (8 * i)) }
        return out
    }

    /// Nil unless the checksum is right and every chunk is well formed.
    static func decode(_ bytes: [UInt8]) -> SCTPPacket? {
        var reader = ByteReader(bytes)
        guard let source = reader.u16(), let destination = reader.u16(), let tag = reader.u32(), let stored = reader.u32() else { return nil }
        var zeroed = bytes
        for i in 8..<12 { zeroed[i] = 0 }
        guard CRC32.castagnoli.checksum(zeroed) == stored.byteSwapped else { return nil }
        var chunks: [SCTPChunk] = []
        while !reader.isAtEnd {
            guard chunks.count < maxChunks, let type = reader.u8(), let flags = reader.u8(), let length = reader.u16(), length >= 4,
                  let value = reader.take(Int(length) - 4) else { return nil }
            reader.skipPadding(value.count)
            chunks.append(SCTPChunk(type: type, flags: flags, value: value))
        }
        return SCTPPacket(sourcePort: source, destinationPort: destination, verificationTag: tag, chunks: chunks)
    }
}

/// A parameter list: type, length, value, padding.
func sctpParameters(_ bytes: [UInt8]) -> [(type: UInt16, value: [UInt8])] {
    var reader = ByteReader(bytes)
    var out: [(type: UInt16, value: [UInt8])] = []
    while !reader.isAtEnd, out.count < 32 {
        guard let type = reader.u16(), let length = reader.u16(), length >= 4, let value = reader.take(Int(length) - 4) else { break }
        reader.skipPadding(value.count)
        out.append((type, value))
    }
    return out
}

func sctpParameter(_ type: UInt16, _ value: [UInt8]) -> [UInt8] {
    var out: [UInt8] = []
    out.put16(type)
    out.put16(UInt16(truncatingIfNeeded: 4 + value.count))
    out.append(contentsOf: value)
    out.padTo4()
    return out
}

/// Serial number arithmetic (RFC 1982) for TSNs, stream sequence numbers and request numbers.
func isAfter(_ a: UInt32, _ b: UInt32) -> Bool { a != b && a &- b < 0x8000_0000 }
func isAfter(_ a: UInt16, _ b: UInt16) -> Bool { a != b && a &- b < 0x8000 }
