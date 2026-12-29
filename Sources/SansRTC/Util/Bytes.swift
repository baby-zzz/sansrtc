import Foundation

/// Bounds-checked big-endian reader. Every accessor returns nil instead of reading past the end.
struct ByteReader {
    private let bytes: [UInt8]
    private(set) var offset: Int
    private let end: Int

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
        offset = 0
        end = bytes.count
    }

    var remaining: Int { end - offset }
    var isAtEnd: Bool { offset >= end }

    mutating func u8() -> UInt8? {
        guard remaining >= 1 else { return nil }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func u16() -> UInt16? { integer(2).map { UInt16(truncatingIfNeeded: $0) } }
    mutating func u24() -> Int? { integer(3).map { Int($0) } }
    mutating func u32() -> UInt32? { integer(4).map { UInt32(truncatingIfNeeded: $0) } }
    mutating func u48() -> UInt64? { integer(6) }
    mutating func u64() -> UInt64? { integer(8) }

    private mutating func integer(_ count: Int) -> UInt64? {
        guard remaining >= count else { return nil }
        var value: UInt64 = 0
        for i in offset..<(offset + count) { value = value << 8 | UInt64(bytes[i]) }
        offset += count
        return value
    }

    mutating func take(_ count: Int) -> [UInt8]? {
        guard count >= 0, remaining >= count else { return nil }
        defer { offset += count }
        return Array(bytes[offset..<(offset + count)])
    }

    mutating func rest() -> [UInt8] {
        defer { offset = end }
        return Array(bytes[offset..<end])
    }

    /// A vector with a length prefix of 1, 2 or 3 bytes (TLS style).
    mutating func vector8() -> [UInt8]? { u8().flatMap { take(Int($0)) } }
    mutating func vector16() -> [UInt8]? { u16().flatMap { take(Int($0)) } }
    mutating func vector24() -> [UInt8]? { u24().flatMap { take($0) } }

    /// Skips the padding up to a multiple of four bytes of `length`, as far as it is there.
    mutating func skipPadding(_ length: Int) {
        offset += min((4 - length % 4) % 4, remaining)
    }
}

extension Array where Element == UInt8 {
    mutating func put8(_ v: UInt8) { append(v) }
    mutating func put16(_ v: UInt16) { putInteger(UInt64(v), 2) }
    mutating func put24(_ v: Int) { putInteger(UInt64(truncatingIfNeeded: v), 3) }
    mutating func put32(_ v: UInt32) { putInteger(UInt64(v), 4) }
    mutating func put48(_ v: UInt64) { putInteger(v, 6) }
    mutating func put64(_ v: UInt64) { putInteger(v, 8) }
    private mutating func putInteger(_ v: UInt64, _ count: Int) {
        for i in stride(from: count - 1, through: 0, by: -1) { append(UInt8(truncatingIfNeeded: v >> (8 * i))) }
    }
    mutating func putVector8(_ v: [UInt8]) { put8(UInt8(truncatingIfNeeded: v.count)); append(contentsOf: v) }
    mutating func putVector16(_ v: [UInt8]) { put16(UInt16(truncatingIfNeeded: v.count)); append(contentsOf: v) }
    mutating func putVector24(_ v: [UInt8]) { put24(v.count); append(contentsOf: v) }
    mutating func padTo4() { while count % 4 != 0 { append(0) } }

    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
