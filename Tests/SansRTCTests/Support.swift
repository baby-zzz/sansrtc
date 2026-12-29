import Foundation
import SansRTCAPI
@testable import SansRTC

func hex(_ text: String) -> [UInt8] {
    let digits = text.filter(\.isHexDigit)
    var out: [UInt8] = []
    var i = digits.startIndex
    while i < digits.endIndex {
        let j = digits.index(i, offsetBy: 2)
        out.append(UInt8(digits[i..<j], radix: 16)!)
        i = j
    }
    return out
}

func ms(_ value: UInt64) -> MonotonicTime { MonotonicTime(nanoseconds: value * 1_000_000) }

/// Deterministic randomness for reproducible fuzzing and loss (not for keys).
struct Seeded: RandomNumberGenerator {
    private var state: UInt64
    init(_ seed: UInt64) { state = seed &+ 0x9E37_79B9_7F4A_7C15 }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
    mutating func bytes(_ count: Int) -> [UInt8] { (0..<count).map { _ in UInt8(truncatingIfNeeded: next()) } }
    mutating func int(_ range: ClosedRange<Int>) -> Int { Int.random(in: range, using: &self) }

    /// Bit flips, truncation, extension, duplication of a piece, or a length-like field set to an extreme.
    mutating func mutate(_ input: [UInt8]) -> [UInt8] {
        var out = input
        for _ in 0..<int(1...4) {
            if out.isEmpty { return bytes(int(1...64)) }
            switch int(0...5) {
            case 0: out[int(0...out.count - 1)] ^= UInt8(1 << int(0...7))
            case 1: out[int(0...out.count - 1)] = UInt8(truncatingIfNeeded: next())
            case 2: out.removeLast(int(1...out.count))
            case 3: out += bytes(int(1...32))
            case 4:
                let a = int(0...out.count - 1)
                out.insert(contentsOf: out[a..<min(out.count, a + int(1...40))], at: int(0...out.count))
            default:
                let a = int(0...out.count - 1)
                let v: UInt8 = [0x00, 0xFF, 0x7F, 0x80, 0x01][int(0...4)]
                for i in a..<min(out.count, a + int(1...4)) { out[i] = v }
            }
        }
        return out
    }
}
