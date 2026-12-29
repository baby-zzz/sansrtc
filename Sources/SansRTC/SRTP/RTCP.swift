import SansRTCAPI

/// Reception statistics of one remote stream (RFC 3550 appendix A) for receiver reports.
struct ReceptionStatistics {
    private var baseSequence: UInt32 = 0
    private var highest: UInt32 = 0
    private var received: UInt32 = 0
    private var expectedBefore: UInt32 = 0
    private var receivedBefore: UInt32 = 0
    private var jitter = 0.0
    private var lastTransit: Double?
    private var lastSenderReport: UInt32 = 0
    private var senderReportAt: MonotonicTime?

    mutating func packet(sequence: UInt16, timestamp: UInt32, clockRate: Int, now: MonotonicTime) {
        if received == 0 {
            baseSequence = UInt32(sequence)
            highest = UInt32(sequence)
        } else {
            let step = sequence &- UInt16(truncatingIfNeeded: highest)
            if step < 0x8000 { highest &+= UInt32(step) }
        }
        received &+= 1
        let arrival = Double(now.nanoseconds) / 1e9 * Double(clockRate)
        let transit = arrival - Double(timestamp)
        if let lastTransit {
            let difference = abs(transit - lastTransit)
            // A jump of the RTP clock is not jitter.
            if difference < Double(clockRate) * 10 { jitter += (difference - jitter) / 16 }
        }
        lastTransit = transit
    }

    mutating func senderReport(ntpMiddle: UInt32, now: MonotonicTime) {
        lastSenderReport = ntpMiddle
        senderReportAt = now
    }

    /// One report block (RFC 3550 section 6.4.1).
    mutating func block(ssrc: UInt32, now: MonotonicTime) -> [UInt8] {
        let expected = highest &- baseSequence &+ 1
        let lost = min(max(Int64(expected) - Int64(received), -0x80_0000), 0x7F_FFFF)
        let expectedNow = Int64(expected) - Int64(expectedBefore)
        let lostNow = expectedNow - (Int64(received) - Int64(receivedBefore))
        let fraction = expectedNow > 0 && lostNow > 0 ? UInt8(min(255, lostNow * 256 / expectedNow)) : 0
        expectedBefore = expected
        receivedBefore = received
        var out: [UInt8] = []
        out.put32(ssrc)
        out.put8(fraction)
        out.put24(Int(truncatingIfNeeded: lost))
        out.put32(highest)
        out.put32(UInt32(min(max(jitter, 0), 4e9)))
        out.put32(lastSenderReport)
        // Delay since that report in units of 1/65536 s.
        let delay = senderReportAt.map { min(now.milliseconds(since: $0), 60_000_000) * 65536 / 1000 } ?? 0
        out.put32(UInt32(truncatingIfNeeded: delay))
        return out
    }
}

enum RTCP {
    /// The sender reports of a compound packet: SSRC and the middle 32 bits of the NTP time.
    static func senderReports(_ packet: [UInt8]) -> [(ssrc: UInt32, ntpMiddle: UInt32)] {
        var reader = ByteReader(packet)
        var out: [(ssrc: UInt32, ntpMiddle: UInt32)] = []
        while !reader.isAtEnd, out.count < 8 {
            guard let first = reader.u8(), first >> 6 == 2, let type = reader.u8(), let words = reader.u16(),
                  let body = reader.take(Int(words) * 4) else { break }
            if type == 200, body.count >= 24 {
                var fields = ByteReader(body)
                if let ssrc = fields.u32(), fields.u16() != nil, let middle = fields.u32() { out.append((ssrc, middle)) }
            }
        }
        return out
    }

    /// A receiver report with its source description, which every compound packet must have (RFC 3550 section 6.1).
    static func receiverReport(ssrc: UInt32, cname: String, blocks: [[UInt8]]) -> [UInt8] {
        let blocks = blocks.prefix(31)
        var out: [UInt8] = [0x80 | UInt8(blocks.count), 201]
        out.put16(UInt16(1 + 6 * blocks.count))
        out.put32(ssrc)
        for block in blocks { out.append(contentsOf: block) }
        var chunk: [UInt8] = []
        chunk.put32(ssrc)
        chunk.put8(1)
        chunk.putVector8(Array(cname.utf8.prefix(255)))
        chunk.put8(0)
        chunk.padTo4()
        out.append(contentsOf: [0x81, 202])
        out.put16(UInt16(chunk.count / 4))
        out.append(contentsOf: chunk)
        return out
    }
}
