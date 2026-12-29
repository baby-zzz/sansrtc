import SansRTCAPI

/// The sending half of an association: queue, retransmission, congestion and flow control (RFC 9260 sections 6 and 7),
/// and giving up on messages of partially reliable channels (RFC 3758).
struct SCTPSender {
    static let mtu = 1150
    static let maxPayload = 1100
    static let initialRTOms: UInt64 = 500
    static let minRTOms: UInt64 = 200
    static let maxRTOms: UInt64 = 10_000
    static let maxErrors = 10

    struct Chunk {
        var stream: UInt16
        var sequence: UInt16
        var protocolID: UInt32
        /// B, E and U bits.
        var flags: UInt8
        var data: [UInt8]
        var message: UInt64
        var maxRetransmits: Int?
        var expiresAt: MonotonicTime?
    }

    private struct Sent {
        var chunk: Chunk
        var tsn: UInt32
        var transmissions = 0
        var sentAt = MonotonicTime(nanoseconds: 0)
        var gapAcked = false
        var missing = 0
        var retransmit = false
        var abandoned = false
        var inFlight: Bool { !gapAcked && !retransmit && !abandoned }
    }

    private var queue: [Chunk] = []
    private var sent: [Sent] = []
    private(set) var nextTSN: UInt32
    private var cumulativeAck: UInt32
    private var peerWindow = 65536
    private var congestionWindow = 4 * SCTPSender.mtu
    private var slowStartThreshold = 1 << 20
    private var partialBytesAcked = 0
    private var recoveryUntil: UInt32?
    private var smoothedRTT: Double?
    private var rttVariation = 0.0
    private var rto = SCTPSender.initialRTOms
    private(set) var retransmitAt: MonotonicTime?
    private(set) var errors = 0
    private var forwardPending = false
    var forwardTSNSupported = false
    /// Queued and unacknowledged bytes.
    private(set) var bufferedBytes = 0

    init(initialTSN: UInt32) {
        nextTSN = initialTSN
        cumulativeAck = initialTSN &- 1
    }

    var queuedChunks: Int { queue.count + sent.count }
    var isIdle: Bool { queue.isEmpty && sent.isEmpty }
    var retransmissionTimeout: UInt64 { rto }

    mutating func setPeerWindow(_ window: UInt32) {
        peerWindow = Int(min(window, 1 << 24))
        slowStartThreshold = max(peerWindow, 4 * Self.mtu)
    }

    mutating func enqueue(_ chunks: [Chunk]) {
        for chunk in chunks { bufferedBytes += chunk.data.count }
        queue.append(contentsOf: chunks)
    }

    /// Drops what has not been sent yet of streams that are being reset.
    mutating func discardQueued(streams: [UInt16]) {
        for chunk in queue where streams.contains(chunk.stream) { bufferedBytes -= chunk.data.count }
        queue.removeAll { streams.contains($0.stream) }
    }

    private var flightSize: Int { sent.reduce(0) { $0 + ($1.inFlight ? $1.chunk.data.count : 0) } }

    private func dataChunk(_ item: Sent) -> SCTPChunk {
        var value: [UInt8] = []
        value.reserveCapacity(12 + item.chunk.data.count)
        value.put32(item.tsn)
        value.put16(item.chunk.stream)
        value.put16(item.chunk.sequence)
        value.put32(item.chunk.protocolID)
        value.append(contentsOf: item.chunk.data)
        return SCTPChunk(type: SCTPChunk.Kind.data, flags: item.chunk.flags, value: value)
    }

    /// The chunks that may be sent now.
    mutating func transmit(now: MonotonicTime) -> [SCTPChunk] {
        abandonExpired(now)
        var out: [SCTPChunk] = []
        var flight = flightSize
        var retransmitted = false
        for i in sent.indices where sent[i].retransmit && !sent[i].abandoned {
            // At least one, whatever the window says.
            if retransmitted, flight + sent[i].chunk.data.count > congestionWindow { break }
            retransmitted = true
            sent[i].retransmit = false
            sent[i].missing = 0
            sent[i].transmissions += 1
            sent[i].sentAt = now
            flight += sent[i].chunk.data.count
            out.append(dataChunk(sent[i]))
        }
        var taken = 0
        while taken < queue.count, flight < congestionWindow, sent.count < Int(SCTPReceiver.maxTSNAhead) / 2 {
            let chunk = queue[taken]
            // A closed peer window allows one chunk in flight, as a probe.
            if chunk.data.count > peerWindow, flight > 0 { break }
            var item = Sent(chunk: chunk, tsn: nextTSN)
            item.transmissions = 1
            item.sentAt = now
            nextTSN &+= 1
            peerWindow = max(0, peerWindow - chunk.data.count)
            flight += chunk.data.count
            out.append(dataChunk(item))
            sent.append(item)
            taken += 1
        }
        queue.removeFirst(taken)
        if let forward = forwardChunk() { out.insert(forward, at: 0) }
        if retransmitAt == nil, !sent.isEmpty { retransmitAt = now.advanced(ms: rto) }
        return out
    }

    // MARK: - Partial reliability

    private func isExhausted(_ item: Sent, _ now: MonotonicTime) -> Bool {
        if let limit = item.chunk.maxRetransmits, item.transmissions > limit { return true }
        if let expiry = item.chunk.expiresAt, now >= expiry { return true }
        return false
    }

    /// Abandons the messages that have a chunk which was to be sent again but must not be.
    private mutating func abandonExpired(_ now: MonotonicTime) {
        guard forwardTSNSupported else { return }
        let messages = Set(sent.filter { $0.retransmit && !$0.abandoned && isExhausted($0, now) }.map(\.chunk.message))
        guard !messages.isEmpty else { return }
        for i in sent.indices where messages.contains(sent[i].chunk.message) {
            sent[i].abandoned = true
            sent[i].retransmit = false
        }
        for chunk in queue where messages.contains(chunk.message) { bufferedBytes -= chunk.data.count }
        queue.removeAll { messages.contains($0.message) }
        forwardPending = true
    }

    private mutating func forwardChunk() -> SCTPChunk? {
        guard forwardPending else { return nil }
        forwardPending = false
        var newTSN = cumulativeAck
        var skipped: [UInt16: UInt16] = [:]
        for item in sent {
            guard item.abandoned else { break }
            newTSN = item.tsn
            if item.chunk.flags & 4 == 0 { skipped[item.chunk.stream] = item.chunk.sequence }
        }
        guard newTSN != cumulativeAck else { return nil }
        var value: [UInt8] = []
        value.put32(newTSN)
        for (stream, sequence) in skipped.prefix(64) {
            value.put16(stream)
            value.put16(sequence)
        }
        return SCTPChunk(type: SCTPChunk.Kind.forwardTSN, value: value)
    }

    // MARK: - Acknowledgement

    /// The value of a SACK chunk, or only a cumulative acknowledgement from SHUTDOWN.
    mutating func acknowledge(_ value: [UInt8], now: MonotonicTime) {
        var reader = ByteReader(value)
        guard let ack = reader.u32(), !isAfter(cumulativeAck, ack), !isAfter(ack, nextTSN &- 1) else { return }
        let window = reader.u32()
        let gapCount = Int(reader.u16() ?? 0)
        _ = reader.u16()
        var gaps: [(UInt32, UInt32)] = []
        while gaps.count < min(gapCount, 256), let start = reader.u16(), let end = reader.u16(), start <= end {
            gaps.append((UInt32(start), UInt32(end)))
        }

        let flightBefore = flightSize
        let advanced = isAfter(ack, cumulativeAck)
        var ackedBytes = 0
        var sample: UInt64?
        var removed = 0
        while removed < sent.count, !isAfter(sent[removed].tsn, ack) {
            let item = sent[removed]
            if !item.gapAcked {
                ackedBytes += item.chunk.data.count
                if item.transmissions == 1, !item.abandoned { sample = now.milliseconds(since: item.sentAt) }
            }
            bufferedBytes -= item.chunk.data.count
            removed += 1
        }
        sent.removeFirst(removed)
        cumulativeAck = ack

        var highestNewlyAcked: UInt32?
        for i in sent.indices {
            let offset = sent[i].tsn &- ack
            let covered = gaps.contains { offset >= $0.0 && offset <= $0.1 }
            if covered, !sent[i].gapAcked {
                ackedBytes += sent[i].chunk.data.count
                highestNewlyAcked = sent[i].tsn
                sent[i].retransmit = false
            }
            sent[i].gapAcked = covered
        }
        var fastRetransmit = false
        if let highest = highestNewlyAcked {
            for i in sent.indices where !sent[i].gapAcked && !sent[i].abandoned && !sent[i].retransmit && isAfter(highest, sent[i].tsn) {
                sent[i].missing += 1
                if sent[i].missing == 3 {
                    sent[i].retransmit = true
                    fastRetransmit = true
                }
            }
        }

        if let until = recoveryUntil, !isAfter(until, ack) { recoveryUntil = nil }
        if fastRetransmit, recoveryUntil == nil {
            slowStartThreshold = max(congestionWindow / 2, 4 * Self.mtu)
            congestionWindow = slowStartThreshold
            partialBytesAcked = 0
            recoveryUntil = nextTSN &- 1
        } else if advanced, recoveryUntil == nil, flightBefore + Self.mtu >= congestionWindow {
            if congestionWindow <= slowStartThreshold {
                congestionWindow += min(ackedBytes, Self.mtu)
            } else {
                partialBytesAcked += ackedBytes
                if partialBytesAcked >= congestionWindow {
                    partialBytesAcked -= congestionWindow
                    congestionWindow += Self.mtu
                }
            }
            congestionWindow = min(congestionWindow, 1 << 20)
        }

        if let window { peerWindow = max(0, Int(min(window, 1 << 24)) - flightSize) }
        if let sample { roundTrip(Double(sample)) }
        if ackedBytes > 0 { errors = 0 }
        if sent.isEmpty {
            retransmitAt = nil
        } else if advanced {
            retransmitAt = now.advanced(ms: rto)
        }
        if sent.first?.abandoned == true { forwardPending = true }
    }

    private mutating func roundTrip(_ sample: Double) {
        if let smoothed = smoothedRTT {
            rttVariation = 0.75 * rttVariation + 0.25 * abs(smoothed - sample)
            smoothedRTT = 0.875 * smoothed + 0.125 * sample
        } else {
            smoothedRTT = sample
            rttVariation = sample / 2
        }
        let value = (smoothedRTT ?? sample) + max(4 * rttVariation, 50)
        rto = min(max(UInt64(value), Self.minRTOms), Self.maxRTOms)
    }

    /// Call when `retransmitAt` has passed. False: the peer is gone.
    mutating func expire(now: MonotonicTime) -> Bool {
        guard let at = retransmitAt, now >= at else { return true }
        retransmitAt = nil
        guard !sent.isEmpty else { return true }
        errors += 1
        guard errors <= Self.maxErrors else { return false }
        slowStartThreshold = max(congestionWindow / 2, 4 * Self.mtu)
        congestionWindow = Self.mtu
        partialBytesAcked = 0
        recoveryUntil = nil
        rto = min(rto * 2, Self.maxRTOms)
        for i in sent.indices where !sent[i].gapAcked && !sent[i].abandoned { sent[i].retransmit = true }
        if sent.first?.abandoned == true { forwardPending = true }
        return true
    }
}
