/// The receiving half of an association: acknowledgement state, reassembly and ordering, with bounded memory.
struct SCTPReceiver {
    static let maxMessageSize = 256 * 1024
    static let bufferSize = 1024 * 1024
    static let maxFragments = 4096
    static let maxTSNAhead: UInt32 = 4096
    static let maxStreams = 128
    static let maxGapBlocks = 32
    /// Complete messages held back for an earlier one. An honest sender cannot get further ahead than the TSN window.
    static let maxWaiting = 4096

    struct Message: Equatable {
        var stream: UInt16
        var protocolID: UInt32
        var data: [UInt8]
    }

    private struct Fragment {
        var stream: UInt16
        var sequence: UInt16
        var protocolID: UInt32
        var unordered: Bool
        var begin: Bool
        var end: Bool
        var data: [UInt8]
        /// Bytes from the start of the message to here, as far as known.
        var runLength: Int
    }

    private struct Stream {
        var nextSequence: UInt16 = 0
        var waiting: [UInt16: Message] = [:]
    }

    private(set) var cumulativeTSN: UInt32
    private var ahead = Set<UInt32>()
    private var fragments: [UInt32: Fragment] = [:]
    private var streams: [UInt16: Stream] = [:]
    private(set) var bufferedBytes = 0
    private(set) var waitingMessages = 0

    init(peerInitialTSN: UInt32) { cumulativeTSN = peerInitialTSN &- 1 }

    var window: UInt32 { UInt32(max(0, Self.bufferSize - bufferedBytes)) }
    var hasGaps: Bool { !ahead.isEmpty }

    enum Result: Equatable {
        /// Not new, or not kept.
        case duplicate, dropped
        case accepted([Message])
        /// The peer broke a limit; the association has to end.
        case limitExceeded
    }

    /// The value of a DATA chunk.
    mutating func data(flags: UInt8, value: [UInt8]) -> Result {
        var reader = ByteReader(value)
        guard let tsn = reader.u32(), let stream = reader.u16(), let sequence = reader.u16(), let protocolID = reader.u32(),
              !reader.isAtEnd else { return .dropped }
        let data = reader.rest()
        guard isAfter(tsn, cumulativeTSN), !ahead.contains(tsn) else { return .duplicate }
        let isNext = tsn == cumulativeTSN &+ 1
        // A full buffer still takes the chunk that fills the lowest gap, up to twice the size.
        guard tsn &- cumulativeTSN <= Self.maxTSNAhead,
              bufferedBytes + data.count <= (isNext ? 2 : 1) * Self.bufferSize, fragments.count < Self.maxFragments || isNext,
              fragments.count < 2 * Self.maxFragments,
              streams[stream] != nil || streams.count < Self.maxStreams else { return .dropped }
        if streams[stream] == nil { streams[stream] = Stream() }

        var fragment = Fragment(stream: stream, sequence: sequence, protocolID: protocolID, unordered: flags & 4 != 0,
                                begin: flags & 2 != 0, end: flags & 1 != 0, data: data, runLength: data.count)
        if !fragment.begin, let before = fragments[tsn &- 1], !before.end, before.stream == stream {
            fragment.runLength += before.runLength
        }
        guard fragment.runLength <= Self.maxMessageSize else { return .limitExceeded }
        fragments[tsn] = fragment
        bufferedBytes += data.count
        ahead.insert(tsn)
        advance()
        return assemble(around: tsn)
    }

    private mutating func advance() {
        while ahead.remove(cumulativeTSN &+ 1) != nil { cumulativeTSN &+= 1 }
    }

    private func belongs(_ a: Fragment, _ b: Fragment) -> Bool {
        a.stream == b.stream && a.unordered == b.unordered && (a.unordered || a.sequence == b.sequence)
    }

    private mutating func assemble(around tsn: UInt32) -> Result {
        guard let fragment = fragments[tsn] else { return .accepted([]) }
        var last = tsn
        var current = fragment
        while !current.end {
            guard let next = fragments[last &+ 1], !next.begin, belongs(next, fragment) else { return .accepted([]) }
            current = next
            last &+= 1
        }
        var first = tsn
        current = fragment
        while !current.begin {
            guard let previous = fragments[first &- 1], !previous.end, belongs(previous, fragment) else { return .accepted([]) }
            current = previous
            first &-= 1
        }
        var data: [UInt8] = []
        var t = first
        while true {
            guard let piece = fragments.removeValue(forKey: t) else { break }
            bufferedBytes -= piece.data.count
            data.append(contentsOf: piece.data)
            guard data.count <= Self.maxMessageSize else { return .limitExceeded }
            if t == last { break }
            t &+= 1
        }
        let message = Message(stream: fragment.stream, protocolID: fragment.protocolID, data: data)
        if fragment.unordered { return .accepted([message]) }
        var stream = streams[fragment.stream] ?? Stream()
        // Older than the next expected one: already skipped.
        if fragment.sequence != stream.nextSequence, !isAfter(fragment.sequence, stream.nextSequence) { return .accepted([]) }
        if stream.waiting[fragment.sequence] == nil {
            stream.waiting[fragment.sequence] = message
            bufferedBytes += data.count
            waitingMessages += 1
        }
        var out: [Message] = []
        deliver(&stream, into: &out)
        streams[fragment.stream] = stream
        guard waitingMessages <= Self.maxWaiting else { return .limitExceeded }
        return .accepted(out)
    }

    private mutating func deliver(_ stream: inout Stream, into out: inout [Message]) {
        while let message = stream.waiting.removeValue(forKey: stream.nextSequence) {
            bufferedBytes -= message.data.count
            waitingMessages -= 1
            out.append(message)
            stream.nextSequence &+= 1
        }
    }

    /// The value of a FORWARD-TSN chunk (RFC 3758): the sender has given up on everything up to there.
    mutating func forward(_ value: [UInt8]) -> [Message] {
        var reader = ByteReader(value)
        guard let newTSN = reader.u32() else { return [] }
        var out: [Message] = []
        if isAfter(newTSN, cumulativeTSN) {
            cumulativeTSN = newTSN
            for (tsn, fragment) in fragments where !isAfter(tsn, newTSN) {
                bufferedBytes -= fragment.data.count
                fragments[tsn] = nil
            }
            ahead = ahead.filter { isAfter($0, newTSN) }
            advance()
        }
        var count = 0
        while count < 256, let id = reader.u16(), let sequence = reader.u16() {
            count += 1
            guard var stream = streams[id], !isAfter(stream.nextSequence, sequence) else { continue }
            // Deliver what is complete below the skipped number, in order.
            let complete = stream.waiting.keys.filter { !isAfter($0, sequence) }.sorted { isAfter($1, $0) }
            for key in complete {
                if let message = stream.waiting.removeValue(forKey: key) {
                    bufferedBytes -= message.data.count
                    waitingMessages -= 1
                    out.append(message)
                }
            }
            stream.nextSequence = sequence &+ 1
            deliver(&stream, into: &out)
            streams[id] = stream
        }
        return out
    }

    /// Starts the numbering of streams again (RFC 6525); an empty list means all of them.
    mutating func reset(streams ids: [UInt16]) {
        for id in ids.isEmpty ? Array(streams.keys) : ids {
            for message in streams[id]?.waiting.values.map({ $0 }) ?? [] {
                bufferedBytes -= message.data.count
                waitingMessages -= 1
            }
            streams[id] = nil
        }
    }

    /// The value of a SACK chunk.
    func sack() -> [UInt8] {
        var blocks: [(UInt16, UInt16)] = []
        for offset in ahead.map({ $0 &- cumulativeTSN }).sorted() {
            guard let offset = UInt16(exactly: offset) else { break }
            if let last = blocks.last, Int(offset) == Int(last.1) + 1 {
                blocks[blocks.count - 1].1 = offset
            } else if blocks.count < Self.maxGapBlocks {
                blocks.append((offset, offset))
            } else {
                break
            }
        }
        var out: [UInt8] = []
        out.put32(cumulativeTSN)
        out.put32(window)
        out.put16(UInt16(blocks.count))
        out.put16(0)
        for (start, end) in blocks {
            out.put16(start)
            out.put16(end)
        }
        return out
    }
}
