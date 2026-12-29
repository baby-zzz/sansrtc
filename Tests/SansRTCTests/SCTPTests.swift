import XCTest
import SansRTCAPI
@testable import SansRTC

/// Two associations and a wire with loss, reordering and duplication.
final class SCTPPair {
    let a = SCTPAssociation(remoteMaxMessageSize: 256 * 1024), b = SCTPAssociation(remoteMaxMessageSize: 256 * 1024)
    var random: Seeded
    var loss: Int
    var reorder: Bool
    var now: UInt64 = 0
    var eventsA: [SCTPAssociation.Event] = [], eventsB: [SCTPAssociation.Event] = []
    private(set) var packets = 0
    private var held: [([UInt8], Bool)] = []

    init(loss: Int = 0, reorder: Bool = false, seed: UInt64 = 1) {
        self.loss = loss
        self.reorder = reorder
        random = Seeded(seed)
        a.start(now: ms(0))
        b.start(now: ms(0))
    }

    /// One step of 10 ms.
    func step() {
        a.timeout(now: ms(now))
        b.timeout(now: ms(now))
        // What `send` queued goes out on the next step, as with the engine's `poll`.
        a.flush(now: ms(now))
        b.flush(now: ms(now))
        var wire = held + a.outbox.map { ($0, true) } + b.outbox.map { ($0, false) }
        a.outbox = []
        b.outbox = []
        held = []
        packets += wire.count
        if reorder { wire.shuffle(using: &random) }
        for (packet, fromA) in wire {
            if random.int(1...100) <= loss { continue }
            if reorder, random.int(1...100) <= 10 { held.append((packet, fromA)); continue }
            (fromA ? b : a).receive(packet, now: ms(now))
            if random.int(1...100) == 1 { (fromA ? b : a).receive(packet, now: ms(now)) }
        }
        eventsA += a.events
        eventsB += b.events
        a.events = []
        b.events = []
        now += 10
    }

    func run(for duration: UInt64) { let end = now + duration; while now < end { step() } }

    func run(until condition: () -> Bool, limit: UInt64 = 60_000) {
        let end = now + limit
        while now < end, !condition() { step() }
    }

    var messagesAtB: [ChannelMessage] { eventsB.compactMap { if case let .message(_, m) = $0 { m } else { nil } } }
    var messagesAtA: [ChannelMessage] { eventsA.compactMap { if case let .message(_, m) = $0 { m } else { nil } } }
}

final class SCTPTests: XCTestCase {
    func testCRC32cVector() {
        // RFC 3720 appendix B.4.
        XCTAssertEqual(CRC32.castagnoli.checksum([UInt8](repeating: 0, count: 32)), 0x8a91_36aa)
        XCTAssertEqual(CRC32.castagnoli.checksum((0..<32).map { $0 }), 0x46dd_794e)
    }

    private func picture(_ n: Int) -> Data {
        var random = Seeded(UInt64(n))
        return Data(random.bytes(6_000 + n * 977 % 19_000))
    }

    func testPicturesUnderLossAndReordering() {
        for (loss, reorder, seed) in [(0, false, 1), (0, true, 2), (5, false, 3), (5, true, 4), (15, true, 5)] {
            let pair = SCTPPair(loss: loss, reorder: reorder, seed: UInt64(seed))
            pair.run(until: { pair.a.isEstablished && pair.b.isEstablished })
            pair.a.openChannel(stream: 1, label: "pictures", now: ms(pair.now))
            pair.run(until: { pair.eventsB.contains(.channelOpened(ChannelID(1), label: "pictures")) })
            var sent = 0
            while sent < 50 {
                if pair.a.send(.binary(picture(sent)), on: ChannelID(1), now: ms(pair.now)) { sent += 1 }
                pair.run(for: 100)
            }
            XCTAssertTrue(pair.b.send(.text("echo"), on: ChannelID(1), now: ms(pair.now)))
            XCTAssertTrue(pair.b.send(.text(""), on: ChannelID(1), now: ms(pair.now)))
            pair.run(until: { pair.messagesAtB.count == 50 && pair.messagesAtA.count == 2 })
            XCTAssertEqual(pair.messagesAtB, (0..<50).map { .binary(picture($0)) }, "loss \(loss)")
            XCTAssertEqual(pair.messagesAtA, [.text("echo"), .text("")], "loss \(loss)")
            // Without loss, everything arrives at once; with it, not too late.
            XCTAssertLessThan(pair.now, loss == 0 ? 8_000 : 40_000)
        }
    }

    func testLargestMessageAndBackpressure() {
        let pair = SCTPPair(loss: 2, reorder: true, seed: 7)
        pair.run(until: { pair.a.isEstablished && pair.b.isEstablished })
        pair.a.openChannel(stream: 1, label: "x", now: ms(pair.now))
        let big = Data(repeating: 7, count: 256 * 1024)
        XCTAssertFalse(pair.a.send(.binary(big + [1]), on: ChannelID(1), now: ms(pair.now)))
        var accepted = 0
        while pair.a.send(.binary(big), on: ChannelID(1), now: ms(pair.now)) { accepted += 1 }
        XCTAssertGreaterThanOrEqual(accepted, 3)
        XCTAssertLessThanOrEqual(accepted, 4)
        pair.run(until: { pair.messagesAtB.count == accepted && pair.eventsA.contains(.bufferedAmountLow(ChannelID(1))) })
        XCTAssertEqual(pair.messagesAtB.count, accepted)
        XCTAssertTrue(pair.eventsA.contains(.bufferedAmountLow(ChannelID(1))))
    }

    func testUnreliableChannelSkipsLostMessages() {
        let pair = SCTPPair(loss: 20, reorder: true, seed: 11)
        pair.run(until: { pair.a.isEstablished && pair.b.isEstablished })
        pair.a.openChannel(stream: 1, label: "u", maxRetransmits: 0, now: ms(pair.now))
        pair.run(until: { pair.eventsB.count > 0 })
        for i in 0..<200 {
            _ = pair.a.send(.binary(Data([UInt8(i)] + [UInt8](repeating: 0, count: 3000))), on: ChannelID(1), now: ms(pair.now))
            pair.run(for: 50)
        }
        pair.loss = 0
        pair.run(for: 30_000)
        _ = pair.a.send(.text("last"), on: ChannelID(1), now: ms(pair.now))
        pair.run(until: { pair.messagesAtB.last == .text("last") })
        let order = pair.messagesAtB.compactMap { if case let .binary(d) = $0 { d.first } else { nil } }
        XCTAssertEqual(pair.messagesAtB.last, .text("last"))
        XCTAssertGreaterThan(order.count, 20)
        XCTAssertLessThan(order.count, 200)
        XCTAssertEqual(order, order.sorted())
    }

    func testChannelResetAndReuse() {
        let pair = SCTPPair(loss: 5, reorder: true, seed: 12)
        pair.run(until: { pair.a.isEstablished && pair.b.isEstablished })
        for round in 0..<3 {
            pair.eventsB = []
            pair.a.openChannel(stream: 1, label: "r\(round)", now: ms(pair.now))
            _ = pair.a.send(.text("hi \(round)"), on: ChannelID(1), now: ms(pair.now))
            pair.run(until: { pair.messagesAtB == [.text("hi \(round)")] })
            XCTAssertEqual(pair.messagesAtB, [.text("hi \(round)")], "round \(round)")
            pair.a.closeChannel(stream: 1, now: ms(pair.now))
            pair.run(until: { pair.eventsB.contains(.channelClosed(ChannelID(1))) })
            XCTAssertTrue(pair.eventsB.contains(.channelClosed(ChannelID(1))))
            pair.run(for: 2000)
        }
    }

    func testShutdown() {
        for side in 0...1 {
            let pair = SCTPPair()
            pair.run(for: 100)
            (side == 0 ? pair.a : pair.b).shutdown(now: ms(pair.now))
            pair.run(for: 1000)
            XCTAssertTrue(pair.eventsA.contains(.closed))
            XCTAssertTrue(pair.eventsB.contains(.closed))
            XCTAssertNil(pair.a.deadline)
            XCTAssertNil(pair.b.deadline)
        }
    }

    func testPeerGoneFails() {
        let pair = SCTPPair()
        pair.run(for: 100)
        pair.a.openChannel(stream: 1, label: "x", now: ms(pair.now))
        pair.loss = 100
        pair.run(until: { pair.eventsA.contains(.failed) }, limit: 200_000)
        XCTAssertTrue(pair.eventsA.contains(.failed))
    }

    private func dataChunk(_ tsn: UInt32, flags: UInt8, size: Int, sequence: UInt16 = 0) -> [UInt8] {
        var value: [UInt8] = []
        value.put32(tsn)
        value.put16(1)
        value.put16(sequence)
        value.put32(53)
        value += [UInt8](repeating: 1, count: size)
        return value
    }

    func testReceiverRefusesOversizedAndBoundsMemory() {
        var receiver = SCTPReceiver(peerInitialTSN: 100)
        var result = SCTPReceiver.Result.dropped
        for i in 0..<300 {
            result = receiver.data(flags: i == 0 ? 2 : 0, value: dataChunk(100 + UInt32(i), flags: 0, size: 1000))
            if result == .limitExceeded { break }
        }
        XCTAssertEqual(result, .limitExceeded)

        // Never-ending fragments out of order stay within the limits.
        var random = Seeded(8)
        var other = SCTPReceiver(peerInitialTSN: 1)
        for i in 0..<100_000 {
            let tsn = i % 5 == 0 ? UInt32(truncatingIfNeeded: random.next()) : other.cumulativeTSN &+ UInt32(random.int(1...6000))
            _ = other.data(flags: UInt8(random.int(0...15)), value: dataChunk(tsn, flags: 0, size: random.int(1...1200), sequence: UInt16(random.int(0...3))))
            if i % 50 == 0 {
                var forward: [UInt8] = []
                forward.put32(other.cumulativeTSN &+ UInt32(random.int(0...20)))
                forward += random.bytes(random.int(0...8) * 4)
                _ = other.forward(forward)
            }
            XCTAssertLessThanOrEqual(other.bufferedBytes, 3 * SCTPReceiver.bufferSize)
            if i % 100 == 0 { XCTAssertLessThanOrEqual(other.sack().count, 12 + 4 * SCTPReceiver.maxGapBlocks) }
        }
    }

    /// Tiny ordered messages behind one that never comes must not pile up without end.
    func testReceiverLimitsHeldBackMessages() {
        var receiver = SCTPReceiver(peerInitialTSN: 1)
        var result = SCTPReceiver.Result.dropped
        var sent = 0
        while sent < 100_000, result != .limitExceeded {
            sent += 1
            // Sequence number 0 is never sent.
            result = receiver.data(flags: 3, value: dataChunk(UInt32(sent), flags: 0, size: 1, sequence: UInt16(truncatingIfNeeded: sent)))
        }
        XCTAssertEqual(result, .limitExceeded)
        XCTAssertEqual(sent, SCTPReceiver.maxWaiting + 1)
    }

    /// Damaged chunks behind a correct checksum and tag reach every handler.
    func testFuzz() {
        var random = Seeded(10)
        let pair = SCTPPair(loss: 0)
        var corpus: [SCTPPacket] = []
        func capture() {
            for packet in pair.a.outbox { if let decoded = SCTPPacket.decode(packet) { corpus.append(decoded) } }
        }
        for _ in 0..<5 { capture(); pair.step() }
        pair.a.openChannel(stream: 1, label: "x", maxRetransmits: 2, now: ms(pair.now))
        capture()
        pair.step()
        _ = pair.a.send(.binary(Data(count: 5000)), on: ChannelID(1), now: ms(pair.now))
        capture()
        pair.run(for: 500)
        pair.a.closeChannel(stream: 1, now: ms(pair.now))
        capture()
        pair.run(for: 500)
        pair.a.shutdown(now: ms(pair.now))
        capture()
        // Packets towards b carry b's tag; INIT carries none.
        let tag = corpus.map(\.verificationTag).first { $0 != 0 }!

        var target = SCTPAssociation()
        var now: UInt64 = 0
        target.start(now: ms(0))
        for i in 0..<150_000 {
            var packet = corpus[random.int(0...corpus.count - 1)]
            var bytes: [UInt8]
            if i % 10 == 0 {
                bytes = random.bytes(random.int(0...100))
            } else {
                for c in packet.chunks.indices where random.int(0...2) > 0 {
                    packet.chunks[c].value = Array(random.mutate(packet.chunks[c].value).prefix(2000))
                    if random.int(0...9) == 0 { packet.chunks[c].type = UInt8(truncatingIfNeeded: random.next()) }
                    if random.int(0...4) == 0 { packet.chunks[c].flags = UInt8(truncatingIfNeeded: random.next()) }
                }
                if packet.chunks.first?.type != SCTPChunk.Kind.initiation { packet.verificationTag = tag }
                bytes = packet.encode()
                if i % 11 == 0 { bytes = random.mutate(bytes) }
            }
            // The target's own tag is not the captured one: rewrite it by going through decode.
            if var decoded = SCTPPacket.decode(bytes), decoded.verificationTag == tag {
                decoded.verificationTag = target.testingLocalTag
                bytes = decoded.encode()
            }
            target.receive(bytes, now: ms(now))
            now += 7
            if i % 20 == 0 { target.timeout(now: ms(now)) }
            _ = target.send(.text("x"), on: ChannelID(1), now: ms(now))
            target.outbox = []
            target.events = []
            if target.state == .done || i % 5000 == 4999 {
                target = SCTPAssociation()
                target.start(now: ms(now))
            }
        }
    }
}
