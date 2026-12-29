import XCTest
import SansRTCAPI
@testable import SansRTC

/// Two agents and a wire between them that can lose and reorder packets.
final class ICEPair {
    let a: ICEAgent, b: ICEAgent
    let addressA = Endpoint(address: "192.0.2.1", port: 1000), addressB = Endpoint(address: "192.0.2.2", port: 2000)
    var now: UInt64 = 0
    var loss = 0
    var random = Seeded(3)
    var blocked = false
    var events: [[ICEAgent.Event]] = [[], []]
    private var wire: [(ICEAgent.Packet, Bool)] = []

    init(aTie: UInt64 = 5, bTie: UInt64 = 9, signalB: Bool = true) {
        a = ICEAgent(ufrag: "aaaa", pwd: String(repeating: "a", count: 22), tieBreaker: aTie)
        b = ICEAgent(ufrag: "bbbb", pwd: String(repeating: "b", count: 22), tieBreaker: bTie)
        a.start(remoteUfrag: b.localUfrag, remotePwd: b.localPwd, now: ms(0))
        b.start(remoteUfrag: a.localUfrag, remotePwd: a.localPwd, now: ms(0))
        a.addLocalCandidate(LocalCandidate(kind: .host, address: addressA, base: addressA), now: ms(0))
        b.addLocalCandidate(LocalCandidate(kind: .host, address: addressB, base: addressB), now: ms(0))
        a.addRemoteCandidate(b.candidateLines[0], now: ms(0))
        // Without it b learns a as a peer-reflexive candidate.
        if signalB { b.addRemoteCandidate(a.candidateLines[0], now: ms(0)) }
    }

    func run(for duration: UInt64) {
        let end = now + duration
        while now < end {
            for (agent, index) in [(a, 0), (b, 1)] {
                agent.timeout(now: ms(now))
                for packet in agent.outbox where !blocked && random.int(1...100) > loss { wire.append((packet, index == 0)) }
                agent.outbox.removeAll()
                events[index] += agent.events
                agent.events.removeAll()
            }
            let arriving = wire.shuffled(using: &random)
            wire.removeAll()
            for (packet, fromA) in arriving {
                let path = ICEAgent.Path(local: packet.path.remote, remote: packet.path.local)
                (fromA ? b : a).receive(packet.bytes, on: path, now: ms(now))
            }
            now += 10
        }
    }
}

final class ICETests: XCTestCase {
    /// Both start as controlled: the role conflict is resolved, one of them nominates.
    func testRoleConflictAndNomination() {
        let pair = ICEPair()
        pair.run(for: 2000)
        XCTAssertNotNil(pair.a.selected)
        XCTAssertNotNil(pair.b.selected)
        XCTAssertNotEqual(pair.a.isControlling, pair.b.isControlling)
        XCTAssertTrue(pair.a.isValidated(pair.a.selected!))
    }

    func testPeerReflexiveAndLoss() {
        for seed in 0..<20 {
            let pair = ICEPair(signalB: false)
            pair.random = Seeded(UInt64(seed))
            pair.loss = 30
            pair.run(for: 20_000)
            XCTAssertNotNil(pair.a.selected, "seed \(seed)")
            XCTAssertNotNil(pair.b.selected, "seed \(seed)")
        }
    }

    func testConsentExpiresAndRecovers() {
        let pair = ICEPair()
        pair.run(for: 2000)
        pair.blocked = true
        pair.run(for: 15_000)
        XCTAssertTrue(pair.events[0].contains(.disconnected))
        XCTAssertFalse(pair.events[0].contains(.failed))
        pair.blocked = false
        pair.run(for: 3000)
        XCTAssertTrue(pair.events[0].contains(.reconnected))
        pair.blocked = true
        pair.run(for: 35_000)
        XCTAssertTrue(pair.events[0].contains(.failed))
    }

    func testNeverAnswered() {
        let pair = ICEPair()
        pair.blocked = true
        pair.run(for: 31_000)
        XCTAssertEqual(pair.events[0].last, .failed)
        XCTAssertNil(pair.a.deadline)
    }

    func testWrongPasswordGetsNothing() {
        let pair = ICEPair()
        var request = STUNMessage(messageClass: .request, transactionID: Array(0..<12))
        request.add(STUNMessage.AttributeType.username, Array("aaaa:bbbb".utf8))
        request.add(STUNMessage.AttributeType.priority, [0, 0, 0, 1])
        let path = ICEAgent.Path(local: TransportAddress(ip: IPAddress("192.0.2.1")!, port: 1000),
                                 remote: TransportAddress(ip: IPAddress("192.0.2.99")!, port: 9))
        pair.a.receive(request.encode(key: Array("wrong".utf8)), on: path, now: ms(0))
        XCTAssertTrue(pair.a.outbox.isEmpty)
        XCTAssertFalse(pair.a.isValidated(path))
    }

    func testCandidates() {
        XCTAssertNotNil(RemoteCandidate.parse("candidate:1 1 UDP 100 2001:db8::1 9 typ host"))
        for bad in ["candidate:1 1 tcp 100 192.0.2.1 9 typ host", "candidate:1 2 udp 100 192.0.2.1 9 typ host",
                    "candidate:1 1 udp 100 a1b2.local 9 typ host", "candidate:1 1 udp 100 224.0.0.1 9 typ host",
                    "candidate:1 1 udp 100 192.0.2.1 0 typ host", "candidate:1 1 udp 99999999999 192.0.2.1 9 typ host", ""] {
            XCTAssertNil(RemoteCandidate.parse(bad), bad)
        }
        var random = Seeded(4)
        let line = Array("candidate:842163049 1 udp 1677729535 198.51.100.4 46154 typ srflx raddr 0.0.0.0 rport 0".utf8)
        for _ in 0..<100_000 { _ = RemoteCandidate.parse(String(decoding: random.mutate(line), as: UTF8.self)) }
    }

    /// Authentic but damaged messages reach the state machine without a crash.
    func testFuzzAgent() {
        let pair = ICEPair()
        var random = Seeded(5)
        let path = ICEAgent.Path(local: TransportAddress(ip: IPAddress("192.0.2.1")!, port: 1000),
                                 remote: TransportAddress(ip: IPAddress("192.0.2.2")!, port: 2000))
        var request = STUNMessage(messageClass: .request, transactionID: Array(0..<12))
        request.add(STUNMessage.AttributeType.username, Array("aaaa:bbbb".utf8))
        request.add(STUNMessage.AttributeType.priority, [0, 0, 0, 1])
        request.add(STUNMessage.AttributeType.iceControlling, Array(repeating: 1, count: 8))
        let good = request.encode(key: Array(pair.a.localPwd.utf8))
        for i in 0..<100_000 {
            var input = good
            var where_ = path
            if i % 2 == 0 { input = random.mutate(good) } else { where_.remote.port = UInt16(random.int(1...65535)) }
            pair.a.receive(input, on: where_, now: ms(UInt64(i)))
            if i % 100 == 0 { pair.a.timeout(now: ms(UInt64(i % 20_000))) }
            pair.a.outbox.removeAll()
            pair.a.events.removeAll()
        }
    }
}
