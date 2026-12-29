import XCTest
@testable import SansRTC

/// The other side of an engine, in memory: ICE, the test DTLS server, SRTP and SCTP.
final class FakeRemote {
    let engine: SwiftPeerEngine
    let ice = ICEAgent()
    let server = TestDTLSServer()
    let sctp = SCTPAssociation(remoteMaxMessageSize: 256 * 1024)
    let engineAddress = Endpoint(address: "192.0.2.1", port: 40000), address = Endpoint(address: "192.0.2.2", port: 50000)
    var events: [PeerEvent] = []
    var toEngine: [[UInt8]] = []
    var fromEngine: [[UInt8]] = []
    var srtp: SRTPContext?
    var now: UInt64 = 0
    /// Time spent inside the engine while delivering.
    var engineNanoseconds: UInt64 = 0
    var record = false

    var path: ICEAgent.Path {
        ICEAgent.Path(local: TransportAddress(ip: IPAddress(address.address)!, port: address.port),
                      remote: TransportAddress(ip: IPAddress(engineAddress.address)!, port: engineAddress.port))
    }

    init(wrongFingerprint: Bool = false, talks: Bool = false) throws {
        var configuration = PeerConfiguration()
        configuration.talks = talks
        engine = try SwiftPeerEngine(configuration, now: ms(0))
        engine.addLocalCandidate(LocalCandidate(kind: .host, address: engineAddress, base: engineAddress), now: ms(0))
        var digest = server.identity.fingerprint
        if wrongFingerprint { digest[0] ^= 1 }
        let fingerprint = digest.map { String(format: "%02X", $0) }.joined(separator: ":")
        let offer = weriftOffer
            .replacingOccurrences(of: "5d2e", with: ice.localUfrag)
            .replacingOccurrences(of: "ef1b5edadd72fd4a621e34", with: ice.localPwd)
            .replacingOccurrences(of: Array(repeating: "AB", count: 32).joined(separator: ":"), with: fingerprint)
            .components(separatedBy: "\n").filter { !$0.hasPrefix("a=candidate") }.joined(separator: "\n")
        let answer = try engine.answer(offer: offer, now: ms(0))
        func value(_ name: String) -> String {
            String(answer.components(separatedBy: "\r\n").first { $0.hasPrefix("a=\(name):") }!.dropFirst(name.count + 3))
        }
        ice.addLocalCandidate(LocalCandidate(kind: .host, address: address, base: address), now: ms(0))
        ice.start(remoteUfrag: value("ice-ufrag"), remotePwd: value("ice-pwd"), now: ms(0))
        ice.addRemoteCandidate("candidate:1 1 udp 2130706431 \(engineAddress.address) \(engineAddress.port) typ host", now: ms(0))
    }

    func deliver(_ datagram: [UInt8]) {
        let data = Data(datagram)
        let start = DispatchTime.now().uptimeNanoseconds
        engine.receive(data, from: address, to: engineAddress, now: ms(now))
        drainEngine()
        engineNanoseconds += DispatchTime.now().uptimeNanoseconds - start
    }

    private func drainEngine() {
        while true {
            switch engine.poll(now: ms(now)) {
            case let .send(data, from, to):
                XCTAssertEqual(from, engineAddress)
                XCTAssertEqual(to, address)
                fromEngine.append([UInt8](data))
            case let .event(event): events.append(event)
            case .wait: return
            }
        }
    }

    /// One step of 10 ms.
    func step() {
        ice.timeout(now: ms(now))
        engine.timeout(now: ms(now))
        sctp.timeout(now: ms(now))
        sctp.flush(now: ms(now))
        drainEngine()
        for datagram in fromEngine {
            switch datagram.first ?? 255 {
            case 0...3: ice.receive(datagram, on: path, now: ms(now))
            case 20...63: server.receive(datagram)
            default: break
            }
        }
        fromEngine = []
        if server.connected, sctp.state == .closed {
            sctp.start(now: ms(now))
            let m = server.exported
            srtp = SRTPContext(profile: server.profile, masterKey: Array(m[16..<32]),
                               masterSalt: Array(m[(32 + server.profile.saltLength)...]))
        }
        for packet in server.received { sctp.receive(packet, now: ms(now)) }
        server.received = []
        for packet in sctp.outbox { server.send(packet) }
        sctp.outbox = []
        sctp.events = []
        toEngine += ice.outbox.map(\.bytes) + server.outbox
        ice.outbox = []
        ice.events = []
        server.outbox = []
        for datagram in toEngine { deliver(datagram) }
        if !record { toEngine = [] }
        now += 10
    }

    func run(until condition: () -> Bool, steps: Int = 2000) {
        for _ in 0..<steps where !condition() { step() }
    }

    var isOpen: Bool { sctp.isEstablished && events.contains(.connected) }

    func rtp(_ sequence: UInt16, payload: [UInt8]) -> [UInt8] {
        srtp!.protect(RTPHeader(payloadType: 0, sequence: sequence, timestamp: UInt32(sequence) * 160, ssrc: 77), payload: payload)!
    }
}

final class EngineTests: XCTestCase {
    func testWholeConnection() throws {
        let remote = try FakeRemote(talks: true)
        remote.run(until: { remote.isOpen })
        XCTAssertTrue(remote.isOpen)
        remote.sctp.openChannel(stream: 1, label: "control", now: ms(remote.now))
        remote.run(until: { remote.events.contains(.channelOpened(ChannelID(1), label: "control")) })
        XCTAssertTrue(remote.engine.send(.text("hello"), on: ChannelID(1)))
        XCTAssertFalse(remote.engine.send(.text("hello"), on: ChannelID(3)))
        _ = remote.sctp.send(.binary(Data(repeating: 3, count: 20_000)), on: ChannelID(1), now: ms(remote.now))
        remote.run(until: { remote.events.contains(.message(ChannelID(1), .binary(Data(repeating: 3, count: 20_000)))) })
        XCTAssertTrue(remote.events.contains(.message(ChannelID(1), .binary(Data(repeating: 3, count: 20_000)))))
        remote.deliver(remote.rtp(1, payload: [1, 2, 3]))
        XCTAssertEqual(remote.events.last, .audio(.pcmu, payload: Data([1, 2, 3]), rtpTime: 160, sequence: 1))
        XCTAssertTrue(remote.engine.sendAudio(Data([9]), rtpTime: 0, now: ms(remote.now)))
        remote.engine.close(now: ms(remote.now))
        remote.step()
        XCTAssertEqual(remote.events.last, .closed)
        XCTAssertTrue(remote.server.sawCloseNotify)
        XCTAssertFalse(remote.engine.send(.text("late"), on: ChannelID(1)))
        if case let .wait(until) = remote.engine.poll(now: ms(remote.now)) { XCTAssertNil(until) } else { XCTFail() }
    }

    func testWrongFingerprintIsNeverConnected() throws {
        let remote = try FakeRemote(wrongFingerprint: true)
        remote.run(until: { false }, steps: 4000)
        XCTAssertTrue(remote.events.contains(.failed(.fingerprint)))
        XCTAssertFalse(remote.events.contains(.connected))
    }

    func testSilenceFails() throws {
        let engine = try SwiftPeerEngine(PeerConfiguration(), now: ms(0))
        _ = try engine.answer(offer: weriftOffer, now: ms(0))
        var failed = false
        var now: UInt64 = 0
        while now < 40_000, !failed {
            engine.timeout(now: ms(now))
            while true {
                let next = engine.poll(now: ms(now))
                if case let .event(event) = next { failed = event == .failed(.ice) }
                if case .wait = next { break }
            }
            now += 100
        }
        XCTAssertTrue(failed)
        XCTAssertThrowsError(try engine.answer(offer: weriftOffer, now: ms(now)))
    }

    /// Random and mutated datagrams at the door: before, during and after the handshake.
    func testFuzzReceive() throws {
        var random = Seeded(21)
        var total = 0
        var corpus: [[UInt8]] = []
        let first = try FakeRemote()
        first.record = true
        first.run(until: { first.isOpen })
        first.sctp.openChannel(stream: 1, label: "c", now: ms(first.now))
        for _ in 0..<5 { first.step() }
        corpus = first.toEngine + [first.rtp(1, payload: [1, 2, 3])]

        // Engines at every stage of the handshake.
        for stage in 0..<40 {
            let remote = try FakeRemote()
            for _ in 0..<stage { remote.step() }
            for i in 0..<1500 {
                let input = i % 4 == 0 ? random.bytes(random.int(0...1500)) : random.mutate(corpus[random.int(0...corpus.count - 1)])
                remote.deliver(input)
                total += 1
            }
            remote.fromEngine = []
        }
        // An established connection still works afterwards.
        for i in 0..<60_000 {
            first.deliver(i % 4 == 0 ? random.bytes(random.int(0...1500)) : random.mutate(corpus[random.int(0...corpus.count - 1)]))
            first.fromEngine = []
            total += 1
        }
        first.toEngine = []
        first.record = false
        _ = first.sctp.send(.text("still here"), on: ChannelID(1), now: ms(first.now))
        first.run(until: { first.events.contains(.message(ChannelID(1), .text("still here"))) })
        XCTAssertTrue(first.events.contains(.message(ChannelID(1), .text("still here"))))
        XCTAssertGreaterThanOrEqual(total, 100_000)
    }

    /// A peer that completed the handshake and then sends damaged packets inside DTLS and SRTP.
    func testFuzzAuthenticatedPeer() throws {
        var random = Seeded(22)
        var remote = try FakeRemote()
        var captured: [SCTPPacket] = []
        var sequence: UInt16 = 0
        func connect() throws {
            remote = try FakeRemote()
            remote.run(until: { remote.isOpen })
            captured = []
            remote.sctp.openChannel(stream: 1, label: "c", now: ms(remote.now))
            _ = remote.sctp.send(.binary(Data(count: 3000)), on: ChannelID(1), now: ms(remote.now))
            remote.sctp.flush(now: ms(remote.now))
            captured = remote.sctp.outbox.compactMap { SCTPPacket.decode($0) }
            remote.step()
        }
        try connect()
        for i in 0..<100_000 {
            var packet = captured[random.int(0...captured.count - 1)]
            for c in packet.chunks.indices {
                packet.chunks[c].value = Array(random.mutate(packet.chunks[c].value).prefix(1100))
                if random.int(0...9) == 0 { packet.chunks[c].type = [0, 1, 2, 3, 4, 6, 7, 10, 130, 192][random.int(0...9)] }
                if random.int(0...4) == 0 { packet.chunks[c].flags = UInt8(truncatingIfNeeded: random.next()) }
            }
            remote.server.send(packet.encode())
            remote.deliver(remote.server.outbox.removeLast())
            sequence &+= 1
            var media = remote.rtp(sequence, payload: random.bytes(random.int(0...200)))
            if i % 2 == 0 { media = random.mutate(media) }
            remote.deliver(media)
            remote.fromEngine = []
            remote.events = []
            if i % 3000 == 2999 { try connect() }
        }
    }

    /// CPU time of the engine per megabyte received. Run with SANSRTC_BENCH=1 in a release build.
    func testBenchmark() throws {
        try XCTSkipIf(ProcessInfo.processInfo.environment["SANSRTC_BENCH"] == nil)
        for profile in SRTPProfile.allCases {
            let remote = try FakeRemote()
            remote.server.profile = profile
            remote.run(until: { remote.isOpen })
            remote.sctp.openChannel(stream: 1, label: "p", now: ms(remote.now))
            remote.run(until: { !remote.events.isEmpty && remote.events.last != .connected })
            let picture = Data(repeating: 5, count: 20_000)
            var received = 0
            remote.engineNanoseconds = 0
            while received < 5000 {
                _ = remote.sctp.send(.binary(picture), on: ChannelID(1), now: ms(remote.now))
                remote.step()
                received += remote.events.count { if case .message = $0 { true } else { false } }
                remote.events = []
            }
            let megabytes = Double(received * picture.count) / 1e6
            print(String(format: "data channel: %.1f ms of engine CPU per MB", Double(remote.engineNanoseconds) / 1e6 / megabytes))
            remote.engineNanoseconds = 0
            for i in 0..<100_000 { remote.deliver(remote.rtp(UInt16(truncatingIfNeeded: i), payload: [UInt8](repeating: 1, count: 160))) }
            print(String(format: "SRTP %@: %.1f µs per 160-byte packet", "\(profile)", Double(remote.engineNanoseconds) / 1e3 / 100_000))
        }
    }
}
