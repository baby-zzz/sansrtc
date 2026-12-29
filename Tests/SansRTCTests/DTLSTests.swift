import XCTest
import SansRTCAPI
@testable import SansRTC

final class DTLSTests: XCTestCase {
    private struct Result {
        var client: DTLSClient
        var server: TestDTLSServer
        var keys: SRTPKeys?
        var failure: PeerFailure?
        var closed = false
        var data: [[UInt8]] = []
    }

    /// Runs the handshake over a wire with loss, reordering and duplication.
    private func run(_ server: TestDTLSServer, loss: Int = 0, reorder: Bool = false, seed: UInt64 = 1,
                     fingerprints: [SessionDescription.Fingerprint]? = nil) -> Result {
        let client = DTLSClient(identity: SelfSignedCertificate()!, fingerprints: fingerprints ?? [server.fingerprint])
        var result = Result(client: client, server: server)
        var random = Seeded(seed)
        var now: UInt64 = 0
        client.start(now: ms(0))
        while now < 40_000, result.keys == nil, result.failure == nil {
            var toServer = client.outbox.filter { _ in random.int(1...100) > loss }
            client.outbox = []
            if reorder { toServer.shuffle(using: &random) }
            for datagram in toServer {
                server.receive(datagram)
                if random.int(1...10) == 1 { server.receive(datagram) }
            }
            var toClient = server.outbox.filter { _ in random.int(1...100) > loss }
            server.outbox = []
            if reorder { toClient.shuffle(using: &random) }
            for datagram in toClient { client.receive(datagram, now: ms(now)) }
            for event in client.events {
                switch event {
                case let .connected(keys): result.keys = keys
                case let .failed(reason): result.failure = reason
                case .closed: result.closed = true
                case let .data(data): result.data.append(data)
                }
            }
            client.events = []
            now += 50
            client.timeout(now: ms(now))
        }
        // Whatever is still on the way, such as an alert.
        client.outbox.forEach(server.receive)
        client.outbox = []
        return result
    }

    private func exported(_ keys: SRTPKeys) -> [UInt8] { keys.localKey + keys.remoteKey + keys.localSalt + keys.remoteSalt }

    func testHandshakeEveryGroupAndProfile() {
        for group in [DTLSSuite.x25519, DTLSSuite.secp256r1] {
            for profile in SRTPProfile.allCases {
                for helloVerify in [true, false] {
                    let server = TestDTLSServer()
                    server.group = group
                    server.profile = profile
                    server.faults.helloVerify = helloVerify
                    let result = run(server)
                    XCTAssertTrue(server.connected)
                    XCTAssertEqual(result.keys?.profile, profile)
                    XCTAssertEqual(result.keys.map(exported), server.exported)
                }
            }
        }
    }

    func testFragmentsLossAndReordering() {
        for seed in 0..<40 {
            let server = TestDTLSServer()
            server.faults.fragment = 17 + seed * 3
            let result = run(server, loss: seed % 4 == 0 ? 0 : 3, reorder: true, seed: UInt64(seed))
            XCTAssertNil(result.failure, "seed \(seed)")
            XCTAssertNotNil(result.keys, "seed \(seed)")
            XCTAssertEqual(result.keys.map(exported), server.exported, "seed \(seed)")
        }
    }

    func testFaultsAreRefused() {
        let cases: [(PeerFailure, (inout TestDTLSServer.Faults) -> Void)] = [
            (.dtls, { $0.badSignature = true }), (.dtls, { $0.badFinished = true }),
            (.dtls, { $0.noExtendedMasterSecret = true }), (.dtls, { $0.wrongSuite = true }),
        ]
        for (i, (expected, change)) in cases.enumerated() {
            let server = TestDTLSServer()
            change(&server.faults)
            let result = run(server)
            XCTAssertNil(result.keys, "case \(i)")
            XCTAssertEqual(result.failure, expected, "case \(i)")
            XCTAssertNotNil(server.clientAlert, "case \(i)")
        }
    }

    func testWrongFingerprintNeverConnects() {
        let server = TestDTLSServer()
        var wrong = server.fingerprint
        wrong.digest[31] ^= 1
        let result = run(server, fingerprints: [wrong])
        XCTAssertNil(result.keys)
        XCTAssertEqual(result.failure, .fingerprint)
        XCTAssertEqual(server.clientAlert, DTLSAlert.badCertificate)
        XCTAssertFalse(server.connected)
        // A stronger hash that does not match wins over a weaker one that does.
        let other = TestDTLSServer()
        let mixed = [other.fingerprint, .init(algorithm: "sha-512", digest: [UInt8](repeating: 1, count: 64))]
        XCTAssertEqual(run(other, fingerprints: mixed).failure, .fingerprint)
    }

    func testDataReplayAndClose() {
        let server = TestDTLSServer()
        let result = run(server)
        let client = result.client
        server.send([1, 2, 3])
        let datagram = server.outbox.removeLast()
        var forged = datagram
        forged[forged.count - 1] ^= 1
        client.receive(forged, now: ms(1))
        XCTAssertTrue(client.events.isEmpty)
        client.receive(datagram, now: ms(1))
        client.receive(datagram, now: ms(1))
        XCTAssertEqual(client.events.count, 1)
        client.events = []
        XCTAssertTrue(client.send([4, 5]))
        client.outbox.forEach(server.receive)
        client.outbox = []
        XCTAssertEqual(server.received, [[4, 5]])
        // Unprotected alerts mean nothing now.
        client.receive(DTLSRecord(type: DTLSRecord.ContentType.alert, epoch: 0, sequence: 99, fragment: [2, 40]).encode(), now: ms(2))
        XCTAssertTrue(client.events.isEmpty)
        client.close()
        client.outbox.forEach(server.receive)
        XCTAssertTrue(server.sawCloseNotify)
        XCTAssertFalse(client.send([1]))
    }

    /// Data right behind the server's Finished, arriving before it, is kept and delivered only after the check.
    func testDataOvertakingFinished() {
        for badFinished in [false, true] {
            let server = TestDTLSServer()
            server.faults.badFinished = badFinished
            let client = DTLSClient(identity: SelfSignedCertificate()!, fingerprints: [server.fingerprint])
            client.start(now: ms(0))
            var toClient: [[UInt8]] = []
            while !server.connected {
                client.outbox.forEach(server.receive)
                client.outbox = []
                toClient = server.outbox
                server.outbox = []
                if !server.connected { toClient.forEach { client.receive($0, now: ms(0)) } }
            }
            server.send([9, 9])
            (server.outbox + toClient).forEach { client.receive($0, now: ms(0)) }
            var order: [String] = []
            for event in client.events {
                switch event {
                case .connected: order.append("connected")
                case let .data(data): order.append("data \(data)")
                case .failed: order.append("failed")
                case .closed: order.append("closed")
                }
            }
            XCTAssertEqual(order, badFinished ? ["failed"] : ["connected", "data [9, 9]"])
        }
    }

    func testGivesUp() {
        let client = DTLSClient(identity: SelfSignedCertificate()!, fingerprints: [])
        client.start(now: ms(0))
        var sent = 0
        for t in stride(from: UInt64(0), through: 31_000, by: 100) {
            client.timeout(now: ms(t))
            sent += client.outbox.count
            client.outbox = []
        }
        XCTAssertTrue(client.events.contains { if case .failed(.dtls) = $0 { true } else { false } })
        XCTAssertNil(client.deadline)
        XCTAssertLessThan(sent, 12)
    }

    func testCertificateKey() {
        let certificate = SelfSignedCertificate()!
        XCTAssertEqual(p256PublicKey(ofCertificate: certificate.der)?.derRepresentation, certificate.key.publicKey.derRepresentation)
        // What werift does: an empty extensions list at the end of the body.
        var top = DERReader(certificate.der)
        var parts = DERReader(top.next()!.content)
        let body = parts.next()!.content + [0xA3, 0x02, 0x30, 0x00]
        func sequence(_ content: [UInt8]) -> [UInt8] { [0x30, 0x82, UInt8(content.count >> 8), UInt8(content.count & 255)] + content }
        let odd = sequence(sequence(body))
        XCTAssertNotNil(p256PublicKey(ofCertificate: odd))
        XCTAssertNil(p256PublicKey(ofCertificate: []))
        var random = Seeded(13)
        for i in 0..<100_000 {
            _ = p256PublicKey(ofCertificate: i % 4 == 0 ? random.bytes(random.int(0...64)) : random.mutate(certificate.der))
        }
    }

    /// Damaged records, and damaged but well-framed handshake fragments that reach the message parsers.
    func testFuzz() {
        var random = Seeded(9)
        let source = TestDTLSServer()
        source.faults.helloVerify = false
        let probe = DTLSClient(identity: SelfSignedCertificate()!, fingerprints: [source.fingerprint])
        probe.start(now: ms(0))
        probe.outbox.forEach(source.receive)
        let flight = source.outbox
        XCTAssertEqual(flight.count, 5)

        var client = DTLSClient(identity: SelfSignedCertificate()!, fingerprints: [source.fingerprint])
        client.start(now: ms(0))
        var progress = 0
        for i in 0..<120_000 {
            let which = min(progress, flight.count - 1)
            var datagram = flight[which]
            switch i % 4 {
            case 0: datagram = random.mutate(datagram)
            case 1: datagram = random.bytes(random.int(0...200))
            case 2:
                // Damage only the handshake message, keeping record and fragment headers consistent.
                var body = Array(datagram.dropFirst(25))
                body = random.mutate(body)
                var header = Array(datagram[13..<25])
                for (j, shift) in [16, 8, 0].enumerated() {
                    header[1 + j] = UInt8(truncatingIfNeeded: body.count >> shift)
                    header[9 + j] = UInt8(truncatingIfNeeded: body.count >> shift)
                }
                datagram = DTLSRecord(type: 22, epoch: 0, sequence: UInt64(i), fragment: header + body).encode()
            default:
                progress += 1
            }
            client.receive(datagram, now: ms(1))
            if client.deadline == nil || progress > flight.count + 2 {
                client = DTLSClient(identity: SelfSignedCertificate()!, fingerprints: [source.fingerprint])
                client.start(now: ms(0))
                // The same server flight fits any client up to the signature over its random.
                progress = 0
            }
            client.events = []
            client.outbox = []
        }
    }
}
