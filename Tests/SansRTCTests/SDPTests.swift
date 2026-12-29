import XCTest
import SansRTCAPI
@testable import SansRTC

/// The shape of a werift offer (sound and data).
let weriftOffer = """
v=0
o=- 60828587 0 IN IP4 0.0.0.0
s=-
t=0 0
a=group:BUNDLE 0 1
a=extmap-allow-mixed
a=msid-semantic:WMS *
m=audio 9 UDP/TLS/RTP/SAVPF 0
c=IN IP4 0.0.0.0
a=candidate:0465 1 udp 2116026367 192.0.2.10 56172 typ host generation 0 ufrag 5d2e
a=candidate:4396 1 udp 2116026367 2001:db8::10 62125 typ host generation 0 ufrag 5d2e
a=candidate:8f66 1 udp 1679818751 198.51.100.7 56172 typ srflx raddr 192.0.2.10 rport 56172
a=end-of-candidates
a=ice-ufrag:5d2e
a=ice-pwd:ef1b5edadd72fd4a621e34
a=ice-options:trickle
a=fingerprint:sha-256 \(Array(repeating: "AB", count: 32).joined(separator: ":"))
a=setup:actpass
a=sendrecv
a=mid:0
a=rtcp:9 IN IP4 0.0.0.0
a=rtcp-mux
a=ssrc:1418673541 cname:x
a=rtpmap:0 PCMU/8000
m=application 9 UDP/DTLS/SCTP webrtc-datachannel
c=IN IP4 0.0.0.0
a=ice-ufrag:5d2e
a=ice-pwd:ef1b5edadd72fd4a621e34
a=fingerprint:sha-256 \(Array(repeating: "AB", count: 32).joined(separator: ":"))
a=setup:actpass
a=mid:1
a=sctp-port:5000
a=max-message-size:65536
"""

/// The shape of a Chrome offer with video first, Opus and data.
let chromeOffer = """
v=0
o=- 4611731400430051336 2 IN IP4 127.0.0.1
s=-
t=0 0
a=group:BUNDLE 0 1 2
a=extmap-allow-mixed
a=msid-semantic: WMS stream
m=video 9 UDP/TLS/RTP/SAVPF 96 97
c=IN IP4 0.0.0.0
a=rtcp:9 IN IP4 0.0.0.0
a=ice-ufrag:abcd
a=ice-pwd:0123456789012345678901ab
a=ice-options:trickle
a=fingerprint:sha-256 \(Array(repeating: "01", count: 32).joined(separator: ":"))
a=setup:actpass
a=mid:0
a=sendonly
a=rtcp-mux
a=rtpmap:96 VP8/90000
a=rtpmap:97 rtx/90000
a=fmtp:97 apt=96
m=audio 9 UDP/TLS/RTP/SAVPF 111 63 9 0 8 13 110 126
c=IN IP4 0.0.0.0
a=ice-ufrag:abcd
a=ice-pwd:0123456789012345678901ab
a=fingerprint:sha-256 \(Array(repeating: "01", count: 32).joined(separator: ":"))
a=setup:actpass
a=mid:1
a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level
a=sendrecv
a=rtcp-mux
a=rtpmap:111 opus/48000/2
a=rtcp-fb:111 transport-cc
a=fmtp:111 minptime=10;useinbandfec=1
a=rtpmap:63 red/48000/2
a=rtpmap:9 G722/8000
a=rtpmap:0 PCMU/8000
a=rtpmap:8 PCMA/8000
m=application 9 UDP/DTLS/SCTP webrtc-datachannel
c=IN IP4 0.0.0.0
a=ice-ufrag:abcd
a=ice-pwd:0123456789012345678901ab
a=fingerprint:sha-256 \(Array(repeating: "01", count: 32).joined(separator: ":"))
a=setup:actpass
a=mid:2
a=sctp-port:5000
a=max-message-size:262144
"""

final class SDPTests: XCTestCase {
    private let local = Negotiation.Local(sessionID: 12345, ufrag: "uuuu", pwd: "pppppppppppppppppppppppp",
                                          fingerprint: Array(repeating: 0x0A, count: 32), ssrc: 7, cname: "c",
                                          candidates: ["candidate:1 1 udp 2130706431 192.0.2.2 5000 typ host"])

    private func negotiate(_ sdp: String, talks: Bool = false) throws -> Negotiation {
        var configuration = PeerConfiguration()
        configuration.talks = talks
        return try Negotiation(offer: XCTUnwrap(SessionDescription.parse(sdp)), configuration: configuration)
    }

    func testWerift() throws {
        for offer in [weriftOffer, weriftOffer.replacingOccurrences(of: "\n", with: "\r\n")] {
            let n = try negotiate(offer)
            XCTAssertEqual(n.audio?.codecs, [.init(codec: .pcmu, payloadType: 0, clockRate: 8000)])
            XCTAssertEqual(n.audio?.direction, .recvonly)
            XCTAssertEqual(n.data?.remoteMaxMessageSize, 65536)
            XCTAssertEqual(n.remoteUfrag, "5d2e")
            XCTAssertEqual(n.remoteCandidates.count, 3)
            XCTAssertEqual(n.remoteFingerprints.first?.digest.count, 32)
            let answer = n.answer(local)
            XCTAssertTrue(answer.contains("a=group:BUNDLE 0 1\r\n"))
            XCTAssertTrue(answer.contains("m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n"))
            XCTAssertTrue(answer.contains("a=setup:active\r\n"))
            XCTAssertTrue(answer.contains("a=recvonly\r\n"))
            XCTAssertTrue(answer.contains("a=fingerprint:sha-256 0A:0A:"))
        }
    }

    func testChromeRefusesVideoAndKeepsOrder() throws {
        let n = try negotiate(chromeOffer, talks: true)
        XCTAssertEqual(n.audio?.codecs.map(\.payloadType), [111, 0, 8])
        XCTAssertEqual(n.audio?.direction, .sendrecv)
        let answer = n.answer(local)
        XCTAssertTrue(answer.contains("m=video 0 UDP/TLS/RTP/SAVPF 96\r\n"))
        XCTAssertTrue(answer.contains("a=group:BUNDLE 1 2\r\n"))
        XCTAssertTrue(answer.contains("a=rtpmap:111 opus/48000/2\r\n"))
        XCTAssertTrue(answer.contains("a=ssrc:7 cname:c\r\n"))
        XCTAssertLessThan(answer.range(of: "m=video")!.lowerBound, answer.range(of: "m=audio")!.lowerBound)
        XCTAssertEqual(answer.components(separatedBy: "a=candidate:").count, 2)
    }

    func testRefusals() {
        for (from, to) in [("a=setup:actpass", "a=setup:active"), ("a=fingerprint:sha-256", "a=fingerprint:sha-1"),
                           ("a=ice-pwd:", "a=nothing:"), ("t=0 0", "t=0 0\na=ice-lite")] {
            XCTAssertThrowsError(try negotiate(weriftOffer.replacingOccurrences(of: from, with: to)), from)
        }
        XCTAssertNil(SessionDescription.parse("garbage"))
        XCTAssertNil(SessionDescription.parse(weriftOffer.replacingOccurrences(of: "m=audio 9 UDP", with: "m=audio 9 UD\rP")))
        XCTAssertNil(SessionDescription.parse(String(repeating: "a=x\n", count: 30000)))
    }

    func testFuzz() {
        var random = Seeded(2)
        let corpus = [Array(weriftOffer.utf8), Array(chromeOffer.utf8)]
        let tokens = ["m=", "a=", ":", " ", "\n", "/", "99999999999999999999", "-1", "é", "a=group:BUNDLE", "a=mid:", "typ", "\r"]
        for i in 0..<100_000 {
            var input = corpus[i % 2]
            if i % 4 == 0 {
                input = Array(input.prefix(random.int(0...input.count)))
            }
            for _ in 0..<random.int(1...3) where !input.isEmpty {
                let at = random.int(0...input.count - 1)
                if random.int(0...1) == 0 {
                    input.insert(contentsOf: tokens[random.int(0...tokens.count - 1)].utf8, at: at)
                } else {
                    input.removeSubrange(at..<min(input.count, at + random.int(1...30)))
                }
            }
            let text = String(decoding: i % 97 == 0 ? random.mutate(input) : input, as: UTF8.self)
            if let offer = SessionDescription.parse(text), let n = try? Negotiation(offer: offer, configuration: PeerConfiguration()) {
                _ = n.answer(local)
                _ = n.remoteCandidates.map(RemoteCandidate.parse)
            }
        }
    }
}
