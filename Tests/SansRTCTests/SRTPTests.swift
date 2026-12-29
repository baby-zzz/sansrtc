import XCTest
@testable import SansRTC

final class SRTPTests: XCTestCase {
    /// RFC 3711 appendix B.2.
    func testAESCounterModeVector() {
        let cipher = AESCounterMode(key: hex("2B7E151628AED2A6ABF7158809CF4F3C"))!
        let stream = cipher.apply(iv: hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000"), to: [UInt8](repeating: 0, count: 48))!
        XCTAssertEqual(stream, hex("""
            E03EAD0935C95E80E166B16DD92B4EB4 D23513162B02D0F72A43A2FE4A5F97AB 41E95B3BB0A2E8DD477901E4FCA894C0
            """))
    }

    /// RFC 3711 appendix B.3.
    func testKeyDerivationVector() {
        let keys = SRTPSessionKeys.derive(masterKey: hex("E1F97A0D3E018BE0D64FA32C06DE4139"),
                                          masterSalt: hex("0EC675AD498AFEEBB6960B3AABE6"), rtcp: false, saltLength: 14)!
        XCTAssertEqual(keys.encryption, hex("C61E7A93744F39EE10734AFE3FF7A087"))
        XCTAssertEqual(keys.salt, hex("30CBBC08863D8C85D49DB34A9AE1"))
        XCTAssertEqual(keys.authentication, hex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"))
    }

    /// RFC 7714 section 16.1.1 (session keys given directly).
    func testGCMVector() {
        let key = AEADKey(hex("000102030405060708090a0b0c0d0e0f"))
        let sealed = key.seal(hex("47616c6c696120657374206f6d6e69732064697669736120696e207061727465732074726573"),
                              nonce: hex("51753c6580c2726f20718414"), aad: hex("8040f17b8041f8d35501a0b2"))!
        XCTAssertEqual(sealed, hex("""
            f24de3a3fb34de6cacba861c9d7e4bcabe633bd50d294e6f42a5f47a51c7d19b36de3adf8833899d7f27beb16a9152cf765ee4390cce
            """))
    }

    private func pair(_ profile: SRTPProfile) -> (SRTPContext, SRTPContext) {
        let key = SecureRandom.bytes(16), salt = SecureRandom.bytes(profile.saltLength)
        return (SRTPContext(profile: profile, masterKey: key, masterSalt: salt)!,
                SRTPContext(profile: profile, masterKey: key, masterSalt: salt)!)
    }

    func testRolloverReplayAndReordering() {
        for profile in SRTPProfile.allCases {
            var (sender, receiver) = pair(profile)
            var packets: [[UInt8]] = []
            // Two rollovers.
            for i in 0..<140_000 where i < 300 || i % 7 == 0 || (65_300..<65_800).contains(i) || i > 139_700 {
                let header = RTPHeader(payloadType: 0, sequence: UInt16(truncatingIfNeeded: i + 65_400), timestamp: UInt32(i), ssrc: 9)
                packets.append(sender.protect(header, payload: [UInt8(truncatingIfNeeded: i), 2, 3])!)
            }
            // Neighbours swapped, everything repeated.
            var i = 0
            var delivered = 0
            while i + 1 < packets.count {
                for j in [i + 1, i] {
                    if receiver.unprotect(packets[j]) != nil { delivered += 1 }
                    XCTAssertNil(receiver.unprotect(packets[j]))
                }
                i += 2
            }
            // The very first pair straddles the start, where an older number cannot be placed.
            XCTAssertGreaterThanOrEqual(delivered, i - 2, "\(profile)")
        }
    }

    func testTamperAndRTCP() {
        for profile in SRTPProfile.allCases {
            var (sender, receiver) = pair(profile)
            let header = RTPHeader(payloadType: 111, sequence: 1, timestamp: 2, ssrc: 3)
            let packet = sender.protect(header, payload: Array("sound".utf8))!
            for i in 0..<packet.count {
                var changed = packet
                changed[i] ^= 4
                XCTAssertNil(receiver.unprotect(changed), "\(profile) byte \(i)")
            }
            XCTAssertEqual(receiver.unprotect(packet)?.payload, Array("sound".utf8))

            let report = RTCP.receiverReport(ssrc: 3, cname: "name", blocks: [])
            let protected = sender.protectRTCP(report)!
            for i in 0..<protected.count {
                var changed = protected
                changed[i] ^= 4
                XCTAssertNil(receiver.unprotectRTCP(changed), "\(profile) RTCP byte \(i)")
            }
            XCTAssertEqual(receiver.unprotectRTCP(protected), report)
            XCTAssertNil(receiver.unprotectRTCP(protected))
        }
    }

    func testStatistics() {
        var statistics = ReceptionStatistics()
        for sequence in [65534, 65535, 2, 3] { statistics.packet(sequence: UInt16(sequence), timestamp: 0, clockRate: 8000, now: ms(0)) }
        let block = statistics.block(ssrc: 1, now: ms(0))
        XCTAssertEqual(block.count, 24)
        XCTAssertEqual(Array(block[5..<8]), [0, 0, 2])
        XCTAssertEqual(Array(block[8..<12]), [0, 1, 0, 3])
    }

    func testFuzz() {
        var random = Seeded(6)
        for profile in SRTPProfile.allCases {
            var (sender, receiver) = pair(profile)
            let rtp = sender.protect(RTPHeader(payloadType: 0, sequence: 5, timestamp: 1, ssrc: 2), payload: random.bytes(160))!
            let rtcp = sender.protectRTCP(RTCP.receiverReport(ssrc: 2, cname: "c", blocks: []))!
            for i in 0..<100_000 {
                let input = i % 3 == 0 ? random.bytes(random.int(0...80)) : random.mutate(i % 3 == 1 ? rtp : rtcp)
                _ = receiver.unprotect(input)
                _ = receiver.unprotectRTCP(input)
                _ = RTCP.senderReports(input)
                var header = input
                if !header.isEmpty { header[0] = 0x80 | header[0] & 0x3F }
                _ = RTPHeader.parse(header)
            }
        }
    }
}
