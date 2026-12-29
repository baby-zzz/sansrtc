import XCTest
@testable import SansRTC

final class STUNTests: XCTestCase {
    // RFC 5769 section 2.
    static let password = Array("VOkJxbRl1RmTxUk/WvJxBt".utf8)
    static let request = hex("""
        000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e0001ff80290008932ff9b151263b36
        000600096576746a3a683676592020200008001 49aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf
        """)
    static let responseV4 = hex("""
        0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643
        000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96
        """)
    static let responseV6 = hex("""
        010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9
        00080014a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c
        """)

    func testRFC5769Request() throws {
        let received = try XCTUnwrap(STUNMessage.decode(Self.request))
        XCTAssertTrue(received.hasValidFingerprint)
        XCTAssertTrue(received.isAuthentic(key: Self.password))
        XCTAssertFalse(received.isAuthentic(key: Array("wrong".utf8)))
        XCTAssertEqual(received.message.username, "evtj:h6vY")
        XCTAssertEqual(received.message.priority, 0x6e00_01ff)
        XCTAssertEqual(received.message.iceControlled, 0x932f_f9b1_5126_3b36)
    }

    func testRFC5769Responses() throws {
        for (vector, address) in [(Self.responseV4, "192.0.2.1"), (Self.responseV6, "2001:db8:1234:5678:11:2233:4455:6677")] {
            let received = try XCTUnwrap(STUNMessage.decode(vector))
            XCTAssertTrue(received.isAuthentic(key: Self.password))
            XCTAssertEqual(received.message.xorMappedAddress, TransportAddress(ip: IPAddress(address)!, port: 32853))
        }
    }

    func testRoundTripAndTamper() throws {
        var message = STUNMessage(messageClass: .error, transactionID: Array(0..<12))
        message.addError(487, "Role Conflict")
        let wire = message.encode(key: Self.password)
        let received = try XCTUnwrap(STUNMessage.decode(wire))
        XCTAssertEqual(received.message.errorCode, 487)
        XCTAssertTrue(received.isAuthentic(key: Self.password))
        for i in 0..<wire.count {
            var changed = wire
            changed[i] ^= 1
            if let other = STUNMessage.decode(changed) {
                XCTAssertFalse(other.isAuthentic(key: Self.password) && other.hasValidFingerprint, "byte \(i)")
            }
        }
    }

    func testFuzz() {
        var random = Seeded(1)
        let corpus = [Self.request, Self.responseV4, Self.responseV6]
        for i in 0..<150_000 {
            var input = i % 3 == 0 ? random.bytes(random.int(0...120)) : random.mutate(corpus[i % 3])
            // Half of them with a consistent header so that the attribute parser is reached.
            if i % 2 == 0, input.count >= 20 {
                input.removeLast((input.count - 20) % 4)
                input[2] = UInt8(truncatingIfNeeded: (input.count - 20) >> 8)
                input[3] = UInt8(truncatingIfNeeded: input.count - 20)
            }
            if let received = STUNMessage.decode(input) {
                _ = received.isAuthentic(key: Self.password)
                _ = received.message.xorMappedAddress
                _ = received.message.errorCode
                _ = received.message.username
                _ = received.message.priority
            }
        }
    }
}
