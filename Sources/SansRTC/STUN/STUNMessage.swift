/// A STUN message (RFC 8489) with the attributes ICE uses (RFC 8445).
struct STUNMessage: Equatable {
    static let magicCookie: UInt32 = 0x2112_A442
    static let maxAttributes = 32

    enum Class: UInt16 { case request = 0x0000, indication = 0x0010, success = 0x0100, error = 0x0110 }
    static let binding: UInt16 = 0x0001

    enum AttributeType {
        static let username: UInt16 = 0x0006
        static let messageIntegrity: UInt16 = 0x0008
        static let errorCode: UInt16 = 0x0009
        static let unknownAttributes: UInt16 = 0x000A
        static let xorMappedAddress: UInt16 = 0x0020
        static let priority: UInt16 = 0x0024
        static let useCandidate: UInt16 = 0x0025
        static let software: UInt16 = 0x8022
        static let fingerprint: UInt16 = 0x8028
        static let iceControlled: UInt16 = 0x8029
        static let iceControlling: UInt16 = 0x802A
    }

    struct Attribute: Equatable {
        var type: UInt16
        var value: [UInt8]
    }

    var method = STUNMessage.binding
    var messageClass: Class
    var transactionID: [UInt8]
    /// Without MESSAGE-INTEGRITY and FINGERPRINT.
    var attributes: [Attribute] = []

    subscript(_ type: UInt16) -> [UInt8]? { attributes.first { $0.type == type }?.value }

    mutating func add(_ type: UInt16, _ value: [UInt8]) { attributes.append(Attribute(type: type, value: value)) }

    var username: String? { self[AttributeType.username].map { String(decoding: $0, as: UTF8.self) } }
    var priority: UInt32? { integer(AttributeType.priority, 4).map { UInt32(truncatingIfNeeded: $0) } }
    var useCandidate: Bool { self[AttributeType.useCandidate] != nil }
    var iceControlled: UInt64? { integer(AttributeType.iceControlled, 8) }
    var iceControlling: UInt64? { integer(AttributeType.iceControlling, 8) }

    var errorCode: Int? {
        guard let value = self[AttributeType.errorCode], value.count >= 4 else { return nil }
        return Int(value[2] & 7) * 100 + Int(value[3])
    }

    mutating func addError(_ code: Int, _ reason: String) {
        var value: [UInt8] = [0, 0, UInt8(truncatingIfNeeded: code / 100), UInt8(truncatingIfNeeded: code % 100)]
        value.append(contentsOf: reason.utf8)
        add(AttributeType.errorCode, value)
    }

    private func integer(_ type: UInt16, _ length: Int) -> UInt64? {
        guard let value = self[type], value.count == length else { return nil }
        return value.reduce(0) { $0 << 8 | UInt64($1) }
    }

    var xorMappedAddress: TransportAddress? {
        guard let value = self[AttributeType.xorMappedAddress], value.count >= 8 else { return nil }
        let mask = xorMask
        let length = value[1] == 1 ? 4 : value[1] == 2 ? 16 : 0
        guard length > 0, value.count == 4 + length else { return nil }
        let port = (UInt16(value[2]) << 8 | UInt16(value[3])) ^ UInt16(truncatingIfNeeded: Self.magicCookie >> 16)
        guard let ip = IPAddress(bytes: (0..<length).map { value[4 + $0] ^ mask[$0] }) else { return nil }
        return TransportAddress(ip: ip, port: port)
    }

    mutating func addXorMappedAddress(_ address: TransportAddress) {
        var value: [UInt8] = [0, address.ip.isV6 ? 2 : 1]
        value.put16(address.port ^ UInt16(truncatingIfNeeded: Self.magicCookie >> 16))
        let mask = xorMask
        for (i, byte) in address.ip.bytes.enumerated() { value.append(byte ^ mask[i]) }
        add(AttributeType.xorMappedAddress, value)
    }

    private var xorMask: [UInt8] {
        var mask: [UInt8] = []
        mask.put32(Self.magicCookie)
        mask.append(contentsOf: transactionID)
        return mask
    }

    /// The bytes on the wire. `key` adds MESSAGE-INTEGRITY; FINGERPRINT is added unless told otherwise.
    func encode(key: [UInt8]?, fingerprint: Bool = true) -> [UInt8] {
        var out: [UInt8] = []
        // The method bits of binding (1) need no interleaving with the class bits.
        out.put16(method | messageClass.rawValue)
        out.put16(0)
        out.put32(Self.magicCookie)
        out.append(contentsOf: transactionID)
        for attribute in attributes {
            out.put16(attribute.type)
            out.putVector16(attribute.value)
            out.padTo4()
        }
        func setLength(_ length: Int) {
            out[2] = UInt8(truncatingIfNeeded: length >> 8)
            out[3] = UInt8(truncatingIfNeeded: length)
        }
        if let key {
            setLength(out.count - 20 + 24)
            let mac = hmacSHA1(key: key, out)
            out.put16(AttributeType.messageIntegrity)
            out.putVector16(mac)
        }
        if fingerprint {
            setLength(out.count - 20 + 8)
            let crc = CRC32.ieee.checksum(out) ^ 0x5354_554E
            out.put16(AttributeType.fingerprint)
            out.put16(4)
            out.put32(crc)
        }
        setLength(out.count - 20)
        return out
    }

    /// A decoded message together with what is needed to authenticate it.
    struct Received {
        var message: STUNMessage
        private let bytes: [UInt8]
        /// Offset of the MESSAGE-INTEGRITY attribute.
        private let integrityOffset: Int?
        let hasValidFingerprint: Bool

        fileprivate init(message: STUNMessage, bytes: [UInt8], integrityOffset: Int?, hasValidFingerprint: Bool) {
            self.message = message
            self.bytes = bytes
            self.integrityOffset = integrityOffset
            self.hasValidFingerprint = hasValidFingerprint
        }

        func isAuthentic(key: [UInt8]) -> Bool {
            guard let at = integrityOffset else { return false }
            var signed = Array(bytes[0..<at])
            let length = at - 20 + 24
            signed[2] = UInt8(truncatingIfNeeded: length >> 8)
            signed[3] = UInt8(truncatingIfNeeded: length)
            return constantTimeEqual(hmacSHA1(key: key, signed), Array(bytes[(at + 4)..<(at + 24)]))
        }
    }

    static func decode(_ bytes: [UInt8]) -> Received? {
        var reader = ByteReader(bytes)
        guard bytes.count >= 20, bytes.count <= 2048, let type = reader.u16(), type & 0xC000 == 0,
              let length = reader.u16(), Int(length) == bytes.count - 20, length % 4 == 0,
              reader.u32() == magicCookie, let id = reader.take(12),
              let messageClass = Class(rawValue: type & 0x0110) else { return nil }
        var message = STUNMessage(method: type & 0x3EEF, messageClass: messageClass, transactionID: id)
        var integrityOffset: Int?
        var fingerprintOK = false
        var count = 0
        while !reader.isAtEnd {
            let start = reader.offset
            guard let attributeType = reader.u16(), let value = reader.vector16() else { return nil }
            reader.skipPadding(value.count)
            count += 1
            guard count <= maxAttributes else { return nil }
            switch attributeType {
            case AttributeType.fingerprint:
                // Must be last.
                guard value.count == 4, reader.isAtEnd else { return nil }
                let expected = CRC32.ieee.checksum(Array(bytes[0..<start])) ^ 0x5354_554E
                fingerprintOK = value.reduce(0) { $0 << 8 | UInt32($1) } == expected
                if !fingerprintOK { return nil }
            case AttributeType.messageIntegrity:
                guard value.count == 20 else { return nil }
                if integrityOffset == nil { integrityOffset = start }
            default:
                // Anything after MESSAGE-INTEGRITY is not protected and therefore ignored.
                if integrityOffset == nil { message.add(attributeType, value) }
            }
        }
        return Received(message: message, bytes: bytes, integrityOffset: integrityOffset, hasValidFingerprint: fingerprintOK)
    }
}
