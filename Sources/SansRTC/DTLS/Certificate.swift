import CryptoKit

/// Our own certificate: self-signed, P-256, made anew for every connection. Only its fingerprint means anything (RFC 8827).
struct SelfSignedCertificate {
    let key: P256.Signing.PrivateKey
    let der: [UInt8]

    init?() {
        key = P256.Signing.PrivateKey()
        let ecdsaWithSHA256 = Self.sequence([[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]])
        let commonName = Self.sequence([[0x06, 0x03, 0x55, 0x04, 0x03], Self.element(0x0C, Array("WebRTC".utf8))])
        let name = Self.sequence([Self.element(0x31, commonName)])
        // There is no wall clock here and peers do not check the dates of a self-signed WebRTC certificate.
        let validity = Self.sequence([Self.element(0x17, Array("200101000000Z".utf8)), Self.element(0x17, Array("491231235959Z".utf8))])
        var serial = SecureRandom.bytes(16)
        serial[0] = serial[0] & 0x7F | 0x40
        let tbs = Self.sequence([
            Self.element(0xA0, [0x02, 0x01, 0x02]), Self.element(0x02, serial), ecdsaWithSHA256, name, validity, name,
            Array(key.publicKey.derRepresentation),
        ])
        guard let signature = try? key.signature(for: tbs) else { return nil }
        der = Self.sequence([tbs, ecdsaWithSHA256, Self.element(0x03, [0] + Array(signature.derRepresentation))])
    }

    var fingerprint: [UInt8] { sha256(der) }

    private static func element(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        var out = [tag]
        if content.count < 128 {
            out.put8(UInt8(content.count))
        } else if content.count < 256 {
            out.put8(0x81)
            out.put8(UInt8(content.count))
        } else {
            out.put8(0x82)
            out.put16(UInt16(truncatingIfNeeded: content.count))
        }
        out.append(contentsOf: content)
        return out
    }

    private static func sequence(_ parts: [[UInt8]]) -> [UInt8] { element(0x30, parts.flatMap { $0 }) }
}

/// A walk over DER, just deep enough to find the public key of a certificate.
///
/// The Security framework is not used on purpose: it refuses certificates that real WebRTC peers send (werift writes an
/// empty extensions list, which RFC 5280 does not allow). Trust comes from the fingerprint in the signaling, not from the
/// certificate's content, and CryptoKit checks the key itself.
struct DERReader {
    private var reader: ByteReader

    init(_ bytes: [UInt8]) { reader = ByteReader(bytes) }

    /// The next element: its tag, its content and the whole of it. Definite lengths of up to two bytes only.
    mutating func next() -> (tag: UInt8, content: [UInt8], whole: [UInt8])? {
        guard let tag = reader.u8(), tag & 0x1F != 0x1F, let first = reader.u8() else { return nil }
        var length = Int(first)
        var header = [tag, first]
        if first & 0x80 != 0 {
            let count = first & 0x7F
            guard count == 1 || count == 2, let octets = reader.take(Int(count)) else { return nil }
            length = octets.reduce(0) { $0 << 8 | Int($1) }
            header += octets
        }
        guard let content = reader.take(length) else { return nil }
        return (tag, content, header + content)
    }
}

/// The P-256 public key of an X.509 certificate.
func p256PublicKey(ofCertificate der: [UInt8]) -> P256.Signing.PublicKey? {
    var top = DERReader(der)
    guard let certificate = top.next(), certificate.tag == 0x30 else { return nil }
    var outer = DERReader(certificate.content)
    guard let body = outer.next(), body.tag == 0x30 else { return nil }
    var fields = DERReader(body.content)
    guard var field = fields.next() else { return nil }
    // [0] version is optional.
    if field.tag == 0xA0 {
        guard let serial = fields.next() else { return nil }
        field = serial
    }
    // After the serial: signature algorithm, issuer, validity, subject, public key.
    for _ in 0..<4 {
        guard let skipped = fields.next(), skipped.tag == 0x30 else { return nil }
    }
    guard let key = fields.next(), key.tag == 0x30 else { return nil }
    return try? P256.Signing.PublicKey(derRepresentation: key.whole)
}
