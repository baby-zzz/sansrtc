import CryptoKit
import Foundation
import Security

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

/// The P-256 public key of a certificate. The certificate is parsed by the Security framework, not by us.
func p256PublicKey(ofCertificate der: [UInt8]) -> P256.Signing.PublicKey? {
    guard let certificate = SecCertificateCreateWithData(nil, Data(der) as CFData),
          let key = SecCertificateCopyKey(certificate),
          let attributes = SecKeyCopyAttributes(key) as? [CFString: Any],
          attributes[kSecAttrKeyType] as? String == kSecAttrKeyTypeECSECPrimeRandom as String,
          let data = SecKeyCopyExternalRepresentation(key, nil) as Data?, data.count == 65 else { return nil }
    return try? P256.Signing.PublicKey(x963Representation: data)
}
