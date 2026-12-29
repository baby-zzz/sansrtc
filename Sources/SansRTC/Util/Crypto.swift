import CommonCrypto
import CryptoKit
import Foundation

/// Random numbers from the system's secure generator (`SystemRandomNumberGenerator` is `arc4random_buf` on Apple systems).
enum SecureRandom {
    static func bytes(_ count: Int) -> [UInt8] {
        var generator = SystemRandomNumberGenerator()
        return (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
    }
    static func u32() -> UInt32 { UInt32.random(in: .min ... .max) }
    static func u64() -> UInt64 { UInt64.random(in: .min ... .max) }
    /// Letters and digits, all valid ICE characters.
    static func token(_ count: Int) -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        return String((0..<count).map { _ in alphabet[Int.random(in: 0..<alphabet.count)] })
    }
}

/// Comparison whose time does not depend on where the inputs differ.
func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    guard a.count == b.count else { return false }
    var difference: UInt8 = 0
    for i in 0..<a.count { difference |= a[i] ^ b[i] }
    return difference == 0
}

func hmacSHA1(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
    Array(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: SymmetricKey(data: key)))
}

func hmacSHA256(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
    Array(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
}

func sha256(_ data: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: data)) }

/// AES in counter mode with a 128-bit big-endian counter, the key scheduled once.
final class AESCounterMode {
    private var cryptor: CCCryptorRef?

    init?(key: [UInt8]) {
        let zero = [UInt8](repeating: 0, count: 16)
        let status = CCCryptorCreateWithMode(
            CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
            zero, key, key.count, nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
        guard status == kCCSuccess else { return nil }
    }

    deinit { if let cryptor { CCCryptorRelease(cryptor) } }

    /// XORs the key stream that starts at counter block `iv` onto `data`.
    func apply(iv: [UInt8], to data: [UInt8]) -> [UInt8]? {
        guard let cryptor, iv.count == 16, CCCryptorReset(cryptor, iv) == kCCSuccess else { return nil }
        if data.isEmpty { return [] }
        var out = [UInt8](repeating: 0, count: data.count)
        var moved = 0
        let status = CCCryptorUpdate(cryptor, data, data.count, &out, out.count, &moved)
        return status == kCCSuccess && moved == data.count ? out : nil
    }
}

/// AES-GCM with a 128-bit tag; the result of `seal` is the ciphertext followed by the tag.
struct AEADKey {
    private let key: SymmetricKey

    init(_ bytes: [UInt8]) { key = SymmetricKey(data: bytes) }

    func seal(_ plain: [UInt8], nonce: [UInt8], aad: [UInt8]) -> [UInt8]? {
        guard let nonce = try? AES.GCM.Nonce(data: nonce),
              let box = try? AES.GCM.seal(plain, using: key, nonce: nonce, authenticating: aad) else { return nil }
        var out = Array(box.ciphertext)
        out.append(contentsOf: box.tag)
        return out
    }

    func open(_ sealed: [UInt8], nonce: [UInt8], aad: [UInt8]) -> [UInt8]? {
        guard sealed.count >= 16, let nonce = try? AES.GCM.Nonce(data: nonce),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: sealed.dropLast(16), tag: sealed.suffix(16)),
              let plain = try? AES.GCM.open(box, using: key, authenticating: aad) else { return nil }
        return Array(plain)
    }
}
