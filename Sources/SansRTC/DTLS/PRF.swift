/// The TLS 1.2 pseudorandom function with SHA-256 (RFC 5246 section 5).
func tlsPRF(secret: [UInt8], label: String, seed: [UInt8], length: Int) -> [UInt8] {
    let labelSeed = Array(label.utf8) + seed
    var a = labelSeed
    var out: [UInt8] = []
    while out.count < length {
        a = hmacSHA256(key: secret, a)
        out.append(contentsOf: hmacSHA256(key: secret, a + labelSeed))
    }
    return Array(out.prefix(length))
}
