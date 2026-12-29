import Darwin

/// A numeric IPv4 (4 bytes) or IPv6 (16 bytes) address. Only parsing and formatting: no sockets.
struct IPAddress: Hashable {
    let bytes: [UInt8]

    init?(bytes: [UInt8]) {
        guard bytes.count == 4 || bytes.count == 16 else { return nil }
        self.bytes = bytes
    }

    init?(_ text: String) {
        guard text.utf8.count <= 45, !text.utf8.contains(0) else { return nil }
        var v4 = [UInt8](repeating: 0, count: 4)
        if inet_pton(AF_INET, text, &v4) == 1 { bytes = v4; return }
        var v6 = [UInt8](repeating: 0, count: 16)
        if inet_pton(AF_INET6, text, &v6) == 1 { bytes = v6; return }
        return nil
    }

    var isV6: Bool { bytes.count == 16 }

    var text: String {
        var buffer = [CChar](repeating: 0, count: 46)
        guard inet_ntop(isV6 ? AF_INET6 : AF_INET, bytes, &buffer, 46) != nil else { return "" }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

/// An endpoint in binary form, so that two spellings of an address compare equal.
struct TransportAddress: Hashable {
    var ip: IPAddress
    var port: UInt16
}
