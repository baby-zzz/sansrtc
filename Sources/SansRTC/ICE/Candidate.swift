import SansRTCAPI

/// A remote candidate from a `candidate:` line (RFC 8839).
struct RemoteCandidate: Equatable {
    var address: TransportAddress
    var priority: UInt32

    /// Nil for anything we cannot or do not want to use: TCP, a second component, a host name (mDNS), a group address.
    static func parse(_ line: String) -> RemoteCandidate? {
        guard line.utf8.count <= 512 else { return nil }
        var text = Substring(line)
        while let last = text.utf8.last, last == 13 || last == 10 || last == 32 { text = Substring(text.utf8.dropLast()) }
        if text.hasPrefix("a=") { text = text.dropFirst(2) }
        if text.hasPrefix("candidate:") { text = text.dropFirst(10) }
        let parts = text.split(separator: " ")
        guard parts.count >= 8, parts[1] == "1", parts[2].lowercased() == "udp", let priority = UInt32(parts[3]),
              let ip = IPAddress(String(parts[4])), let port = UInt16(parts[5]), port > 0, parts[6] == "typ",
              isUnicast(ip) else { return nil }
        return RemoteCandidate(address: TransportAddress(ip: ip, port: port), priority: priority)
    }

    static func isUnicast(_ ip: IPAddress) -> Bool {
        if ip.bytes.allSatisfy({ $0 == 0 }) { return false }
        if ip.isV6 { return ip.bytes[0] != 0xFF }
        return ip.bytes[0] < 224
    }
}

extension LocalCandidate.Kind {
    var typePreference: UInt32 {
        switch self {
        case .host: 126
        case .serverReflexive: 100
        case .relayed: 0
        }
    }
}
