import SansRTCAPI

/// The parts of an SDP offer (RFC 8866, RFC 8839, RFC 8841, RFC 8843) that a viewer needs.
struct SessionDescription: Equatable {
    static let maxLength = 64 * 1024
    static let maxLines = 2000
    static let maxMediaSections = 16
    static let maxCandidates = 64

    enum Direction: String { case sendrecv, sendonly, recvonly, inactive }
    enum Setup: String { case actpass, active, passive, holdconn }

    struct Fingerprint: Equatable {
        /// Lower case, e.g. "sha-256".
        var algorithm: String
        var digest: [UInt8]
    }

    struct RTPMap: Equatable {
        var payloadType: UInt8
        /// Lower case encoding name.
        var encoding: String
        var clockRate: Int
        var channels: Int
    }

    /// Attributes that may be given for the session and again for a media section.
    struct Transport: Equatable {
        var iceUfrag: String?
        var icePwd: String?
        var fingerprints: [Fingerprint] = []
        var setup: Setup?
    }

    struct Media: Equatable {
        var kind: String
        var port: Int
        var proto: String
        var formats: [String]
        var mid: String?
        var transport = Transport()
        var direction: Direction?
        var rtpMaps: [RTPMap] = []
        var fmtp: [UInt8: String] = [:]
        var candidates: [String] = []
        var rtcpMux = false
        var sctpPort: UInt16?
        var maxMessageSize: UInt64?
    }

    var bundle: [String] = []
    var transport = Transport()
    var direction: Direction?
    var iceLite = false
    var media: [Media] = []

    /// Returns nil for anything that is not a usable session description.
    static func parse(_ text: String) -> SessionDescription? {
        guard text.utf8.count <= maxLength else { return nil }
        var session = SessionDescription()
        var current: Media?
        var candidates = 0
        var lines = 0
        var sawVersion = false
        for raw in text.utf8.split(separator: UInt8(ascii: "\n")) {
            lines += 1
            guard lines <= maxLines else { return nil }
            var line = Substring(raw)
            if line.utf8.last == UInt8(ascii: "\r") { line = Substring(line.utf8.dropLast()) }
            if line.isEmpty { continue }
            guard line.utf8.count >= 2, line.utf8.dropFirst().first == UInt8(ascii: "=") else { return nil }
            let value = Substring(line.utf8.dropFirst(2))
            switch line.utf8.first {
            case UInt8(ascii: "v"):
                guard value == "0" else { return nil }
                sawVersion = true
            case UInt8(ascii: "m"):
                if let current { session.media.append(current) }
                guard session.media.count < maxMediaSections else { return nil }
                let parts = value.split(separator: " ")
                // Kind, protocol and first format are copied into the answer.
                guard parts.count >= 4, parts.allSatisfy(isToken), let port = Int(parts[1].split(separator: "/").first ?? "") else { return nil }
                current = Media(kind: String(parts[0]), port: port, proto: String(parts[2]), formats: parts.dropFirst(3).prefix(64).map(String.init))
            case UInt8(ascii: "a"):
                let name: Substring
                let argument: Substring
                if let colon = value.firstIndex(of: ":") {
                    name = value[..<colon]
                    argument = value[value.index(after: colon)...]
                } else {
                    name = value
                    argument = ""
                }
                if name == "candidate" {
                    candidates += 1
                    if candidates <= maxCandidates { current?.candidates.append(String(value)) }
                } else {
                    session.attribute(name, argument, media: &current)
                }
            default:
                break
            }
        }
        if let current { session.media.append(current) }
        return sawVersion && !session.media.isEmpty ? session : nil
    }

    private mutating func attribute(_ name: Substring, _ argument: Substring, media: inout Media?) {
        switch name {
        case "group":
            let parts = argument.split(separator: " ")
            if parts.first == "BUNDLE", bundle.isEmpty { bundle = parts.dropFirst().prefix(Self.maxMediaSections).map(String.init) }
        case "ice-lite":
            iceLite = true
        case "ice-ufrag", "ice-pwd", "fingerprint", "setup":
            var target = media?.transport ?? transport
            Self.transportAttribute(name, argument, into: &target)
            if media == nil { transport = target } else { media?.transport = target }
        case "sendrecv", "sendonly", "recvonly", "inactive":
            let parsed = Direction(rawValue: String(name))
            if media == nil { direction = parsed } else { media?.direction = parsed }
        case "mid":
            if Self.isToken(argument) { media?.mid = String(argument) }
        case "rtcp-mux":
            media?.rtcpMux = true
        case "rtpmap":
            let parts = argument.split(separator: " ")
            guard parts.count >= 2, let pt = UInt8(parts[0]), pt < 128, (media?.rtpMaps.count ?? 0) < 64 else { return }
            let codec = parts[1].split(separator: "/")
            guard codec.count >= 2, let rate = Int(codec[1]) else { return }
            media?.rtpMaps.append(RTPMap(payloadType: pt, encoding: codec[0].lowercased(), clockRate: rate,
                                         channels: codec.count > 2 ? Int(codec[2]) ?? 1 : 1))
        case "fmtp":
            let parts = argument.split(separator: " ", maxSplits: 1)
            guard parts.count == 2, let pt = UInt8(parts[0]), pt < 128, parts[1].utf8.count <= 512 else { return }
            media?.fmtp[pt] = String(parts[1])
        case "sctp-port":
            media?.sctpPort = UInt16(argument)
        case "max-message-size":
            media?.maxMessageSize = UInt64(argument)
        default:
            break
        }
    }

    private static func transportAttribute(_ name: Substring, _ argument: Substring, into transport: inout Transport) {
        switch name {
        case "ice-ufrag":
            if isICEString(argument, minimum: 4) { transport.iceUfrag = String(argument) }
        case "ice-pwd":
            if isICEString(argument, minimum: 22) { transport.icePwd = String(argument) }
        case "setup":
            transport.setup = Setup(rawValue: String(argument))
        case "fingerprint":
            let parts = argument.split(separator: " ")
            guard parts.count == 2, transport.fingerprints.count < 8 else { return }
            let octets = parts[1].split(separator: ":", omittingEmptySubsequences: false)
            guard octets.count <= 64 else { return }
            var digest: [UInt8] = []
            for octet in octets {
                guard octet.utf8.count == 2, octet.utf8.allSatisfy(isHexDigit), let byte = UInt8(octet, radix: 16) else { return }
                digest.append(byte)
            }
            transport.fingerprints.append(Fingerprint(algorithm: parts[0].lowercased(), digest: digest))
        default:
            break
        }
    }

    private static func isHexDigit(_ c: UInt8) -> Bool {
        (48...57).contains(c) || (65...70).contains(c) || (97...102).contains(c)
    }

    private static func isICEString(_ s: Substring, minimum: Int) -> Bool {
        s.utf8.count >= minimum && s.utf8.count <= 256 && s.utf8.allSatisfy { c in
            (48...57).contains(c) || (65...90).contains(c) || (97...122).contains(c) || c == UInt8(ascii: "+") || c == UInt8(ascii: "/")
        }
    }

    /// Mids are copied into the answer, so they must not be able to carry anything else with them.
    private static func isToken(_ s: Substring) -> Bool {
        !s.isEmpty && s.utf8.count <= 64 && s.utf8.allSatisfy { $0 > 32 && $0 < 127 }
    }
}
