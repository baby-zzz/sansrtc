import SansRTCAPI

/// What offer and configuration amount to: the transport to use and the content of the answer.
struct Negotiation {
    struct Codec: Equatable {
        var codec: AudioCodec
        var payloadType: UInt8
        var clockRate: Int
    }

    struct Audio {
        /// Index into the offer's media sections.
        var section: Int
        /// Best first, in the order of the configuration.
        var codecs: [Codec]
        var direction: SessionDescription.Direction
        var sends: Bool { direction == .sendrecv || direction == .sendonly }
    }

    struct DataSection {
        var section: Int
        var remotePort: UInt16
        var remoteMaxMessageSize: Int
    }

    let offer: SessionDescription
    var audio: Audio?
    var data: DataSection?
    /// Credentials, fingerprints and candidates of the section that carries the bundle.
    var remoteUfrag = ""
    var remotePwd = ""
    var remoteFingerprints: [SessionDescription.Fingerprint] = []
    var remoteCandidates: [String] = []
    private var accepted: [Int] = []

    static let maxMessageSize = 256 * 1024
    private static let hashLengths = ["sha-256": 32, "sha-384": 48, "sha-512": 64]

    init(offer: SessionDescription, configuration: PeerConfiguration) throws {
        self.offer = offer
        for (index, media) in offer.media.enumerated() {
            guard media.port != 0 || offer.bundle.contains(media.mid ?? "") else { continue }
            if media.kind == "audio", audio == nil, media.proto.hasSuffix("RTP/SAVPF"), media.rtcpMux {
                let codecs = Self.codecs(media, configuration)
                if codecs.isEmpty { continue }
                audio = Audio(section: index, codecs: codecs,
                              direction: Self.direction(media.direction ?? offer.direction ?? .sendrecv, talks: configuration.talks))
                accepted.append(index)
            } else if media.kind == "application", data == nil, media.proto.hasSuffix("DTLS/SCTP"), media.formats.first == "webrtc-datachannel" {
                let size = media.maxMessageSize ?? 65536
                data = DataSection(section: index, remotePort: media.sctpPort ?? 5000,
                                   // 0 means "any size" (RFC 8841).
                                   remoteMaxMessageSize: size == 0 ? Self.maxMessageSize : Int(min(size, UInt64(Self.maxMessageSize))))
                accepted.append(index)
            }
        }
        guard !accepted.isEmpty, !offer.iceLite else { throw PeerFailure.badOffer }
        // One transport only: two accepted sections must be in one BUNDLE group.
        if accepted.count > 1, !accepted.allSatisfy({ offer.bundle.contains(offer.media[$0].mid ?? "") }) {
            throw PeerFailure.badOffer
        }
        // The offerer's transport is that of the first mid of the group (RFC 8843), even if that section is refused.
        let tagged = offer.media.firstIndex { offer.bundle.first != nil && $0.mid == offer.bundle.first } ?? accepted[0]
        let order = [tagged] + accepted
        func first<T>(_ read: (SessionDescription.Transport) -> T?) -> T? {
            for index in order { if let value = read(offer.media[index].transport) { return value } }
            return read(offer.transport)
        }
        guard let ufrag = first({ $0.iceUfrag }), let pwd = first({ $0.icePwd }) else { throw PeerFailure.badOffer }
        remoteUfrag = ufrag
        remotePwd = pwd
        remoteFingerprints = first({ $0.fingerprints.isEmpty ? nil : $0.fingerprints }) ?? []
        remoteFingerprints.removeAll { Self.hashLengths[$0.algorithm] != $0.digest.count }
        guard !remoteFingerprints.isEmpty else { throw PeerFailure.badOffer }
        // We are the DTLS client.
        let setup = first({ $0.setup }) ?? .actpass
        guard setup == .actpass || setup == .passive else { throw PeerFailure.badOffer }
        for index in order where remoteCandidates.isEmpty { remoteCandidates = offer.media[index].candidates }
    }

    private static func codecs(_ media: SessionDescription.Media, _ configuration: PeerConfiguration) -> [Codec] {
        let offered = media.formats.compactMap { UInt8($0) }.filter { $0 < 128 && !(64...95).contains($0) }
        return configuration.audio.compactMap { wanted -> Codec? in
            let (name, rate, channels, staticType): (String, Int, Int, UInt8?) =
                switch wanted {
                case .opus: ("opus", 48000, 2, nil)
                case .pcmu: ("pcmu", 8000, 1, 0)
                case .pcma: ("pcma", 8000, 1, 8)
                }
            for type in offered {
                if let map = media.rtpMaps.first(where: { $0.payloadType == type }) {
                    if map.encoding == name, map.clockRate == rate, map.channels == channels {
                        return Codec(codec: wanted, payloadType: type, clockRate: rate)
                    }
                } else if type == staticType {
                    return Codec(codec: wanted, payloadType: type, clockRate: rate)
                }
            }
            return nil
        }
    }

    private static func direction(_ offered: SessionDescription.Direction, talks: Bool) -> SessionDescription.Direction {
        switch offered {
        case .sendrecv: talks ? .sendrecv : .recvonly
        case .sendonly: .recvonly
        case .recvonly: talks ? .sendonly : .inactive
        case .inactive: .inactive
        }
    }

    struct Local {
        var sessionID: UInt64
        var ufrag: String
        var pwd: String
        /// SHA-256 of our certificate.
        var fingerprint: [UInt8]
        var ssrc: UInt32
        var cname: String
        /// `candidate:` lines known already.
        var candidates: [String]
    }

    func answer(_ local: Local) -> String {
        var lines = ["v=0", "o=- \(local.sessionID >> 2) 2 IN IP4 0.0.0.0", "s=-", "t=0 0"]
        let mids = offer.media.indices.filter { accepted.contains($0) }.compactMap { offer.media[$0].mid }
            .filter { offer.bundle.contains($0) }
        if !mids.isEmpty { lines.append("a=group:BUNDLE " + mids.joined(separator: " ")) }
        lines.append("a=msid-semantic: WMS")
        let fingerprint = "a=fingerprint:sha-256 " + local.fingerprint.map { byte in
            let hex = String(byte, radix: 16, uppercase: true)
            return byte < 16 ? "0" + hex : hex
        }.joined(separator: ":")
        var candidatesWritten = false
        for (index, media) in offer.media.enumerated() {
            let isAudio = audio?.section == index
            let isData = data?.section == index
            if !isAudio && !isData {
                lines.append("m=\(media.kind) 0 \(media.proto) \(media.formats.first ?? "0")")
                lines.append("c=IN IP4 0.0.0.0")
                if let mid = media.mid { lines.append("a=mid:\(mid)") }
                lines.append("a=inactive")
                continue
            }
            if isAudio, let audio {
                lines.append("m=audio 9 \(media.proto) " + audio.codecs.map { String($0.payloadType) }.joined(separator: " "))
                lines.append("c=IN IP4 0.0.0.0")
                lines.append("a=rtcp:9 IN IP4 0.0.0.0")
            } else {
                lines.append("m=application 9 \(media.proto) webrtc-datachannel")
                lines.append("c=IN IP4 0.0.0.0")
            }
            lines.append("a=ice-ufrag:\(local.ufrag)")
            lines.append("a=ice-pwd:\(local.pwd)")
            lines.append("a=ice-options:trickle")
            lines.append(fingerprint)
            lines.append("a=setup:active")
            if let mid = media.mid { lines.append("a=mid:\(mid)") }
            if isAudio, let audio {
                lines.append("a=\(audio.direction.rawValue)")
                lines.append("a=rtcp-mux")
                for codec in audio.codecs {
                    switch codec.codec {
                    case .opus:
                        lines.append("a=rtpmap:\(codec.payloadType) opus/48000/2")
                        lines.append("a=fmtp:\(codec.payloadType) minptime=10;useinbandfec=1")
                    case .pcmu: lines.append("a=rtpmap:\(codec.payloadType) PCMU/8000")
                    case .pcma: lines.append("a=rtpmap:\(codec.payloadType) PCMA/8000")
                    }
                }
                if audio.sends { lines.append("a=ssrc:\(local.ssrc) cname:\(local.cname)") }
            } else {
                lines.append("a=sctp-port:5000")
                lines.append("a=max-message-size:\(Self.maxMessageSize)")
            }
            if !candidatesWritten {
                candidatesWritten = true
                lines.append(contentsOf: local.candidates.map { "a=" + $0 })
            }
        }
        return lines.joined(separator: "\r\n") + "\r\n"
    }
}
