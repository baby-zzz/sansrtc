/// SRTP and SRTCP (RFC 3711) with AES128_CM_HMAC_SHA1_80, and with AEAD_AES_128_GCM (RFC 7714).

/// Session keys of one direction and one of RTP or RTCP.
struct SRTPSessionKeys {
    var encryption: [UInt8]
    var authentication: [UInt8]
    var salt: [UInt8]

    /// Key derivation with a derivation rate of zero (RFC 3711 section 4.3). Labels 0 to 2 are RTP, 3 to 5 RTCP.
    static func derive(masterKey: [UInt8], masterSalt: [UInt8], rtcp: Bool, saltLength: Int) -> SRTPSessionKeys? {
        guard masterKey.count == 16, masterSalt.count <= 14, let prf = AESCounterMode(key: masterKey) else { return nil }
        func bytes(label: UInt8, count: Int) -> [UInt8]? {
            // A 96-bit salt is extended with zeros on the right (RFC 7714 section 11).
            var iv = masterSalt + [UInt8](repeating: 0, count: 16 - masterSalt.count)
            iv[7] ^= label
            return prf.apply(iv: iv, to: [UInt8](repeating: 0, count: count))
        }
        let first: UInt8 = rtcp ? 3 : 0
        guard let encryption = bytes(label: first, count: 16), let authentication = bytes(label: first + 1, count: 20),
              let salt = bytes(label: first + 2, count: saltLength) else { return nil }
        return SRTPSessionKeys(encryption: encryption, authentication: authentication, salt: salt)
    }
}

/// An RTP header as far as we need it.
struct RTPHeader: Equatable {
    var marker = false
    var payloadType: UInt8
    var sequence: UInt16
    var timestamp: UInt32
    var ssrc: UInt32
    /// Length of header, CSRC list and extension.
    var length = 12
    var padding = false

    static func parse(_ packet: [UInt8]) -> RTPHeader? {
        var reader = ByteReader(packet)
        guard let first = reader.u8(), first >> 6 == 2, let second = reader.u8(), let sequence = reader.u16(),
              let timestamp = reader.u32(), let ssrc = reader.u32(), reader.take(Int(first & 15) * 4) != nil else { return nil }
        if first & 0x10 != 0 {
            guard reader.u16() != nil, let words = reader.u16(), reader.take(Int(words) * 4) != nil else { return nil }
        }
        return RTPHeader(marker: second & 0x80 != 0, payloadType: second & 0x7F, sequence: sequence, timestamp: timestamp,
                         ssrc: ssrc, length: reader.offset, padding: first & 0x20 != 0)
    }

    func encode() -> [UInt8] {
        var out: [UInt8] = [0x80, (marker ? 0x80 : 0) | payloadType]
        out.put16(sequence)
        out.put32(timestamp)
        out.put32(ssrc)
        return out
    }
}

/// The keys of one direction with the state of its streams.
struct SRTPContext {
    static let maxStreams = 8
    private static let tagLength = 10

    private struct Stream {
        var rolloverCounter: UInt32 = 0
        var highestSequence: UInt16 = 0
        var started = false
        var replay = ReplayWindow()
        var rtcpReplay = ReplayWindow()
    }

    let profile: SRTPProfile
    private let rtp: SRTPSessionKeys, rtcp: SRTPSessionKeys
    private let rtpCipher: AESCounterMode, rtcpCipher: AESCounterMode
    private let rtpAEAD: AEADKey, rtcpAEAD: AEADKey
    private var streams: [UInt32: Stream] = [:]
    private var rtcpIndex: UInt32 = 0

    init?(profile: SRTPProfile, masterKey: [UInt8], masterSalt: [UInt8]) {
        guard masterSalt.count == profile.saltLength,
              let rtp = SRTPSessionKeys.derive(masterKey: masterKey, masterSalt: masterSalt, rtcp: false, saltLength: profile.saltLength),
              let rtcp = SRTPSessionKeys.derive(masterKey: masterKey, masterSalt: masterSalt, rtcp: true, saltLength: profile.saltLength),
              let rtpCipher = AESCounterMode(key: rtp.encryption), let rtcpCipher = AESCounterMode(key: rtcp.encryption) else { return nil }
        self.profile = profile
        self.rtp = rtp
        self.rtcp = rtcp
        self.rtpCipher = rtpCipher
        self.rtcpCipher = rtcpCipher
        rtpAEAD = AEADKey(rtp.encryption)
        rtcpAEAD = AEADKey(rtcp.encryption)
    }

    /// Counter block for AES-CM (RFC 3711 section 4.1.1).
    private static func counterIV(salt: [UInt8], ssrc: UInt32, index: UInt64) -> [UInt8] {
        var iv = salt + [0, 0]
        for i in 0..<4 { iv[4 + i] ^= UInt8(truncatingIfNeeded: ssrc >> (24 - 8 * i)) }
        for i in 0..<6 { iv[8 + i] ^= UInt8(truncatingIfNeeded: index >> (40 - 8 * i)) }
        return iv
    }

    /// Nonce for AES-GCM (RFC 7714 sections 8.1 and 9.1).
    private static func gcmIV(salt: [UInt8], ssrc: UInt32, index: UInt64) -> [UInt8] {
        var iv: [UInt8] = [0, 0]
        iv.put32(ssrc)
        iv.put48(index)
        for i in 0..<12 { iv[i] ^= salt[i] }
        return iv
    }

    private func authenticationTag(_ keys: SRTPSessionKeys, _ data: [UInt8]) -> [UInt8] {
        Array(hmacSHA1(key: keys.authentication, data).prefix(Self.tagLength))
    }

    /// The rollover counter that a received sequence number belongs to (RFC 3711 section 3.3.1); nil if before the start.
    private static func rolloverCounter(_ stream: Stream, _ sequence: UInt16) -> UInt32? {
        guard stream.started else { return 0 }
        let roc = stream.rolloverCounter, highest = Int(stream.highestSequence), s = Int(sequence)
        if highest < 32768 {
            return s - highest > 32768 ? (roc == 0 ? nil : roc - 1) : roc
        }
        return highest - 32768 > s ? roc &+ 1 : roc
    }

    /// Verifies and decrypts; returns the payload without padding. State changes only for authentic packets.
    mutating func unprotect(_ packet: [UInt8]) -> (header: RTPHeader, payload: [UInt8])? {
        guard let header = RTPHeader.parse(packet) else { return nil }
        let known = streams[header.ssrc]
        guard known != nil || streams.count < Self.maxStreams else { return nil }
        var stream = known ?? Stream()
        guard let roc = Self.rolloverCounter(stream, header.sequence) else { return nil }
        let index = UInt64(roc) << 16 | UInt64(header.sequence)
        guard stream.replay.accepts(index) else { return nil }

        var payload: [UInt8]
        switch profile {
        case .aes128CmSha1_80:
            guard packet.count >= header.length + Self.tagLength else { return nil }
            var authenticated = Array(packet.dropLast(Self.tagLength))
            let body = Array(authenticated[header.length...])
            authenticated.put32(roc)
            guard constantTimeEqual(authenticationTag(rtp, authenticated), Array(packet.suffix(Self.tagLength))),
                  let plain = rtpCipher.apply(iv: Self.counterIV(salt: rtp.salt, ssrc: header.ssrc, index: index), to: body) else { return nil }
            payload = plain
        case .aeadAes128Gcm:
            guard let plain = rtpAEAD.open(Array(packet.dropFirst(header.length)), nonce: Self.gcmIV(salt: rtp.salt, ssrc: header.ssrc, index: index),
                                           aad: Array(packet.prefix(header.length))) else { return nil }
            payload = plain
        }

        stream.replay.mark(index)
        if !stream.started || roc > stream.rolloverCounter || (roc == stream.rolloverCounter && header.sequence > stream.highestSequence) {
            stream.rolloverCounter = roc
            stream.highestSequence = header.sequence
            stream.started = true
        }
        streams[header.ssrc] = stream

        if header.padding {
            guard let count = payload.last, count > 0, Int(count) <= payload.count else { return nil }
            payload.removeLast(Int(count))
        }
        return (header, payload)
    }

    /// Protects a packet we send. Sequence numbers of a stream must come in order.
    mutating func protect(_ header: RTPHeader, payload: [UInt8]) -> [UInt8]? {
        var stream = streams[header.ssrc] ?? Stream()
        if stream.started, header.sequence < stream.highestSequence, stream.highestSequence - header.sequence > 32768 {
            stream.rolloverCounter &+= 1
        }
        stream.highestSequence = header.sequence
        stream.started = true
        streams[header.ssrc] = stream
        let index = UInt64(stream.rolloverCounter) << 16 | UInt64(header.sequence)
        var out = header.encode()
        switch profile {
        case .aes128CmSha1_80:
            guard let cipher = rtpCipher.apply(iv: Self.counterIV(salt: rtp.salt, ssrc: header.ssrc, index: index), to: payload) else { return nil }
            out.append(contentsOf: cipher)
            var authenticated = out
            authenticated.put32(stream.rolloverCounter)
            out.append(contentsOf: authenticationTag(rtp, authenticated))
        case .aeadAes128Gcm:
            guard let sealed = rtpAEAD.seal(payload, nonce: Self.gcmIV(salt: rtp.salt, ssrc: header.ssrc, index: index), aad: out) else { return nil }
            out.append(contentsOf: sealed)
        }
        return out
    }

    /// An SRTCP packet (compound RTCP with index and tag) back to plain RTCP.
    mutating func unprotectRTCP(_ packet: [UInt8]) -> [UInt8]? {
        let tag = profile == .aes128CmSha1_80 ? Self.tagLength : 0
        guard packet.count >= 8 + 4 + tag, packet[0] >> 6 == 2 else { return nil }
        var head = ByteReader(Array(packet[4..<8]))
        let trailerStart = packet.count - tag - 4
        var trailer = ByteReader(Array(packet[trailerStart..<(trailerStart + 4)]))
        guard let ssrc = head.u32(), let word = trailer.u32() else { return nil }
        let index = word & 0x7FFF_FFFF
        let encrypted = word & 0x8000_0000 != 0
        let known = streams[ssrc]
        guard known != nil || streams.count < Self.maxStreams else { return nil }
        var stream = known ?? Stream()
        guard stream.rtcpReplay.accepts(UInt64(index)) else { return nil }

        var out = Array(packet[0..<8])
        switch profile {
        case .aes128CmSha1_80:
            guard constantTimeEqual(authenticationTag(rtcp, Array(packet[0..<(trailerStart + 4)])), Array(packet.suffix(tag))) else { return nil }
            let body = Array(packet[8..<trailerStart])
            if encrypted {
                guard let plain = rtcpCipher.apply(iv: Self.counterIV(salt: rtcp.salt, ssrc: ssrc, index: UInt64(index)), to: body) else { return nil }
                out.append(contentsOf: plain)
            } else {
                out.append(contentsOf: body)
            }
        case .aeadAes128Gcm:
            // Unencrypted SRTCP is not used by WebRTC.
            guard encrypted, let plain = rtcpAEAD.open(
                Array(packet[8..<trailerStart]), nonce: Self.gcmIV(salt: rtcp.salt, ssrc: ssrc, index: UInt64(index)),
                aad: Array(packet[0..<8]) + Array(packet[trailerStart...])) else { return nil }
            out.append(contentsOf: plain)
        }
        stream.rtcpReplay.mark(UInt64(index))
        streams[ssrc] = stream
        return out
    }

    mutating func protectRTCP(_ packet: [UInt8]) -> [UInt8]? {
        guard packet.count >= 8 else { return nil }
        var head = ByteReader(Array(packet[4..<8]))
        guard let ssrc = head.u32() else { return nil }
        rtcpIndex = (rtcpIndex &+ 1) & 0x7FFF_FFFF
        var trailer: [UInt8] = []
        trailer.put32(rtcpIndex | 0x8000_0000)
        var out = Array(packet[0..<8])
        let body = Array(packet[8...])
        switch profile {
        case .aes128CmSha1_80:
            guard let cipher = rtcpCipher.apply(iv: Self.counterIV(salt: rtcp.salt, ssrc: ssrc, index: UInt64(rtcpIndex)), to: body) else { return nil }
            out.append(contentsOf: cipher)
            out.append(contentsOf: trailer)
            out.append(contentsOf: authenticationTag(rtcp, out))
        case .aeadAes128Gcm:
            guard let sealed = rtcpAEAD.seal(body, nonce: Self.gcmIV(salt: rtcp.salt, ssrc: ssrc, index: UInt64(rtcpIndex)), aad: out + trailer) else { return nil }
            out.append(contentsOf: sealed)
            out.append(contentsOf: trailer)
        }
        return out
    }
}
