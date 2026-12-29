import CryptoKit
import Foundation
import SansRTCAPI

enum SRTPProfile: UInt16, CaseIterable {
    case aes128CmSha1_80 = 0x0001
    case aeadAes128Gcm = 0x0007

    var keyLength: Int { 16 }
    var saltLength: Int { self == .aes128CmSha1_80 ? 14 : 12 }
}

/// Keying material for SRTP (RFC 5764 section 4.2). "local" protects what we send.
struct SRTPKeys {
    var profile: SRTPProfile
    var localKey: [UInt8], localSalt: [UInt8]
    var remoteKey: [UInt8], remoteSalt: [UInt8]
}

enum DTLSSuite {
    static let ecdheEcdsaAes128GcmSha256: UInt16 = 0xC02B
    static let ecdsaSecp256r1Sha256: UInt16 = 0x0403
    static let ecdsaSign: UInt8 = 64
    static let secp256r1: UInt16 = 23
    static let x25519: UInt16 = 29
    enum Extension {
        static let supportedGroups: UInt16 = 10
        static let ecPointFormats: UInt16 = 11
        static let signatureAlgorithms: UInt16 = 13
        static let useSRTP: UInt16 = 14
        static let extendedMasterSecret: UInt16 = 23
        static let renegotiationInfo: UInt16 = 0xFF01
    }
}

enum DTLSAlert {
    static let closeNotify: UInt8 = 0
    static let unexpectedMessage: UInt8 = 10
    static let handshakeFailure: UInt8 = 40
    static let badCertificate: UInt8 = 42
    static let illegalParameter: UInt8 = 47
    static let decodeError: UInt8 = 50
    static let decryptError: UInt8 = 51
    static let protocolVersion: UInt8 = 70
    static let internalError: UInt8 = 80
}

/// A DTLS 1.2 client for one suite, ECDHE-ECDSA-AES128-GCM-SHA256, with mutual certificates, the extended master secret
/// (RFC 7627) required and `use_srtp`. No renegotiation and no resumption.
final class DTLSClient {
    enum Event {
        case connected(SRTPKeys)
        case data([UInt8])
        case closed
        case failed(PeerFailure)
    }

    static let maxDatagram = 1200
    /// Far below the 1 s of RFC 6347: the other side of a WebRTC connection is often not yet listening when the first
    /// ClientHello arrives, and browsers use short timers for the same reason.
    static let firstRetransmitMs: UInt64 = 100
    static let maxRetransmitMs: UInt64 = 6400
    static let handshakeTimeoutMs: UInt64 = 30_000

    private enum State {
        case idle, serverHello, certificate, serverKeyExchange, certificateRequest, serverHelloDone, finished, connected, dead
    }

    /// What is sent again if it gets lost.
    private enum FlightItem {
        case handshake(HandshakeMessage, epoch: UInt16)
        case changeCipherSpec
    }

    private var state = State.idle
    private let identity: SelfSignedCertificate
    private let fingerprints: [SessionDescription.Fingerprint]
    private let offeredProfiles: [SRTPProfile]

    private let clientRandom = SecureRandom.bytes(32)
    private var serverRandom: [UInt8] = []
    private var profile = SRTPProfile.aes128CmSha1_80
    private var serverKey: P256.Signing.PublicKey?
    private var serverShare: [UInt8] = []
    private var group: UInt16 = 0
    private var masterSecret: [UInt8] = []
    private var transcript: [UInt8] = []
    private var cookie: [UInt8] = []
    private var cookieRounds = 0

    private var nextSendSequence: UInt16 = 0
    private var expectedSequence: UInt16 = 0
    private var reassembler = HandshakeReassembler()
    private var recordSequence: [UInt64] = [0, 0]
    private var write: RecordProtection?
    private var read: RecordProtection?
    private var replay = ReplayWindow()
    /// Application data that overtook the server's Finished; delivered only once that is verified.
    private var early: [[UInt8]] = []

    private var flight: [FlightItem] = []
    private var retransmitAt: MonotonicTime?
    private var retransmitMs = DTLSClient.firstRetransmitMs
    private var giveUpAt: MonotonicTime?

    var outbox: [[UInt8]] = []
    var events: [Event] = []

    var isConnected: Bool { state == .connected }
    var deadline: MonotonicTime? { state == .idle || state == .connected || state == .dead ? nil : earliest(retransmitAt, giveUpAt) }

    init(identity: SelfSignedCertificate, fingerprints: [SessionDescription.Fingerprint], profiles: [SRTPProfile] = [.aeadAes128Gcm, .aes128CmSha1_80]) {
        self.identity = identity
        self.fingerprints = fingerprints
        offeredProfiles = profiles
    }

    func start(now: MonotonicTime) {
        guard state == .idle else { return }
        state = .serverHello
        giveUpAt = now.advanced(ms: Self.handshakeTimeoutMs)
        sendClientHello(now)
    }

    func timeout(now: MonotonicTime) {
        guard let deadline, now >= deadline else { return }
        if let giveUpAt, now >= giveUpAt { return fail(.dtls, alert: nil) }
        retransmitMs = min(retransmitMs * 2, Self.maxRetransmitMs)
        transmitFlight(now)
    }

    /// Application data in one record. False before the handshake is done or if it cannot fit a datagram.
    @discardableResult
    func send(_ data: [UInt8]) -> Bool {
        guard state == .connected, data.count <= 16384,
              let record = makeRecord(DTLSRecord.ContentType.applicationData, epoch: 1, data) else { return false }
        outbox.append(record)
        return true
    }

    /// Sends close_notify.
    func close() {
        guard state != .dead else { return }
        if state != .idle { sendAlert(level: 1, DTLSAlert.closeNotify) }
        state = .dead
    }

    // MARK: - Sending

    private func makeRecord(_ type: UInt8, epoch: UInt16, _ payload: [UInt8]) -> [UInt8]? {
        let index = epoch == 0 ? 0 : 1
        let record = DTLSRecord(type: type, epoch: epoch, sequence: recordSequence[index], fragment: payload)
        recordSequence[index] += 1
        if epoch == 0 { return record.encode() }
        return write?.seal(record)?.encode()
    }

    private func sendAlert(level: UInt8, _ description: UInt8) {
        let epoch: UInt16 = write != nil ? 1 : 0
        if let record = makeRecord(DTLSRecord.ContentType.alert, epoch: epoch, [level, description]) { outbox.append(record) }
    }

    private func fail(_ reason: PeerFailure, alert: UInt8?) {
        guard state != .dead else { return }
        if let alert { sendAlert(level: 2, alert) }
        state = .dead
        events.append(.failed(reason))
    }

    private func newMessage(_ type: UInt8, _ body: [UInt8]) -> HandshakeMessage {
        defer { nextSendSequence += 1 }
        return HandshakeMessage(type: type, sequence: nextSendSequence, body: body)
    }

    private func sendFlight(_ items: [FlightItem], now: MonotonicTime) {
        flight = items
        retransmitMs = Self.firstRetransmitMs
        transmitFlight(now)
    }

    /// Packs the flight into datagrams, fragmenting messages that do not fit. New record numbers every time.
    private func transmitFlight(_ now: MonotonicTime) {
        retransmitAt = now.advanced(ms: retransmitMs)
        var datagram: [UInt8] = []
        func add(_ record: [UInt8]?) {
            guard let record else { return }
            if datagram.count + record.count > Self.maxDatagram, !datagram.isEmpty {
                outbox.append(datagram)
                datagram = []
            }
            datagram.append(contentsOf: record)
        }
        for item in flight {
            switch item {
            case .changeCipherSpec:
                add(makeRecord(DTLSRecord.ContentType.changeCipherSpec, epoch: 0, [1]))
            case let .handshake(message, epoch):
                let room = Self.maxDatagram - DTLSRecord.headerLength - HandshakeMessage.headerLength - RecordProtection.overhead
                var offset = 0
                repeat {
                    let length = min(room, message.body.count - offset)
                    add(makeRecord(DTLSRecord.ContentType.handshake, epoch: epoch, message.fragment(offset: offset, length: length)))
                    offset += length
                } while offset < message.body.count
            }
        }
        if !datagram.isEmpty { outbox.append(datagram) }
    }

    private func sendClientHello(_ now: MonotonicTime) {
        var body: [UInt8] = []
        body.put16(DTLSRecord.version12)
        body.append(contentsOf: clientRandom)
        body.putVector8([])
        body.putVector8(cookie)
        var suites: [UInt8] = []
        suites.put16(DTLSSuite.ecdheEcdsaAes128GcmSha256)
        body.putVector16(suites)
        body.putVector8([0])

        var extensions: [UInt8] = []
        func add(_ type: UInt16, _ data: [UInt8]) {
            extensions.put16(type)
            extensions.putVector16(data)
        }
        var groups: [UInt8] = []
        groups.put16(DTLSSuite.x25519)
        groups.put16(DTLSSuite.secp256r1)
        var wrapped: [UInt8] = []
        wrapped.putVector16(groups)
        add(DTLSSuite.Extension.supportedGroups, wrapped)
        add(DTLSSuite.Extension.ecPointFormats, [1, 0])
        add(DTLSSuite.Extension.signatureAlgorithms, [0, 2, 0x04, 0x03])
        add(DTLSSuite.Extension.extendedMasterSecret, [])
        add(DTLSSuite.Extension.renegotiationInfo, [0])
        var profiles: [UInt8] = []
        for profile in offeredProfiles { profiles.put16(profile.rawValue) }
        var srtp: [UInt8] = []
        srtp.putVector16(profiles)
        srtp.putVector8([])
        add(DTLSSuite.Extension.useSRTP, srtp)
        body.putVector16(extensions)

        let message = newMessage(HandshakeType.clientHello, body)
        // The transcript starts with the last ClientHello.
        transcript = message.transcriptBytes
        sendFlight([.handshake(message, epoch: 0)], now: now)
    }

    // MARK: - Receiving

    func receive(_ datagram: [UInt8], now: MonotonicTime) {
        for record in DTLSRecord.parse(datagram) {
            if state == .dead || state == .idle { return }
            switch record.epoch {
            case 0:
                // Nothing unprotected counts once the connection stands.
                if state != .connected { handle(record.type, record.fragment, epoch: 0, now: now) }
            case 1:
                guard let read, replay.accepts(record.sequence), let plain = read.open(record) else { continue }
                replay.mark(record.sequence)
                handle(record.type, plain, epoch: 1, now: now)
            default:
                continue
            }
        }
    }

    private func handle(_ type: UInt8, _ payload: [UInt8], epoch: UInt16, now: MonotonicTime) {
        switch type {
        case DTLSRecord.ContentType.handshake:
            guard state != .connected, let fragments = HandshakeFragment.parse(payload) else { return }
            var retransmitted = false
            for fragment in fragments {
                // Finished is protected, everything else is not.
                guard (fragment.type == HandshakeType.finished) == (epoch == 1) else { continue }
                if state == .serverHello, fragment.type == HandshakeType.helloVerifyRequest || fragment.type == HandshakeType.serverHello {
                    // Where the server's numbering starts depends on whether it sent a HelloVerifyRequest.
                    if fragment.sequence < 8 { reassembler.add(fragment, expected: fragment.sequence) }
                } else {
                    // The server repeating the end of its flight means it has not got ours.
                    if state == .finished, fragment.type == HandshakeType.serverHelloDone { retransmitted = true }
                    reassembler.add(fragment, expected: expectedSequence)
                }
            }
            if retransmitted { transmitFlight(now) }
            process(now)
        case DTLSRecord.ContentType.alert:
            guard payload.count == 2 else { return }
            if payload[1] == DTLSAlert.closeNotify {
                sendAlert(level: 1, DTLSAlert.closeNotify)
                let wasConnected = state == .connected
                state = .dead
                events.append(wasConnected ? .closed : .failed(.dtls))
            } else if payload[0] == 2 {
                fail(.dtls, alert: nil)
            }
        case DTLSRecord.ContentType.applicationData:
            guard epoch == 1 else { break }
            if state == .connected {
                events.append(.data(payload))
            } else if state == .finished, early.count < 8 {
                early.append(payload)
            }
        default:
            // ChangeCipherSpec carries nothing we need: the epoch of the records says the same.
            break
        }
    }

    private func process(_ now: MonotonicTime) {
        while state != .dead, state != .connected {
            if state == .serverHello {
                if let hello = reassembler.takeAny(type: HandshakeType.serverHello) {
                    expectedSequence = hello.sequence &+ 1
                    reassembler.discard(before: expectedSequence)
                    transcript.append(contentsOf: hello.transcriptBytes)
                    serverHello(hello.body)
                } else if let verify = reassembler.takeAny(type: HandshakeType.helloVerifyRequest) {
                    helloVerifyRequest(verify.body, now)
                } else {
                    return
                }
                continue
            }
            guard let message = reassembler.take(expectedSequence) else { return }
            expectedSequence &+= 1
            let expected: UInt8 =
                switch state {
                case .certificate: HandshakeType.certificate
                case .serverKeyExchange: HandshakeType.serverKeyExchange
                case .certificateRequest: HandshakeType.certificateRequest
                case .serverHelloDone: HandshakeType.serverHelloDone
                case .finished: HandshakeType.finished
                default: 0
                }
            guard message.type == expected else { return fail(.dtls, alert: DTLSAlert.unexpectedMessage) }
            if message.type != HandshakeType.finished { transcript.append(contentsOf: message.transcriptBytes) }
            switch state {
            case .certificate: certificate(message.body)
            case .serverKeyExchange: serverKeyExchange(message.body)
            case .certificateRequest: certificateRequest(message.body)
            case .serverHelloDone:
                guard message.body.isEmpty else { return fail(.dtls, alert: DTLSAlert.decodeError) }
                sendClientFlight(now)
            case .finished: finished(message)
            default: return
            }
        }
    }

    private func helloVerifyRequest(_ body: [UInt8], _ now: MonotonicTime) {
        var reader = ByteReader(body)
        guard reader.u16() != nil, let newCookie = reader.vector8(), reader.isAtEnd else { return }
        guard newCookie != cookie, cookieRounds < 3 else { return }
        cookie = newCookie
        cookieRounds += 1
        sendClientHello(now)
    }

    private func serverHello(_ body: [UInt8]) {
        var reader = ByteReader(body)
        guard let version = reader.u16(), let random = reader.take(32), let session = reader.vector8(), session.count <= 32,
              let suite = reader.u16(), let compression = reader.u8(), let extensions = reader.vector16(), reader.isAtEnd else {
            return fail(.dtls, alert: DTLSAlert.decodeError)
        }
        guard version == DTLSRecord.version12 else { return fail(.dtls, alert: DTLSAlert.protocolVersion) }
        guard suite == DTLSSuite.ecdheEcdsaAes128GcmSha256, compression == 0 else {
            return fail(.dtls, alert: DTLSAlert.illegalParameter)
        }
        serverRandom = random
        var list = ByteReader(extensions)
        var seen = Set<UInt16>()
        var chosen: SRTPProfile?
        while !list.isAtEnd {
            guard let type = list.u16(), let data = list.vector16(), seen.insert(type).inserted else {
                return fail(.dtls, alert: DTLSAlert.decodeError)
            }
            switch type {
            case DTLSSuite.Extension.useSRTP:
                var srtp = ByteReader(data)
                guard let profiles = srtp.vector16(), profiles.count == 2, srtp.vector8()?.isEmpty == true else {
                    return fail(.dtls, alert: DTLSAlert.illegalParameter)
                }
                chosen = SRTPProfile(rawValue: UInt16(profiles[0]) << 8 | UInt16(profiles[1]))
            case DTLSSuite.Extension.renegotiationInfo:
                guard data == [0] else { return fail(.dtls, alert: DTLSAlert.handshakeFailure) }
            default:
                break
            }
        }
        guard seen.contains(DTLSSuite.Extension.extendedMasterSecret), let chosen, offeredProfiles.contains(chosen) else {
            return fail(.dtls, alert: DTLSAlert.handshakeFailure)
        }
        profile = chosen
        state = .certificate
    }

    private func certificate(_ body: [UInt8]) {
        var reader = ByteReader(body)
        guard let list = reader.vector24(), reader.isAtEnd else { return fail(.dtls, alert: DTLSAlert.decodeError) }
        var certificates = ByteReader(list)
        guard let leaf = certificates.vector24(), !leaf.isEmpty else { return fail(.fingerprint, alert: DTLSAlert.badCertificate) }
        guard matchesFingerprint(leaf) else { return fail(.fingerprint, alert: DTLSAlert.badCertificate) }
        guard let key = p256PublicKey(ofCertificate: leaf) else { return fail(.dtls, alert: DTLSAlert.badCertificate) }
        serverKey = key
        state = .serverKeyExchange
    }

    /// The certificate must match one of the fingerprints of the strongest hash in the offer (RFC 8122 section 5).
    private func matchesFingerprint(_ certificate: [UInt8]) -> Bool {
        for algorithm in ["sha-512", "sha-384", "sha-256"] {
            let candidates = fingerprints.filter { $0.algorithm == algorithm }
            if candidates.isEmpty { continue }
            let digest: [UInt8] =
                switch algorithm {
                case "sha-512": Array(SHA512.hash(data: certificate))
                case "sha-384": Array(SHA384.hash(data: certificate))
                default: sha256(certificate)
                }
            return candidates.contains { constantTimeEqual($0.digest, digest) }
        }
        return false
    }

    private func serverKeyExchange(_ body: [UInt8]) {
        var reader = ByteReader(body)
        guard let curveType = reader.u8(), let named = reader.u16(), let share = reader.vector8() else {
            return fail(.dtls, alert: DTLSAlert.decodeError)
        }
        let parameters = Array(body.prefix(reader.offset))
        guard let algorithm = reader.u16(), let signature = reader.vector16(), reader.isAtEnd else {
            return fail(.dtls, alert: DTLSAlert.decodeError)
        }
        guard curveType == 3, algorithm == DTLSSuite.ecdsaSecp256r1Sha256,
              named == DTLSSuite.x25519 && share.count == 32 || named == DTLSSuite.secp256r1 && share.count == 65 else {
            return fail(.dtls, alert: DTLSAlert.illegalParameter)
        }
        guard let serverKey, let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature),
              serverKey.isValidSignature(parsed, for: clientRandom + serverRandom + parameters) else {
            return fail(.dtls, alert: DTLSAlert.decryptError)
        }
        group = named
        serverShare = share
        state = .certificateRequest
    }

    private func certificateRequest(_ body: [UInt8]) {
        var reader = ByteReader(body)
        guard let types = reader.vector8(), let algorithms = reader.vector16(), algorithms.count % 2 == 0,
              reader.vector16() != nil, reader.isAtEnd else { return fail(.dtls, alert: DTLSAlert.decodeError) }
        let offersOurs = stride(from: 0, to: algorithms.count, by: 2).contains {
            UInt16(algorithms[$0]) << 8 | UInt16(algorithms[$0 + 1]) == DTLSSuite.ecdsaSecp256r1Sha256
        }
        guard types.contains(DTLSSuite.ecdsaSign), offersOurs else { return fail(.dtls, alert: DTLSAlert.handshakeFailure) }
        state = .serverHelloDone
    }

    /// Our ephemeral share and the premaster secret.
    private func keyAgreement() -> (share: [UInt8], secret: [UInt8])? {
        if group == DTLSSuite.x25519 {
            let mine = Curve25519.KeyAgreement.PrivateKey()
            guard let theirs = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverShare),
                  let shared = try? mine.sharedSecretFromKeyAgreement(with: theirs) else { return nil }
            let secret = shared.withUnsafeBytes { Array($0) }
            // A low-order point gives all zeros (RFC 8422 section 5.11).
            guard secret.contains(where: { $0 != 0 }) else { return nil }
            return (Array(mine.publicKey.rawRepresentation), secret)
        }
        let mine = P256.KeyAgreement.PrivateKey()
        guard let theirs = try? P256.KeyAgreement.PublicKey(x963Representation: serverShare),
              let shared = try? mine.sharedSecretFromKeyAgreement(with: theirs) else { return nil }
        return (Array(mine.publicKey.x963Representation), shared.withUnsafeBytes { Array($0) })
    }

    private func sendClientFlight(_ now: MonotonicTime) {
        guard let agreement = keyAgreement() else { return fail(.dtls, alert: DTLSAlert.illegalParameter) }

        var entry: [UInt8] = []
        entry.putVector24(identity.der)
        var certificateBody: [UInt8] = []
        certificateBody.putVector24(entry)
        let certificate = newMessage(HandshakeType.certificate, certificateBody)
        transcript.append(contentsOf: certificate.transcriptBytes)

        var exchangeBody: [UInt8] = []
        exchangeBody.putVector8(agreement.share)
        let exchange = newMessage(HandshakeType.clientKeyExchange, exchangeBody)
        transcript.append(contentsOf: exchange.transcriptBytes)

        // Extended master secret (RFC 7627): bound to everything up to and including ClientKeyExchange.
        masterSecret = tlsPRF(secret: agreement.secret, label: "extended master secret", seed: sha256(transcript), length: 48)

        guard let signature = try? identity.key.signature(for: transcript) else { return fail(.internalError, alert: DTLSAlert.internalError) }
        var verifyBody: [UInt8] = []
        verifyBody.put16(DTLSSuite.ecdsaSecp256r1Sha256)
        verifyBody.putVector16(Array(signature.derRepresentation))
        let verify = newMessage(HandshakeType.certificateVerify, verifyBody)
        transcript.append(contentsOf: verify.transcriptBytes)

        let block = tlsPRF(secret: masterSecret, label: "key expansion", seed: serverRandom + clientRandom, length: 40)
        write = RecordProtection(key: Array(block[0..<16]), iv: Array(block[32..<36]))
        read = RecordProtection(key: Array(block[16..<32]), iv: Array(block[36..<40]))

        let done = newMessage(HandshakeType.finished,
                              tlsPRF(secret: masterSecret, label: "client finished", seed: sha256(transcript), length: 12))
        transcript.append(contentsOf: done.transcriptBytes)

        state = .finished
        sendFlight([.handshake(certificate, epoch: 0), .handshake(exchange, epoch: 0), .handshake(verify, epoch: 0),
                    .changeCipherSpec, .handshake(done, epoch: 1)], now: now)
    }

    private func finished(_ message: HandshakeMessage) {
        let expected = tlsPRF(secret: masterSecret, label: "server finished", seed: sha256(transcript), length: 12)
        guard constantTimeEqual(expected, message.body) else { return fail(.dtls, alert: DTLSAlert.decryptError) }
        state = .connected
        flight = []
        retransmitAt = nil
        transcript = []

        let k = profile.keyLength, s = profile.saltLength
        let material = tlsPRF(secret: masterSecret, label: "EXTRACTOR-dtls_srtp", seed: clientRandom + serverRandom, length: 2 * (k + s))
        masterSecret = []
        events.append(.connected(SRTPKeys(
            profile: profile,
            localKey: Array(material[0..<k]), localSalt: Array(material[2 * k..<2 * k + s]),
            remoteKey: Array(material[k..<2 * k]), remoteSalt: Array(material[2 * k + s..<2 * (k + s)]))))
        for data in early { events.append(.data(data)) }
        early = []
    }
}
