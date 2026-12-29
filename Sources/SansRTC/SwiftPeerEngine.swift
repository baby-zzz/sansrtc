import Foundation
@_exported import SansRTCAPI

/// ``PeerEngine`` in Swift: ICE, DTLS 1.2, SRTP and SCTP data channels, without any networking or clock of its own.
public final class SwiftPeerEngine: PeerEngine {
    private static let maxDatagram = 16 * 1024
    private static let maxQueuedPackets = 4096
    private static let maxAudioPayload = 1150
    private static let reportIntervalMs: UInt64 = 5_000

    private let configuration: PeerConfiguration
    /// SRTP protection profiles offered, best first. For interoperability tests; set before ``answer(offer:now:)``.
    @_spi(Testing) public var srtpProfiles = ["gcm", "sha1"]
    private let certificate: SelfSignedCertificate
    private let ice = ICEAgent()
    private var negotiation: Negotiation?
    private var dtls: DTLSClient?
    private var sctp: SCTPAssociation?

    private var inbound: SRTPContext?, outbound: SRTPContext?
    private var statistics: [UInt32: ReceptionStatistics] = [:]
    private var reportAt: MonotonicTime?
    private let ssrc = SecureRandom.u32()
    private let cname = SecureRandom.token(16)
    private var audioSequence = UInt16.random(in: 0...0x7FFF)

    private var selected: ICEAgent.Path?
    /// The owner's spelling of addresses, so that we hand back what we were given.
    private var endpoints: [TransportAddress: Endpoint] = [:]
    private var output: [PeerOutput] = []
    private var outputHead = 0
    private var queuedPackets = 0
    private var dead = false
    private var connected = false
    private var lastTime = MonotonicTime(nanoseconds: 0)

    public init(_ configuration: PeerConfiguration, now: MonotonicTime) throws {
        self.configuration = configuration
        guard let certificate = SelfSignedCertificate() else { throw PeerFailure.internalError }
        self.certificate = certificate
    }

    public func answer(offer: String, now: MonotonicTime) throws -> String {
        // There is no renegotiation.
        guard !dead, negotiation == nil, let description = SessionDescription.parse(offer) else { throw PeerFailure.badOffer }
        let negotiation = try Negotiation(offer: description, configuration: configuration)
        self.negotiation = negotiation
        let profiles = srtpProfiles.compactMap { ["gcm": SRTPProfile.aeadAes128Gcm, "sha1": .aes128CmSha1_80][$0] }
        dtls = DTLSClient(identity: certificate, fingerprints: negotiation.remoteFingerprints, profiles: profiles)
        if let data = negotiation.data {
            sctp = SCTPAssociation(remotePort: data.remotePort, remoteMaxMessageSize: data.remoteMaxMessageSize)
        }
        ice.start(remoteUfrag: negotiation.remoteUfrag, remotePwd: negotiation.remotePwd, now: now)
        for candidate in negotiation.remoteCandidates { ice.addRemoteCandidate(candidate, now: now) }
        pump(now)
        return negotiation.answer(Negotiation.Local(
            sessionID: SecureRandom.u64(), ufrag: ice.localUfrag, pwd: ice.localPwd, fingerprint: certificate.fingerprint,
            ssrc: ssrc, cname: cname, candidates: ice.candidateLines))
    }

    public func addRemoteCandidate(_ candidate: String, now: MonotonicTime) {
        guard !dead else { return }
        ice.addRemoteCandidate(candidate, now: now)
        pump(now)
    }

    public func addLocalCandidate(_ candidate: LocalCandidate, now: MonotonicTime) {
        guard !dead, let base = Self.address(candidate.base) else { return }
        if endpoints.count < 32 { endpoints[base] = candidate.base }
        ice.addLocalCandidate(candidate, now: now)
        pump(now)
    }

    public func receive(_ datagram: Data, from remote: Endpoint, to local: Endpoint, now: MonotonicTime) {
        guard !dead, let first = datagram.first, datagram.count <= Self.maxDatagram,
              let localAddress = Self.address(local), let remoteAddress = Self.address(remote) else { return }
        let path = ICEAgent.Path(local: localAddress, remote: remoteAddress)
        switch first {
        case 0...3:
            ice.receive([UInt8](datagram), on: path, now: now)
            if ice.isValidated(path), endpoints.count < 256, endpoints[remoteAddress] == nil { endpoints[remoteAddress] = remote }
        case 20...63:
            guard ice.isValidated(path) else { return }
            dtls?.receive([UInt8](datagram), now: now)
        case 128...191:
            guard ice.isValidated(path) else { return }
            media([UInt8](datagram), now: now)
        default:
            return
        }
        pump(now)
    }

    public func timeout(now: MonotonicTime) {
        guard !dead else { return }
        ice.timeout(now: now)
        dtls?.timeout(now: now)
        sctp?.timeout(now: now)
        if let at = reportAt, now >= at { sendReport(now) }
        pump(now)
    }

    public func poll(now: MonotonicTime) -> PeerOutput {
        if outputHead >= output.count, !dead {
            // What `send` queued goes on the wire here, where the time is known.
            sctp?.flush(now: now)
            pump(now)
        }
        if outputHead < output.count {
            let next = output[outputHead]
            outputHead += 1
            if case .send = next { queuedPackets -= 1 }
            if outputHead == output.count {
                output.removeAll(keepingCapacity: true)
                outputHead = 0
            }
            return next
        }
        if dead { return .wait(until: nil) }
        return .wait(until: earliest(ice.deadline, dtls?.deadline, sctp?.deadline, reportAt))
    }

    public func send(_ message: ChannelMessage, on channel: ChannelID) -> Bool {
        // The time only matters for channels with a lifetime, which runs from the last time we were told.
        guard !dead, connected else { return false }
        return sctp?.send(message, on: channel, now: lastTime) ?? false
    }

    public func sendAudio(_ payload: Data, rtpTime: UInt32, now: MonotonicTime) -> Bool {
        guard !dead, connected, let audio = negotiation?.audio, audio.sends, let codec = audio.codecs.first,
              !payload.isEmpty, payload.count <= Self.maxAudioPayload else { return false }
        let header = RTPHeader(payloadType: codec.payloadType, sequence: audioSequence, timestamp: rtpTime, ssrc: ssrc)
        guard let packet = outbound?.protect(header, payload: [UInt8](payload)) else { return false }
        audioSequence &+= 1
        transmit(packet)
        return true
    }

    public func close(now: MonotonicTime) {
        guard !dead else { return }
        sctp?.shutdown(now: now)
        drainData()
        dtls?.close()
        drainTransport()
        dead = true
        output.append(.event(.closed))
    }

    // MARK: - Inside

    private static func address(_ endpoint: Endpoint) -> TransportAddress? {
        IPAddress(endpoint.address).map { TransportAddress(ip: $0, port: endpoint.port) }
    }

    private func endpoint(_ address: TransportAddress) -> Endpoint {
        endpoints[address] ?? Endpoint(address: address.ip.text, port: address.port)
    }

    private func transmit(_ bytes: [UInt8], on path: ICEAgent.Path? = nil) {
        // An owner who does not poll loses packets, not memory.
        guard let path = path ?? selected, queuedPackets < Self.maxQueuedPackets else { return }
        queuedPackets += 1
        output.append(.send(Data(bytes), from: endpoint(path.local), to: endpoint(path.remote)))
    }

    private func drainData() {
        guard let sctp else { return }
        for packet in sctp.outbox { dtls?.send(packet) }
        sctp.outbox = []
    }

    private func drainTransport() {
        guard let dtls else { return }
        for datagram in dtls.outbox { transmit(datagram) }
        dtls.outbox = []
    }

    private func fail(_ reason: PeerFailure) {
        guard !dead else { return }
        drainData()
        drainTransport()
        dead = true
        output.append(.event(.failed(reason)))
    }

    /// Moves what one layer produced to the next one, until nothing is left.
    private func pump(_ now: MonotonicTime) {
        lastTime = max(lastTime, now)
        var busy = true
        while busy, !dead {
            busy = false
            for packet in ice.outbox { transmit(packet.bytes, on: packet.path) }
            ice.outbox = []
            if !ice.events.isEmpty {
                busy = true
                iceEvent(ice.events.removeFirst(), now)
                continue
            }
            if let dtls, !dtls.events.isEmpty {
                busy = true
                drainTransport()
                dtlsEvent(dtls.events.removeFirst(), now)
                continue
            }
            drainData()
            drainTransport()
            if let sctp, !sctp.events.isEmpty {
                busy = true
                let events = sctp.events
                sctp.events = []
                for event in events where !dead { sctpEvent(event) }
            }
        }
    }

    private func iceEvent(_ event: ICEAgent.Event, _ now: MonotonicTime) {
        switch event {
        case let .localCandidate(line):
            output.append(.event(.localCandidate(line)))
        case let .selected(path):
            selected = path
            dtls?.start(now: now)
        case .disconnected:
            if connected { output.append(.event(.disconnected)) }
        case .reconnected:
            if connected { output.append(.event(.connected)) }
        case .failed:
            fail(.ice)
        }
    }

    private func dtlsEvent(_ event: DTLSClient.Event, _ now: MonotonicTime) {
        switch event {
        case let .connected(keys):
            guard let inbound = SRTPContext(profile: keys.profile, masterKey: keys.remoteKey, masterSalt: keys.remoteSalt),
                  let outbound = SRTPContext(profile: keys.profile, masterKey: keys.localKey, masterSalt: keys.localSalt) else {
                return fail(.internalError)
            }
            self.inbound = inbound
            self.outbound = outbound
            connected = true
            output.append(.event(.connected))
            sctp?.start(now: now)
        case let .data(packet):
            sctp?.receive(packet, now: now)
        case .closed:
            drainTransport()
            dead = true
            output.append(.event(.closed))
        case let .failed(reason):
            fail(reason)
        }
    }

    private func sctpEvent(_ event: SCTPAssociation.Event) {
        switch event {
        case let .channelOpened(id, label): output.append(.event(.channelOpened(id, label: label)))
        case let .channelClosed(id): output.append(.event(.channelClosed(id)))
        case let .message(id, message): output.append(.event(.message(id, message)))
        case let .bufferedAmountLow(id): output.append(.event(.bufferedAmountLow(id)))
        case .closed:
            drainData()
            dtls?.close()
            drainTransport()
            dead = true
            output.append(.event(.closed))
        case .failed:
            fail(.sctp)
        }
    }

    // MARK: - Sound

    private func media(_ packet: [UInt8], now: MonotonicTime) {
        guard connected, let audio = negotiation?.audio, packet.count >= 8 else { return }
        // RTP and RTCP on one port are told apart by the second byte (RFC 5761 section 4).
        if (192...223).contains(packet[1]) {
            guard let plain = inbound?.unprotectRTCP(packet) else { return }
            for report in RTCP.senderReports(plain) { statistics[report.ssrc]?.senderReport(ntpMiddle: report.ntpMiddle, now: now) }
            return
        }
        guard let (header, payload) = inbound?.unprotect(packet),
              let codec = audio.codecs.first(where: { $0.payloadType == header.payloadType }) else { return }
        if statistics[header.ssrc] != nil || statistics.count < SRTPContext.maxStreams {
            statistics[header.ssrc, default: ReceptionStatistics()].packet(
                sequence: header.sequence, timestamp: header.timestamp, clockRate: codec.clockRate, now: now)
        }
        if reportAt == nil { reportAt = now.advanced(ms: 1_000) }
        output.append(.event(.audio(codec.codec, payload: Data(payload), rtpTime: header.timestamp, sequence: header.sequence)))
    }

    private func sendReport(_ now: MonotonicTime) {
        reportAt = now.advanced(ms: Self.reportIntervalMs * UInt64.random(in: 500...1500) / 1000)
        var blocks: [[UInt8]] = []
        for key in statistics.keys.sorted() {
            if let block = statistics[key]?.block(ssrc: key, now: now) { blocks.append(block) }
        }
        let report = RTCP.receiverReport(ssrc: ssrc, cname: cname, blocks: blocks)
        if let packet = outbound?.protectRTCP(report) { transmit(packet) }
    }
}
