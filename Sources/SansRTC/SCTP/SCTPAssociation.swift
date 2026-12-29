import SansRTCAPI

/// One SCTP association over DTLS (RFC 8261, RFC 9260) with WebRTC data channels (RFC 8831, RFC 8832) and stream
/// reconfiguration (RFC 6525). Channels are opened by the other side.
final class SCTPAssociation {
    enum Event: Equatable {
        case channelOpened(ChannelID, label: String)
        case channelClosed(ChannelID)
        case message(ChannelID, ChannelMessage)
        case bufferedAmountLow(ChannelID)
        case closed
        case failed
    }

    enum State { case closed, cookieWait, cookieEchoed, established, shutdownSent, shutdownReceived, shutdownAckSent, done }

    static let sendBufferSize = 1024 * 1024
    static let lowWaterMark = 256 * 1024
    static let maxQueuedChunks = 8192
    static let maxChannels = 64
    static let heartbeatMs: UInt64 = 30_000
    static let delayedSackMs: UInt64 = 200
    static let maxSetupAttempts = 8

    private enum ProtocolID {
        static let control: UInt32 = 50
        static let text: UInt32 = 51
        static let binary: UInt32 = 53
        static let emptyText: UInt32 = 56
        static let emptyBinary: UInt32 = 57
    }

    private struct Channel {
        var ordered = true
        var maxRetransmits: Int?
        var lifetimeMs: UInt64?
    }

    private struct ResetRequest {
        var sequence: UInt32
        var streams: [UInt16]
        var lastTSN: UInt32
        var sentAt: MonotonicTime
        var attempts = 0
    }

    private(set) var state = State.closed
    private let localPort: UInt16, remotePort: UInt16
    private let remoteMaxMessageSize: Int
    private let localTag: UInt32
    private let initialTSN: UInt32
    private var peerTag: UInt32 = 0
    private let cookieKey = SecureRandom.bytes(32)
    private var peerCookie: [UInt8] = []

    private var sender: SCTPSender
    private var receiver: SCTPReceiver?
    private var channels: [UInt16: Channel] = [:]
    private var sequences: [UInt16: UInt16] = [:]
    private var blocked: Set<UInt16> = []
    private var nextMessage: UInt64 = 0

    private var control: [SCTPChunk] = []
    private var sackNow = false
    private var sackAt: MonotonicTime?
    private var unacknowledgedPackets = 0

    private var setupAt: MonotonicTime?
    private var setupAttempts = 0
    private var heartbeatAt: MonotonicTime?
    private var heartbeatNonce: [UInt8]?
    private var heartbeatErrors = 0

    private var resetPending: [UInt16] = []
    private var resetRequest: ResetRequest?
    private var nextResetSequence: UInt32
    private var peerResetSequence: UInt32 = 0

    var outbox: [[UInt8]] = []
    var events: [Event] = []

    init(localPort: UInt16 = 5000, remotePort: UInt16 = 5000, remoteMaxMessageSize: Int = 65536) {
        self.localPort = localPort
        self.remotePort = remotePort
        self.remoteMaxMessageSize = remoteMaxMessageSize
        localTag = max(1, SecureRandom.u32())
        initialTSN = SecureRandom.u32()
        sender = SCTPSender(initialTSN: initialTSN)
        nextResetSequence = initialTSN
    }

    var isEstablished: Bool { state == .established }
    var testingLocalTag: UInt32 { localTag }

    // MARK: - Setup

    /// Both sides of WebRTC may send INIT; the collision is harmless (RFC 9260 section 5.2).
    func start(now: MonotonicTime) {
        guard state == .closed else { return }
        state = .cookieWait
        setupAttempts = 0
        sendSetup(now)
    }

    private func initParameters() -> [UInt8] {
        var value: [UInt8] = []
        value.put32(localTag)
        value.put32(UInt32(SCTPReceiver.bufferSize))
        value.put16(65535)
        value.put16(65535)
        value.put32(initialTSN)
        value.append(contentsOf: sctpParameter(0xC000, []))
        value.append(contentsOf: sctpParameter(0x8008, [SCTPChunk.Kind.reconfig, SCTPChunk.Kind.forwardTSN]))
        return value
    }

    private func sendSetup(_ now: MonotonicTime) {
        setupAttempts += 1
        setupAt = now.advanced(ms: min(500 << UInt64(min(setupAttempts - 1, 4)), 8000))
        if state == .cookieWait {
            emit([SCTPChunk(type: SCTPChunk.Kind.initiation, value: initParameters())], tag: 0)
        } else {
            emit([SCTPChunk(type: SCTPChunk.Kind.cookieEcho, value: peerCookie)])
        }
    }

    private struct PeerParameters {
        var tag: UInt32
        var window: UInt32
        var initialTSN: UInt32
        var forwardTSN: Bool
        var parameters: [(type: UInt16, value: [UInt8])]
    }

    private func parseInit(_ value: [UInt8]) -> PeerParameters? {
        var reader = ByteReader(value)
        guard let tag = reader.u32(), tag != 0, let window = reader.u32(), let out = reader.u16(), let inbound = reader.u16(),
              out > 0, inbound > 0, let tsn = reader.u32() else { return nil }
        let parameters = sctpParameters(reader.rest())
        let forward = parameters.contains { $0.type == 0xC000 || ($0.type == 0x8008 && $0.value.contains(SCTPChunk.Kind.forwardTSN)) }
        return PeerParameters(tag: tag, window: window, initialTSN: tsn, forwardTSN: forward, parameters: parameters)
    }

    private func apply(tag: UInt32, window: UInt32, initialTSN: UInt32, forwardTSN: Bool) {
        peerTag = tag
        receiver = SCTPReceiver(peerInitialTSN: initialTSN)
        sender.setPeerWindow(window)
        sender.forwardTSNSupported = forwardTSN
        peerResetSequence = initialTSN
    }

    private func establish(_ now: MonotonicTime) {
        state = .established
        setupAt = nil
        peerCookie = []
        heartbeatAt = now.advanced(ms: Self.heartbeatMs)
    }

    private func initiationReceived(_ value: [UInt8]) {
        guard state != .done, let peer = parseInit(value), receiver == nil || peer.tag == peerTag else { return }
        // Everything we need to remember goes into the cookie.
        var cookie: [UInt8] = []
        cookie.put32(peer.tag)
        cookie.put32(peer.window)
        cookie.put32(peer.initialTSN)
        cookie.put8(peer.forwardTSN ? 1 : 0)
        cookie.append(contentsOf: hmacSHA256(key: cookieKey, cookie))
        let answer = initParameters() + sctpParameter(7, cookie)
        emit([SCTPChunk(type: SCTPChunk.Kind.initiationAck, value: answer)], tag: peer.tag)
    }

    private func initiationAckReceived(_ value: [UInt8], _ now: MonotonicTime) {
        guard state == .cookieWait, let peer = parseInit(value),
              let cookie = peer.parameters.first(where: { $0.type == 7 })?.value, cookie.count <= 1000 else { return }
        apply(tag: peer.tag, window: peer.window, initialTSN: peer.initialTSN, forwardTSN: peer.forwardTSN)
        peerCookie = cookie
        state = .cookieEchoed
        setupAttempts = 0
        sendSetup(now)
    }

    private func cookieEchoReceived(_ cookie: [UInt8], _ now: MonotonicTime) {
        guard cookie.count == 45, constantTimeEqual(hmacSHA256(key: cookieKey, Array(cookie.prefix(13))), Array(cookie.suffix(32))) else { return }
        var reader = ByteReader(cookie)
        guard let tag = reader.u32(), let window = reader.u32(), let tsn = reader.u32(), let forward = reader.u8() else { return }
        switch state {
        case .closed, .cookieWait:
            apply(tag: tag, window: window, initialTSN: tsn, forwardTSN: forward == 1)
            establish(now)
        case .cookieEchoed:
            guard tag == peerTag else { return }
            establish(now)
        case .established:
            guard tag == peerTag else { return }
        default:
            return
        }
        control.append(SCTPChunk(type: SCTPChunk.Kind.cookieAck))
    }

    /// Opens a channel from this side. The engine never does (a viewer is given its channels); the tests do.
    func openChannel(stream: UInt16, label: String, ordered: Bool = true, maxRetransmits: Int? = nil, now: MonotonicTime) {
        var message: [UInt8] = [0x03, (ordered ? 0 : 0x80) | (maxRetransmits == nil ? 0 : 1)]
        message.put16(0)
        message.put32(UInt32(maxRetransmits ?? 0))
        message.put16(UInt16(truncatingIfNeeded: label.utf8.count))
        message.put16(0)
        message.append(contentsOf: label.utf8)
        channels[stream] = Channel(ordered: ordered, maxRetransmits: maxRetransmits)
        enqueue(stream: stream, protocolID: ProtocolID.control, data: message, channel: Channel(), now: now)
        flush(now: now)
    }

    /// Closes a channel from this side. Not reachable through `PeerEngine`; the tests use it.
    func closeChannel(stream: UInt16, now: MonotonicTime) {
        guard channels.removeValue(forKey: stream) != nil else { return }
        closeOutgoing([stream])
        flush(now: now)
    }

    // MARK: - Receiving

    func receive(_ bytes: [UInt8], now: MonotonicTime) {
        guard state != .done, let packet = SCTPPacket.decode(bytes), packet.sourcePort == remotePort,
              packet.destinationPort == localPort, let first = packet.chunks.first else { return }
        // Verification tag rules (RFC 9260 section 8.5).
        if first.type == SCTPChunk.Kind.initiation {
            guard packet.verificationTag == 0, packet.chunks.count == 1 else { return }
        } else if (first.type == SCTPChunk.Kind.abort || first.type == SCTPChunk.Kind.shutdownComplete) && first.flags & 1 != 0 {
            guard peerTag != 0, packet.verificationTag == peerTag else { return }
        } else {
            guard packet.verificationTag == localTag else { return }
        }
        var hadData = false
        for chunk in packet.chunks {
            if state == .done { break }
            switch chunk.type {
            case SCTPChunk.Kind.data:
                if receiver != nil, state != .cookieWait { hadData = true }
                dataReceived(chunk, now)
            case SCTPChunk.Kind.initiation: initiationReceived(chunk.value)
            case SCTPChunk.Kind.initiationAck: initiationAckReceived(chunk.value, now)
            case SCTPChunk.Kind.cookieEcho: cookieEchoReceived(chunk.value, now)
            case SCTPChunk.Kind.cookieAck:
                if state == .cookieEchoed { establish(now) }
            case SCTPChunk.Kind.sack:
                sender.acknowledge(chunk.value, now: now)
                bufferDrained()
            case SCTPChunk.Kind.heartbeat:
                // Echoed as it came; one that would not fit a packet is not a heartbeat we answer.
                if chunk.value.count <= 256, control.count < 16 {
                    control.append(SCTPChunk(type: SCTPChunk.Kind.heartbeatAck, value: chunk.value))
                }
            case SCTPChunk.Kind.heartbeatAck:
                if let nonce = heartbeatNonce, chunk.value == sctpParameter(1, nonce) {
                    heartbeatNonce = nil
                    heartbeatErrors = 0
                }
            case SCTPChunk.Kind.abort:
                finish(.failed)
            case SCTPChunk.Kind.shutdown:
                shutdownReceived(chunk.value, now)
            case SCTPChunk.Kind.shutdownAck:
                if state == .shutdownSent || state == .shutdownAckSent {
                    emit([SCTPChunk(type: SCTPChunk.Kind.shutdownComplete)])
                    finish(.closed)
                }
            case SCTPChunk.Kind.shutdownComplete:
                if state == .shutdownAckSent { finish(.closed) }
            case SCTPChunk.Kind.error:
                break
            case SCTPChunk.Kind.reconfig:
                if state == .established { reconfigReceived(chunk.value, now) }
            case SCTPChunk.Kind.forwardTSN:
                if receiver != nil {
                    let messages = receiver!.forward(chunk.value)
                    messages.forEach(deliver)
                    sackNow = true
                }
            default:
                // The two high bits say whether to go on after an unknown chunk (RFC 9260 section 3.2).
                if chunk.type & 0x80 == 0 {
                    flush(now: now)
                    return
                }
            }
        }
        if hadData {
            unacknowledgedPackets += 1
            if unacknowledgedPackets >= 2 || receiver?.hasGaps == true {
                sackNow = true
            } else if sackAt == nil {
                sackAt = now.advanced(ms: Self.delayedSackMs)
            }
        }
        flush(now: now)
    }

    private func dataReceived(_ chunk: SCTPChunk, _ now: MonotonicTime) {
        // Data may overtake the COOKIE-ACK.
        if state == .cookieEchoed { establish(now) }
        guard state == .established || state == .shutdownSent, receiver != nil else { return }
        switch receiver!.data(flags: chunk.flags, value: chunk.value) {
        case .duplicate, .dropped:
            sackNow = true
        case let .accepted(messages):
            messages.forEach(deliver)
        case .messageTooLarge:
            abort()
        }
    }

    private func deliver(_ message: SCTPReceiver.Message) {
        let id = ChannelID(message.stream)
        if message.protocolID == ProtocolID.control { return channelControl(message) }
        guard channels[message.stream] != nil else { return }
        switch message.protocolID {
        case ProtocolID.text: events.append(.message(id, .text(String(decoding: message.data, as: UTF8.self))))
        case ProtocolID.binary: events.append(.message(id, .binary(.init(message.data))))
        case ProtocolID.emptyText: events.append(.message(id, .text("")))
        case ProtocolID.emptyBinary: events.append(.message(id, .binary(.init())))
        default: break
        }
    }

    /// Data Channel Establishment Protocol (RFC 8832).
    private func channelControl(_ message: SCTPReceiver.Message) {
        var reader = ByteReader(message.data)
        guard reader.u8() == 0x03, let type = reader.u8(), reader.u16() != nil, let reliability = reader.u32(),
              let labelLength = reader.u16(), let protocolLength = reader.u16(), let label = reader.take(Int(labelLength)),
              reader.take(Int(protocolLength)) != nil, [0, 1, 2].contains(type & 0x7F),
              channels[message.stream] != nil || channels.count < Self.maxChannels else { return }
        var channel = Channel(ordered: type & 0x80 == 0)
        if type & 0x7F == 1 { channel.maxRetransmits = Int(min(reliability, 65535)) }
        if type & 0x7F == 2 { channel.lifetimeMs = UInt64(reliability) }
        let isNew = channels[message.stream] == nil
        channels[message.stream] = channel
        enqueue(stream: message.stream, protocolID: ProtocolID.control, data: [0x02], channel: Channel(), now: MonotonicTime(nanoseconds: 0))
        if isNew { events.append(.channelOpened(ChannelID(message.stream), label: String(decoding: label, as: UTF8.self))) }
    }

    // MARK: - Sending

    private func enqueue(stream: UInt16, protocolID: UInt32, data: [UInt8], channel: Channel, now: MonotonicTime) {
        guard sender.queuedChunks < Self.maxQueuedChunks else { return }
        let sequence = channel.ordered ? sequences[stream, default: 0] : 0
        if channel.ordered { sequences[stream] = sequence &+ 1 }
        nextMessage += 1
        var chunks: [SCTPSender.Chunk] = []
        var offset = 0
        repeat {
            let length = min(SCTPSender.maxPayload, data.count - offset)
            var flags: UInt8 = channel.ordered ? 0 : 4
            if offset == 0 { flags |= 2 }
            if offset + length == data.count { flags |= 1 }
            chunks.append(SCTPSender.Chunk(
                stream: stream, sequence: sequence, protocolID: protocolID, flags: flags,
                data: Array(data[offset..<(offset + length)]), message: nextMessage, maxRetransmits: channel.maxRetransmits,
                expiresAt: channel.lifetimeMs.map { now.advanced(ms: $0) }))
            offset += length
        } while offset < data.count
        sender.enqueue(chunks)
    }

    /// Queues a message; `flush` puts it on the wire. False: not open, too large for the peer, or the buffer is full
    /// (then `bufferedAmountLow` follows).
    func send(_ message: ChannelMessage, on id: ChannelID, now: MonotonicTime) -> Bool {
        guard state == .established, let channel = channels[id.id] else { return false }
        let bytes: [UInt8]
        let protocolID: UInt32
        switch message {
        case let .text(text):
            bytes = Array(text.utf8)
            protocolID = bytes.isEmpty ? ProtocolID.emptyText : ProtocolID.text
        case let .binary(data):
            bytes = [UInt8](data)
            protocolID = bytes.isEmpty ? ProtocolID.emptyBinary : ProtocolID.binary
        }
        guard bytes.count <= remoteMaxMessageSize else { return false }
        guard sender.bufferedBytes + bytes.count <= Self.sendBufferSize, sender.queuedChunks < Self.maxQueuedChunks / 2 else {
            blocked.insert(id.id)
            return false
        }
        // An empty message is one zero byte on the wire (RFC 8831 section 6.6).
        enqueue(stream: id.id, protocolID: protocolID, data: bytes.isEmpty ? [0] : bytes, channel: channel, now: now)
        return true
    }

    private func bufferDrained() {
        guard !blocked.isEmpty, sender.bufferedBytes <= Self.lowWaterMark else { return }
        for id in blocked.sorted() where channels[id] != nil { events.append(.bufferedAmountLow(ChannelID(id))) }
        blocked = []
    }

    private func emit(_ chunks: [SCTPChunk], tag: UInt32? = nil) {
        outbox.append(SCTPPacket(sourcePort: localPort, destinationPort: remotePort, verificationTag: tag ?? peerTag, chunks: chunks).encode())
    }

    /// Puts control chunks, the acknowledgement and data into packets.
    func flush(now: MonotonicTime) {
        guard state != .done, receiver != nil, state != .cookieWait, state != .closed else { return }
        var chunks = control
        control = []
        if sackNow || sackAt != nil && !sender.isIdle, let receiver {
            chunks.append(SCTPChunk(type: SCTPChunk.Kind.sack, value: receiver.sack()))
            sackNow = false
            sackAt = nil
            unacknowledgedPackets = 0
        }
        if state == .established || state == .shutdownReceived {
            startReset(now)
            chunks.append(contentsOf: sender.transmit(now: now))
        }
        var packet: [SCTPChunk] = []
        var size = 12
        for chunk in chunks {
            if size + chunk.wireLength > SCTPSender.mtu, !packet.isEmpty {
                emit(packet)
                packet = []
                size = 12
            }
            packet.append(chunk)
            size += chunk.wireLength
        }
        if !packet.isEmpty { emit(packet) }
        if state == .shutdownReceived, sender.isIdle {
            state = .shutdownAckSent
            setupAttempts = 0
            sendShutdownAck(now)
        }
    }

    // MARK: - Stream reset

    private func startReset(_ now: MonotonicTime) {
        guard resetRequest == nil, !resetPending.isEmpty else { return }
        let request = ResetRequest(sequence: nextResetSequence, streams: Array(resetPending.prefix(64)),
                                   lastTSN: sender.nextTSN &- 1, sentAt: now)
        nextResetSequence &+= 1
        resetPending.removeFirst(request.streams.count)
        resetRequest = request
        sendReset(now)
    }

    private func sendReset(_ now: MonotonicTime) {
        guard var request = resetRequest else { return }
        request.attempts += 1
        request.sentAt = now
        resetRequest = request
        var value: [UInt8] = []
        value.put32(request.sequence)
        value.put32(peerResetSequence &- 1)
        value.put32(request.lastTSN)
        for stream in request.streams { value.put16(stream) }
        control.append(SCTPChunk(type: SCTPChunk.Kind.reconfig, value: sctpParameter(13, value)))
    }

    private func resetResponse(_ sequence: UInt32, _ result: UInt32) {
        var value: [UInt8] = []
        value.put32(sequence)
        value.put32(result)
        control.append(SCTPChunk(type: SCTPChunk.Kind.reconfig, value: sctpParameter(16, value)))
    }

    private func closeOutgoing(_ streams: [UInt16]) {
        sender.discardQueued(streams: streams)
        for stream in streams where !resetPending.contains(stream) && resetPending.count < 256 {
            resetPending.append(stream)
            sequences[stream] = nil
        }
    }

    private func reconfigReceived(_ value: [UInt8], _ now: MonotonicTime) {
        for parameter in sctpParameters(value).prefix(2) {
            var reader = ByteReader(parameter.value)
            switch parameter.type {
            case 13: // Outgoing SSN reset request: the peer closes channels.
                guard let request = reader.u32(), reader.u32() != nil, let lastTSN = reader.u32() else { continue }
                var streams: [UInt16] = []
                while streams.count < 256, let stream = reader.u16() { streams.append(stream) }
                if request == peerResetSequence &- 1 {
                    resetResponse(request, 1)
                } else if request != peerResetSequence {
                    resetResponse(request, 5)
                } else if isAfter(lastTSN, receiver?.cumulativeTSN ?? 0) {
                    resetResponse(request, 6)
                } else {
                    peerResetSequence &+= 1
                    receiver?.reset(streams: streams)
                    resetResponse(request, 1)
                    let closing = (streams.isEmpty ? Array(channels.keys) : streams).filter { channels[$0] != nil }
                    for stream in closing {
                        channels[stream] = nil
                        events.append(.channelClosed(ChannelID(stream)))
                    }
                    closeOutgoing(closing)
                }
            case 14: // Incoming SSN reset request: the peer asks us to close ours.
                guard let request = reader.u32() else { continue }
                var streams: [UInt16] = []
                while streams.count < 256, let stream = reader.u16() { streams.append(stream) }
                closeOutgoing(streams.filter { channels[$0] != nil })
                resetResponse(request, 1)
            case 16: // Response to ours.
                guard let sequence = reader.u32(), let result = reader.u32(), sequence == resetRequest?.sequence else { continue }
                // "In progress" is asked again by the timer.
                if result != 6 { resetRequest = nil }
            default:
                break
            }
        }
    }

    // MARK: - Shutdown

    /// Starts an orderly shutdown.
    func shutdown(now: MonotonicTime) {
        switch state {
        case .established:
            flush(now: now)
            state = .shutdownSent
            var value: [UInt8] = []
            value.put32(receiver?.cumulativeTSN ?? 0)
            emit([SCTPChunk(type: SCTPChunk.Kind.shutdown, value: value)])
            setupAttempts = 1
            setupAt = now.advanced(ms: 500)
        case .done:
            break
        default:
            state = .done
        }
    }

    private func shutdownReceived(_ value: [UInt8], _ now: MonotonicTime) {
        switch state {
        case .established:
            sender.acknowledge(value, now: now)
            state = .shutdownReceived
        case .shutdownSent:
            state = .shutdownAckSent
            setupAttempts = 0
            sendShutdownAck(now)
        default:
            break
        }
    }

    private func sendShutdownAck(_ now: MonotonicTime) {
        setupAttempts += 1
        setupAt = now.advanced(ms: 500)
        emit([SCTPChunk(type: SCTPChunk.Kind.shutdownAck)])
    }

    private func abort() {
        // User-initiated abort without further cause.
        emit([SCTPChunk(type: SCTPChunk.Kind.abort)])
        finish(.failed)
    }

    private func finish(_ event: Event) {
        state = .done
        events.append(event)
    }

    // MARK: - Time

    var deadline: MonotonicTime? {
        guard state != .done, state != .closed else { return nil }
        return earliest(setupAt, sackAt, sender.retransmitAt, state == .established ? heartbeatAt : nil,
                        resetRequest?.sentAt.advanced(ms: sender.retransmissionTimeout))
    }

    func timeout(now: MonotonicTime) {
        guard state != .done, state != .closed else { return }
        if let at = setupAt, now >= at {
            switch state {
            case .cookieWait, .cookieEchoed:
                guard setupAttempts < Self.maxSetupAttempts else { return finish(.failed) }
                sendSetup(now)
            case .shutdownSent:
                setupAttempts += 1
                setupAt = now.advanced(ms: 1000)
                guard setupAttempts < 5 else { return finish(.closed) }
                var value: [UInt8] = []
                value.put32(receiver?.cumulativeTSN ?? 0)
                emit([SCTPChunk(type: SCTPChunk.Kind.shutdown, value: value)])
            case .shutdownAckSent:
                guard setupAttempts < 5 else { return finish(.closed) }
                sendShutdownAck(now)
            default:
                setupAt = nil
            }
        }
        if let at = sackAt, now >= at { sackNow = true }
        if !sender.expire(now: now) { return abort() }
        if state == .established, let at = heartbeatAt, now >= at {
            heartbeatAt = now.advanced(ms: Self.heartbeatMs)
            if heartbeatNonce != nil {
                heartbeatErrors += 1
                if heartbeatErrors > 4 { return abort() }
                heartbeatAt = now.advanced(ms: 5000)
            }
            let nonce = SecureRandom.bytes(8)
            heartbeatNonce = nonce
            control.append(SCTPChunk(type: SCTPChunk.Kind.heartbeat, value: sctpParameter(1, nonce)))
        }
        if let request = resetRequest, now >= request.sentAt.advanced(ms: sender.retransmissionTimeout) {
            if request.attempts >= 10 {
                resetRequest = nil
            } else {
                sendReset(now)
            }
        }
        flush(now: now)
    }
}
