import SansRTCAPI

/// ICE (RFC 8445) for one component over UDP, as the controlled agent, with consent freshness (RFC 7675).
/// It switches to controlling (and nominates) only to resolve a role conflict.
final class ICEAgent {
    struct Path: Hashable {
        var local: TransportAddress
        var remote: TransportAddress
    }

    struct Packet {
        var bytes: [UInt8]
        var path: Path
    }

    enum Event: Equatable {
        /// The pair to send on has been chosen or has changed.
        case selected(Path)
        case disconnected
        case reconnected
        case failed
        case localCandidate(String)
    }

    static let maxRemoteCandidates = 32
    static let maxLocalCandidates = 16
    static let maxPairs = 96
    static let maxTransactions = 256
    static let paceMs: UInt64 = 50
    static let firstRTOms: UInt64 = 250
    static let maxRTOms: UInt64 = 1600
    static let maxSends = 8
    static let connectTimeoutMs: UInt64 = 30_000
    static let consentIntervalMs: UInt64 = 4_000
    static let disconnectedAfterMs: UInt64 = 10_000
    static let consentExpiresMs: UInt64 = 30_000

    let localUfrag: String
    let localPwd: String
    private(set) var isControlling = false
    private var tieBreaker: UInt64
    private var remoteUfrag = ""
    private var remotePwd = ""

    private struct Local {
        var candidate: LocalCandidate
        var base: TransportAddress
        var priority: UInt32
        var line: String
    }

    private enum State { case waiting, inProgress, succeeded, failed }

    private struct Pair {
        var path: Path
        var localPriority: UInt32
        var remotePriority: UInt32
        var state = State.waiting
        var sends = 0
        var retransmitAt: MonotonicTime?
        var nominateOnSuccess = false
        var nominated = false
        /// We have had an authentic message from the other side on this path.
        var validated = false
    }

    private struct Transaction {
        var path: Path
        var useCandidate: Bool
        var sentControlling: Bool
        var isConsent: Bool
    }

    private var locals: [Local] = []
    private var remotes: [RemoteCandidate] = []
    private var pairs: [Pair] = []
    private var triggered: [Path] = []
    private var transactions: [[UInt8]: Transaction] = [:]
    private var transactionOrder: [[UInt8]] = []
    private(set) var selected: Path?
    private var startedAt: MonotonicTime?
    private var nextCheckAt: MonotonicTime?
    private var nextConsentAt: MonotonicTime?
    private var lastConsentAt = MonotonicTime(nanoseconds: 0)
    private var disconnected = false
    private var failed = false

    var outbox: [Packet] = []
    var events: [Event] = []

    init(ufrag: String = SecureRandom.token(8), pwd: String = SecureRandom.token(24), tieBreaker: UInt64 = SecureRandom.u64()) {
        localUfrag = ufrag
        localPwd = pwd
        self.tieBreaker = tieBreaker
    }

    var candidateLines: [String] { locals.map(\.line) }

    /// Starts checking once the other side's credentials are known.
    func start(remoteUfrag: String, remotePwd: String, now: MonotonicTime) {
        self.remoteUfrag = remoteUfrag
        self.remotePwd = remotePwd
        startedAt = now
        nextCheckAt = now
    }

    func addLocalCandidate(_ candidate: LocalCandidate, now: MonotonicTime) {
        guard locals.count < Self.maxLocalCandidates,
              let ip = IPAddress(candidate.address.address), let baseIP = IPAddress(candidate.base.address),
              candidate.address.port > 0, candidate.base.port > 0, !locals.contains(where: { $0.candidate == candidate }) else { return }
        let base = TransportAddress(ip: baseIP, port: candidate.base.port)
        let localPreference = UInt32(65535 - locals.count)
        let priority = candidate.kind.typePreference << 24 | localPreference << 8 | 255
        let foundation = CRC32.ieee.checksum(Array((candidate.kind.rawValue + baseIP.text).utf8))
        var line = "candidate:\(foundation) 1 udp \(priority) \(ip.text) \(candidate.address.port) typ \(candidate.kind.rawValue)"
        if candidate.kind != .host {
            // The related address is for diagnostics only; do not give the base away.
            line += " raddr \(ip.isV6 ? "::" : "0.0.0.0") rport 9"
        }
        locals.append(Local(candidate: candidate, base: base, priority: priority, line: line))
        events.append(.localCandidate(line))
        for remote in remotes { addPair(base: base, remote: remote) }
        if startedAt != nil, nextCheckAt == nil { nextCheckAt = now }
    }

    func addRemoteCandidate(_ line: String, now: MonotonicTime) {
        guard let candidate = RemoteCandidate.parse(line) else { return }
        addRemote(candidate)
        if startedAt != nil, nextCheckAt == nil { nextCheckAt = now }
    }

    private func addRemote(_ candidate: RemoteCandidate) {
        guard remotes.count < Self.maxRemoteCandidates, !remotes.contains(where: { $0.address == candidate.address }) else { return }
        remotes.append(candidate)
        var seen = Set<TransportAddress>()
        for local in locals where seen.insert(local.base).inserted { addPair(base: local.base, remote: candidate) }
    }

    private func addPair(base: TransportAddress, remote: RemoteCandidate) {
        let path = Path(local: base, remote: remote.address)
        guard pairs.count < Self.maxPairs, base.ip.isV6 == remote.address.ip.isV6, index(path) == nil,
              // A server-reflexive candidate is pruned in favour of its base.
              let local = locals.filter({ $0.base == base }).map(\.priority).max() else { return }
        pairs.append(Pair(path: path, localPriority: local, remotePriority: remote.priority))
    }

    private func index(_ path: Path) -> Int? { pairs.firstIndex { $0.path == path } }

    private func priority(_ pair: Pair) -> UInt64 {
        let g = UInt64(isControlling ? pair.localPriority : pair.remotePriority)
        let d = UInt64(isControlling ? pair.remotePriority : pair.localPriority)
        return min(g, d) << 32 + 2 * max(g, d) + (g > d ? 1 : 0)
    }

    /// True if data from this path may be accepted: an authenticated STUN message has come over it.
    func isValidated(_ path: Path) -> Bool { pairs.contains { $0.path == path && $0.validated } }

    // MARK: - Incoming

    func receive(_ bytes: [UInt8], on path: Path, now: MonotonicTime) {
        guard !failed, startedAt != nil, let received = STUNMessage.decode(bytes), received.hasValidFingerprint,
              received.message.method == STUNMessage.binding else { return }
        switch received.message.messageClass {
        case .request: handleRequest(received, path, now)
        case .success, .error: handleResponse(received, path, now)
        case .indication: break
        }
    }

    private func handleRequest(_ received: STUNMessage.Received, _ path: Path, _ now: MonotonicTime) {
        let request = received.message
        // Unauthenticated requests get no answer at all: a viewer has nobody to explain itself to.
        guard request.username == "\(localUfrag):\(remoteUfrag)", received.isAuthentic(key: Array(localPwd.utf8)),
              let priority = request.priority,
              // Only locals we know about.
              locals.contains(where: { $0.base == path.local }) else { return }

        if let theirs = request.iceControlled, !isControlling {
            if tieBreaker >= theirs {
                switchRole(controlling: true, now: now)
            } else {
                return sendRoleConflict(request, path)
            }
        } else if let theirs = request.iceControlling, isControlling {
            if tieBreaker >= theirs { return sendRoleConflict(request, path) }
            switchRole(controlling: false, now: now)
        }

        var response = STUNMessage(messageClass: .success, transactionID: request.transactionID)
        response.addXorMappedAddress(path.remote)
        outbox.append(Packet(bytes: response.encode(key: Array(localPwd.utf8)), path: path))

        if index(path) == nil {
            if !remotes.contains(where: { $0.address == path.remote }) {
                // Peer-reflexive candidate.
                addRemote(RemoteCandidate(address: path.remote, priority: priority))
            }
            if index(path) == nil { addPair(base: path.local, remote: RemoteCandidate(address: path.remote, priority: priority)) }
        }
        guard let i = index(path) else { return }
        pairs[i].validated = true
        if request.useCandidate, !isControlling {
            if pairs[i].state == .succeeded {
                nominate(i, now)
            } else {
                pairs[i].nominateOnSuccess = true
            }
        }
        if pairs[i].state == .waiting || pairs[i].state == .failed {
            // Triggered check.
            pairs[i].state = .waiting
            pairs[i].sends = 0
            if !triggered.contains(path) { triggered.append(path) }
            if nextCheckAt == nil { nextCheckAt = now }
        }
    }

    private func sendRoleConflict(_ request: STUNMessage, _ path: Path) {
        var response = STUNMessage(messageClass: .error, transactionID: request.transactionID)
        response.addError(487, "Role Conflict")
        outbox.append(Packet(bytes: response.encode(key: Array(localPwd.utf8)), path: path))
    }

    private func switchRole(controlling: Bool, now: MonotonicTime) {
        isControlling = controlling
        nextCheckAt = nextCheckAt ?? now
    }

    private func handleResponse(_ received: STUNMessage.Received, _ path: Path, _ now: MonotonicTime) {
        let response = received.message
        guard let transaction = transactions[response.transactionID], received.isAuthentic(key: Array(remotePwd.utf8)),
              let i = index(transaction.path) else { return }
        transactions[response.transactionID] = nil
        // A check succeeds only if the answer takes the same path back.
        guard path == transaction.path else {
            if !transaction.isConsent { pairs[i].state = .failed }
            return
        }
        if response.messageClass == .error {
            if response.errorCode == 487 {
                switchRole(controlling: !transaction.sentControlling, now: now)
                tieBreaker = SecureRandom.u64()
                pairs[i].state = .waiting
                pairs[i].sends = 0
                triggered.append(path)
            } else if !transaction.isConsent {
                pairs[i].state = .failed
                pairs[i].retransmitAt = nil
            }
            return
        }
        pairs[i].validated = true
        pairs[i].state = .succeeded
        pairs[i].retransmitAt = nil
        if selected == path {
            lastConsentAt = now
            nextConsentAt = now.advanced(ms: consentDelay())
            if disconnected {
                disconnected = false
                events.append(.reconnected)
            }
        }
        if isControlling {
            if transaction.useCandidate {
                nominate(i, now)
            } else if selected == nil && !pairs.contains(where: { $0.nominateOnSuccess }) {
                // Regular nomination: check the first valid pair again with USE-CANDIDATE.
                pairs[i].nominateOnSuccess = true
                send(check: i, now: now, restart: true)
            }
        } else if pairs[i].nominateOnSuccess {
            nominate(i, now)
        }
    }

    private func nominate(_ i: Int, _ now: MonotonicTime) {
        pairs[i].nominated = true
        let path = pairs[i].path
        if let selected, let old = index(selected), !disconnected, priority(pairs[old]) >= priority(pairs[i]) { return }
        guard selected != path else { return }
        selected = path
        lastConsentAt = now
        nextConsentAt = now.advanced(ms: consentDelay())
        events.append(.selected(path))
        if disconnected {
            disconnected = false
            events.append(.reconnected)
        }
    }

    // MARK: - Outgoing

    private func consentDelay() -> UInt64 {
        // 0.8 to 1.2 times the interval (RFC 7675 section 5.1).
        Self.consentIntervalMs * UInt64.random(in: 800...1200) / 1000
    }

    private func transmit(_ i: Int, consent: Bool) {
        let pair = pairs[i]
        var request = STUNMessage(messageClass: .request, transactionID: SecureRandom.bytes(12))
        request.add(STUNMessage.AttributeType.username, Array("\(remoteUfrag):\(localUfrag)".utf8))
        var tie: [UInt8] = []
        tie.put64(tieBreaker)
        request.add(isControlling ? STUNMessage.AttributeType.iceControlling : STUNMessage.AttributeType.iceControlled, tie)
        var priority: [UInt8] = []
        // The priority a peer-reflexive candidate found by this check would have.
        priority.put32(110 << 24 | pair.localPriority & 0x00FF_FFFF)
        request.add(STUNMessage.AttributeType.priority, priority)
        let useCandidate = isControlling && pair.nominateOnSuccess && !consent
        if useCandidate { request.add(STUNMessage.AttributeType.useCandidate, []) }
        transactions[request.transactionID] = Transaction(path: pair.path, useCandidate: useCandidate,
                                                          sentControlling: isControlling, isConsent: consent)
        transactionOrder.append(request.transactionID)
        if transactionOrder.count > Self.maxTransactions { transactions[transactionOrder.removeFirst()] = nil }
        outbox.append(Packet(bytes: request.encode(key: Array(remotePwd.utf8)), path: pair.path))
    }

    private func send(check i: Int, now: MonotonicTime, restart: Bool) {
        if restart { pairs[i].sends = 0 }
        pairs[i].state = .inProgress
        let rto = min(Self.firstRTOms << UInt64(min(pairs[i].sends, 4)), Self.maxRTOms)
        pairs[i].sends += 1
        pairs[i].retransmitAt = now.advanced(ms: rto)
        transmit(i, consent: false)
    }

    func timeout(now: MonotonicTime) {
        guard !failed, let startedAt else { return }
        if let selected {
            if now.milliseconds(since: lastConsentAt) >= Self.consentExpiresMs { return fail() }
            if !disconnected, now.milliseconds(since: lastConsentAt) >= Self.disconnectedAfterMs {
                disconnected = true
                events.append(.disconnected)
            }
            if let at = nextConsentAt, now >= at, let i = index(selected) {
                transmit(i, consent: true)
                // Ask more often while answers are missing.
                nextConsentAt = now.advanced(ms: now.milliseconds(since: lastConsentAt) > 6_000 ? 1_000 : consentDelay())
            }
        } else if now.milliseconds(since: startedAt) >= Self.connectTimeoutMs {
            return fail()
        }

        for i in pairs.indices where pairs[i].state == .inProgress {
            guard let at = pairs[i].retransmitAt, now >= at else { continue }
            if pairs[i].sends >= Self.maxSends {
                pairs[i].state = .failed
                pairs[i].retransmitAt = nil
            } else {
                send(check: i, now: now, restart: false)
            }
        }

        if let at = nextCheckAt, now >= at {
            var next: Int?
            while next == nil, !triggered.isEmpty {
                if let i = index(triggered.removeFirst()), pairs[i].state == .waiting { next = i }
            }
            if next == nil {
                next = pairs.indices.filter { pairs[$0].state == .waiting }.max { priority(pairs[$0]) < priority(pairs[$1]) }
            }
            if let next {
                send(check: next, now: now, restart: false)
                nextCheckAt = now.advanced(ms: Self.paceMs)
            } else {
                nextCheckAt = nil
            }
        }
    }

    private func fail() {
        failed = true
        events.append(.failed)
    }

    var deadline: MonotonicTime? {
        guard !failed, let startedAt else { return nil }
        var result = nextCheckAt
        for pair in pairs where pair.state == .inProgress { result = earliest(result, pair.retransmitAt) }
        if selected != nil {
            result = earliest(result, nextConsentAt, lastConsentAt.advanced(ms: Self.consentExpiresMs),
                              disconnected ? nil : lastConsentAt.advanced(ms: Self.disconnectedAfterMs))
        } else {
            result = earliest(result, startedAt.advanced(ms: Self.connectTimeoutMs))
        }
        return result
    }
}
