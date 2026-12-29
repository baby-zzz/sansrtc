// An end-to-end check of the engine against a real peer, over Network.framework UDP (macOS).
//
//   sansrtc-peer --signaling http://localhost:PORT --picture FILE [--seconds 10] [--loss 5] [--reorder 10]
//                [--wrong-fingerprint] [--talk] [--profile sha1|gcm]
//
// Signaling: GET /offer -> {"id","sdp"} with all candidates inside; POST /answer?id= with the SDP;
// GET /stats?id= -> {"state", ...}. Exit code 0 means every check passed.
import Foundation
import Network
@_spi(Testing) import SansRTC

struct Options {
    var signaling = ProcessInfo.processInfo.environment["SANSRTC_SIGNALING"] ?? ""
    var picture = ProcessInfo.processInfo.environment["SANSRTC_PICTURE"] ?? ""
    var seconds = 10.0
    var loss = 0
    var reorder = 0
    var wrongFingerprint = false
    var talk = false
    var profile: String?
}

var options = Options()
var arguments = Array(CommandLine.arguments.dropFirst())
while !arguments.isEmpty {
    let name = arguments.removeFirst()
    func value() -> String { arguments.isEmpty ? "" : arguments.removeFirst() }
    switch name {
    case "--signaling": options.signaling = value()
    case "--picture": options.picture = value()
    case "--seconds": options.seconds = Double(value()) ?? 10
    case "--loss": options.loss = Int(value()) ?? 0
    case "--reorder": options.reorder = Int(value()) ?? 0
    case "--wrong-fingerprint": options.wrongFingerprint = true
    case "--talk": options.talk = true
    case "--profile": options.profile = value()
    default:
        print("unknown option \(name)")
        exit(2)
    }
}
guard let server = URL(string: options.signaling), !options.signaling.isEmpty else {
    print("--signaling URL is required")
    exit(2)
}
let expectedPicture = options.picture.isEmpty ? nil : FileManager.default.contents(atPath: options.picture)

func timeNow() -> MonotonicTime { MonotonicTime(nanoseconds: DispatchTime.now().uptimeNanoseconds) }

func request(_ path: String, id: String? = nil, body: String? = nil) async throws -> Data {
    var components = URLComponents(url: server.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
    if let id { components.queryItems = [URLQueryItem(name: "id", value: id)] }
    var request = URLRequest(url: components.url!)
    if let body {
        request.httpMethod = "POST"
        request.httpBody = Data(body.utf8)
    }
    return try await URLSession.shared.data(for: request).0
}

/// Owns the engine and its sockets. Everything happens on one queue.
final class Driver: @unchecked Sendable {
    let queue = DispatchQueue(label: "peer")
    let engine: SwiftPeerEngine
    private var connections: [String: NWConnection] = [:]
    private var listener: NWListener?
    private var local: Endpoint?
    private var timer: DispatchSourceTimer?

    var answeredAt = timeNow()
    var connectedAfter: Double?
    var failure: PeerFailure?
    var closed = false
    var disconnects = 0
    var channels: [String: ChannelID] = [:]
    var pictures = 0, badPictures = 0
    var firstPicture: MonotonicTime?, lastPicture: MonotonicTime?
    var audio = 0, audioGaps = 0, audioReordered = 0
    var audioCodecs: Set<String> = []
    private var lastSequence: UInt16?
    var texts: [String] = []
    let hello = "{\"type\":\"hello\",\"n\":1}"
    private var talkTime: UInt32 = 0
    var talked = 0

    init(configuration: PeerConfiguration) throws {
        engine = try SwiftPeerEngine(configuration, now: timeNow())
        if let profile = options.profile { engine.srtpProfiles = [profile] }
    }

    private func parameters(localPort: NWEndpoint.Port?, address: String?) -> NWParameters {
        let parameters = NWParameters.udp
        parameters.allowLocalEndpointReuse = true
        if let localPort, let address { parameters.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(address), port: localPort) }
        return parameters
    }

    private static func endpoint(_ value: NWEndpoint?) -> Endpoint? {
        guard case let .hostPort(host, port)? = value else { return nil }
        let text = "\(host)".split(separator: "%").first.map(String.init) ?? ""
        return Endpoint(address: text, port: port.rawValue)
    }

    /// Finds the local address that reaches `remote` and opens the port everything goes through.
    func open(toward remote: Endpoint) async -> Bool {
        let probe = NWConnection(host: NWEndpoint.Host(remote.address), port: NWEndpoint.Port(rawValue: remote.port)!, using: .udp)
        let address: String? = await withCheckedContinuation { continuation in
            probe.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    probe.stateUpdateHandler = nil
                    continuation.resume(returning: Self.endpoint(probe.currentPath?.localEndpoint)?.address)
                case .failed, .cancelled, .waiting:
                    probe.stateUpdateHandler = nil
                    continuation.resume(returning: nil)
                default: break
                }
            }
            probe.start(queue: queue)
        }
        probe.cancel()
        guard let address, let listener = try? NWListener(using: parameters(localPort: nil, address: nil)) else { return false }
        self.listener = listener
        listener.newConnectionHandler = { [weak self] connection in self?.adopt(connection) }
        let port: UInt16? = await withCheckedContinuation { continuation in
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    listener.stateUpdateHandler = nil
                    continuation.resume(returning: listener.port?.rawValue)
                case .failed, .cancelled:
                    listener.stateUpdateHandler = nil
                    continuation.resume(returning: nil)
                default: break
                }
            }
            listener.start(queue: queue)
        }
        guard let port else { return false }
        local = Endpoint(address: address, port: port)
        queue.sync { engine.addLocalCandidate(LocalCandidate(kind: .host, address: local!, base: local!), now: timeNow()) }
        return true
    }

    private func adopt(_ connection: NWConnection) {
        guard let remote = Self.endpoint(connection.endpoint) else { return }
        connections["\(remote.address) \(remote.port)"] = connection
        connection.start(queue: queue)
        read(connection, remote)
    }

    private func read(_ connection: NWConnection, _ remote: Endpoint) {
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let data, let local = self.local {
                self.impair { self.engine.receive(data, from: remote, to: local, now: timeNow()); self.drain() }
            }
            // An ICMP error must not end the reading.
            if case .cancelled = connection.state { return }
            if error != nil {
                self.queue.asyncAfter(deadline: .now() + 0.05) { self.read(connection, remote) }
            } else {
                self.read(connection, remote)
            }
        }
    }

    private func impair(_ action: @escaping () -> Void) {
        if Int.random(in: 1...100) <= options.loss { return }
        if Int.random(in: 1...100) <= options.reorder {
            queue.asyncAfter(deadline: .now() + 0.03, execute: action)
        } else {
            action()
        }
    }

    private func send(_ data: Data, to remote: Endpoint) {
        let key = "\(remote.address) \(remote.port)"
        if connections[key] == nil, let local {
            let connection = NWConnection(host: NWEndpoint.Host(remote.address), port: NWEndpoint.Port(rawValue: remote.port)!,
                                          using: parameters(localPort: NWEndpoint.Port(rawValue: local.port), address: local.address))
            connections[key] = connection
            connection.start(queue: queue)
            read(connection, remote)
        }
        let connection = connections[key]
        impair { connection?.send(content: data, completion: .idempotent) }
    }

    func drain() {
        while true {
            switch engine.poll(now: timeNow()) {
            case let .send(data, _, to): send(data, to: to)
            case let .event(event): handle(event)
            case let .wait(until):
                timer?.cancel()
                timer = nil
                if let until {
                    let source = DispatchSource.makeTimerSource(queue: queue)
                    source.schedule(deadline: DispatchTime(uptimeNanoseconds: max(until.nanoseconds, DispatchTime.now().uptimeNanoseconds)))
                    source.setEventHandler { [weak self] in
                        guard let self else { return }
                        self.engine.timeout(now: timeNow())
                        self.drain()
                    }
                    source.resume()
                    timer = source
                }
                return
            }
        }
    }

    private func handle(_ event: PeerEvent) {
        switch event {
        case .connected:
            if connectedAfter == nil { connectedAfter = Double(timeNow().nanoseconds - answeredAt.nanoseconds) / 1e6 }
        case let .failed(reason): failure = reason
        case .closed: closed = true
        case .disconnected: disconnects += 1
        case let .channelOpened(id, label):
            channels[label] = id
            if label == "control" { _ = engine.send(.text(hello), on: id) }
        case let .message(id, message):
            if id == channels["pictures"], case let .binary(data) = message {
                pictures += 1
                if let expectedPicture, data != expectedPicture { badPictures += 1 }
                firstPicture = firstPicture ?? timeNow()
                lastPicture = timeNow()
            } else if case let .text(text) = message {
                texts.append(text)
            }
        case let .audio(codec, _, _, sequence):
            audio += 1
            audioCodecs.insert(codec.rawValue)
            if let lastSequence {
                let step = sequence &- lastSequence
                if step >= 0x8000 || step == 0 { audioReordered += 1 } else if step > 1 { audioGaps += Int(step) - 1 }
                if step > 0, step < 0x8000 { self.lastSequence = sequence }
            } else {
                lastSequence = sequence
            }
        default: break
        }
    }

    func talk() {
        if engine.sendAudio(Data(repeating: 0xFF, count: 160), rtpTime: talkTime, now: timeNow()) { talked += 1 }
        talkTime &+= 160
        drain()
    }

    func stop() {
        engine.close(now: timeNow())
        drain()
    }
}

func run() async throws -> Bool {
    let offerData = try await request("offer")
    let object = try JSONSerialization.jsonObject(with: offerData) as? [String: Any]
    guard let id = object?["id"] as? String, var offer = object?["sdp"] as? String else { return false }
    if options.wrongFingerprint {
        offer = offer.components(separatedBy: "\n").map { line in
            guard line.hasPrefix("a=fingerprint:") else { return line }
            var parts = Array(line.utf8)
            let at = parts.lastIndex { $0 == UInt8(ascii: ":") }! + 1
            parts[at] = parts[at] == UInt8(ascii: "0") ? UInt8(ascii: "1") : UInt8(ascii: "0")
            return String(decoding: parts, as: UTF8.self)
        }.joined(separator: "\n")
    }

    var configuration = PeerConfiguration()
    configuration.talks = options.talk
    let driver = try Driver(configuration: configuration)
    // UDP candidates with a numeric address; IPv4 first, as one local port serves one address family here.
    let remotes: [Endpoint] = offer.components(separatedBy: .newlines).filter { $0.hasPrefix("a=candidate:") }.compactMap { line in
        let parts = line.split(separator: " ")
        guard parts.count > 5, parts[2].lowercased() == "udp", !parts[4].hasSuffix(".local"), let port = UInt16(parts[5]) else { return nil }
        return Endpoint(address: String(parts[4]), port: port)
    }
    guard let first = remotes.first(where: { !$0.address.contains(":") }) ?? remotes.first, await driver.open(toward: first) else {
        print("no usable candidate")
        return false
    }
    let answer: String = try driver.queue.sync {
        driver.answeredAt = timeNow()
        let answer = try driver.engine.answer(offer: offer, now: timeNow())
        driver.drain()
        return answer
    }
    _ = try await request("answer", id: id, body: answer)

    // A dispatch source that is never resumed must not be created: releasing it traps.
    var talker: DispatchSourceTimer?
    if options.talk {
        let source = DispatchSource.makeTimerSource(queue: driver.queue)
        source.schedule(deadline: .now(), repeating: 0.02)
        source.setEventHandler { driver.talk() }
        source.resume()
        talker = source
    }
    try await Task.sleep(nanoseconds: UInt64(options.seconds * 1e9))
    talker?.cancel()

    func stats() async throws -> [String: Any] {
        (try JSONSerialization.jsonObject(with: try await request("stats", id: id)) as? [String: Any]) ?? [:]
    }
    let before = try await stats()
    driver.queue.sync { driver.stop() }
    var after = try await stats()
    // Peers differ in what they show: a browser leaves "connected", werift only closes its DTLS transport.
    func stillOpen(_ stats: [String: Any]) -> Bool {
        (stats["dtlsState"] as? String).map { $0 != "closed" } ?? ((stats["state"] as? String) == "connected")
    }
    for _ in 0..<30 where stillOpen(after) {
        try await Task.sleep(nanoseconds: 200_000_000)
        after = try await stats()
    }

    return driver.queue.sync {
        let rate: Double = driver.firstPicture.flatMap { first in
            driver.lastPicture.map { Double(driver.pictures - 1) / max(Double($0.nanoseconds - first.nanoseconds) / 1e9, 0.001) }
        } ?? 0
        let echoed = driver.texts.contains(driver.hello)
        let remoteReceived = (before["received"] as? [String])?.contains(driver.hello) == true
        let peerClosed = !stillOpen(after)
        let closureObservable = after["dtlsState"] != nil
        // The peer counts what it has queued; the newest few may still be on their way. A peer that starts late under
        // loss (werift waits 3 s before it repeats a lost SCTP INIT) sends less in the same time.
        let sent = before["sent"] as? Int ?? 0
        let after = ["state", "dtlsState", "sctpState", "channels"].compactMap { key in after[key].map { "\(key) \($0)" } }.joined(separator: ", ")
        print("""
            connected after \(driver.connectedAfter.map { String(format: "%.0f ms", $0) } ?? "never"), failure \(driver.failure?.rawValue ?? "none")
            pictures \(driver.pictures) of \(before["sent"] ?? "?") sent, \(driver.badPictures) differ, \(String(format: "%.1f", rate))/s
            sound \(driver.audio) packets \(driver.audioCodecs.sorted()), \(driver.audioGaps) missing, \(driver.audioReordered) out of order
            echo to us \(echoed), echo to them \(remoteReceived), channels \(driver.channels.keys.sorted())
            peer before close: \(before["state"] ?? "?"); our disconnects \(driver.disconnects)
            close seen by peer: \(closureObservable || peerClosed ? String(peerClosed) : "not observable")
            SRTP at the peer: \(before["srtpCipher"] ?? "not reported")
            talk sent \(driver.talked), peer got \(before["audioReceived"] ?? "n/a"); peer after close: \(after.replacingOccurrences(of: "\n", with: ""))
            """)
        if options.wrongFingerprint {
            return driver.connectedAfter == nil && driver.failure == .fingerprint && driver.pictures == 0 && driver.audio == 0
        }
        return driver.connectedAfter != nil && driver.failure == nil && driver.closed && driver.badPictures == 0
            && driver.pictures >= sent - 10 && driver.pictures > Int(options.seconds * (options.loss > 0 ? 3 : 8))
            && driver.audio > Int(options.seconds * (options.loss > 0 ? 15 : 40)) && echoed && remoteReceived
            && (options.loss > 0 || driver.audioGaps == 0 && driver.audioReordered == 0)
            // werift never leaves "connected" on a DTLS close and a peer that does not report its transport cannot be asked.
            && (options.loss > 0 || peerClosed || !closureObservable)
    }
}

let passed = try await run()
print(passed ? "PASS" : "FAIL")
exit(passed ? 0 : 1)
