import Foundation

/// One WebRTC connection of a receiving (viewer) side, without any networking of its own ("sans-IO"): the owner moves the
/// packets, the engine does ICE, DTLS, SRTP and the data channels.
///
/// Rules for every implementation:
/// - not thread-safe: the owner calls everything from one queue;
/// - no clock, socket, file or log of its own: time comes in as `now`, packets go out through ``poll(now:)``;
/// - after every call the owner calls ``poll(now:)`` until it returns ``PeerOutput/wait(until:)``.
///
/// The viewer always ANSWERS: the other side makes the offer.
public protocol PeerEngine: AnyObject {
    /// Creates an engine for one connection.
    init(_ configuration: PeerConfiguration, now: MonotonicTime) throws

    /// Takes the other side's SDP offer and returns the SDP answer (ICE controlled, DTLS active, sound receive-only or as offered).
    func answer(offer: String, now: MonotonicTime) throws -> String
    /// A trickled candidate of the other side (the `candidate:` line). An mDNS or malformed one is ignored, not an error.
    func addRemoteCandidate(_ candidate: String, now: MonotonicTime)
    /// An address of ours the owner can send from: a host address or, learned by the owner through STUN or TURN, another.
    func addLocalCandidate(_ candidate: LocalCandidate, now: MonotonicTime)

    /// A packet arrived at `local` from `remote`. Garbage is dropped silently and never crashes.
    func receive(_ datagram: Data, from remote: Endpoint, to local: Endpoint, now: MonotonicTime)
    /// The time of the last ``PeerOutput/wait(until:)`` came.
    func timeout(now: MonotonicTime)
    /// The next thing to do.
    func poll(now: MonotonicTime) -> PeerOutput

    /// Sends a message on an open data channel. False: not open, or the buffer is full (try again after
    /// ``PeerEvent/bufferedAmountLow(_:)``).
    func send(_ message: ChannelMessage, on channel: ChannelID) -> Bool
    /// Sends one encoded sound frame (talk-back), if a sending sound track was negotiated.
    func sendAudio(_ payload: Data, rtpTime: UInt32, now: MonotonicTime) -> Bool
    /// Ends the connection properly; poll once more until ``PeerOutput/wait(until:)``.
    func close(now: MonotonicTime)
}

/// A point on a clock that never goes backwards. The owner chooses the origin.
public struct MonotonicTime: Comparable, Hashable, Sendable {
    /// Nanoseconds since the origin.
    public var nanoseconds: UInt64
    public init(nanoseconds: UInt64) { self.nanoseconds = nanoseconds }
    public static func < (a: Self, b: Self) -> Bool { a.nanoseconds < b.nanoseconds }
}

/// A UDP address and port.
public struct Endpoint: Hashable, Sendable {
    /// Numeric IPv4 or IPv6 address, no zone.
    public var address: String
    public var port: UInt16
    public init(address: String, port: UInt16) { self.address = address; self.port = port }
}

/// One of our ICE candidates.
public struct LocalCandidate: Hashable, Sendable {
    public enum Kind: String, Sendable { case host, serverReflexive = "srflx", relayed = "relay" }
    public var kind: Kind
    public var address: Endpoint
    /// Where packets really leave from (equals `address` for a host candidate).
    public var base: Endpoint
    public init(kind: Kind, address: Endpoint, base: Endpoint) { self.kind = kind; self.address = address; self.base = base }
}

/// How a connection is to be set up.
public struct PeerConfiguration: Sendable {
    /// Codecs we can play, best first. Video is always refused (`m=video 0`).
    public var audio: [AudioCodec] = [.opus, .pcmu, .pcma]
    /// Negotiate the sound track send-and-receive (talk-back).
    public var talks = false
    public init() {}
}

/// A sound codec of RTP.
public enum AudioCodec: String, Sendable { case opus, pcmu, pcma }
/// The SCTP stream of a data channel.
public struct ChannelID: Hashable, Sendable { public var id: UInt16; public init(_ id: UInt16) { self.id = id } }
/// A data channel message.
public enum ChannelMessage: Equatable, Sendable { case text(String), binary(Data) }

/// What the owner has to do next.
public enum PeerOutput: Sendable {
    /// Send this datagram.
    case send(Data, from: Endpoint, to: Endpoint)
    case event(PeerEvent)
    /// Nothing to do until then (nil: until the next call).
    case wait(until: MonotonicTime?)
}

/// Something that happened on the connection.
public enum PeerEvent: Equatable, Sendable {
    /// For signaling: the `candidate:` line of one of our candidates.
    case localCandidate(String)
    /// ICE and DTLS are done AND the certificate matched the offer's fingerprint. Never reported otherwise.
    /// Reported again when a connection comes back after ``disconnected``.
    case connected
    /// No answer for a while; may come back.
    case disconnected
    case failed(PeerFailure)
    case closed
    case channelOpened(ChannelID, label: String)
    case channelClosed(ChannelID)
    case message(ChannelID, ChannelMessage)
    case bufferedAmountLow(ChannelID)
    /// One encoded sound frame, in the order it arrived; the owner has the jitter buffer.
    case audio(AudioCodec, payload: Data, rtpTime: UInt32, sequence: UInt16)
}

/// Why a connection ended.
public enum PeerFailure: String, Error, Sendable { case badOffer, ice, dtls, fingerprint, sctp, internalError }
