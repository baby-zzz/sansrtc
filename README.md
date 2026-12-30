# SansRTC

A small WebRTC engine in Swift for the receiving side of a connection: it answers an offer, plays sound and talks over
data channels. Meant for places such as watchOS, where an app may send packets only through `Network.framework`.

**Experimental. It has had no independent security review and is not for production use.** The name is a working name.
No licence has been chosen yet.

## Installation

There is no release yet. After the first one, in `Package.swift`:

<!-- x-release-please-start-version -->
```swift
dependencies: [
    .package(url: "https://github.com/baby-zzz/sansrtc.git", from: "0.0.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "SansRTC", package: "sansrtc"),
    ]),
]
```
<!-- x-release-please-end -->

## What it is

- **Sans-IO**: no sockets, no clock, no threads, no logging. Datagrams and the time go in; datagrams and events come out
  (`PeerEngine` in the `SansRTCAPI` module, implemented by `SwiftPeerEngine`).
- Only Apple frameworks: CryptoKit and CommonCrypto.
- watchOS 10, iOS 17, macOS 14.

```swift
let engine = try SwiftPeerEngine(PeerConfiguration(), now: now)
engine.addLocalCandidate(candidate, now: now)          // an address your socket can send from
let answer = try engine.answer(offer: offer, now: now) // signal it back
engine.receive(datagram, from: remote, to: local, now: now)
while true {
    switch engine.poll(now: now) {
    case let .send(data, from, to): // send it
    case let .event(event):         // .connected, .message, .audio, ...
    case let .wait(until):          // call timeout(now:) then
    }
}
```

`Sources/sansrtc-peer` shows the whole loop over `NWConnection` and `NWListener`.

## What works

| Layer | Contents |
| --- | --- |
| SDP | Offers of werift and of Google's library; BUNDLE, rtcp-mux, trickle; video and further sections refused |
| STUN, ICE | RFC 8489, RFC 8445 as the controlled agent (role conflict included), peer-reflexive candidates, consent freshness |
| DTLS 1.2 | Client only; `ECDHE_ECDSA_AES128_GCM_SHA256`; X25519 and P-256; extended master secret required; mutual certificates; fingerprint check |
| SRTP, SRTCP | `AES128_CM_HMAC_SHA1_80` and `AEAD_AES_128_GCM`; replay protection, rollover; receive, send, receiver reports |
| SCTP | RFC 9260 association, fragments, SACK with gaps, congestion and flow control, heartbeat, shutdown; FORWARD-TSN; stream reset |
| Data channels | Opened by the other side (RFC 8832), ordered or not, reliable or not; messages up to 256 KB |

Tested with `swift test` (RFC 5769, 3711, 7714 and 3720 vectors, an in-memory DTLS server and lossy links, at least
100,000 random or damaged inputs for each parser and for `receive`), and by hand against werift 0.25 and headless Chrome,
also with 5 % loss and reordering. Never tried on a real watch, against libwebrtc on Android or iOS, or through TURN.

## Missing or simplified

- No offering side, no renegotiation, no ICE restart, no ICE-lite peer, no TCP candidates, no mDNS resolution.
- The engine does not talk to STUN or TURN servers: the owner learns such addresses and hands them in as candidates.
- DTLS: no RSA certificates, no other suite, no resumption. The first retransmission is after 100 ms, not 1 s.
- SRTP: no MKI, no header extensions, no key lifetime limit. Sound is handed over in arrival order, without a jitter buffer.
- RTCP: receiver reports only (no sender report when talking back), no feedback messages.
- SCTP: no interleaving (RFC 8260), no path MTU discovery (packets of 1150 bytes), one path, no association restart,
  a lifetime limit of a channel counts only for retransmissions; minimum RTO 200 ms.
- Channels cannot be created or closed from this side.
- Unknown comprehension-required STUN attributes are ignored instead of answered with error 420.
- `close` does not wait: SCTP SHUTDOWN and DTLS `close_notify` are sent once. If they are lost, the other side learns of
  the end from its consent timer.
- Keys are not wiped from memory.

## Testing against a peer

`sansrtc-peer` needs a test peer with this HTTP signaling: `GET /offer` → `{"id","sdp"}` with all candidates inside,
`POST /answer?id=` with the answer, `GET /stats?id=` → `{"state","sent","received",…}`. The peer opens the channels
`control` (echoes text) and `pictures` (sends one file ten times a second) and sends sound.

`Tools/chrome-peer.mjs` is such a peer in headless Chrome:

```sh
PLAYWRIGHT_CORE=/path/to/playwright-core/index.mjs CHROME_PATH=/path/to/chrome node Tools/chrome-peer.mjs 5320 picture.webp
swift run sansrtc-peer --signaling http://localhost:5320 --picture picture.webp --talk
```

Options: `--seconds`, `--loss`, `--reorder`, `--wrong-fingerprint`, `--talk`, `--profile sha1|gcm`.

Benchmark: `SANSRTC_BENCH=1 swift test -c release -Xswiftc -enable-testing --filter testBenchmark`.

## 32-bit watches

`arm64_32` has a 32-bit `Int`. Lengths from the network are at most 24 bits (DTLS handshake) or 16 bits and are checked
against much smaller limits; sequence numbers, TSNs, times and packet indexes use `UInt16`, `UInt32` or `UInt64`.

## Contributions of others

All code was written from the RFCs; none is copied from other projects.
