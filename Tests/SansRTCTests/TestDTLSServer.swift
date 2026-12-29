import CryptoKit
import SansRTCAPI
@testable import SansRTC

/// Just enough of a DTLS server to test the client against every order, size and fault we can think of.
final class TestDTLSServer {
    struct Faults {
        var helloVerify = true
        var badSignature = false
        var badFinished = false
        var noExtendedMasterSecret = false
        var wrongSuite = false
        var fragment = 2000
    }

    var faults = Faults()
    let identity = SelfSignedCertificate()!
    var group = DTLSSuite.x25519
    var profile = SRTPProfile.aes128CmSha1_80
    var outbox: [[UInt8]] = []
    var received: [[UInt8]] = []
    private(set) var connected = false
    private(set) var sawCloseNotify = false
    private(set) var clientAlert: UInt8?
    private(set) var exported: [UInt8] = []
    private(set) var clientCertificate: [UInt8] = []

    private var transcript: [UInt8] = []
    private var clientRandom: [UInt8] = []
    private let serverRandom = SecureRandom.bytes(32)
    private let p256 = P256.KeyAgreement.PrivateKey()
    private let curve = Curve25519.KeyAgreement.PrivateKey()
    private var master: [UInt8] = []
    private var sendSequence: UInt16 = 0
    private var expected: UInt16 = 0
    private var reassembler = HandshakeReassembler()
    private var records: [UInt64] = [0, 0]
    private var write: RecordProtection?
    private var read: RecordProtection?
    private var heldFinished: [HandshakeFragment] = []
    private var lastFlight: [(UInt8, UInt16, [UInt8])] = []
    private let cookie = SecureRandom.bytes(20)

    var fingerprint: SessionDescription.Fingerprint { .init(algorithm: "sha-256", digest: identity.fingerprint) }

    private func record(_ type: UInt8, _ epoch: UInt16, _ payload: [UInt8]) -> [UInt8] {
        let r = DTLSRecord(type: type, epoch: epoch, sequence: records[Int(epoch)], fragment: payload)
        records[Int(epoch)] += 1
        return epoch == 0 ? r.encode() : write!.seal(r)!.encode()
    }

    private func transmit() {
        for (type, epoch, payload) in lastFlight { outbox.append(record(type, epoch, payload)) }
    }

    private func message(_ type: UInt8, _ body: [UInt8], epoch: UInt16 = 0, hashed: Bool = true) {
        let m = HandshakeMessage(type: type, sequence: sendSequence, body: body)
        sendSequence += 1
        if hashed { transcript += m.transcriptBytes }
        var offset = 0
        repeat {
            let n = min(faults.fragment, body.count - offset)
            lastFlight.append((DTLSRecord.ContentType.handshake, epoch, m.fragment(offset: offset, length: n)))
            offset += n
        } while offset < body.count
    }

    func send(_ data: [UInt8]) { outbox.append(record(DTLSRecord.ContentType.applicationData, 1, data)) }
    func closeNotify() { outbox.append(record(DTLSRecord.ContentType.alert, 1, [1, 0])) }

    func receive(_ datagram: [UInt8]) {
        for r in DTLSRecord.parse(datagram) {
            var payload = r.fragment
            if r.epoch == 1 {
                if read == nil {
                    // Reordered: keep nothing, the client sends it again.
                    continue
                }
                guard let plain = read!.open(r) else { continue }
                payload = plain
            }
            switch r.type {
            case DTLSRecord.ContentType.alert:
                if payload == [1, 0] { sawCloseNotify = true } else { clientAlert = payload.last }
            case DTLSRecord.ContentType.applicationData:
                received.append(payload)
            case DTLSRecord.ContentType.handshake:
                var repeated = false
                for f in HandshakeFragment.parse(payload) ?? [] {
                    // A repeated client flight: answer with ours again.
                    if f.sequence < expected { repeated = repeated || f.type == HandshakeType.finished || f.type == HandshakeType.clientHello }
                    reassembler.add(f, expected: expected)
                }
                if repeated { transmit() }
                while let m = reassembler.take(expected) {
                    expected += 1
                    handle(m)
                }
            default:
                break
            }
        }
    }

    private func handle(_ m: HandshakeMessage) {
        var body = ByteReader(m.body)
        switch m.type {
        case HandshakeType.clientHello:
            _ = body.u16()
            clientRandom = body.take(32)!
            _ = body.vector8()
            let offered = body.vector8()!
            lastFlight = []
            if faults.helloVerify, offered != cookie {
                var hvr: [UInt8] = []
                hvr.put16(DTLSRecord.version12)
                hvr.putVector8(cookie)
                message(HandshakeType.helloVerifyRequest, hvr, hashed: false)
                transmit()
                return
            }
            transcript = m.transcriptBytes
            var hello: [UInt8] = []
            hello.put16(DTLSRecord.version12)
            hello += serverRandom
            hello.putVector8([])
            hello.put16(faults.wrongSuite ? 0xC02F : DTLSSuite.ecdheEcdsaAes128GcmSha256)
            hello.put8(0)
            var extensions: [UInt8] = []
            if !faults.noExtendedMasterSecret {
                extensions.put16(DTLSSuite.Extension.extendedMasterSecret)
                extensions.putVector16([])
            }
            extensions.put16(DTLSSuite.Extension.useSRTP)
            extensions.putVector16([0, 2, UInt8(profile.rawValue >> 8), UInt8(profile.rawValue & 255), 0])
            hello.putVector16(extensions)
            message(HandshakeType.serverHello, hello)

            var entry: [UInt8] = []
            entry.putVector24(identity.der)
            var certificate: [UInt8] = []
            certificate.putVector24(entry)
            message(HandshakeType.certificate, certificate)

            var exchange: [UInt8] = [3]
            exchange.put16(group)
            exchange.putVector8(group == DTLSSuite.x25519 ? Array(curve.publicKey.rawRepresentation) : Array(p256.publicKey.x963Representation))
            var signature = Array(try! identity.key.signature(for: clientRandom + serverRandom + exchange).derRepresentation)
            if faults.badSignature { signature[signature.count - 1] ^= 1 }
            exchange.put16(DTLSSuite.ecdsaSecp256r1Sha256)
            exchange.putVector16(signature)
            message(HandshakeType.serverKeyExchange, exchange)

            var request: [UInt8] = []
            request.putVector8([DTLSSuite.ecdsaSign])
            request.putVector16([0x04, 0x03])
            request.putVector16([])
            message(HandshakeType.certificateRequest, request)
            message(HandshakeType.serverHelloDone, [])
            transmit()
        case HandshakeType.certificate:
            var list = ByteReader(body.vector24()!)
            clientCertificate = list.vector24()!
            transcript += m.transcriptBytes
        case HandshakeType.clientKeyExchange:
            transcript += m.transcriptBytes
            let share = body.vector8()!
            let secret: [UInt8] =
                if group == DTLSSuite.x25519 {
                    try! curve.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: share)).withUnsafeBytes { Array($0) }
                } else {
                    try! p256.sharedSecretFromKeyAgreement(with: .init(x963Representation: share)).withUnsafeBytes { Array($0) }
                }
            master = tlsPRF(secret: secret, label: "extended master secret", seed: sha256(transcript), length: 48)
            let block = tlsPRF(secret: master, label: "key expansion", seed: serverRandom + clientRandom, length: 40)
            read = RecordProtection(key: Array(block[0..<16]), iv: Array(block[32..<36]))
            write = RecordProtection(key: Array(block[16..<32]), iv: Array(block[36..<40]))
        case HandshakeType.certificateVerify:
            _ = body.u16()
            let signature = try! P256.Signing.ECDSASignature(derRepresentation: body.vector16()!)
            guard p256PublicKey(ofCertificate: clientCertificate)!.isValidSignature(signature, for: transcript) else { return }
            transcript += m.transcriptBytes
        case HandshakeType.finished:
            guard m.body == tlsPRF(secret: master, label: "client finished", seed: sha256(transcript), length: 12) else { return }
            transcript += m.transcriptBytes
            var data = tlsPRF(secret: master, label: "server finished", seed: sha256(transcript), length: 12)
            if faults.badFinished { data[0] ^= 1 }
            lastFlight = [(DTLSRecord.ContentType.changeCipherSpec, 0, [1])]
            message(HandshakeType.finished, data, epoch: 1)
            transmit()
            connected = true
            let n = 2 * (profile.keyLength + profile.saltLength)
            exported = tlsPRF(secret: master, label: "EXTRACTOR-dtls_srtp", seed: clientRandom + serverRandom, length: n)
        default:
            break
        }
    }
}
