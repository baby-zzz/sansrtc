/// The record layer of DTLS 1.2 (RFC 6347 section 4.1) with AES-128-GCM (RFC 5288).
struct DTLSRecord: Equatable {
    enum ContentType {
        static let changeCipherSpec: UInt8 = 20
        static let alert: UInt8 = 21
        static let handshake: UInt8 = 22
        static let applicationData: UInt8 = 23
    }

    static let version12: UInt16 = 0xFEFD
    static let version10: UInt16 = 0xFEFF
    static let headerLength = 13
    static let maxFragment = 16384 + 2048

    var type: UInt8
    var version: UInt16 = version12
    var epoch: UInt16
    var sequence: UInt64
    var fragment: [UInt8]

    func encode() -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(Self.headerLength + fragment.count)
        out.put8(type)
        out.put16(version)
        out.put16(epoch)
        out.put48(sequence)
        out.putVector16(fragment)
        return out
    }

    /// The records of a datagram up to the first thing that is not one.
    static func parse(_ datagram: [UInt8]) -> [DTLSRecord] {
        var reader = ByteReader(datagram)
        var records: [DTLSRecord] = []
        while !reader.isAtEnd, records.count < 16 {
            guard let type = reader.u8(), let version = reader.u16(), version == version12 || version == version10,
                  let epoch = reader.u16(), let sequence = reader.u48(), let fragment = reader.vector16(),
                  fragment.count <= maxFragment else { break }
            records.append(DTLSRecord(type: type, version: version, epoch: epoch, sequence: sequence, fragment: fragment))
        }
        return records
    }
}

/// Keys of one direction.
struct RecordProtection {
    /// Explicit nonce and tag.
    static let overhead = 8 + 16
    private let key: AEADKey
    private let implicitIV: [UInt8]

    init(key: [UInt8], iv: [UInt8]) {
        self.key = AEADKey(key)
        implicitIV = iv
    }

    private static func additionalData(_ record: DTLSRecord, length: Int) -> [UInt8] {
        var aad: [UInt8] = []
        aad.put16(record.epoch)
        aad.put48(record.sequence)
        aad.put8(record.type)
        aad.put16(record.version)
        aad.put16(UInt16(truncatingIfNeeded: length))
        return aad
    }

    func seal(_ record: DTLSRecord) -> DTLSRecord? {
        var explicit: [UInt8] = []
        explicit.put16(record.epoch)
        explicit.put48(record.sequence)
        guard let sealed = key.seal(record.fragment, nonce: implicitIV + explicit,
                                    aad: Self.additionalData(record, length: record.fragment.count)) else { return nil }
        var out = record
        out.fragment = explicit + sealed
        return out
    }

    func open(_ record: DTLSRecord) -> [UInt8]? {
        let length = record.fragment.count - Self.overhead
        guard length >= 0 else { return nil }
        return key.open(Array(record.fragment.dropFirst(8)), nonce: implicitIV + record.fragment.prefix(8),
                        aad: Self.additionalData(record, length: length))
    }
}
