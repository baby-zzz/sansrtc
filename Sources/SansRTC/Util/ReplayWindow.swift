/// Sliding window of 64 packet numbers (RFC 3711 section 3.3.2, RFC 6347 section 4.1.2.6).
struct ReplayWindow {
    private var highest: UInt64 = 0
    private var seen: UInt64 = 0

    /// True if the number has not been seen and is not too old.
    func accepts(_ index: UInt64) -> Bool {
        if seen == 0 || index > highest { return true }
        let age = highest - index
        return age < 64 && seen & (1 << age) == 0
    }

    /// Call only after the packet was authenticated.
    mutating func mark(_ index: UInt64) {
        if seen == 0 || index > highest {
            let shift = seen == 0 ? 64 : index - highest
            seen = shift >= 64 ? 1 : seen << shift | 1
            highest = index
        } else if highest - index < 64 {
            seen |= 1 << (highest - index)
        }
    }
}
