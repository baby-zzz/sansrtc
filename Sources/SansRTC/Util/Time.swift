import SansRTCAPI

extension MonotonicTime {
    /// Saturating: a clock near the end of the range must not wrap around.
    func advanced(ms: UInt64) -> MonotonicTime {
        let (ns, o1) = ms.multipliedReportingOverflow(by: 1_000_000)
        let (sum, o2) = nanoseconds.addingReportingOverflow(ns)
        return MonotonicTime(nanoseconds: o1 || o2 ? .max : sum)
    }

    /// Milliseconds since an earlier time, 0 if `earlier` is in fact later.
    func milliseconds(since earlier: MonotonicTime) -> UInt64 {
        nanoseconds >= earlier.nanoseconds ? (nanoseconds - earlier.nanoseconds) / 1_000_000 : 0
    }
}

/// The earliest of some optional deadlines.
func earliest(_ times: MonotonicTime?...) -> MonotonicTime? {
    var best: MonotonicTime?
    for case let time? in times where best == nil || time < best! { best = time }
    return best
}
