import Foundation

/// Live traffic rate in bytes per second.
public struct TrafficRate: Sendable, Equatable {
    public var rxBytesPerSec: Double
    public var txBytesPerSec: Double

    public static let zero = TrafficRate(rxBytesPerSec: 0, txBytesPerSec: 0)

    public init(rxBytesPerSec: Double, txBytesPerSec: Double) {
        self.rxBytesPerSec = rxBytesPerSec
        self.txBytesPerSec = txBytesPerSec
    }
}

/// Calculates the traffic rate from consecutive `VPNStatus` snapshots.
///
/// The daemon sends a stats snapshot only when a counter changes. Thus a rate
/// becomes stale when no new snapshot arrives, and `rate(at:)` then returns zero.
public struct ThroughputMeter: Sendable {
    private struct Sample: Sendable {
        var rxBytes: UInt64
        var txBytes: UInt64
        var time: Date
        var sessionID: String?
    }

    /// Snapshots nearer than this interval do not start a new measurement window.
    public let minimumInterval: TimeInterval
    /// A rate older than this interval counts as zero.
    public let staleAfter: TimeInterval

    public private(set) var rxBytes: UInt64 = 0
    public private(set) var txBytes: UInt64 = 0

    private var baseline: Sample?
    private var lastRate: TrafficRate?
    private var lastRateTime: Date?

    public init(minimumInterval: TimeInterval = 0.5, staleAfter: TimeInterval = 5.0) {
        self.minimumInterval = max(0.001, minimumInterval)
        self.staleAfter = max(self.minimumInterval, staleAfter)
    }

    /// Adds one snapshot. `receivedAt` is the fallback time for a snapshot without a timestamp.
    public mutating func ingest(_ status: VPNStatus, receivedAt: Date = Date()) {
        guard status.state == .connected else {
            reset()
            return
        }

        let sample = Sample(
            rxBytes: status.rxBytes,
            txBytes: status.txBytes,
            time: status.timestamp ?? receivedAt,
            sessionID: status.sessionID
        )
        rxBytes = sample.rxBytes
        txBytes = sample.txBytes

        guard let previous = baseline else {
            baseline = sample
            return
        }

        // A new session or a counter that decreases starts a new measurement.
        if previous.sessionID != sample.sessionID
            || sample.rxBytes < previous.rxBytes
            || sample.txBytes < previous.txBytes
        {
            baseline = sample
            lastRate = nil
            lastRateTime = nil
            return
        }

        let elapsed = sample.time.timeIntervalSince(previous.time)
        if elapsed < 0 {
            baseline = sample
            return
        }
        guard elapsed >= minimumInterval else { return }

        lastRate = TrafficRate(
            rxBytesPerSec: Double(sample.rxBytes - previous.rxBytes) / elapsed,
            txBytesPerSec: Double(sample.txBytes - previous.txBytes) / elapsed
        )
        lastRateTime = sample.time
        baseline = sample
    }

    /// Current rate. Returns zero before the second snapshot and after the rate becomes stale.
    public func rate(at now: Date = Date()) -> TrafficRate {
        guard let lastRate, let lastRateTime else { return .zero }
        guard now.timeIntervalSince(lastRateTime) <= staleAfter else { return .zero }
        return lastRate
    }

    public mutating func reset() {
        rxBytes = 0
        txBytes = 0
        baseline = nil
        lastRate = nil
        lastRateTime = nil
    }
}
