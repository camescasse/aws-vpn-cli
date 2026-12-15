import AWSVPNMenuBarCore
import Foundation

/// Traffic counters of the connected tunnel.
///
/// The counters change on each stats tick. They are in a separate object so that
/// a tick updates the traffic row only, and nothing at all while the popover is closed.
@MainActor
final class TrafficMonitor: ObservableObject {
    struct Totals: Equatable {
        var rxBytes: UInt64 = 0
        var txBytes: UInt64 = 0
    }

    @Published private(set) var totals = Totals()

    private var meter = ThroughputMeter()
    private var isLive = false

    /// Adds one daemon snapshot. It publishes only while the popover is visible.
    func ingest(_ status: VPNStatus) {
        meter.ingest(status)
        if isLive {
            publish()
        }
    }

    /// Starts or stops the publication of counters.
    func setLive(_ live: Bool) {
        isLive = live
        if live {
            publish()
        }
    }

    func rate(at date: Date) -> TrafficRate {
        meter.rate(at: date)
    }

    private func publish() {
        let latest = Totals(rxBytes: meter.rxBytes, txBytes: meter.txBytes)
        if latest != totals {
            totals = latest
        }
    }
}
