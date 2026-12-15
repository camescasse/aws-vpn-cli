import Foundation
import XCTest
@testable import AWSVPNMenuBarCore

final class ThroughputMeterTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func connected(
        at offset: TimeInterval,
        rx: UInt64,
        tx: UInt64,
        session: String = "s1"
    ) -> VPNStatus {
        VPNStatus(
            timestamp: start.addingTimeInterval(offset),
            sessionID: session,
            state: .connected,
            rxBytes: rx,
            txBytes: tx
        )
    }

    func testRateFromConsecutiveSnapshots() {
        var meter = ThroughputMeter()
        XCTAssertEqual(meter.rate(at: start), .zero)

        meter.ingest(connected(at: 0, rx: 1_000, tx: 500))
        XCTAssertEqual(meter.rate(at: start), .zero, "one snapshot gives no rate")
        XCTAssertEqual(meter.rxBytes, 1_000)
        XCTAssertEqual(meter.txBytes, 500)

        meter.ingest(connected(at: 2, rx: 5_096, tx: 1_524))
        let rate = meter.rate(at: start.addingTimeInterval(2))
        XCTAssertEqual(rate.rxBytesPerSec, 2_048, accuracy: 0.001)
        XCTAssertEqual(rate.txBytesPerSec, 512, accuracy: 0.001)
        XCTAssertEqual(meter.rxBytes, 5_096)

        // The next window uses the last snapshot as its start.
        meter.ingest(connected(at: 6, rx: 5_096, tx: 5_620))
        let next = meter.rate(at: start.addingTimeInterval(6))
        XCTAssertEqual(next.rxBytesPerSec, 0, accuracy: 0.001)
        XCTAssertEqual(next.txBytesPerSec, 1_024, accuracy: 0.001)
    }

    func testRateBecomesZeroWhenStale() {
        var meter = ThroughputMeter(staleAfter: 5)
        meter.ingest(connected(at: 0, rx: 0, tx: 0))
        meter.ingest(connected(at: 2, rx: 4_096, tx: 0))

        XCTAssertGreaterThan(meter.rate(at: start.addingTimeInterval(4)).rxBytesPerSec, 0)
        XCTAssertGreaterThan(meter.rate(at: start.addingTimeInterval(7)).rxBytesPerSec, 0)
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(7.1)), .zero)
        // The totals stay correct after the rate is stale.
        XCTAssertEqual(meter.rxBytes, 4_096)
    }

    func testIdlePeriodAveragesOverTheFullWindow() {
        // The daemon sends no snapshot while the counters do not change.
        var meter = ThroughputMeter()
        meter.ingest(connected(at: 0, rx: 0, tx: 0))
        meter.ingest(connected(at: 20, rx: 2_000, tx: 0))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(20)).rxBytesPerSec, 100, accuracy: 0.001)
    }

    func testSnapshotsNearerThanMinimumIntervalKeepTheWindow() {
        var meter = ThroughputMeter(minimumInterval: 0.5)
        meter.ingest(connected(at: 0, rx: 0, tx: 0))
        meter.ingest(connected(at: 0.1, rx: 10_000, tx: 0))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(0.1)), .zero, "a 0.1 s window gives no rate")
        XCTAssertEqual(meter.rxBytes, 10_000, "the totals always follow the last snapshot")

        // The window still starts at t=0, thus the burst is not lost.
        meter.ingest(connected(at: 1, rx: 12_000, tx: 0))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(1)).rxBytesPerSec, 12_000, accuracy: 0.001)
    }

    func testCounterDecreaseStartsANewMeasurement() {
        var meter = ThroughputMeter()
        meter.ingest(connected(at: 0, rx: 9_000, tx: 9_000))
        meter.ingest(connected(at: 2, rx: 11_000, tx: 9_000))
        XCTAssertGreaterThan(meter.rate(at: start.addingTimeInterval(2)).rxBytesPerSec, 0)

        // The tunnel connected again and the counters started from zero.
        meter.ingest(connected(at: 4, rx: 100, tx: 100))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(4)), .zero)
        XCTAssertEqual(meter.rxBytes, 100)

        meter.ingest(connected(at: 6, rx: 300, tx: 100))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(6)).rxBytesPerSec, 100, accuracy: 0.001)
    }

    func testNewSessionStartsANewMeasurement() {
        var meter = ThroughputMeter()
        meter.ingest(connected(at: 0, rx: 1_000, tx: 0, session: "s1"))
        meter.ingest(connected(at: 2, rx: 3_000, tx: 0, session: "s1"))
        meter.ingest(connected(at: 4, rx: 9_000, tx: 0, session: "s2"))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(4)), .zero)
        XCTAssertEqual(meter.rxBytes, 9_000)
    }

    func testStateOtherThanConnectedResetsTheMeter() {
        var meter = ThroughputMeter()
        meter.ingest(connected(at: 0, rx: 1_000, tx: 1_000))
        meter.ingest(connected(at: 2, rx: 3_000, tx: 3_000))

        var reconnecting = connected(at: 3, rx: 3_000, tx: 3_000)
        reconnecting.state = .reconnecting
        meter.ingest(reconnecting)
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(3)), .zero)
        XCTAssertEqual(meter.rxBytes, 0)
        XCTAssertEqual(meter.txBytes, 0)

        meter.ingest(.offline())
        XCTAssertEqual(meter.rxBytes, 0)

        // The first connected snapshot after a reset gives no rate.
        meter.ingest(connected(at: 10, rx: 50_000, tx: 0))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(10)), .zero)
    }

    func testTimestampThatGoesBackDoesNotGiveANegativeRate() {
        var meter = ThroughputMeter()
        meter.ingest(connected(at: 10, rx: 1_000, tx: 0))
        meter.ingest(connected(at: 8, rx: 2_000, tx: 0))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(8)), .zero)

        meter.ingest(connected(at: 10, rx: 4_000, tx: 0))
        XCTAssertEqual(meter.rate(at: start.addingTimeInterval(10)).rxBytesPerSec, 1_000, accuracy: 0.001)
    }

    func testReceiptTimeIsTheFallbackWithoutATimestamp() {
        var meter = ThroughputMeter()
        var first = connected(at: 0, rx: 0, tx: 0)
        first.timestamp = nil
        var second = connected(at: 0, rx: 3_000, tx: 600)
        second.timestamp = nil

        meter.ingest(first, receivedAt: start)
        meter.ingest(second, receivedAt: start.addingTimeInterval(3))
        let rate = meter.rate(at: start.addingTimeInterval(3))
        XCTAssertEqual(rate.rxBytesPerSec, 1_000, accuracy: 0.001)
        XCTAssertEqual(rate.txBytesPerSec, 200, accuracy: 0.001)
    }
}
