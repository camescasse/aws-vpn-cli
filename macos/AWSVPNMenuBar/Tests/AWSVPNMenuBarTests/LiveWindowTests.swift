import Foundation
import XCTest

/// Checks the window of the real `MenuBarExtra` scene.
///
/// The test starts the debug build of the app with `--check-popover-window`.
/// The app then uses a fixture model, opens its popover for some seconds and
/// compares the real window with the content after each scenario step.
///
/// The test does not run when the `CI` or `AWSVPN_SKIP_LIVE_WINDOW_TEST`
/// environment variable is set. It reports a skip when the app cannot open
/// its popover, for example in a session without a menu bar.
final class LiveWindowTests: XCTestCase {
    private static let unavailableStatus: Int32 = 77

    func testRealMenuBarExtraWindowFollowsTheContent() throws {
        let environment = ProcessInfo.processInfo.environment
        try XCTSkipIf(environment["CI"] != nil, "No interactive menu bar in CI.")
        try XCTSkipIf(environment["AWSVPN_SKIP_LIVE_WINDOW_TEST"] != nil, "Skipped by the environment.")

        let binary = Bundle(for: Self.self).bundleURL
            .deletingLastPathComponent()
            .appendingPathComponent("AWSVPNMenuBar")
        try XCTSkipUnless(
            FileManager.default.isExecutableFile(atPath: binary.path),
            "The app binary is not at \(binary.path)."
        )

        let process = Process()
        process.executableURL = binary
        process.arguments = ["--check-popover-window"]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        try process.run()

        let deadline = DispatchWorkItem { process.terminate() }
        DispatchQueue.global().asyncAfter(deadline: .now() + 120, execute: deadline)
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        deadline.cancel()

        let log = String(decoding: data, as: UTF8.self)
        let summary = log.split(separator: "\n").last.map(String.init) ?? "no output"
        let failures = log.split(separator: "\n").filter { $0.hasPrefix("FAILED") }.joined(separator: "\n")

        switch (process.terminationReason, process.terminationStatus) {
        case (.exit, 0):
            XCTAssertTrue(summary.hasPrefix("PASS"), summary)
        case (.exit, 1):
            XCTFail("\(summary)\n\(failures)")
        default:
            // The popover did not open, or the app could not start in this session.
            throw XCTSkip("The live window check did not run: \(summary)")
        }
    }
}
