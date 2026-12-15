#if DEBUG
import AppKit
import SwiftUI

/// Debug tool that checks the window of the real `MenuBarExtra` scene.
///
/// Usage: `swift run AWSVPNMenuBar --check-popover-window`
///
/// The tool starts the app with a fixture model. Thus it opens no daemon socket and
/// changes no VPN session. It opens the popover, replays each `PopoverScenarios`
/// step and compares the real window with the content after each step:
/// - The window height is equal to the height that the content needs.
/// - The content fills the window. No empty space is above or below it.
/// - The top edge of the window does not move.
/// Then it does the same checks while the popover is closed and after it opens again.
///
/// Exit status: 0 = all checks passed, 1 = a check failed, 77 = the tool could not
/// open the popover on this system. The release build does not contain this tool.
///
/// AppKit has no public call that opens the window of a status item. The tool
/// uses private selectors for that step only, and it stops with status 77 if a
/// selector is not available.
@MainActor
enum PopoverLiveCheck {
    private static let flag = "--check-popover-window"
    private static let unavailableStatus: Int32 = 77

    /// Fixture model of the app scene. `nil` when the tool is not active.
    private(set) static var model: VPNViewModel?

    private static var failures: [String] = []
    private static var checkCount = 0
    private static var slowestUpdate: TimeInterval = 0

    static func prepareIfRequested(arguments: [String] = CommandLine.arguments) {
        guard arguments.contains(flag) else { return }
        model = PopoverScenarios.all[0].initial.makeModel()
    }

    static func startIfPrepared() {
        guard let model else { return }
        Task { @MainActor in
            await run(model: model)
        }
    }

    // MARK: - Sequence

    private static func run(model: VPNViewModel) async {
        guard let statusItem = await waitFor({ findStatusItem() }) else {
            stop(unavailableStatus, "unavailable: the status item is not in the menu bar")
        }
        guard open(statusItem), let window = await waitFor({ popoverWindow(visible: true) }) else {
            stop(unavailableStatus, "unavailable: the popover did not open")
        }
        let topEdge = window.frame.maxY
        log("popover open: frame=\(window.frame) scale=\(window.backingScaleFactor)")

        log("== phase 1: the popover is open")
        for scenario in PopoverScenarios.all {
            await replay(scenario, model: model, window: window, topEdge: topEdge, phase: "open")
        }

        log("== phase 2: the popover is closed")
        // Leave the routes list open. The model must close it when the popover closes.
        model.loadFixture(PopoverScenarios.reconnect.initial)
        model.showsRoutes = true
        _ = await settle(window: window, model: model)
        guard close(statusItem), await waitFor({ popoverWindow(visible: false) }) != nil else {
            stop(unavailableStatus, "unavailable: the popover did not close")
        }
        await pause(0.2)
        expect(!model.showsRoutes, "closed: the routes list did not close with the popover")
        await check("closed/lists-closed", model: model, window: window, topEdge: topEdge)
        await replay(PopoverScenarios.samlSession, model: model, window: window, topEdge: topEdge, phase: "closed")
        await replay(PopoverScenarios.cancelDuringSignIn, model: model, window: window, topEdge: topEdge, phase: "closed")

        log("== phase 3: the popover opens again")
        // The state changes to a tall layout and back while the window is off screen.
        model.loadFixture(PopoverScenarios.reconnect.initial)
        await pause(0.1)
        model.loadFixture(PopoverScenarios.samlSession.initial)
        guard open(statusItem), await waitFor({ popoverWindow(visible: true) }) != nil else {
            stop(unavailableStatus, "unavailable: the popover did not open again")
        }
        await check("reopened/disconnected", model: model, window: window, topEdge: topEdge)
        await replay(PopoverScenarios.samlSession, model: model, window: window, topEdge: topEdge, phase: "reopened")

        log(String(format: "slowest window update: %.0f ms", slowestUpdate * 1000))
        if failures.isEmpty {
            stop(0, "PASS: \(checkCount) checks on the real MenuBarExtra window")
        }
        failures.forEach { log("FAILED: \($0)") }
        stop(1, "FAIL: \(failures.count) of \(checkCount) checks failed")
    }

    private static func replay(
        _ scenario: PopoverScenario,
        model: VPNViewModel,
        window: NSWindow,
        topEdge: CGFloat,
        phase: String
    ) async {
        model.loadFixture(scenario.initial)
        let initialHeight = await check(
            "\(phase)/\(scenario.name)/\(scenario.initial.name)",
            model: model, window: window, topEdge: topEdge
        )
        for step in scenario.steps {
            step.apply(model)
            let name = "\(phase)/\(scenario.name)/\(step.name)"
            let height = await check(name, model: model, window: window, topEdge: topEdge)
            if step.restoresInitialLayout {
                expect(height == initialHeight, "\(name): height \(height) is not the initial height \(initialHeight)")
            }
        }
    }

    /// Compares the real window with a new render of the same model state.
    @discardableResult
    private static func check(_ name: String, model: VPNViewModel, window: NSWindow, topEdge: CGFloat) async -> CGFloat {
        let reference = PopoverTestWindow(model: model.makeFixtureCopy())
        let expected = reference.windowHeight
        reference.close()

        let waited = await settle(window: window, model: model, expectedHeight: expected)
        slowestUpdate = max(slowestUpdate, waited)

        let frame = window.frame
        let content = window.contentView
            .flatMap { PopoverTestWindow.visibilityView(in: $0) }
            .map { $0.convert($0.bounds, to: nil) }
        let gapAbove = content.map { frame.height - $0.maxY }
        let gapBelow = content.map { $0.minY }

        checkCount += 1
        expect(frame.height == expected, "\(name): window height \(frame.height), content needs \(expected)")
        expect(frame.width == MenuMetrics.popoverWidth, "\(name): window width \(frame.width)")
        expect(frame.maxY == topEdge, "\(name): top edge moved from \(topEdge) to \(frame.maxY)")
        expect(gapAbove == 0, "\(name): space above the content: \(String(describing: gapAbove))")
        expect(gapBelow == 0, "\(name): space below the content: \(String(describing: gapBelow))")
        log(
            "  \(name): window=\(frame.height) expected=\(expected) top=\(frame.maxY) "
                + "gapAbove=\(gapAbove.map { "\($0)" } ?? "?") gapBelow=\(gapBelow.map { "\($0)" } ?? "?")"
        )
        return frame.height
    }

    // MARK: - Status Item

    private static func findStatusItem() -> NSStatusItem? {
        let selector = NSSelectorFromString("statusItem")
        for window in NSApp.windows where window.className == "NSStatusBarWindow" && window.frame.minY > 0 {
            guard window.responds(to: selector),
                  let item = window.perform(selector)?.takeUnretainedValue() as? NSStatusItem
            else {
                continue
            }
            return item
        }
        return nil
    }

    private static func open(_ item: NSStatusItem) -> Bool {
        // macOS 26 and later: the menu bar starts an expanded interface session.
        let request = NSSelectorFromString("_requestExpandedInterfaceSession")
        if item.responds(to: request) {
            item.perform(request)
            return true
        }
        // Earlier versions: the status item button has the action of the scene.
        guard let button = item.button, button.action != nil else { return false }
        button.performClick(nil)
        return true
    }

    private static func close(_ item: NSStatusItem) -> Bool {
        let sessionKey = NSSelectorFromString("expandedInterfaceSession")
        let cancel = NSSelectorFromString("cancel")
        if item.responds(to: sessionKey),
           let session = item.perform(sessionKey)?.takeUnretainedValue() as? NSObject,
           session.responds(to: cancel)
        {
            session.perform(cancel)
            return true
        }
        guard let button = item.button, button.action != nil else { return false }
        button.performClick(nil)
        return true
    }

    private static func popoverWindow(visible: Bool) -> NSWindow? {
        NSApp.windows.first { $0.className.contains("MenuBarExtraWindow") && $0.isVisible == visible }
    }

    // MARK: - Support

    /// Waits until the window has the expected height, or for a fixed time.
    /// Returns the time that the window needed.
    private static func settle(
        window: NSWindow,
        model: VPNViewModel,
        expectedHeight: CGFloat? = nil
    ) async -> TimeInterval {
        let start = Date()
        // SwiftUI applies a model change in the next main loop turn.
        await pause(0.02)
        while let expectedHeight, window.frame.height != expectedHeight, Date().timeIntervalSince(start) < 0.3 {
            await pause(0.01)
        }
        return Date().timeIntervalSince(start)
    }

    private static func waitFor<T>(timeout: TimeInterval = 5, _ probe: () -> T?) async -> T? {
        let start = Date()
        while Date().timeIntervalSince(start) < timeout {
            if let value = probe() {
                return value
            }
            await pause(0.05)
        }
        return nil
    }

    private static func pause(_ seconds: TimeInterval) async {
        try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
    }

    private static func expect(_ condition: Bool, _ message: @autoclosure () -> String) {
        if !condition {
            failures.append(message())
        }
    }

    private static func log(_ line: String) {
        FileHandle.standardOutput.write(Data((line + "\n").utf8))
    }

    private static func stop(_ status: Int32, _ message: String) -> Never {
        log(message)
        exit(status)
    }
}
#endif
