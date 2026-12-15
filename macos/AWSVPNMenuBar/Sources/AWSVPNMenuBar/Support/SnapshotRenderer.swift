#if DEBUG
import AppKit
import SwiftUI

/// Debug tool that draws the popover to PNG files.
///
/// Usage: `swift run AWSVPNMenuBar --render-snapshots <directory> [--window-policy grow-only]`
///
/// The tool writes two sets of files:
/// - `<fixture>-light.png` and `<fixture>-dark.png`: each preview fixture in a new window.
/// - `flow-<scenario>-<step number>-<step>.png`: each step of each scenario in one
///   window that stays open, the same as the real popover. These files show the
///   window after a sequence of state changes.
///
/// `--window-policy grow-only` draws the flows in a window that does not shrink.
/// That is the fault of the default `MenuBarExtra` window policy.
/// The release build does not contain this tool.
@MainActor
enum SnapshotRenderer {
    private static let flag = "--render-snapshots"
    private static let policyFlag = "--window-policy"

    /// Returns `true` if the arguments requested snapshots. The app must not start then.
    static func runIfRequested(arguments: [String] = CommandLine.arguments) -> Bool {
        guard let index = arguments.firstIndex(of: flag) else { return false }
        let path = arguments.indices.contains(index + 1) ? arguments[index + 1] : "snapshots"
        let directory = URL(fileURLWithPath: path, isDirectory: true)
        let policy = arguments.firstIndex(of: policyFlag)
            .flatMap { arguments.indices.contains($0 + 1) ? arguments[$0 + 1] : nil }
            .flatMap(PopoverSizingPolicy.init(rawValue:)) ?? .contentSize

        _ = NSApplication.shared
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            for fixture in PreviewFixtures.all {
                for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                    let url = directory.appendingPathComponent("\(fixture.name)-\(suffix).png")
                    try render(fixture, appearance: appearance, to: url)
                    print(url.path)
                }
            }
            for scenario in PopoverScenarios.all {
                try render(scenario, policy: policy, into: directory)
            }
        } catch {
            FileHandle.standardError.write(Data("snapshot failed: \(error.localizedDescription)\n".utf8))
            exit(1)
        }
        return true
    }

    private static func render(_ fixture: PreviewFixture, appearance: NSAppearance.Name, to url: URL) throws {
        let host = PopoverTestWindow(model: fixture.makeModel(), appearance: appearance)
        // The first tasks of the views, for example the initial focus, need some time.
        host.settle(seconds: 0.2)
        try host.pngData().write(to: url)
        host.close()
    }

    private static func render(_ scenario: PopoverScenario, policy: PopoverSizingPolicy, into directory: URL) throws {
        let host = PopoverTestWindow(model: scenario.initial.makeModel(), policy: policy, appearance: .aqua)
        defer { host.close() }

        func write(_ index: Int, _ step: String) throws {
            host.settle(seconds: 0.2)
            let number = String(format: "%02d", index)
            let url = directory.appendingPathComponent("flow-\(scenario.name)-\(number)-\(step).png")
            try host.pngData().write(to: url)
            print("\(url.path)  window=\(Int(host.windowHeight)) content=\(Int(host.fittedHeight))")
        }

        try write(0, scenario.initial.name)
        for (offset, step) in scenario.steps.enumerated() {
            step.apply(host.model)
            try write(offset + 1, step.name)
        }
    }
}
#endif
