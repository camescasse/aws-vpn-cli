#if DEBUG
import AppKit
import SwiftUI

/// Debug tool that draws each preview fixture to a PNG file in light mode and dark mode.
///
/// Usage: `swift run AWSVPNMenuBar --render-snapshots <directory>`
/// The release build does not contain this tool.
@MainActor
enum SnapshotRenderer {
    private static let flag = "--render-snapshots"

    /// Returns `true` if the arguments requested snapshots. The app must not start then.
    static func runIfRequested(arguments: [String] = CommandLine.arguments) -> Bool {
        guard let index = arguments.firstIndex(of: flag) else { return false }
        let path = arguments.indices.contains(index + 1) ? arguments[index + 1] : "snapshots"
        let directory = URL(fileURLWithPath: path, isDirectory: true)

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
        } catch {
            FileHandle.standardError.write(Data("snapshot failed: \(error.localizedDescription)\n".utf8))
            exit(1)
        }
        return true
    }

    private static func render(_ fixture: PreviewFixture, appearance: NSAppearance.Name, to url: URL) throws {
        let root = MenuPopoverView(
            model: fixture.makeModel(),
            initiallyShowsRoutes: fixture.showsRoutes,
            initiallyShowsDNS: fixture.showsDNS
        )
        .background(Color(nsColor: .windowBackgroundColor))

        let hosting = NSHostingView(rootView: root)
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: MenuMetrics.popoverWidth, height: 100),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.appearance = NSAppearance(named: appearance)
        window.contentView = hosting
        hosting.layoutSubtreeIfNeeded()
        window.setContentSize(hosting.fittingSize)

        // One run loop turn lets SwiftUI complete its layout and its first tasks.
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        hosting.layoutSubtreeIfNeeded()

        guard let bitmap = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds) else {
            throw CocoaError(.fileWriteUnknown)
        }
        hosting.cacheDisplay(in: hosting.bounds, to: bitmap)
        guard let png = bitmap.representation(using: .png, properties: [:]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        try png.write(to: url)
        window.contentView = nil
    }
}
#endif
