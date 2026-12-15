#if DEBUG
import AppKit
import SwiftUI

/// How a host window follows the size of the popover content.
enum PopoverSizingPolicy: String {
    /// The minimum and the maximum window size are equal to the content size.
    /// `.windowResizability(.contentSize)` gives this policy to the `MenuBarExtra` window.
    case contentSize = "content-size"
    /// Only the minimum window size follows the content. The window grows, but it
    /// does not shrink. This is the default policy of a `MenuBarExtra` window on
    /// macOS 27. The tools use it to show the fault that the app had with it.
    case growOnly = "grow-only"
}

/// Window that hosts one `MenuPopoverView` for the layout tests and the snapshots.
///
/// The window stays off screen. It keeps the same view tree for all state changes
/// of its model, the same as the real popover does.
@MainActor
final class PopoverTestWindow {
    let model: VPNViewModel
    let window: NSPanel

    private let hosting: NSHostingView<MenuPopoverView>
    private let backdrop = BackdropView()

    init(
        model: VPNViewModel,
        policy: PopoverSizingPolicy = .contentSize,
        appearance: NSAppearance.Name? = nil
    ) {
        self.model = model
        hosting = NSHostingView(rootView: MenuPopoverView(model: model))
        switch policy {
        case .contentSize: hosting.sizingOptions = [.minSize, .maxSize]
        case .growOnly: hosting.sizingOptions = [.minSize]
        }

        hosting.translatesAutoresizingMaskIntoConstraints = false
        backdrop.addSubview(hosting)
        NSLayoutConstraint.activate([
            hosting.leadingAnchor.constraint(equalTo: backdrop.leadingAnchor),
            hosting.trailingAnchor.constraint(equalTo: backdrop.trailingAnchor),
            hosting.topAnchor.constraint(equalTo: backdrop.topAnchor),
            hosting.bottomAnchor.constraint(equalTo: backdrop.bottomAnchor),
        ])

        window = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: MenuMetrics.popoverWidth, height: 1),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        if let appearance {
            window.appearance = NSAppearance(named: appearance)
        }
        window.contentView = backdrop
        window.setFrameTopLeftPoint(NSPoint(x: 200, y: 900))
        settle()
    }

    /// Lets SwiftUI and Auto Layout complete the pending updates.
    func settle(seconds: TimeInterval = 0.01) {
        // SwiftUI applies a model change in the next main loop turn.
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
        window.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.001))
        window.layoutIfNeeded()
    }

    var windowHeight: CGFloat { window.frame.height }
    var windowWidth: CGFloat { window.frame.width }
    /// Top edge of the window in screen coordinates.
    var topEdge: CGFloat { window.frame.maxY }
    /// Height that the content needs.
    var fittedHeight: CGFloat { hosting.fittingSize.height }

    /// Frame of the popover content in window coordinates.
    ///
    /// The source is the visibility view. It is the background of the root stack,
    /// thus it has the same frame as the content.
    var contentFrame: NSRect? {
        guard let marker = Self.visibilityView(in: hosting) else { return nil }
        return marker.convert(marker.bounds, to: nil)
    }

    /// Empty space between the window top edge and the content.
    var gapAboveContent: CGFloat? {
        contentFrame.map { windowHeight - $0.maxY }
    }

    /// Empty space between the content and the window bottom edge.
    var gapBelowContent: CGFloat? {
        contentFrame.map { $0.minY }
    }

    func pngData() throws -> Data {
        window.layoutIfNeeded()
        guard let bitmap = backdrop.bitmapImageRepForCachingDisplay(in: backdrop.bounds) else {
            throw CocoaError(.fileWriteUnknown)
        }
        backdrop.cacheDisplay(in: backdrop.bounds, to: bitmap)
        guard let png = bitmap.representation(using: .png, properties: [:]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        return png
    }

    func close() {
        window.contentView = nil
        window.close()
    }

    static func visibilityView(in view: NSView) -> WindowVisibilityReader.VisibilityView? {
        if let match = view as? WindowVisibilityReader.VisibilityView {
            return match
        }
        for subview in view.subviews {
            if let match = visibilityView(in: subview) {
                return match
            }
        }
        return nil
    }

    /// Opaque window background. It makes unused window area visible in a snapshot.
    private final class BackdropView: NSView {
        override var isOpaque: Bool { true }

        override func draw(_ dirtyRect: NSRect) {
            NSColor.windowBackgroundColor.setFill()
            dirtyRect.fill()
        }
    }
}
#endif
