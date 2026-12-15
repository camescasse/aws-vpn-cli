import AppKit
import SwiftUI
import XCTest
@testable import AWSVPNMenuBar
@testable import AWSVPNMenuBarCore

/// Measures views at the popover width.
@MainActor
enum LayoutProbe {
    /// Height that a view needs at the popover width.
    ///
    /// The view is in a window, thus the result uses the scale of the screen,
    /// the same as the popover does.
    static func height<Content: View>(of view: Content) -> CGFloat {
        let hosting = NSHostingView(
            rootView: view
                .frame(width: MenuMetrics.popoverWidth)
                .fixedSize(horizontal: false, vertical: true)
        )
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: MenuMetrics.popoverWidth, height: 1),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        window.contentView = hosting
        hosting.layoutSubtreeIfNeeded()
        let height = hosting.fittingSize.height
        window.contentView = nil
        return height
    }

    /// Popover height that the layout rules give for the state of `model`.
    ///
    /// The rules: an edge inset at the top and at the bottom, the sections in order
    /// with no space between them, one separator before the details, the profiles
    /// and the footer, and a whole number of points for each section.
    static func composedHeight(for model: VPNViewModel) -> CGFloat {
        func section<Content: View>(_ view: Content) -> CGFloat {
            height(of: view).rounded(.up)
        }

        var total = 2 * MenuMetrics.edgeInset
        total += section(StatusHeaderView(model: model))
        total += section(StatusCalloutsView(model: model))
        if model.status.showsConnectionDetails {
            total += MenuMetrics.dividerHeight
            total += section(
                ConnectionDetailsView(
                    status: model.status,
                    traffic: model.traffic,
                    isLive: false,
                    showsRoutes: .constant(model.showsRoutes),
                    showsDNS: .constant(model.showsDNS)
                )
            )
        }
        total += MenuMetrics.dividerHeight
        total += section(ProfileListView(model: model))
        total += MenuMetrics.dividerHeight
        total += section(MenuFooterView(model: model))
        return total
    }

    /// Height of a new popover for the state of `model`. The new view has no history.
    static func freshPopoverHeight(for model: VPNViewModel) -> CGFloat {
        let reference = PopoverTestWindow(model: model.makeFixtureCopy())
        defer { reference.close() }
        return reference.windowHeight
    }
}

/// Checks that the window of `host` fits its content exactly.
///
/// `checksFreshRender` also compares the height with a new popover in the same
/// state. The composed height gives the same proof at a lower cost.
@MainActor
func assertExactFit(
    _ host: PopoverTestWindow,
    topEdge: CGFloat,
    _ step: String,
    checksFreshRender: Bool = true,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    let height = host.windowHeight
    XCTAssertEqual(height, host.fittedHeight, "\(step): window height and content height", file: file, line: line)
    XCTAssertEqual(height, height.rounded(), "\(step): the height is a whole number", file: file, line: line)
    XCTAssertEqual(host.windowWidth, MenuMetrics.popoverWidth, "\(step): window width", file: file, line: line)
    XCTAssertEqual(host.topEdge, topEdge, "\(step): the top edge of the window moved", file: file, line: line)
    XCTAssertEqual(host.gapAboveContent, 0, "\(step): empty space above the content", file: file, line: line)
    XCTAssertEqual(host.gapBelowContent, 0, "\(step): empty space below the content", file: file, line: line)
    if checksFreshRender {
        XCTAssertEqual(
            height,
            LayoutProbe.freshPopoverHeight(for: host.model),
            "\(step): the height is not the height of a new popover in the same state",
            file: file, line: line
        )
    }
    XCTAssertEqual(
        height,
        LayoutProbe.composedHeight(for: host.model),
        "\(step): space that no section owns",
        file: file, line: line
    )
}
