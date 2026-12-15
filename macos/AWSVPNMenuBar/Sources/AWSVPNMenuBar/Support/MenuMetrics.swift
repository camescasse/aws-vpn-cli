import AWSVPNMenuBarCore
import SwiftUI

/// Layout constants of the popover. All views use these values to stay aligned.
enum MenuMetrics {
    static let popoverWidth: CGFloat = 320
    /// Distance from the popover edge to a row highlight.
    static let edgeInset: CGFloat = 6
    /// Distance from a row highlight edge to the row content.
    static let rowInset: CGFloat = 8
    /// Distance from the popover edge to text.
    static let contentInset: CGFloat = edgeInset + rowInset
    static let rowCornerRadius: CGFloat = 6
    /// Width of the label column in the connection details.
    static let detailLabelWidth: CGFloat = 82

    /// Height of the content of a one-line row in the connection details.
    /// All one-line rows use it, thus the rows have the same pitch.
    static let detailRowContentHeight: CGFloat = 16

    /// Space above and below the line of a section separator.
    static let dividerInset: CGFloat = 5
    /// Full height of a section separator: the line and its two insets.
    static let dividerHeight: CGFloat = 2 * dividerInset + 1

    /// Space between two callouts.
    static let calloutSpacing: CGFloat = 6
    /// Space between the last callout and the separator below it.
    static let calloutsBottomInset: CGFloat = 4

    /// Height of the content of a profile row. All accessories fit in this height.
    static let profileRowContentHeight: CGFloat = 30
    static let profileRowVerticalPadding: CGFloat = 4
    /// Full height of a profile row. The scroll area of a long list uses this value.
    static let profileRowHeight: CGFloat = profileRowContentHeight + 2 * profileRowVerticalPadding
}

extension VPNStatusTone {
    /// Semantic system color. It adapts to light mode and dark mode.
    var color: Color {
        switch self {
        case .positive: return .green
        case .attention: return .orange
        case .progress, .inactive, .unavailable: return .secondary
        }
    }

    /// An emphasized tone fills its badge with color.
    var isEmphasized: Bool {
        self == .positive || self == .attention
    }
}

private struct MenuRowHoveredKey: EnvironmentKey {
    static let defaultValue = false
}

private struct PopoverPresentationIDKey: EnvironmentKey {
    static let defaultValue = 0
}

extension EnvironmentValues {
    /// `true` while the pointer is on the menu row that contains the view.
    var isMenuRowHovered: Bool {
        get { self[MenuRowHoveredKey.self] }
        set { self[MenuRowHoveredKey.self] = newValue }
    }

    /// Changes each time the popover opens. Views use it to reset transient state.
    var popoverPresentationID: Int {
        get { self[PopoverPresentationIDKey.self] }
        set { self[PopoverPresentationIDKey.self] = newValue }
    }
}
