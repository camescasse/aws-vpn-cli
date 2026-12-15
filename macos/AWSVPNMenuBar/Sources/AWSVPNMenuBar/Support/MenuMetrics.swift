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
