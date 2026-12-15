import SwiftUI

/// A command row in the footer, styled as a menu item.
struct MenuRow: View {
    let title: String
    let systemImage: String
    var shortcut: KeyboardShortcut?
    var shortcutHint: String?
    /// Shows a checkmark for a short time after a click.
    var confirmsAction = false
    let action: () -> Void

    @StateObject private var confirmed = TransientFlag()

    var body: some View {
        Button {
            action()
            if confirmsAction {
                confirmed.trigger()
            }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: confirmed.isOn ? "checkmark" : systemImage)
                    .font(.system(size: 12, weight: confirmed.isOn ? .semibold : .regular))
                    .foregroundStyle(.secondary)
                    .frame(width: 16)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.system(size: 13))
                    .lineLimit(1)
                Spacer(minLength: 8)
                if let shortcutHint {
                    Text(shortcutHint)
                        .font(.system(size: 12))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
            }
        }
        .buttonStyle(MenuRowButtonStyle())
        .keyboardShortcut(shortcut)
    }
}

/// Small secondary header above a group of rows.
struct SectionHeader: View {
    let title: String

    init(_ title: String) {
        self.title = title
    }

    var body: some View {
        Text(title)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, MenuMetrics.contentInset)
            .padding(.top, 2)
            .padding(.bottom, 3)
            .accessibilityAddTraits(.isHeader)
    }
}

/// Separator between sections, inset to the text margin.
struct MenuDivider: View {
    var body: some View {
        Divider()
            .padding(.horizontal, MenuMetrics.contentInset)
            .padding(.vertical, MenuMetrics.dividerInset)
            // The line thickness can be less than one point. The height stays the same.
            .frame(height: MenuMetrics.dividerHeight)
    }
}
