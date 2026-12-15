import AWSVPNMenuBarCore
import SwiftUI

/// Selectable list of the `.ovpn` profiles. One click connects, switches or disconnects.
struct ProfileListView: View {
    @ObservedObject var model: VPNViewModel

    private static let maxVisibleRows = 6
    private static let rowHeight: CGFloat = 40

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionHeader("Profiles")

            if model.profiles.isEmpty {
                emptyState
            } else if model.profiles.count > Self.maxVisibleRows {
                ScrollView {
                    rows
                }
                .frame(height: (CGFloat(Self.maxVisibleRows) + 0.5) * Self.rowHeight)
            } else {
                rows
            }
        }
    }

    private var rows: some View {
        VStack(spacing: 0) {
            ForEach(model.profiles) { profile in
                let presentation = model.rowPresentation(for: profile)
                ProfileRow(
                    profile: profile,
                    presentation: presentation,
                    badgeSymbol: presentation.isActive ? model.status.badgeSymbol : "shield.fill",
                    dimsWhenDisabled: model.status.state == .offline
                ) {
                    model.perform(presentation.action, for: profile)
                }
            }
        }
        .padding(.horizontal, MenuMetrics.edgeInset)
    }

    private var emptyState: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("No Profiles")
                .font(.system(size: 13))
            Text("Add .ovpn files to \(model.profilesFolderDisplayPath).")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, MenuMetrics.contentInset)
        .padding(.vertical, 4)
    }
}

private struct ProfileRow: View {
    let profile: VPNProfile
    let presentation: ProfileRowPresentation
    let badgeSymbol: String
    let dimsWhenDisabled: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 9) {
                StatusBadge(symbol: badgeSymbol, tone: presentation.tone, diameter: 26)

                VStack(alignment: .leading, spacing: 0) {
                    Text(profile.name)
                        .font(.system(size: 13))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let subtitle = profile.subtitle {
                        Text(subtitle)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                ProfileRowAccessory(presentation: presentation)
            }
            .frame(minHeight: 30)
        }
        .buttonStyle(MenuRowButtonStyle(verticalPadding: 4, dimsWhenDisabled: dimsWhenDisabled))
        .disabled(!presentation.isEnabled)
        .help("\(presentation.action.title) \(profile.name)")
        .accessibilityLabel(profile.name)
        .accessibilityValue(presentation.isActive ? "Active" : "")
        .accessibilityHint(presentation.action.title)
    }
}

/// Trailing content of a profile row: the action on hover, a spinner, or the active checkmark.
private struct ProfileRowAccessory: View {
    let presentation: ProfileRowPresentation

    @Environment(\.isMenuRowHovered) private var isHovered

    var body: some View {
        if isHovered {
            Text(presentation.action.title)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
        } else if presentation.isBusy {
            ProgressView()
                .controlSize(.small)
        } else if presentation.action == .disconnect {
            Image(systemName: "checkmark")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
        }
    }
}
