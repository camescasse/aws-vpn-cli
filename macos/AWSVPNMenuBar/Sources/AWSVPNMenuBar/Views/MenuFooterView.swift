import SwiftUI

/// Utility commands, styled as menu items.
struct MenuFooterView: View {
    @ObservedObject var model: VPNViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(spacing: 0) {
                MenuRow(
                    title: "Refresh Profiles",
                    systemImage: "arrow.clockwise",
                    shortcut: KeyboardShortcut("r"),
                    shortcutHint: "⌘R",
                    confirmsAction: true,
                    action: { model.refreshProfiles() }
                )
                if model.tunnelAddress != nil {
                    MenuRow(
                        title: "Copy Tunnel IP",
                        systemImage: "doc.on.doc",
                        confirmsAction: true,
                        action: { model.copyTunnelIP() }
                    )
                }
                MenuRow(
                    title: "Open \(model.profilesFolderDisplayPath) in Finder",
                    systemImage: "folder",
                    action: { model.openProfilesFolder() }
                )
            }
            .padding(.horizontal, MenuMetrics.edgeInset)

            MenuDivider()

            MenuRow(
                title: "Quit AWS VPN",
                systemImage: "power",
                shortcut: KeyboardShortcut("q"),
                shortcutHint: "⌘Q",
                action: { model.quit() }
            )
            .padding(.horizontal, MenuMetrics.edgeInset)
        }
    }
}
