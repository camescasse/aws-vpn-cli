import AWSVPNMenuBarCore
import SwiftUI

/// Callouts below the header: daemon offline, interactive auth, and errors.
struct StatusCalloutsView: View {
    @ObservedObject var model: VPNViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if model.status.state == .offline {
                OfflineCallout(socketPath: model.client.socketPath)
            }

            InteractiveAuthView(model: model)

            if let error = model.connectionError {
                CalloutView(
                    symbol: "exclamationmark.triangle.fill",
                    tint: .red,
                    title: "Connection Failed",
                    message: error,
                    onDismiss: { model.dismissConnectionError() }
                )
            }

            if let error = model.actionError {
                CalloutView(
                    symbol: "exclamationmark.circle.fill",
                    tint: .red,
                    title: "Action Failed",
                    message: error,
                    onDismiss: { model.dismissActionError() }
                )
            }
        }
        .padding(.horizontal, MenuMetrics.edgeInset)
        .padding(.bottom, hasContent ? 4 : 0)
    }

    private var hasContent: Bool {
        switch model.status.state {
        case .offline, .awaitingAuth, .awaitingCredentials:
            return true
        default:
            return model.connectionError != nil || model.actionError != nil
        }
    }
}

private struct OfflineCallout: View {
    let socketPath: String

    private static let startCommand = "sudo aws-vpn-cli service install --group staff"

    @StateObject private var copied = TransientFlag()

    var body: some View {
        CalloutView(
            symbol: "bolt.slash.fill",
            tint: .secondary,
            title: "The Daemon Is Not Running",
            message: "The app reconnects when the daemon starts."
        ) {
            VStack(alignment: .leading, spacing: 8) {
                Text(socketPath)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .padding(.leading, 24)
                    .help("Daemon socket")

                Button {
                    Pasteboard.copy(Self.startCommand)
                    copied.trigger()
                } label: {
                    Label(
                        copied.isOn ? "Copied" : "Copy Start Command",
                        systemImage: copied.isOn ? "checkmark" : "terminal"
                    )
                    .frame(maxWidth: .infinity)
                }
                .help(Self.startCommand)
            }
        }
    }
}
