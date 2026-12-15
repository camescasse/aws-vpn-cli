import AWSVPNMenuBarCore
import SwiftUI

/// Callouts below the header: daemon offline, interactive auth, and errors.
struct StatusCalloutsView: View {
    @ObservedObject var model: VPNViewModel

    var body: some View {
        let callouts = model.callouts
        // No callout means no stack and no padding. The section then has no height.
        if !callouts.isEmpty {
            VStack(alignment: .leading, spacing: MenuMetrics.calloutSpacing) {
                ForEach(callouts) { callout in
                    view(for: callout)
                }
            }
            .padding(.horizontal, MenuMetrics.edgeInset)
            .padding(.bottom, MenuMetrics.calloutsBottomInset)
        }
    }

    @ViewBuilder
    private func view(for callout: StatusCallout) -> some View {
        switch callout {
        case .daemonOffline:
            OfflineCallout(socketPath: model.client.socketPath)
        case .browserSignIn:
            BrowserSignInCallout(
                canOpen: model.status.authWebURL != nil,
                open: { model.openAuthURL() }
            )
        case .credentials(let prompt):
            CredentialsForm(
                prompt: prompt,
                profile: model.status.profile,
                initialUsername: model.rememberedUsername(for: model.status.profile),
                isSubmitting: model.isSubmittingAuth,
                submitCredentials: { model.submitCredentials(username: $0, password: $1) },
                submitResponse: { model.submitResponse($0, to: prompt) },
                cancel: { model.disconnect() }
            )
            // A new prompt gets empty fields.
            .id("\(model.status.sessionID ?? "")|\(prompt.title)")
        case .connectionError(let message):
            CalloutView(
                symbol: "exclamationmark.triangle.fill",
                tint: .red,
                title: "Connection Failed",
                message: message,
                onDismiss: { model.dismissConnectionError() }
            )
        case .actionError(let message):
            CalloutView(
                symbol: "exclamationmark.circle.fill",
                tint: .red,
                title: "Action Failed",
                message: message,
                onDismiss: { model.dismissActionError() }
            )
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
