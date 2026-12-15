import AWSVPNMenuBarCore
import SwiftUI

/// Connection summary: status badge, profile name, state, live duration and the primary switch.
struct StatusHeaderView: View {
    @ObservedObject var model: VPNViewModel

    var body: some View {
        HStack(spacing: 10) {
            StatusBadge(symbol: model.status.badgeSymbol, tone: model.status.state.tone)

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(model.headerTitle)
                        .font(.system(size: 13, weight: .semibold))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let mode = model.status.activeTunnelMode {
                        TunnelModePill(mode: mode)
                    }
                }
                stateLine
            }
            .accessibilityElement(children: .combine)

            Spacer(minLength: 8)

            Toggle("VPN Connection", isOn: connectionBinding)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .tint(.green)
                .disabled(!model.canToggleConnection)
                .help(model.toggleHelp)
        }
        .padding(.horizontal, MenuMetrics.contentInset)
        .padding(.top, 8)
        .padding(.bottom, 8)
    }

    private var stateLine: some View {
        HStack(spacing: 5) {
            if model.showsProgress {
                ProgressView()
                    .controlSize(.small)
                    .scaleEffect(0.6)
                    .frame(width: 10, height: 10)
            }
            Text(stateTitle)
            if model.status.state == .connected, let since = model.status.connectedSince {
                Text("·")
                    .accessibilityHidden(true)
                UptimeLabel(since: since, isLive: model.isPopoverVisible)
                    .monospacedDigit()
            }
        }
        .font(.system(size: 11))
        .foregroundStyle(.secondary)
        .lineLimit(1)
    }

    private var stateTitle: String {
        if model.isDisconnecting {
            return VPNState.disconnecting.displayTitle
        }
        if model.pendingProfile != nil, !model.status.state.isActiveSession {
            return VPNState.connecting.displayTitle
        }
        return model.status.state.displayTitle
    }

    private var connectionBinding: Binding<Bool> {
        Binding(
            get: { model.isConnectionOn },
            set: { model.setConnection(on: $0) }
        )
    }
}
