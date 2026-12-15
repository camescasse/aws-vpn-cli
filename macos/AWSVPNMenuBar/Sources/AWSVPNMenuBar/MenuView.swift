import AWSVPNMenuBarCore
import SwiftUI

struct MenuView: View {
    @ObservedObject var viewModel: VPNViewModel

    @State private var username = ""
    @State private var password = ""
    @State private var challengeResponse = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            headerSection

            if viewModel.status.state == .offline {
                offlineBanner
            }

            if viewModel.status.state == .awaitingAuth, viewModel.status.authURL != nil {
                samlAuthSection
            }

            if viewModel.status.state == .awaitingCredentials {
                credentialsSection
            }

            if shouldShowDetails {
                detailsSection
            }

            if viewModel.status.state == .disconnected, let lastError = viewModel.status.lastError {
                errorCallout(title: "Last Error", message: lastError)
            }

            if let actionError = viewModel.actionError {
                errorCallout(title: "Action Failed", message: actionError, dismissible: true)
            }

            Divider()

            profilesSection

            Divider()

            footerSection
        }
        .padding(12)
        .frame(width: 340)
        .onAppear {
            viewModel.refreshProfiles()
        }
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(systemName: viewModel.status.menuBarSymbol)
                .font(.system(size: 22, weight: .semibold))
                .foregroundStyle(statusColor)
                .frame(width: 28, height: 28)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(viewModel.status.state.displayTitle)
                        .font(.headline)
                        .lineLimit(1)

                    if let mode = viewModel.status.tunnelMode, viewModel.status.state == .connected {
                        Text(mode.uppercased())
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(mode.lowercased() == "full" ? Color.orange.opacity(0.2) : Color.blue.opacity(0.18))
                            .foregroundStyle(mode.lowercased() == "full" ? .orange : .blue)
                            .clipShape(RoundedRectangle(cornerRadius: 4))
                    }
                }

                HStack(spacing: 6) {
                    if let profile = viewModel.status.profile {
                        Text(profile)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("AWS Client VPN")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    if let uptime = viewModel.uptimeText {
                        Text("• \(uptime)")
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Spacer(minLength: 4)

            if viewModel.status.state.isActiveSession {
                Button {
                    viewModel.disconnect()
                } label: {
                    if viewModel.isDisconnecting {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("Disconnect")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isDisconnecting)
            }
        }
    }

    private var statusColor: Color {
        switch viewModel.status.state {
        case .connected:
            return .green
        case .connecting, .authenticating, .configuring, .reconnecting, .disconnecting:
            return .yellow
        case .awaitingAuth, .awaitingCredentials:
            return .orange
        case .disconnected, .offline:
            return .secondary
        }
    }

    // MARK: - Banners & Interactive Auth

    private var offlineBanner: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "bolt.slash.fill")
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text("Daemon not reachable")
                    .font(.caption.weight(.semibold))
                Text(viewModel.client.socketPath)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 0)
        }
        .padding(8)
        .background(Color.secondary.opacity(0.1))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private var samlAuthSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "person.badge.key.fill")
                    .foregroundStyle(.orange)
                Text("Complete SSO sign-in in your browser.")
                    .font(.caption.weight(.medium))
            }
            Button {
                viewModel.openAuthURL()
            } label: {
                Label("Open SSO Sign-In URL", systemImage: "safari")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
        }
        .padding(8)
        .background(Color.orange.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private var credentialsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let prompt = viewModel.status.challengePrompt {
                Text(prompt)
                    .font(.caption.weight(.medium))
                if viewModel.status.challengeEcho {
                    TextField("Response", text: $challengeResponse)
                        .textFieldStyle(.roundedBorder)
                } else {
                    SecureField("Response", text: $challengeResponse)
                        .textFieldStyle(.roundedBorder)
                }
                Button {
                    let val = challengeResponse
                    challengeResponse = ""
                    viewModel.submitChallenge(response: val)
                } label: {
                    Text(viewModel.isSubmittingAuth ? "Submitting…" : "Submit")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(challengeResponse.isEmpty || viewModel.isSubmittingAuth)
            } else {
                Text("Enter VPN Credentials")
                    .font(.caption.weight(.medium))
                TextField("Username", text: $username)
                    .textFieldStyle(.roundedBorder)
                SecureField("Password", text: $password)
                    .textFieldStyle(.roundedBorder)
                Button {
                    let u = username
                    let p = password
                    password = ""
                    viewModel.submitCredentials(username: u, password: p)
                } label: {
                    Text(viewModel.isSubmittingAuth ? "Signing In…" : "Sign In")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(username.isEmpty || password.isEmpty || viewModel.isSubmittingAuth)
            }
        }
        .padding(8)
        .background(Color.orange.opacity(0.12))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    // MARK: - Live Connection Details

    private var shouldShowDetails: Bool {
        let s = viewModel.status
        return s.state == .connected || s.state == .configuring || s.state == .reconnecting
    }

    private var detailsSection: some View {
        let s = viewModel.status
        return VStack(alignment: .leading, spacing: 5) {
            if let ip = s.tunnelIP {
                detailRow(label: "Tunnel IP", value: ip, monospaced: true)
            }
            if let ip6 = s.tunnelIPv6 {
                detailRow(label: "Tunnel IPv6", value: ip6, monospaced: true)
            }
            if let server = s.formattedServerEndpoint {
                detailRow(label: "Server", value: server, monospaced: true)
            }
            if let iface = s.tunIface {
                detailRow(label: "Interface", value: iface, monospaced: true)
            }
            if !s.dnsServers.isEmpty {
                let dnsText = s.dnsServers.joined(separator: ", ")
                detailRow(label: "DNS", value: dnsText, monospaced: true)
            }
            if !s.dnsDomains.isEmpty {
                detailRow(label: "Domains", value: s.dnsDomains.joined(separator: ", "), monospaced: false)
            }
            if s.state == .connected {
                let traffic = "↓ \(VPNFormatters.formatBytes(s.rxBytes))   ↑ \(VPNFormatters.formatBytes(s.txBytes))"
                detailRow(label: "Traffic", value: traffic, monospaced: true)
            }
        }
        .padding(8)
        .background(Color.primary.opacity(0.04))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private func detailRow(label: String, value: String, monospaced: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 68, alignment: .leading)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .caption)
                .foregroundStyle(.primary)
                .lineLimit(2)
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
    }

    private func errorCallout(title: String, message: String, dismissible: Bool = false) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
                .font(.caption)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.red)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 4)
            if dismissible {
                Button {
                    viewModel.actionError = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
            }
        }
        .padding(8)
        .background(Color.red.opacity(0.1))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    // MARK: - Profiles

    private var profilesSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Profiles")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("~/.vpn")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.tertiary)
            }

            if viewModel.profiles.isEmpty {
                Text("No .ovpn profiles found in ~/.vpn")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 4)
            } else {
                VStack(spacing: 4) {
                    ForEach(viewModel.profiles) { profile in
                        profileRow(profile)
                    }
                }
            }
        }
    }

    private func profileRow(_ profile: VPNProfile) -> some View {
        let isActiveProfile = viewModel.status.state.isActiveSession && viewModel.status.profile == profile.name
        let isOtherActive = viewModel.status.state.isActiveSession && viewModel.status.profile != profile.name
        let isBusy = viewModel.busyProfile == profile.name
        let isOffline = viewModel.status.state == .offline

        return HStack(spacing: 8) {
            Circle()
                .fill(isActiveProfile ? statusColor : Color.secondary.opacity(0.3))
                .frame(width: 7, height: 7)

            VStack(alignment: .leading, spacing: 1) {
                Text(profile.name)
                    .font(.body)
                    .lineLimit(1)
                if let domains = profile.config?.dnsDomains, !domains.isEmpty {
                    Text(domains.joined(separator: ", "))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                } else if profile.config?.noDNS == true {
                    Text("DNS disabled")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer(minLength: 4)

            if isActiveProfile {
                Button("Disconnect") {
                    viewModel.disconnect()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(viewModel.isDisconnecting)
            } else {
                Button {
                    viewModel.connect(profile: profile)
                } label: {
                    if isBusy {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text(isOtherActive ? "Switch" : "Connect")
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isOffline || viewModel.busyProfile != nil || viewModel.isDisconnecting)
            }
        }
        .padding(.vertical, 3)
        .padding(.horizontal, 6)
        .background(isActiveProfile ? statusColor.opacity(0.08) : Color.clear)
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    // MARK: - Footer

    private var footerSection: some View {
        HStack(spacing: 8) {
            Button {
                viewModel.refreshProfiles()
            } label: {
                Label("Refresh", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.plain)
            .font(.caption)

            if viewModel.status.state == .connected,
               (viewModel.status.tunnelIP != nil || viewModel.status.tunnelIPv6 != nil)
            {
                Divider()
                    .frame(height: 12)
                Button {
                    viewModel.copyTunnelIP()
                } label: {
                    Label(
                        viewModel.copiedTunnelIP ? "Copied!" : "Copy IP",
                        systemImage: viewModel.copiedTunnelIP ? "checkmark" : "doc.on.doc"
                    )
                }
                .buttonStyle(.plain)
                .font(.caption)
            }

            Spacer()

            Button("Quit") {
                viewModel.quit()
            }
            .buttonStyle(.plain)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }
}
