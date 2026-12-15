import Foundation

/// Semantic tone of a VPN state. The app maps each tone to a system color.
public enum VPNStatusTone: String, Sendable, Equatable {
    /// No session. The daemon is ready.
    case inactive
    /// A transition is in progress. No user action is necessary.
    case progress
    /// The session waits for a user action.
    case attention
    /// The tunnel is connected.
    case positive
    /// The daemon is not reachable.
    case unavailable
}

/// Routing mode of a connected tunnel.
public enum TunnelMode: String, Sendable, Equatable {
    case split
    case full

    public init?(wireValue: String?) {
        guard let raw = wireValue?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              let mode = TunnelMode(rawValue: raw)
        else {
            return nil
        }
        self = mode
    }

    /// Short capsule label.
    public var label: String {
        rawValue.uppercased()
    }

    public var explanation: String {
        switch self {
        case .split: return "Split tunnel: only the pushed routes use the VPN."
        case .full: return "Full tunnel: all traffic uses the VPN."
        }
    }
}

extension VPNState {
    public var tone: VPNStatusTone {
        switch self {
        case .offline:
            return .unavailable
        case .disconnected:
            return .inactive
        case .connecting, .authenticating, .configuring, .reconnecting, .disconnecting:
            return .progress
        case .awaitingAuth, .awaitingCredentials:
            return .attention
        case .connected:
            return .positive
        }
    }
}

extension VPNStatus {
    /// Tunnel mode of a connected session. `nil` in all other states.
    public var activeTunnelMode: TunnelMode? {
        guard state == .connected else { return nil }
        return TunnelMode(wireValue: tunnelMode)
    }

    /// Monochrome template SF Symbol for the menu bar status item.
    public var menuBarSymbol: String {
        switch state {
        case .offline:
            return "shield.slash"
        case .disconnected:
            return "shield"
        case .connecting, .authenticating, .configuring, .reconnecting, .disconnecting:
            return "shield.lefthalf.filled"
        case .awaitingAuth, .awaitingCredentials:
            return "key.fill"
        case .connected:
            return TunnelMode(wireValue: tunnelMode) == .full ? "lock.shield.fill" : "checkmark.shield.fill"
        }
    }

    /// Filled SF Symbol for the status badge in the popover header.
    public var badgeSymbol: String {
        switch state {
        case .offline: return "shield.slash.fill"
        case .disconnected: return "shield.fill"
        default: return menuBarSymbol
        }
    }

    /// The tunnel parameters are complete in these states.
    ///
    /// The `configuring` state is not in the list. The daemon reports only the server
    /// address then, and the full set follows in less than one second. A section
    /// with one row would change the popover height two times in that interval.
    public var showsConnectionDetails: Bool {
        switch state {
        case .connected, .reconnecting:
            return tunnelIP != nil || tunnelIPv6 != nil || serverIP != nil || tunIface != nil
        default:
            return false
        }
    }

    /// Callouts for this snapshot, in display order.
    ///
    /// This list is the only source of the callout section. An empty list means
    /// that the section, and its padding, is not in the view tree.
    public func callouts(connectionError: String? = nil, actionError: String? = nil) -> [StatusCallout] {
        var list: [StatusCallout] = []
        switch state {
        case .offline:
            list.append(.daemonOffline)
        case .awaitingAuth:
            list.append(.browserSignIn)
        case .awaitingCredentials:
            if let prompt = CredentialPrompt(status: self) {
                list.append(.credentials(prompt))
            }
        default:
            break
        }
        if let connectionError, !connectionError.isEmpty {
            list.append(.connectionError(connectionError))
        }
        if let actionError, !actionError.isEmpty {
            list.append(.actionError(actionError))
        }
        return list
    }

    /// Server endpoint as `ip:port` without the protocol suffix.
    public var serverAddress: String? {
        guard let ip = serverIP, !ip.isEmpty else { return nil }
        guard let port = serverPort, port > 0 else { return ip }
        if ip.contains(":") && !ip.hasPrefix("[") {
            return "[\(ip)]:\(port)"
        }
        return "\(ip):\(port)"
    }

    /// Spoken summary for the menu bar status item.
    public var accessibilitySummary: String {
        var parts = ["AWS VPN", state.displayTitle]
        if state.isActiveSession, let profile {
            parts.append(profile)
        }
        if let mode = activeTunnelMode {
            parts.append("\(mode.rawValue) tunnel")
        }
        return parts.joined(separator: ", ")
    }

    /// Sign-in URL restricted to web schemes. Other schemes are not safe to open.
    public var authWebURL: URL? {
        guard let raw = authURL,
              let url = URL(string: raw),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              url.host?.isEmpty == false
        else {
            return nil
        }
        return url
    }

    /// Compares two snapshots and ignores the fields that change on each stats tick.
    public func isEquivalentIgnoringTelemetry(to other: VPNStatus) -> Bool {
        withoutTelemetry() == other.withoutTelemetry()
    }

    private func withoutTelemetry() -> VPNStatus {
        var copy = self
        copy.seq = 0
        copy.timestamp = nil
        copy.rxBytes = 0
        copy.txBytes = 0
        return copy
    }
}

/// Decides when to open the SAML sign-in URL in the browser.
/// The gate opens each `(session_id, auth_url)` pair one time only.
public struct AuthURLOpenGate: Sendable {
    private var lastOpenedKey: String?

    public init() {}

    /// Returns the URL to open for this snapshot, or `nil` if no new sign-in is necessary.
    public mutating func urlToOpen(for status: VPNStatus) -> URL? {
        // An auth attempt ends in these states. A later attempt can use the same key again.
        if status.state == .connected || status.state == .disconnected {
            lastOpenedKey = nil
        }
        guard let key = status.authDedupeKey, key != lastOpenedKey, let url = status.authWebURL else {
            return nil
        }
        lastOpenedKey = key
        return url
    }
}

/// One callout below the popover header.
public enum StatusCallout: Sendable, Equatable, Identifiable {
    /// The daemon socket is not reachable.
    case daemonOffline
    /// The session waits for the sign-in in the browser.
    case browserSignIn
    /// The session waits for typed input.
    case credentials(CredentialPrompt)
    /// The daemon reported an error for the last connection attempt.
    case connectionError(String)
    /// A command of the app failed.
    case actionError(String)

    /// Identity of the callout kind. A new error text does not change it.
    public var id: String {
        switch self {
        case .daemonOffline: return "daemon-offline"
        case .browserSignIn: return "browser-sign-in"
        case .credentials: return "credentials"
        case .connectionError: return "connection-error"
        case .actionError: return "action-error"
        }
    }
}

/// The input that the daemon requests in the `awaiting_credentials` state.
public enum CredentialPrompt: Sendable, Equatable {
    /// Active Directory username and password.
    case usernamePassword
    /// RADIUS MFA challenge. `echo` tells if the response is visible text.
    case challenge(prompt: String, echo: Bool)
    /// Passphrase of an encrypted private key.
    case keyPassphrase(prompt: String)

    public init?(status: VPNStatus) {
        guard status.state == .awaitingCredentials else { return nil }
        guard let prompt = status.challengePrompt?.trimmingCharacters(in: .whitespacesAndNewlines),
              !prompt.isEmpty
        else {
            self = .usernamePassword
            return
        }
        if prompt.lowercased().contains("passphrase") {
            self = .keyPassphrase(prompt: prompt)
        } else {
            self = .challenge(prompt: prompt, echo: status.challengeEcho)
        }
    }

    /// Prompt text without a trailing colon.
    public var title: String {
        switch self {
        case .usernamePassword:
            return "Sign In"
        case .challenge(let prompt, _), .keyPassphrase(let prompt):
            var text = prompt
            while text.hasSuffix(":") || text.hasSuffix(" ") {
                text.removeLast()
            }
            return text.isEmpty ? "Verification" : text
        }
    }

    /// `true` if the response field must hide the typed text.
    public var isSecret: Bool {
        switch self {
        case .usernamePassword, .keyPassphrase: return true
        case .challenge(_, let echo): return !echo
        }
    }

    /// Builds the `POST /v1/auth` body for a username and password.
    public static func credentialsRequest(
        sessionID: String?,
        username: String,
        password: String
    ) -> AuthRequest {
        AuthRequest(sessionID: sessionID, username: username, password: password)
    }

    /// Builds the `POST /v1/auth` body for a challenge response or a key passphrase.
    /// A passphrase goes into the two fields, the same as the CLI does.
    public func responseRequest(sessionID: String?, response: String) -> AuthRequest {
        switch self {
        case .keyPassphrase:
            return AuthRequest(sessionID: sessionID, password: response, keyPassphrase: response)
        case .challenge, .usernamePassword:
            return AuthRequest(sessionID: sessionID, password: response)
        }
    }
}
