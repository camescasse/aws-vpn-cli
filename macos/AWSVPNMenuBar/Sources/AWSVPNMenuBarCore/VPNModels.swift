import Foundation

/// Lifecycle state reported by the aws-vpn-cli daemon over IPC, plus a local
/// `.offline` sentinel when the Unix domain socket is unreachable.
public enum VPNState: String, Codable, Sendable, Equatable {
    case offline
    case disconnected
    case connecting
    case awaitingAuth = "awaiting_auth"
    case awaitingCredentials = "awaiting_credentials"
    case authenticating
    case configuring
    case connected
    case reconnecting
    case disconnecting

    public var displayTitle: String {
        switch self {
        case .offline: return "Daemon Offline"
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting…"
        case .awaitingAuth: return "Awaiting SSO Sign-In"
        case .awaitingCredentials: return "Credentials Required"
        case .authenticating: return "Authenticating…"
        case .configuring: return "Configuring Tunnel…"
        case .connected: return "Connected"
        case .reconnecting: return "Reconnecting…"
        case .disconnecting: return "Disconnecting…"
        }
    }

    public var isTransitioning: Bool {
        switch self {
        case .connecting, .authenticating, .configuring, .reconnecting, .disconnecting:
            return true
        default:
            return false
        }
    }

    public var isActiveSession: Bool {
        switch self {
        case .offline, .disconnected:
            return false
        default:
            return true
        }
    }

    /// SF Symbol name for the menu bar status item.
    public func menuBarSymbol(tunnelMode: String?) -> String {
        switch self {
        case .connected:
            if tunnelMode?.lowercased() == "full" {
                return "lock.shield.fill"
            }
            return "checkmark.shield.fill"
        case .connecting, .authenticating, .configuring, .reconnecting, .disconnecting:
            return "shield.lefthalf.filled"
        case .awaitingAuth, .awaitingCredentials:
            return "key.viewfinder"
        case .disconnected, .offline:
            return "shield.slash"
        }
    }
}

/// Snapshot of the daemon's current VPN state (`GET /v1/status`, `POST /v1/disconnect`,
/// and NDJSON lines on `GET /v1/events`).
public struct VPNStatus: Codable, Sendable, Equatable {
    public var seq: UInt64
    public var timestamp: Date?
    public var sessionID: String?
    public var state: VPNState
    public var profile: String?
    public var authMode: String?
    public var serverIP: String?
    public var serverPort: UInt16?
    public var proto: String?
    public var tunIface: String?
    public var tunnelIP: String?
    public var tunnelIPv6: String?
    public var tunnelMode: String?
    public var routes: [String]
    public var dnsServers: [String]
    public var dnsDomains: [String]
    public var banners: [String]
    public var connectedSince: Date?
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var authURL: String?
    public var challengePrompt: String?
    public var challengeEcho: Bool
    public var lastError: String?

    public enum CodingKeys: String, CodingKey {
        case seq
        case timestamp
        case sessionID = "session_id"
        case state
        case profile
        case authMode = "auth_mode"
        case serverIP = "server_ip"
        case serverPort = "server_port"
        case proto
        case tunIface = "tun_iface"
        case tunnelIP = "tunnel_ip"
        case tunnelIPv6 = "tunnel_ipv6"
        case tunnelMode = "tunnel_mode"
        case routes
        case dnsServers = "dns_servers"
        case dnsDomains = "dns_domains"
        case banners
        case connectedSince = "connected_since"
        case rxBytes = "rx_bytes"
        case txBytes = "tx_bytes"
        case authURL = "auth_url"
        case challengePrompt = "challenge_prompt"
        case challengeEcho = "challenge_echo"
        case lastError = "last_error"
    }

    public init(
        seq: UInt64 = 0,
        timestamp: Date? = nil,
        sessionID: String? = nil,
        state: VPNState = .offline,
        profile: String? = nil,
        authMode: String? = nil,
        serverIP: String? = nil,
        serverPort: UInt16? = nil,
        proto: String? = nil,
        tunIface: String? = nil,
        tunnelIP: String? = nil,
        tunnelIPv6: String? = nil,
        tunnelMode: String? = nil,
        routes: [String] = [],
        dnsServers: [String] = [],
        dnsDomains: [String] = [],
        banners: [String] = [],
        connectedSince: Date? = nil,
        rxBytes: UInt64 = 0,
        txBytes: UInt64 = 0,
        authURL: String? = nil,
        challengePrompt: String? = nil,
        challengeEcho: Bool = false,
        lastError: String? = nil
    ) {
        self.seq = seq
        self.timestamp = timestamp
        self.sessionID = sessionID
        self.state = state
        self.profile = profile
        self.authMode = authMode
        self.serverIP = serverIP
        self.serverPort = serverPort
        self.proto = proto
        self.tunIface = tunIface
        self.tunnelIP = tunnelIP
        self.tunnelIPv6 = tunnelIPv6
        self.tunnelMode = tunnelMode
        self.routes = routes
        self.dnsServers = dnsServers
        self.dnsDomains = dnsDomains
        self.banners = banners
        self.connectedSince = connectedSince
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.authURL = authURL
        self.challengePrompt = challengePrompt
        self.challengeEcho = challengeEcho
        self.lastError = lastError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.seq = try c.decodeIfPresent(UInt64.self, forKey: .seq) ?? 0
        if let tsRaw = try c.decodeIfPresent(String.self, forKey: .timestamp) {
            self.timestamp = RFC3339DateParser.parse(tsRaw)
        } else {
            self.timestamp = nil
        }
        self.sessionID = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .sessionID))
        let stateRaw = try c.decodeIfPresent(String.self, forKey: .state) ?? VPNState.disconnected.rawValue
        self.state = VPNState(rawValue: stateRaw) ?? .disconnected
        self.profile = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .profile))
        self.authMode = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .authMode))
        self.serverIP = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .serverIP))
        self.serverPort = try c.decodeIfPresent(UInt16.self, forKey: .serverPort)
        self.proto = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .proto))
        self.tunIface = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .tunIface))
        self.tunnelIP = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .tunnelIP))
        self.tunnelIPv6 = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .tunnelIPv6))
        self.tunnelMode = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .tunnelMode))
        self.routes = try c.decodeIfPresent([String].self, forKey: .routes) ?? []
        self.dnsServers = try c.decodeIfPresent([String].self, forKey: .dnsServers) ?? []
        self.dnsDomains = try c.decodeIfPresent([String].self, forKey: .dnsDomains) ?? []
        self.banners = try c.decodeIfPresent([String].self, forKey: .banners) ?? []
        if let sinceRaw = try c.decodeIfPresent(String.self, forKey: .connectedSince) {
            self.connectedSince = RFC3339DateParser.parse(sinceRaw)
        } else {
            self.connectedSince = nil
        }
        self.rxBytes = try c.decodeIfPresent(UInt64.self, forKey: .rxBytes) ?? 0
        self.txBytes = try c.decodeIfPresent(UInt64.self, forKey: .txBytes) ?? 0
        self.authURL = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .authURL))
        self.challengePrompt = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .challengePrompt))
        self.challengeEcho = try c.decodeIfPresent(Bool.self, forKey: .challengeEcho) ?? false
        self.lastError = Self.nonEmpty(try c.decodeIfPresent(String.self, forKey: .lastError))
    }

    public static func offline(lastError: String? = nil) -> VPNStatus {
        VPNStatus(state: .offline, lastError: lastError)
    }

    public var formattedServerEndpoint: String? {
        guard let ip = serverIP, !ip.isEmpty else { return nil }
        var base = ip
        if let port = serverPort, port > 0 {
            if ip.contains(":") && !ip.hasPrefix("[") {
                base = "[\(ip)]:\(port)"
            } else {
                base = "\(ip):\(port)"
            }
        }
        if let proto = proto, !proto.isEmpty {
            return "\(base) (\(proto))"
        }
        return base
    }

    public var menuBarSymbol: String {
        state.menuBarSymbol(tunnelMode: tunnelMode)
    }

    /// Deduplication key for auto-opening a SAML URL once per session+URL.
    public var authDedupeKey: String? {
        guard state == .awaitingAuth, let url = authURL, !url.isEmpty else { return nil }
        return "\(sessionID ?? "")|\(url)"
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let v = value?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty else {
            return nil
        }
        return v
    }
}

public struct HealthResponse: Codable, Sendable, Equatable {
    public let version: String
    public let pid: Int
    public let os: String
    public let arch: String
}

public struct ConnectAuth: Codable, Sendable, Equatable {
    public var username: String?
    public var password: String?
    public var keyPassphrase: String?

    public enum CodingKeys: String, CodingKey {
        case username
        case password
        case keyPassphrase = "key_passphrase"
    }

    public init(username: String? = nil, password: String? = nil, keyPassphrase: String? = nil) {
        self.username = username
        self.password = password
        self.keyPassphrase = keyPassphrase
    }
}

public struct ConnectOptions: Codable, Sendable, Equatable {
    public var samlPort: UInt16?
    public var timeoutSec: Int?
    public var replace: Bool?
    public var dnsDomains: [String]?
    public var noDNS: Bool?

    public enum CodingKeys: String, CodingKey {
        case samlPort = "saml_port"
        case timeoutSec = "timeout_sec"
        case replace
        case dnsDomains = "dns_domains"
        case noDNS = "no_dns"
    }

    public init(
        samlPort: UInt16? = nil,
        timeoutSec: Int? = nil,
        replace: Bool? = nil,
        dnsDomains: [String]? = nil,
        noDNS: Bool? = nil
    ) {
        self.samlPort = samlPort
        self.timeoutSec = timeoutSec
        self.replace = replace
        self.dnsDomains = dnsDomains
        self.noDNS = noDNS
    }
}

public struct ConnectRequest: Codable, Sendable, Equatable {
    public var profile: String?
    public var config: String?
    public var auth: ConnectAuth?
    public var options: ConnectOptions?

    public init(
        profile: String? = nil,
        config: String? = nil,
        auth: ConnectAuth? = nil,
        options: ConnectOptions? = nil
    ) {
        self.profile = profile
        self.config = config
        self.auth = auth
        self.options = options
    }
}

public struct ConnectResponse: Codable, Sendable, Equatable {
    public let sessionID: String
    public let status: VPNStatus

    public enum CodingKeys: String, CodingKey {
        case sessionID = "session_id"
        case status
    }
}

public struct AuthRequest: Codable, Sendable, Equatable {
    public var sessionID: String?
    public var username: String?
    public var password: String?
    public var keyPassphrase: String?
    public var samlResponse: String?

    public enum CodingKeys: String, CodingKey {
        case sessionID = "session_id"
        case username
        case password
        case keyPassphrase = "key_passphrase"
        case samlResponse = "saml_response"
    }

    public init(
        sessionID: String? = nil,
        username: String? = nil,
        password: String? = nil,
        keyPassphrase: String? = nil,
        samlResponse: String? = nil
    ) {
        self.sessionID = sessionID
        self.username = username
        self.password = password
        self.keyPassphrase = keyPassphrase
        self.samlResponse = samlResponse
    }
}

public struct APIErrorPayload: Codable, Sendable, Equatable {
    public let code: String
    public let message: String
}

/// Parses RFC3339 / RFC3339Nano timestamps emitted by Go's `encoding/json` for `time.Time`.
public enum RFC3339DateParser {
    public static func parse(_ raw: String) -> Date? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        // Normalize >3 fractional digits (Go emits up to 9 nanosecond digits) to milliseconds
        // so ISO8601DateFormatter parses reliably on all macOS versions.
        let normalized = normalizeFractionalSeconds(trimmed)

        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = fractional.date(from: normalized) {
            return d
        }

        let whole = ISO8601DateFormatter()
        whole.formatOptions = [.withInternetDateTime]
        return whole.date(from: normalized)
    }

    private static func normalizeFractionalSeconds(_ s: String) -> String {
        guard let dotIdx = s.firstIndex(of: ".") else { return s }
        let afterDot = s.index(after: dotIdx)
        var endFrac = afterDot
        while endFrac < s.endIndex, s[endFrac].isNumber {
            endFrac = s.index(after: endFrac)
        }
        let frac = s[afterDot..<endFrac]
        guard !frac.isEmpty else { return s }
        let ms: String
        if frac.count >= 3 {
            ms = String(frac.prefix(3))
        } else {
            ms = String(frac) + String(repeating: "0", count: 3 - frac.count)
        }
        return "\(s[..<dotIdx]).\(ms)\(s[endFrac...])"
    }
}
