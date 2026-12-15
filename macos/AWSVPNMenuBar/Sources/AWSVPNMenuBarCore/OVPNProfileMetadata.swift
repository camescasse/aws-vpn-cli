import Foundation

/// Client authentication mode of a profile. The raw values agree with the Go `ovpn.AuthMode` values.
public enum VPNAuthMode: String, Sendable, Equatable, CaseIterable {
    case saml = "saml"
    case userPass = "user-pass"
    case mutualTLS = "mutual-tls"
    case mutualTLSSAML = "mutual-tls+saml"
    case mutualTLSUserPass = "mutual-tls+user-pass"

    /// Short label for the profile list.
    public var displayName: String {
        switch self {
        case .saml: return "SSO"
        case .userPass: return "Password"
        case .mutualTLS: return "Certificate"
        case .mutualTLSSAML: return "Certificate + SSO"
        case .mutualTLSUserPass: return "Certificate + Password"
        }
    }
}

/// Metadata that the profile list shows. The parser reads the `.ovpn` text only.
/// It does not validate the profile. The Go parser stays the authority for that.
public struct OVPNProfileMetadata: Sendable, Equatable {
    public var authMode: VPNAuthMode?
    public var remoteHost: String?
    public var remotePort: UInt16?
    public var proto: String?

    public init(
        authMode: VPNAuthMode? = nil,
        remoteHost: String? = nil,
        remotePort: UInt16? = nil,
        proto: String? = nil
    ) {
        self.authMode = authMode
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.proto = proto
    }

    /// AWS region from an endpoint such as `cvpn-endpoint-x.prod.clientvpn.us-west-2.amazonaws.com`.
    public var awsRegion: String? {
        guard let host = remoteHost?.lowercased() else { return nil }
        let labels = host.split(separator: ".").map(String.init)
        guard labels.count >= 4,
              labels.suffix(2) == ["amazonaws", "com"],
              let marker = labels.firstIndex(of: "clientvpn"),
              labels.indices.contains(marker + 1)
        else {
            return nil
        }
        let region = labels[marker + 1]
        let parts = region.split(separator: "-")
        guard parts.count >= 3, parts.last?.allSatisfy(\.isNumber) == true else { return nil }
        return region
    }

    public static func parse(contentsOf url: URL) -> OVPNProfileMetadata? {
        guard let raw = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return parse(raw)
    }

    public static func parse(_ raw: String) -> OVPNProfileMetadata {
        var hasCert = false
        var hasKey = false
        var authUserPass = false
        var authFederate = false
        var globalProto: String?
        var defaultPort: UInt16 = 1194
        var firstRemote: (host: String, port: UInt16?, proto: String?)?

        var openBlock: String?
        var blockHasContent = false

        for rawLine in raw.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)

            if let block = openBlock {
                if line.lowercased() == "</\(block)>" {
                    if block == "cert" { hasCert = hasCert || blockHasContent }
                    if block == "key" { hasKey = hasKey || blockHasContent }
                    openBlock = nil
                } else if !line.isEmpty {
                    blockHasContent = true
                }
                continue
            }

            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") {
                continue
            }
            if line.hasPrefix("<") && line.hasSuffix(">") && !line.hasPrefix("</") {
                openBlock = line.dropFirst().dropLast()
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                blockHasContent = false
                continue
            }

            let tokens = OVPNTokenizer.split(line)
            guard let directive = tokens.first?.lowercased() else { continue }

            switch directive {
            case "auth-user-pass":
                authUserPass = true
            case "auth-federate":
                authFederate = true
            case "cert":
                // The CLI inlines an external file before it sends the profile.
                hasCert = hasCert || tokens.count >= 2
            case "key":
                hasKey = hasKey || tokens.count >= 2
            case "proto":
                if tokens.count >= 2 {
                    globalProto = normalizedProto(tokens[1])
                }
            case "port", "rport":
                if tokens.count >= 2, let port = UInt16(tokens[1]), port > 0 {
                    defaultPort = port
                }
            case "remote":
                guard firstRemote == nil, tokens.count >= 2 else { break }
                let port = tokens.count >= 3 ? UInt16(tokens[2]) : nil
                let proto = tokens.count >= 4 ? normalizedProto(tokens[3]) : nil
                firstRemote = (tokens[1], port, proto)
            default:
                break
            }
        }

        let hasMutualTLS = hasCert && hasKey
        let authMode: VPNAuthMode?
        switch (hasMutualTLS, authFederate, authUserPass) {
        case (true, true, _): authMode = .mutualTLSSAML
        case (true, false, true): authMode = .mutualTLSUserPass
        case (false, true, _): authMode = .saml
        case (false, false, true): authMode = .userPass
        case (true, false, false): authMode = .mutualTLS
        case (false, false, false): authMode = nil
        }

        return OVPNProfileMetadata(
            authMode: authMode,
            remoteHost: firstRemote?.host,
            remotePort: firstRemote.map { $0.port ?? defaultPort },
            proto: firstRemote?.proto ?? globalProto ?? (firstRemote == nil ? nil : "udp")
        )
    }

    /// Reduces `udp4`, `tcp-client`, `tcp6` and equivalent values to `udp` or `tcp`.
    private static func normalizedProto(_ raw: String) -> String? {
        let lower = raw.lowercased()
        if lower.hasPrefix("udp") { return "udp" }
        if lower.hasPrefix("tcp") { return "tcp" }
        return nil
    }
}

/// Splits one `.ovpn` directive line into tokens. Quotes group a token that contains spaces.
/// The rules agree with `splitDirectiveLine` in the Go parser.
enum OVPNTokenizer {
    static func split(_ line: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character?
        var hasToken = false
        var escaped = false
        for ch in line {
            if escaped {
                current.append(ch)
                hasToken = true
                escaped = false
            } else if let q = quote {
                if ch == "\\" && q == "\"" {
                    escaped = true
                } else if ch == q {
                    quote = nil
                } else {
                    current.append(ch)
                }
            } else if ch == "\\" {
                escaped = true
            } else if ch == "\"" || ch == "'" {
                quote = ch
                hasToken = true
            } else if (ch == "#" || ch == ";") && !hasToken {
                // A comment character at a token boundary ends the directive.
                break
            } else if ch.isWhitespace {
                if hasToken {
                    tokens.append(current)
                    current = ""
                    hasToken = false
                }
            } else {
                current.append(ch)
                hasToken = true
            }
        }
        if hasToken {
            tokens.append(current)
        }
        return tokens
    }
}
