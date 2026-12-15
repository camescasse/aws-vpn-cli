import Foundation

public struct ProfileConfig: Codable, Sendable, Equatable {
    public var dnsDomains: [String]?
    public var noDNS: Bool?
    public var samlPort: UInt16?
    public var timeoutSec: Int?

    public enum CodingKeys: String, CodingKey {
        case dnsDomains = "dns_domains"
        case noDNS = "no_dns"
        case samlPort = "saml_port"
        case timeoutSec = "timeout_sec"
    }

    public init(
        dnsDomains: [String]? = nil,
        noDNS: Bool? = nil,
        samlPort: UInt16? = nil,
        timeoutSec: Int? = nil
    ) {
        self.dnsDomains = dnsDomains
        self.noDNS = noDNS
        self.samlPort = samlPort
        self.timeoutSec = timeoutSec
    }
}

public struct UserConfig: Codable, Sendable, Equatable {
    public var profiles: [String: ProfileConfig]

    public init(profiles: [String: ProfileConfig] = [:]) {
        self.profiles = profiles
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.profiles = try c.decodeIfPresent([String: ProfileConfig].self, forKey: .profiles) ?? [:]
    }
}

public struct VPNProfile: Identifiable, Sendable, Equatable {
    public var id: String { name }
    public let name: String
    public let path: String
    public let config: ProfileConfig?
    public let metadata: OVPNProfileMetadata?

    public init(
        name: String,
        path: String,
        config: ProfileConfig? = nil,
        metadata: OVPNProfileMetadata? = nil
    ) {
        self.name = name
        self.path = path
        self.config = config
        self.metadata = metadata
    }

    /// One-line summary for the profile list: auth mode, AWS region and DNS configuration.
    public var subtitle: String? {
        var parts: [String] = []
        if let mode = metadata?.authMode {
            parts.append(mode.displayName)
        }
        if let region = metadata?.awsRegion {
            parts.append(region)
        }
        if config?.noDNS == true {
            parts.append("DNS disabled")
        } else if let domains = config?.dnsDomains?.filter({ !$0.isEmpty }), !domains.isEmpty {
            parts.append(domains.joined(separator: ", "))
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}

public enum ProfileStoreError: Error, LocalizedError, Sendable {
    case commandFailed(String)
    case readProfileFailed(String)

    public var errorDescription: String? {
        switch self {
        case .commandFailed(let msg): return msg
        case .readProfileFailed(let msg): return msg
        }
    }
}

/// Discovers `~/.vpn/*.ovpn` profiles, reads `~/.config/aws-vpn-cli/config.json`,
/// and initiates connections via `aws-vpn-cli up <profile> --detach` (falling back
/// to direct `POST /v1/connect` over the daemon Unix socket if the CLI binary is
/// not found).
public struct ProfileStore: Sendable {
    public let profilesDir: URL
    public let configPath: URL
    public let cliBinaryOverride: String?

    public init(
        profilesDir: URL? = nil,
        configPath: URL? = nil,
        cliBinaryOverride: String? = nil
    ) {
        let home = FileManager.default.homeDirectoryForCurrentUser
        self.profilesDir = profilesDir ?? home.appendingPathComponent(".vpn", isDirectory: true)
        self.configPath = configPath ?? Self.defaultConfigURL(home: home)
        self.cliBinaryOverride = cliBinaryOverride
    }

    public static func defaultConfigURL(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> URL {
        let env = ProcessInfo.processInfo.environment
        if let explicit = env["AWS_VPN_CLI_CONFIG"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !explicit.isEmpty
        {
            return URL(fileURLWithPath: explicit)
        }
        if let xdg = env["XDG_CONFIG_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !xdg.isEmpty
        {
            return URL(fileURLWithPath: xdg, isDirectory: true)
                .appendingPathComponent("aws-vpn-cli", isDirectory: true)
                .appendingPathComponent("config.json")
        }
        return home
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("aws-vpn-cli", isDirectory: true)
            .appendingPathComponent("config.json")
    }

    /// Loads per-profile user configuration (`~/.config/aws-vpn-cli/config.json`).
    public func loadUserConfig() -> UserConfig {
        guard let data = try? Data(contentsOf: configPath), !data.isEmpty else {
            return UserConfig()
        }
        return (try? JSONDecoder().decode(UserConfig.self, from: data)) ?? UserConfig()
    }

    /// Dynamically scans `~/.vpn/*.ovpn` (case-insensitive `.ovpn` suffix) sorted by name.
    public func listProfiles() -> [VPNProfile] {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: profilesDir,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }

        let userCfg = loadUserConfig()
        var profiles: [VPNProfile] = []

        for url in entries {
            let isDir = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
            guard !isDir else { continue }
            let filename = url.lastPathComponent
            guard filename.lowercased().hasSuffix(".ovpn") else { continue }
            let name = String(filename.dropLast(5))
            guard !name.isEmpty else { continue }
            profiles.append(
                VPNProfile(
                    name: name,
                    path: url.path,
                    config: userCfg.profiles[name],
                    metadata: OVPNProfileMetadata.parse(contentsOf: url)
                )
            )
        }

        return profiles.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Resolves the `aws-vpn-cli` executable path if installed.
    public func findCLIBinary() -> String? {
        let fm = FileManager.default
        var candidates: [String] = []
        if let override = cliBinaryOverride, !override.isEmpty {
            candidates.append(override)
        }
        if let envBin = ProcessInfo.processInfo.environment["AWS_VPN_CLI_BIN"], !envBin.isEmpty {
            candidates.append(envBin)
        }
        candidates.append(contentsOf: [
            "/usr/local/bin/aws-vpn-cli",
            "/opt/homebrew/bin/aws-vpn-cli",
        ])
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for dir in pathEnv.split(separator: ":") {
                candidates.append(URL(fileURLWithPath: String(dir)).appendingPathComponent("aws-vpn-cli").path)
            }
        }
        for path in candidates {
            if fm.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    /// Starts a VPN connection for `profile`.
    /// Uses `aws-vpn-cli up <profile> --detach [--replace] --socket <sock>` when the CLI binary
    /// is installed (reusing the Go parser/inliner/config loader), and otherwise falls back to
    /// inlining external certs/keys and calling `POST /v1/connect` directly over `client`.
    public func connect(
        profile: VPNProfile,
        replace: Bool,
        client: UnixSocketClient
    ) async throws {
        if let cliPath = findCLIBinary() {
            try await runCLIConnect(
                cliPath: cliPath,
                profile: profile,
                replace: replace,
                socketPath: client.socketPath
            )
            return
        }

        let inlined = try inlineOVPNConfig(at: URL(fileURLWithPath: profile.path))
        let userCfg = loadUserConfig()
        let pc = userCfg.profiles[profile.name]
        let opts = ConnectOptions(
            samlPort: (pc?.samlPort ?? 0) > 0 ? pc?.samlPort : 35001,
            timeoutSec: (pc?.timeoutSec ?? 0) > 0 ? pc?.timeoutSec : 120,
            replace: replace,
            dnsDomains: pc?.dnsDomains,
            noDNS: pc?.noDNS
        )
        let req = ConnectRequest(
            profile: profile.name,
            config: inlined,
            options: opts
        )
        _ = try await client.connect(req)
    }

    private func runCLIConnect(
        cliPath: String,
        profile: VPNProfile,
        replace: Bool,
        socketPath: String
    ) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: cliPath)
                var args = ["up", profile.path, "--detach", "--socket", socketPath]
                if replace {
                    args.append("--replace")
                }
                proc.arguments = args

                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe

                do {
                    try proc.run()
                    proc.waitUntilExit()
                    if proc.terminationStatus == 0 {
                        continuation.resume()
                    } else {
                        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                        let errStr = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        let outStr = String(data: outData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        let detail = !errStr.isEmpty ? errStr : (!outStr.isEmpty ? outStr : "exit status \(proc.terminationStatus)")
                        continuation.resume(throwing: ProfileStoreError.commandFailed(detail))
                    }
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Pure-Swift fallback `.ovpn` external file inliner for `ca`, `cert`, `key`, `tls-auth`, `tls-crypt`.
    public func inlineOVPNConfig(at url: URL) throws -> String {
        guard let raw = try? String(contentsOf: url, encoding: .utf8) else {
            throw ProfileStoreError.readProfileFailed("Could not read profile \(url.path)")
        }
        let baseDir = url.deletingLastPathComponent()
        let directives: Set<String> = ["ca", "cert", "key", "tls-auth", "tls-crypt"]
        var outputLines: [String] = []
        var inInlineBlock = false

        for rawLine in raw.components(separatedBy: .newlines) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("<") && !trimmed.hasPrefix("</") && trimmed.hasSuffix(">") {
                inInlineBlock = true
                outputLines.append(rawLine)
                continue
            }
            if trimmed.hasPrefix("</") && trimmed.hasSuffix(">") {
                inInlineBlock = false
                outputLines.append(rawLine)
                continue
            }
            if inInlineBlock || trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") {
                outputLines.append(rawLine)
                continue
            }

            let tokens = OVPNTokenizer.split(trimmed)
            guard tokens.count >= 2 else {
                outputLines.append(rawLine)
                continue
            }
            let directive = tokens[0].lowercased()
            guard directives.contains(directive) else {
                outputLines.append(rawLine)
                continue
            }

            let fileArg = tokens[1]
            let fileURL: URL
            if fileArg.hasPrefix("/") {
                fileURL = URL(fileURLWithPath: fileArg)
            } else {
                fileURL = baseDir.appendingPathComponent(fileArg)
            }
            guard let content = try? String(contentsOf: fileURL, encoding: .utf8) else {
                throw ProfileStoreError.readProfileFailed("Could not read external \(directive) file \(fileURL.path)")
            }
            if directive == "tls-auth" && tokens.count >= 3 {
                outputLines.append("key-direction \(tokens[2])")
            }
            outputLines.append("<\(directive)>")
            outputLines.append(content.trimmingCharacters(in: .newlines))
            outputLines.append("</\(directive)>")
        }

        return outputLines.joined(separator: "\n") + "\n"
    }
}
