#if DEBUG
import AWSVPNMenuBarCore
import Foundation

/// One static state for Xcode previews and for `--render-snapshots`.
struct PreviewFixture: Sendable {
    let name: String
    let status: VPNStatus
    var profiles: [VPNProfile] = PreviewFixtures.profiles
    var pendingProfile: String?
    var actionError: String?
    var showsRoutes = false
    var showsDNS = false

    @MainActor
    func makeModel() -> VPNViewModel {
        VPNViewModel(
            fixtureStatus: status,
            profiles: profiles,
            pendingProfile: pendingProfile,
            actionError: actionError,
            showsRoutes: showsRoutes,
            showsDNS: showsDNS
        )
    }
}

/// Fixture data. The values are constants, thus they need no actor isolation.
enum PreviewFixtures {
    static let profiles: [VPNProfile] = [
        VPNProfile(
            name: "manta",
            path: "/Users/example/.vpn/manta.ovpn",
            metadata: OVPNProfileMetadata(
                authMode: .saml,
                remoteHost: "cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-west-2.amazonaws.com",
                remotePort: 443,
                proto: "udp"
            )
        ),
        VPNProfile(
            name: "corp-directory",
            path: "/Users/example/.vpn/corp-directory.ovpn",
            config: ProfileConfig(dnsDomains: ["corp.internal"]),
            metadata: OVPNProfileMetadata(
                authMode: .userPass,
                remoteHost: "cvpn-endpoint-0fedcba9876543210.prod.clientvpn.eu-west-1.amazonaws.com",
                remotePort: 443,
                proto: "tcp"
            )
        ),
        VPNProfile(
            name: "staging-mtls",
            path: "/Users/example/.vpn/staging-mtls.ovpn",
            config: ProfileConfig(noDNS: true),
            metadata: OVPNProfileMetadata(authMode: .mutualTLS, remoteHost: "vpn.staging.example.com")
        ),
    ]

    static let routes: [String] = [
        "172.18.32.0/19", "172.18.192.16/28", "172.22.192.128/28", "172.18.192.64/28",
        "172.18.128.0/19", "172.22.192.32/28", "172.18.192.32/28", "172.22.192.80/28",
        "172.22.32.0/19", "172.18.96.0/19", "104.18.0.0/16", "172.22.96.0/19",
        "10.54.99.0/24", "172.22.192.96/28", "172.22.192.48/28", "172.18.192.48/28",
        "172.20.128.0/19", "172.20.0.0/16", "172.20.0.0/19", "172.22.0.0/19",
        "172.22.192.112/28", "172.18.192.112/28", "172.22.64.0/19", "172.18.192.80/28",
        "172.18.160.0/19", "172.18.192.128/28", "172.18.0.0/19", "172.18.192.0/28",
        "172.22.192.64/28", "172.22.192.16/28", "172.18.192.96/28", "172.20.64.0/19",
        "172.22.128.0/19", "172.22.192.144/28", "10.54.0.0/24", "172.18.64.0/19",
        "172.22.160.0/19",
    ]

    static func connected(mode: String) -> VPNStatus {
        VPNStatus(
            seq: 10,
            timestamp: Date(),
            sessionID: "7d1dc9d8a162c6d3",
            state: .connected,
            profile: "manta",
            authMode: "saml",
            serverIP: "34.218.202.238",
            serverPort: 443,
            proto: "udp",
            tunIface: "utun7",
            tunnelIP: "10.101.0.139",
            tunnelMode: mode,
            routes: mode == "full" ? ["0.0.0.0/0"] : routes,
            dnsServers: mode == "full" ? ["172.20.0.2", "172.20.0.3"] : ["172.20.0.2"],
            dnsDomains: mode == "full" ? ["corp.internal", "aws.internal"] : [],
            connectedSince: Date().addingTimeInterval(-3909),
            rxBytes: 48_234_112,
            txBytes: 6_291_456
        )
    }

    /// A long profile list. The popover shows it in a scroll area.
    static func manyProfiles(_ count: Int) -> [VPNProfile] {
        (1...count).map { index in
            VPNProfile(
                name: "region-\(index)",
                path: "/Users/example/.vpn/region-\(index).ovpn",
                metadata: OVPNProfileMetadata(authMode: .saml, remoteHost: "vpn-\(index).example.com")
            )
        }
    }

    static func session(_ state: VPNState, profile: String = "manta") -> VPNStatus {
        VPNStatus(seq: 4, sessionID: "7d1dc9d8a162c6d3", state: state, profile: profile)
    }

    static let all: [PreviewFixture] = {
        var awaitingAuth = session(.awaitingAuth)
        awaitingAuth.authURL = "https://portal.sso.us-west-2.amazonaws.com/saml/assertion/example"

        var challenge = session(.awaitingCredentials, profile: "corp-directory")
        challenge.challengePrompt = "Enter the code from your authenticator app:"
        challenge.challengeEcho = true

        var passphrase = session(.awaitingCredentials, profile: "staging-mtls")
        passphrase.challengePrompt = "Private key passphrase"

        var failed = VPNStatus(seq: 9, state: .disconnected)
        failed.lastError = "SAML authentication timed out after 120 seconds."

        return [
            PreviewFixture(name: "connected-split", status: connected(mode: "split")),
            PreviewFixture(name: "connected-split-routes", status: connected(mode: "split"), showsRoutes: true),
            PreviewFixture(name: "connected-full-dns", status: connected(mode: "full"), showsDNS: true),
            PreviewFixture(name: "disconnected", status: VPNStatus(seq: 2, state: .disconnected)),
            PreviewFixture(name: "connecting", status: session(.connecting)),
            PreviewFixture(name: "awaiting-auth", status: awaitingAuth),
            PreviewFixture(name: "credentials", status: session(.awaitingCredentials, profile: "corp-directory")),
            PreviewFixture(name: "mfa-challenge", status: challenge),
            PreviewFixture(name: "key-passphrase", status: passphrase),
            PreviewFixture(name: "offline", status: .offline()),
            PreviewFixture(
                name: "errors",
                status: failed,
                actionError: "Daemon error (HTTP 409, conflict): a connection attempt is already in progress"
            ),
            PreviewFixture(name: "no-profiles", status: VPNStatus(seq: 2, state: .disconnected), profiles: []),
        ]
    }()
}
#endif
