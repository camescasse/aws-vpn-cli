#if DEBUG
import AWSVPNMenuBarCore
import Foundation

/// One state change in a scripted session.
struct PopoverStep {
    let name: String
    /// `true` if the popover must have the same height as before the scenario.
    var restoresInitialLayout = false
    let apply: @MainActor (VPNViewModel) -> Void

    init(
        _ name: String,
        restoresInitialLayout: Bool = false,
        apply: @escaping @MainActor (VPNViewModel) -> Void
    ) {
        self.name = name
        self.restoresInitialLayout = restoresInitialLayout
        self.apply = apply
    }

    /// A daemon event. It also completes the request flags, the same as the app does.
    static func event(_ name: String, restoresInitialLayout: Bool = false, _ status: VPNStatus) -> PopoverStep {
        PopoverStep(name, restoresInitialLayout: restoresInitialLayout) { model in
            model.setFixtureActivity()
            model.applyFixtureSnapshot(status)
        }
    }
}

/// A sequence of states that one popover shows in a real session.
///
/// The layout tests, the snapshot tool and the live window check replay the same
/// scenarios. Each step keeps the view tree of the step before it.
struct PopoverScenario {
    let name: String
    let initial: PreviewFixture
    let steps: [PopoverStep]
}

enum PopoverScenarios {
    static let all: [PopoverScenario] = [
        samlSession,
        cancelDuringSignIn,
        cancelWhileConnecting,
        directorySignInWithMFA,
        keyPassphraseCancel,
        errors,
        reconnect,
        daemonRestart,
        profileListChanges,
    ]

    // MARK: - Snapshots

    private static let disconnected = VPNStatus(state: .disconnected)
    private static let idle = PreviewFixture(name: "disconnected", status: disconnected)

    private static func session(_ state: VPNState, profile: String = "manta") -> VPNStatus {
        PreviewFixtures.session(state, profile: profile)
    }

    private static func awaitingAuth(url: String?) -> VPNStatus {
        var status = session(.awaitingAuth)
        status.authURL = url
        return status
    }

    /// The daemon reports only the server endpoint in this state.
    private static func configuring(profile: String = "manta") -> VPNStatus {
        var status = session(.configuring, profile: profile)
        status.serverIP = "34.218.202.238"
        status.serverPort = 443
        status.proto = "udp"
        return status
    }

    /// The daemon keeps the tunnel fields while it stops a session.
    private static func disconnecting(from status: VPNStatus) -> VPNStatus {
        var next = status
        next.state = .disconnecting
        next.authURL = nil
        next.challengePrompt = nil
        next.challengeEcho = false
        return next
    }

    private static func challenge(_ prompt: String, echo: Bool = true) -> VPNStatus {
        var status = session(.awaitingCredentials, profile: "corp-directory")
        status.challengePrompt = prompt
        status.challengeEcho = echo
        return status
    }

    private static func failed(_ message: String) -> VPNStatus {
        var status = disconnected
        status.lastError = message
        return status
    }

    private static let switchOn = PopoverStep("switch-on") { $0.setFixtureActivity(pendingProfile: "manta") }
    private static let switchOff = PopoverStep("switch-off") { $0.setFixtureActivity(isDisconnecting: true) }

    private static let longURL = "https://portal.sso.us-west-2.amazonaws.com/saml/assertion/"
        + String(repeating: "MDEyMzQ1Njc4OWFiY2RlZg", count: 120)

    private static let longPrompt = "Enter the verification code that your authenticator app shows for "
        + "the corporate directory account. If you have no authenticator app, use the code from the "
        + "text message that the directory sent to the telephone number of your account:"

    private static let longError = "Daemon error (HTTP 502, upstream): the VPN endpoint "
        + "cvpn-endpoint-0123456789abcdef0.prod.clientvpn.us-west-2.amazonaws.com did not answer the "
        + "TLS handshake in 120 seconds. " + String(repeating: "The connection attempt stopped. ", count: 12)

    // MARK: - Scenarios

    /// Switch on, sign in with the browser, open the routes, switch off.
    static let samlSession = PopoverScenario(
        name: "saml-session",
        initial: idle,
        steps: [
            switchOn,
            .event("connecting", session(.connecting)),
            .event("awaiting-auth-without-url", awaitingAuth(url: nil)),
            .event("awaiting-auth", awaitingAuth(url: "https://portal.sso.us-west-2.amazonaws.com/saml/assertion/example")),
            .event("awaiting-auth-long-url", awaitingAuth(url: longURL)),
            .event("authenticating", session(.authenticating)),
            .event("configuring", configuring()),
            .event("connected", PreviewFixtures.connected(mode: "split")),
            PopoverStep("routes-open") { $0.showsRoutes = true },
            switchOff,
            .event("disconnecting", disconnecting(from: PreviewFixtures.connected(mode: "split"))),
            .event("disconnected-after-toggle", restoresInitialLayout: true, disconnected),
        ]
    )

    /// Switch on, then switch off while the browser sign-in is open.
    static let cancelDuringSignIn = PopoverScenario(
        name: "cancel-during-sign-in",
        initial: idle,
        steps: [
            switchOn,
            .event("connecting", session(.connecting)),
            .event("awaiting-auth", awaitingAuth(url: "https://portal.sso.us-west-2.amazonaws.com/saml/assertion/example")),
            switchOff,
            .event("disconnecting", disconnecting(from: awaitingAuth(url: nil))),
            .event("disconnected-after-toggle", restoresInitialLayout: true, disconnected),
        ]
    )

    /// Switch on, then switch off before the daemon asks for a sign-in.
    static let cancelWhileConnecting = PopoverScenario(
        name: "cancel-while-connecting",
        initial: idle,
        steps: [
            switchOn,
            .event("connecting", session(.connecting)),
            switchOff,
            .event("disconnecting", disconnecting(from: session(.connecting))),
            .event("disconnected-after-toggle", restoresInitialLayout: true, disconnected),
        ]
    )

    /// Username and password, then an MFA challenge, then a full tunnel.
    static let directorySignInWithMFA = PopoverScenario(
        name: "directory-sign-in-with-mfa",
        initial: idle,
        steps: [
            PopoverStep("switch-on") { $0.setFixtureActivity(pendingProfile: "corp-directory") },
            .event("connecting", session(.connecting, profile: "corp-directory")),
            .event("credentials", session(.awaitingCredentials, profile: "corp-directory")),
            PopoverStep("credentials-submit") { $0.setFixtureActivity(isSubmittingAuth: true) },
            .event("authenticating", session(.authenticating, profile: "corp-directory")),
            .event("mfa-challenge", challenge("Enter the code from your authenticator app:")),
            .event("mfa-challenge-long-prompt", challenge(longPrompt)),
            .event("mfa-challenge-hidden-response", challenge("Enter your token PIN:", echo: false)),
            PopoverStep("mfa-submit") { $0.setFixtureActivity(isSubmittingAuth: true) },
            .event("authenticating-again", session(.authenticating, profile: "corp-directory")),
            .event("configuring", configuring(profile: "corp-directory")),
            .event("connected-full", PreviewFixtures.connected(mode: "full")),
            PopoverStep("dns-open") { $0.showsDNS = true },
            PopoverStep("routes-open") { $0.showsRoutes = true },
            PopoverStep("dns-closed") { $0.showsDNS = false },
            switchOff,
            .event("disconnected-after-toggle", restoresInitialLayout: true, disconnected),
        ]
    )

    /// Encrypted private key. The user cancels the passphrase prompt.
    static let keyPassphraseCancel = PopoverScenario(
        name: "key-passphrase-cancel",
        initial: idle,
        steps: [
            PopoverStep("switch-on") { $0.setFixtureActivity(pendingProfile: "staging-mtls") },
            .event("connecting", session(.connecting, profile: "staging-mtls")),
            .event("key-passphrase", {
                var status = session(.awaitingCredentials, profile: "staging-mtls")
                status.challengePrompt = "Private key passphrase"
                return status
            }()),
            switchOff,
            .event("disconnected-after-cancel", restoresInitialLayout: true, disconnected),
        ]
    )

    /// Error callouts come and go while no session is active.
    static let errors = PopoverScenario(
        name: "errors",
        initial: idle,
        steps: [
            .event("connection-error", failed("SAML authentication timed out after 120 seconds.")),
            PopoverStep("connection-error-dismissed", restoresInitialLayout: true) { $0.dismissConnectionError() },
            PopoverStep("action-error") {
                $0.setFixtureActionError("Daemon error (HTTP 409, conflict): a connection attempt is already in progress")
            },
            PopoverStep("action-error-dismissed", restoresInitialLayout: true) { $0.dismissActionError() },
            switchOn,
            .event("connecting", session(.connecting)),
            .event("long-connection-error", failed(longError)),
            PopoverStep("two-long-errors") { $0.setFixtureActionError(longError) },
            PopoverStep("one-error-left") { $0.dismissConnectionError() },
            PopoverStep("all-errors-dismissed", restoresInitialLayout: true) { $0.dismissActionError() },
        ]
    )

    /// The tunnel drops and comes back. Then the server sends a banner.
    static let reconnect = PopoverScenario(
        name: "reconnect",
        initial: PreviewFixture(name: "connected", status: PreviewFixtures.connected(mode: "split")),
        steps: [
            PopoverStep("routes-open") { $0.showsRoutes = true },
            .event("reconnecting", {
                var status = session(.reconnecting)
                status.lastError = "network change disrupted tunnel: write: no route to host"
                return status
            }()),
            .event("connecting", session(.connecting)),
            .event("authenticating", session(.authenticating)),
            .event("configuring", configuring()),
            .event("connected-again", restoresInitialLayout: true, PreviewFixtures.connected(mode: "split")),
            .event("connected-with-banner", {
                var status = PreviewFixtures.connected(mode: "split")
                status.banners = ["Authorized use only. The company monitors all activity on this network."]
                return status
            }()),
            .event("connected-without-banner", restoresInitialLayout: true, PreviewFixtures.connected(mode: "split")),
        ]
    )

    /// The daemon stops and starts again.
    static let daemonRestart = PopoverScenario(
        name: "daemon-restart",
        initial: idle,
        steps: [
            .event("offline", .offline()),
            .event("daemon-back", restoresInitialLayout: true, disconnected),
            .event("connected", PreviewFixtures.connected(mode: "split")),
            .event("offline-from-connected", .offline()),
            .event("daemon-back-again", restoresInitialLayout: true, disconnected),
        ]
    )

    /// The profile folder changes while the popover is open.
    static let profileListChanges = PopoverScenario(
        name: "profile-list-changes",
        initial: idle,
        steps: [
            PopoverStep("no-profiles") { $0.setFixtureProfiles([]) },
            PopoverStep("three-profiles", restoresInitialLayout: true) { $0.setFixtureProfiles(PreviewFixtures.profiles) },
            PopoverStep("nine-profiles") { $0.setFixtureProfiles(PreviewFixtures.manyProfiles(9)) },
            PopoverStep("three-profiles-again", restoresInitialLayout: true) {
                $0.setFixtureProfiles(PreviewFixtures.profiles)
            },
        ]
    )
}
#endif
