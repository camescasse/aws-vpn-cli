import Foundation
import XCTest
@testable import AWSVPNMenuBarCore

final class PresentationTests: XCTestCase {

    // MARK: - Symbols, Tone and Tunnel Mode

    func testEachStateGroupHasADistinctMenuBarSymbol() {
        let offline = VPNStatus.offline().menuBarSymbol
        let disconnected = VPNStatus(state: .disconnected).menuBarSymbol
        let connecting = VPNStatus(state: .connecting).menuBarSymbol
        let awaitingAuth = VPNStatus(state: .awaitingAuth).menuBarSymbol
        let split = VPNStatus(state: .connected, tunnelMode: "split").menuBarSymbol
        let full = VPNStatus(state: .connected, tunnelMode: "FULL").menuBarSymbol

        XCTAssertEqual(offline, "shield.slash")
        XCTAssertEqual(disconnected, "shield")
        XCTAssertEqual(connecting, "shield.lefthalf.filled")
        XCTAssertEqual(awaitingAuth, "key.fill")
        XCTAssertEqual(split, "checkmark.shield.fill")
        XCTAssertEqual(full, "lock.shield.fill")
        XCTAssertEqual(Set([offline, disconnected, connecting, awaitingAuth, split, full]).count, 6)

        // A connected tunnel with an unknown mode uses the split symbol.
        XCTAssertEqual(VPNStatus(state: .connected).menuBarSymbol, "checkmark.shield.fill")
    }

    func testBadgeSymbolUsesFilledVariants() {
        XCTAssertEqual(VPNStatus.offline().badgeSymbol, "shield.slash.fill")
        XCTAssertEqual(VPNStatus(state: .disconnected).badgeSymbol, "shield.fill")
        XCTAssertEqual(VPNStatus(state: .connected, tunnelMode: "full").badgeSymbol, "lock.shield.fill")
        XCTAssertEqual(VPNStatus(state: .awaitingCredentials).badgeSymbol, "key.fill")
    }

    func testToneForEachState() {
        XCTAssertEqual(VPNState.offline.tone, .unavailable)
        XCTAssertEqual(VPNState.disconnected.tone, .inactive)
        XCTAssertEqual(VPNState.connected.tone, .positive)
        XCTAssertEqual(VPNState.awaitingAuth.tone, .attention)
        XCTAssertEqual(VPNState.awaitingCredentials.tone, .attention)
        for state in [VPNState.connecting, .authenticating, .configuring, .reconnecting, .disconnecting] {
            XCTAssertEqual(state.tone, .progress, "\(state)")
        }
    }

    func testActiveTunnelModeOnlyWhenConnected() {
        XCTAssertEqual(VPNStatus(state: .connected, tunnelMode: "split").activeTunnelMode, .split)
        XCTAssertEqual(VPNStatus(state: .connected, tunnelMode: " Full ").activeTunnelMode, .full)
        XCTAssertNil(VPNStatus(state: .connected, tunnelMode: "other").activeTunnelMode)
        XCTAssertNil(VPNStatus(state: .connected).activeTunnelMode)
        XCTAssertNil(VPNStatus(state: .reconnecting, tunnelMode: "split").activeTunnelMode)
        XCTAssertEqual(TunnelMode.split.label, "SPLIT")
        XCTAssertEqual(TunnelMode.full.label, "FULL")
    }

    func testServerAddressFormats() {
        XCTAssertNil(VPNStatus(state: .connected).serverAddress)
        XCTAssertEqual(VPNStatus(serverIP: "34.218.202.238").serverAddress, "34.218.202.238")
        XCTAssertEqual(
            VPNStatus(serverIP: "34.218.202.238", serverPort: 443, proto: "udp").serverAddress,
            "34.218.202.238:443"
        )
        XCTAssertEqual(VPNStatus(serverIP: "2001:db8::1", serverPort: 443).serverAddress, "[2001:db8::1]:443")
    }

    func testShowsConnectionDetails() {
        XCTAssertTrue(VPNStatus(state: .connected, tunnelIP: "10.0.0.2").showsConnectionDetails)
        XCTAssertTrue(VPNStatus(state: .reconnecting, serverIP: "1.2.3.4").showsConnectionDetails)
        XCTAssertFalse(VPNStatus(state: .connected).showsConnectionDetails)
        XCTAssertFalse(VPNStatus(state: .connecting, serverIP: "1.2.3.4").showsConnectionDetails)
        XCTAssertFalse(VPNStatus(state: .disconnected, tunnelIP: "10.0.0.2").showsConnectionDetails)
        // The daemon reports only the server address in this state. See `showsConnectionDetails`.
        XCTAssertFalse(VPNStatus(state: .configuring, serverIP: "1.2.3.4").showsConnectionDetails)
        XCTAssertFalse(VPNStatus(state: .disconnecting, tunnelIP: "10.0.0.2").showsConnectionDetails)
    }

    // MARK: - Callouts

    func testStatesWithoutCalloutHaveAnEmptyList() {
        let quietStates: [VPNState] = [
            .disconnected, .connecting, .authenticating, .configuring, .connected, .reconnecting, .disconnecting,
        ]
        for state in quietStates {
            XCTAssertEqual(VPNStatus(state: state).callouts(), [], "\(state)")
        }
    }

    func testCalloutForEachWaitingState() {
        XCTAssertEqual(VPNStatus(state: .offline).callouts(), [.daemonOffline])
        XCTAssertEqual(VPNStatus(state: .awaitingAuth).callouts(), [.browserSignIn])
        XCTAssertEqual(
            VPNStatus(state: .awaitingAuth, authURL: "https://example.com/saml").callouts(),
            [.browserSignIn]
        )
        XCTAssertEqual(VPNStatus(state: .awaitingCredentials).callouts(), [.credentials(.usernamePassword)])
        XCTAssertEqual(
            VPNStatus(state: .awaitingCredentials, challengePrompt: "Code:", challengeEcho: true).callouts(),
            [.credentials(.challenge(prompt: "Code:", echo: true))]
        )
    }

    func testErrorCalloutsFollowTheStateCalloutInOrder() {
        XCTAssertEqual(
            VPNStatus(state: .disconnected).callouts(connectionError: "timeout", actionError: "conflict"),
            [.connectionError("timeout"), .actionError("conflict")]
        )
        XCTAssertEqual(
            VPNStatus(state: .awaitingAuth).callouts(actionError: "conflict"),
            [.browserSignIn, .actionError("conflict")]
        )
        XCTAssertEqual(VPNStatus(state: .disconnected).callouts(connectionError: "", actionError: ""), [])
    }

    func testCalloutIdentityIgnoresTheText() {
        XCTAssertEqual(StatusCallout.connectionError("a").id, StatusCallout.connectionError("b").id)
        let all: [StatusCallout] = [
            .daemonOffline, .browserSignIn, .credentials(.usernamePassword),
            .connectionError("a"), .actionError("a"),
        ]
        XCTAssertEqual(Set(all.map(\.id)).count, all.count)
    }

    func testAccessibilitySummary() {
        XCTAssertEqual(
            VPNStatus(state: .connected, profile: "manta", tunnelMode: "split").accessibilitySummary,
            "AWS VPN, Connected, manta, split tunnel"
        )
        XCTAssertEqual(VPNStatus(state: .disconnected, profile: "manta").accessibilitySummary, "AWS VPN, Not Connected")
        XCTAssertEqual(VPNStatus.offline().accessibilitySummary, "AWS VPN, Daemon Not Running")
    }

    // MARK: - Telemetry Equivalence

    func testEquivalenceIgnoresStatsTickFields() {
        let base = VPNStatus(
            seq: 10,
            timestamp: Date(timeIntervalSince1970: 1_000),
            sessionID: "s1",
            state: .connected,
            profile: "manta",
            tunnelIP: "10.0.0.2",
            routes: ["10.0.0.0/8"],
            rxBytes: 100,
            txBytes: 50
        )

        var tick = base
        tick.seq = 11
        tick.timestamp = Date(timeIntervalSince1970: 1_002)
        tick.rxBytes = 4_096
        tick.txBytes = 2_048
        XCTAssertNotEqual(base, tick)
        XCTAssertTrue(base.isEquivalentIgnoringTelemetry(to: tick))

        var stateChange = tick
        stateChange.state = .reconnecting
        XCTAssertFalse(base.isEquivalentIgnoringTelemetry(to: stateChange))

        var routeChange = tick
        routeChange.routes.append("172.16.0.0/12")
        XCTAssertFalse(base.isEquivalentIgnoringTelemetry(to: routeChange))

        var errorChange = tick
        errorChange.lastError = "timeout"
        XCTAssertFalse(base.isEquivalentIgnoringTelemetry(to: errorChange))
    }

    // MARK: - Sign-In URL

    func testAuthWebURLAcceptsOnlyWebSchemes() {
        func status(_ url: String?) -> VPNStatus {
            VPNStatus(sessionID: "s1", state: .awaitingAuth, authURL: url)
        }
        XCTAssertEqual(
            status("https://portal.sso.us-east-1.amazonaws.com/saml/assertion/abc").authWebURL?.host,
            "portal.sso.us-east-1.amazonaws.com"
        )
        XCTAssertNotNil(status("http://127.0.0.1:35001/login").authWebURL)
        XCTAssertNotNil(status("HTTPS://example.com/x").authWebURL)
        XCTAssertNil(status("file:///Applications/Calculator.app").authWebURL)
        XCTAssertNil(status("javascript:alert(1)").authWebURL)
        XCTAssertNil(status("x-apple.systempreferences:com.apple.preference").authWebURL)
        XCTAssertNil(status("https://").authWebURL)
        XCTAssertNil(status("not a url").authWebURL)
        XCTAssertNil(status(nil).authWebURL)
    }

    func testAuthURLOpenGateOpensEachSessionURLPairOnce() {
        var gate = AuthURLOpenGate()
        let first = VPNStatus(sessionID: "s1", state: .awaitingAuth, authURL: "https://idp.example.com/a")

        XCTAssertEqual(gate.urlToOpen(for: first)?.absoluteString, "https://idp.example.com/a")
        XCTAssertNil(gate.urlToOpen(for: first), "the same snapshot must not open the browser again")

        // A stats-free repeat with a new sequence number is the same sign-in.
        var repeated = first
        repeated.seq = 99
        XCTAssertNil(gate.urlToOpen(for: repeated))

        // A new URL in the same session is a new sign-in.
        var newURL = first
        newURL.authURL = "https://idp.example.com/b"
        XCTAssertEqual(gate.urlToOpen(for: newURL)?.absoluteString, "https://idp.example.com/b")

        // A new session with the same URL is a new sign-in.
        var newSession = newURL
        newSession.sessionID = "s2"
        XCTAssertNotNil(gate.urlToOpen(for: newSession))
        XCTAssertNil(gate.urlToOpen(for: newSession))
    }

    func testAuthURLOpenGateResetRules() {
        var gate = AuthURLOpenGate()
        let auth = VPNStatus(sessionID: "s1", state: .awaitingAuth, authURL: "https://idp.example.com/a")
        XCTAssertNotNil(gate.urlToOpen(for: auth))

        // Other states do not open a URL and do not reset the gate.
        XCTAssertNil(gate.urlToOpen(for: VPNStatus(sessionID: "s1", state: .authenticating)))
        XCTAssertNil(gate.urlToOpen(for: .offline()))
        XCTAssertNil(gate.urlToOpen(for: auth), "a stream reconnect must not open the browser again")

        // The end of an attempt resets the gate.
        XCTAssertNil(gate.urlToOpen(for: VPNStatus(state: .disconnected)))
        XCTAssertNotNil(gate.urlToOpen(for: auth))
        XCTAssertNil(gate.urlToOpen(for: VPNStatus(sessionID: "s1", state: .connected)))
        XCTAssertNotNil(gate.urlToOpen(for: auth))
    }

    func testAuthURLOpenGateRejectsUnsafeURL() {
        var gate = AuthURLOpenGate()
        let unsafe = VPNStatus(sessionID: "s1", state: .awaitingAuth, authURL: "file:///etc/passwd")
        XCTAssertNil(gate.urlToOpen(for: unsafe))

        // A URL outside the awaiting_auth state is not a sign-in request.
        let wrongState = VPNStatus(sessionID: "s1", state: .connecting, authURL: "https://idp.example.com/a")
        XCTAssertNil(gate.urlToOpen(for: wrongState))
    }

    // MARK: - Credential Prompt

    func testCredentialPromptKinds() {
        XCTAssertNil(CredentialPrompt(status: VPNStatus(state: .awaitingAuth)))
        XCTAssertNil(CredentialPrompt(status: VPNStatus(state: .connected, challengePrompt: "Enter MFA")))

        XCTAssertEqual(CredentialPrompt(status: VPNStatus(state: .awaitingCredentials)), .usernamePassword)
        XCTAssertEqual(
            CredentialPrompt(status: VPNStatus(state: .awaitingCredentials, challengePrompt: "   ")),
            .usernamePassword
        )
        XCTAssertEqual(
            CredentialPrompt(
                status: VPNStatus(state: .awaitingCredentials, challengePrompt: "Enter MFA Code: ", challengeEcho: true)
            ),
            .challenge(prompt: "Enter MFA Code:", echo: true)
        )
        XCTAssertEqual(
            CredentialPrompt(status: VPNStatus(state: .awaitingCredentials, challengePrompt: "Private key passphrase")),
            .keyPassphrase(prompt: "Private key passphrase")
        )
    }

    func testCredentialPromptTitleAndSecrecy() {
        XCTAssertEqual(CredentialPrompt.challenge(prompt: "Enter MFA Code:", echo: true).title, "Enter MFA Code")
        XCTAssertEqual(CredentialPrompt.challenge(prompt: ":", echo: true).title, "Verification")
        XCTAssertEqual(CredentialPrompt.usernamePassword.title, "Sign In")

        XCTAssertFalse(CredentialPrompt.challenge(prompt: "Code", echo: true).isSecret)
        XCTAssertTrue(CredentialPrompt.challenge(prompt: "Code", echo: false).isSecret)
        XCTAssertTrue(CredentialPrompt.keyPassphrase(prompt: "Passphrase").isSecret)
        XCTAssertTrue(CredentialPrompt.usernamePassword.isSecret)
    }

    func testCredentialPromptBuildsAuthRequests() throws {
        let credentials = CredentialPrompt.credentialsRequest(sessionID: "s1", username: "ada", password: "pw")
        XCTAssertEqual(credentials, AuthRequest(sessionID: "s1", username: "ada", password: "pw"))

        let challenge = CredentialPrompt.challenge(prompt: "Code", echo: true)
            .responseRequest(sessionID: "s1", response: "123456")
        XCTAssertEqual(challenge, AuthRequest(sessionID: "s1", password: "123456"))

        let passphrase = CredentialPrompt.keyPassphrase(prompt: "Private key passphrase")
            .responseRequest(sessionID: "s1", response: "secret")
        XCTAssertEqual(passphrase, AuthRequest(sessionID: "s1", password: "secret", keyPassphrase: "secret"))

        // The wire body uses the daemon field names and omits empty fields.
        let body = try JSONSerialization.jsonObject(with: JSONEncoder().encode(passphrase)) as? [String: String]
        XCTAssertEqual(body, ["session_id": "s1", "password": "secret", "key_passphrase": "secret"])
    }

    // MARK: - Profile Rows

    func testProfileRowPresentationWithoutSession() {
        let row = ProfileRowPresentation(
            profileName: "manta",
            status: VPNStatus(state: .disconnected),
            pendingProfile: nil,
            isDisconnecting: false
        )
        XCTAssertFalse(row.isActive)
        XCTAssertFalse(row.isBusy)
        XCTAssertTrue(row.isEnabled)
        XCTAssertEqual(row.action, .connect)
        XCTAssertEqual(row.tone, .inactive)
    }

    func testProfileRowPresentationForActiveAndOtherProfiles() {
        let connected = VPNStatus(state: .connected, profile: "manta", tunnelMode: "split")

        let active = ProfileRowPresentation(
            profileName: "manta", status: connected, pendingProfile: nil, isDisconnecting: false
        )
        XCTAssertTrue(active.isActive)
        XCTAssertFalse(active.isBusy)
        XCTAssertEqual(active.action, .disconnect)
        XCTAssertEqual(active.tone, .positive)

        let other = ProfileRowPresentation(
            profileName: "corp", status: connected, pendingProfile: nil, isDisconnecting: false
        )
        XCTAssertFalse(other.isActive)
        XCTAssertEqual(other.action, .switchTo)
        XCTAssertEqual(other.tone, .inactive)
        XCTAssertTrue(other.isEnabled)
    }

    func testProfileRowPresentationWhileBusy() {
        let connecting = ProfileRowPresentation(
            profileName: "manta",
            status: VPNStatus(state: .connecting, profile: "manta"),
            pendingProfile: nil,
            isDisconnecting: false
        )
        XCTAssertTrue(connecting.isBusy)
        XCTAssertEqual(connecting.action, .cancel)
        XCTAssertTrue(connecting.isEnabled, "the user can stop a connect sequence")

        let awaitingAuth = ProfileRowPresentation(
            profileName: "manta",
            status: VPNStatus(state: .awaitingAuth, profile: "manta"),
            pendingProfile: nil,
            isDisconnecting: false
        )
        XCTAssertFalse(awaitingAuth.isBusy)
        XCTAssertEqual(awaitingAuth.action, .cancel)
        XCTAssertEqual(awaitingAuth.tone, .attention)

        let pending = ProfileRowPresentation(
            profileName: "manta",
            status: VPNStatus(state: .disconnected),
            pendingProfile: "manta",
            isDisconnecting: false
        )
        XCTAssertTrue(pending.isBusy)
        XCTAssertFalse(pending.isEnabled)

        let otherWhilePending = ProfileRowPresentation(
            profileName: "corp",
            status: VPNStatus(state: .disconnected),
            pendingProfile: "manta",
            isDisconnecting: false
        )
        XCTAssertFalse(otherWhilePending.isBusy)
        XCTAssertFalse(otherWhilePending.isEnabled)

        let disconnecting = ProfileRowPresentation(
            profileName: "manta",
            status: VPNStatus(state: .connected, profile: "manta"),
            pendingProfile: nil,
            isDisconnecting: true
        )
        XCTAssertTrue(disconnecting.isBusy)
        XCTAssertFalse(disconnecting.isEnabled)
    }

    func testProfileRowPresentationWhenOffline() {
        let row = ProfileRowPresentation(
            profileName: "manta", status: .offline(), pendingProfile: nil, isDisconnecting: false
        )
        XCTAssertFalse(row.isEnabled)
        XCTAssertFalse(row.isActive)
        XCTAssertEqual(row.action, .connect)
    }

    // MARK: - Formatters

    func testFormatRate() {
        XCTAssertEqual(VPNFormatters.formatRate(0), "0 B/s")
        XCTAssertEqual(VPNFormatters.formatRate(-12), "0 B/s")
        XCTAssertEqual(VPNFormatters.formatRate(.nan), "0 B/s")
        XCTAssertEqual(VPNFormatters.formatRate(.infinity), "0 B/s")
        XCTAssertEqual(VPNFormatters.formatRate(0.4), "0 B/s")
        XCTAssertEqual(VPNFormatters.formatRate(511.6), "512 B/s")
        XCTAssertEqual(VPNFormatters.formatRate(1536), "1.50 KiB/s")
        XCTAssertEqual(VPNFormatters.formatRate(12.5 * 1024 * 1024), "12.5 MiB/s")
    }

    func testFormatClock() {
        XCTAssertEqual(VPNFormatters.formatClock(-5), "0:00")
        XCTAssertEqual(VPNFormatters.formatClock(.nan), "0:00")
        XCTAssertEqual(VPNFormatters.formatClock(0), "0:00")
        XCTAssertEqual(VPNFormatters.formatClock(7.9), "0:07")
        XCTAssertEqual(VPNFormatters.formatClock(192), "3:12")
        XCTAssertEqual(VPNFormatters.formatClock(3599), "59:59")
        XCTAssertEqual(VPNFormatters.formatClock(3909), "1:05:09")
        XCTAssertEqual(VPNFormatters.formatClock(2 * 86_400 + 3 * 3_600 + 4 * 60 + 5), "2d 3:04:05")
    }

    func testRouteSortingIsNumeric() {
        let sorted = RouteFormatting.sorted([
            "172.18.32.0/19",
            "172.20.0.0/19",
            "10.54.99.0/24",
            "fd00::/8",
            "172.20.0.0/16",
            "104.18.0.0/16",
            "10.54.0.0/24",
            "9.0.0.1",
            "not-a-route",
            "300.1.1.1/8",
        ])
        XCTAssertEqual(sorted, [
            "9.0.0.1",
            "10.54.0.0/24",
            "10.54.99.0/24",
            "104.18.0.0/16",
            "172.18.32.0/19",
            "172.20.0.0/16",
            "172.20.0.0/19",
            "300.1.1.1/8",
            "fd00::/8",
            "not-a-route",
        ])
        XCTAssertEqual(RouteFormatting.sorted([]), [])
    }
}
