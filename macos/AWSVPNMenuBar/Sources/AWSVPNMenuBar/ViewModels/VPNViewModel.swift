import AppKit
import AWSVPNMenuBarCore
import Foundation

/// State and commands of the menu bar app.
///
/// The model has no timer. The daemon event stream is the only source of updates.
@MainActor
final class VPNViewModel: ObservableObject {
    /// Session state from the daemon. A stats tick does not change this value.
    /// Read live traffic counters from `traffic`.
    @Published private(set) var status: VPNStatus
    @Published private(set) var profiles: [VPNProfile]
    /// Name of the profile with a connect request in progress.
    @Published private(set) var pendingProfile: String?
    @Published private(set) var isDisconnecting = false
    @Published private(set) var isSubmittingAuth = false
    @Published private(set) var actionError: String?
    @Published private(set) var isPopoverVisible = false
    /// Increments each time the popover opens.
    @Published private(set) var presentationCount = 0
    @Published private var dismissedConnectionError: String?

    let traffic = TrafficMonitor()
    let client: UnixSocketClient
    let profileStore: ProfileStore

    private let defaults: UserDefaults
    /// `false` for a static model in previews and design snapshots.
    private let isLive: Bool
    private var streamTask: Task<Void, Never>?
    private var refreshTask: Task<Void, Never>?
    private var authGate = AuthURLOpenGate()
    private var lastSeq: UInt64 = 0

    private static let lastProfileKey = "lastProfile"
    private static let usernameKeyPrefix = "username."

    init(
        client: UnixSocketClient = UnixSocketClient(),
        profileStore: ProfileStore = ProfileStore(),
        defaults: UserDefaults = .standard
    ) {
        self.client = client
        self.profileStore = profileStore
        self.defaults = defaults
        self.isLive = true
        self.status = .offline()
        self.profiles = []
        startEventStream()
        refreshProfiles()
    }

    #if DEBUG
    /// Static model for previews and design snapshots. It opens no socket and reads no file.
    init(
        fixtureStatus: VPNStatus,
        profiles: [VPNProfile],
        pendingProfile: String? = nil,
        actionError: String? = nil
    ) {
        self.client = UnixSocketClient()
        self.profileStore = ProfileStore()
        self.defaults = UserDefaults(suiteName: "dev.awsvpncli.menubar.fixtures") ?? .standard
        self.isLive = false
        self.status = fixtureStatus
        self.profiles = profiles
        self.pendingProfile = pendingProfile
        self.actionError = actionError
        traffic.setLive(true)
        traffic.ingest(fixtureStatus)
    }
    #endif

    deinit {
        streamTask?.cancel()
        refreshTask?.cancel()
    }

    // MARK: - Derived State

    var headerTitle: String {
        if status.state.isActiveSession, let profile = status.profile {
            return profile
        }
        return pendingProfile ?? "AWS VPN"
    }

    /// Value of the primary switch.
    var isConnectionOn: Bool {
        if pendingProfile != nil { return true }
        return status.state.isActiveSession && status.state != .disconnecting && !isDisconnecting
    }

    var canToggleConnection: Bool {
        guard status.state != .offline,
              status.state != .disconnecting,
              !isDisconnecting,
              pendingProfile == nil
        else {
            return false
        }
        return status.state.isActiveSession || preferredProfile != nil
    }

    /// The profile that the primary switch connects: the last used profile, or the first one.
    var preferredProfile: VPNProfile? {
        if let last = defaults.string(forKey: Self.lastProfileKey),
           let match = profiles.first(where: { $0.name == last })
        {
            return match
        }
        return profiles.first
    }

    var toggleHelp: String {
        if status.state == .offline { return "The daemon is not running" }
        if isConnectionOn { return "Disconnect" }
        if let profile = preferredProfile { return "Connect to \(profile.name)" }
        return "No profile is available"
    }

    var showsProgress: Bool {
        status.state.isTransitioning || pendingProfile != nil || isDisconnecting
    }

    /// Daemon error of the last connection attempt, until the user dismisses it.
    var connectionError: String? {
        guard status.state == .disconnected,
              let error = status.lastError,
              error != dismissedConnectionError
        else {
            return nil
        }
        return error
    }

    var tunnelAddress: String? {
        guard status.state == .connected else { return nil }
        return status.tunnelIP ?? status.tunnelIPv6
    }

    var profilesFolderDisplayPath: String {
        (profileStore.profilesDir.path as NSString).abbreviatingWithTildeInPath
    }

    func rowPresentation(for profile: VPNProfile) -> ProfileRowPresentation {
        ProfileRowPresentation(
            profileName: profile.name,
            status: status,
            pendingProfile: pendingProfile,
            isDisconnecting: isDisconnecting
        )
    }

    func rememberedUsername(for profile: String?) -> String {
        guard let profile else { return "" }
        return defaults.string(forKey: Self.usernameKeyPrefix + profile) ?? ""
    }

    // MARK: - Daemon Events

    private func startEventStream() {
        guard isLive, streamTask == nil else { return }
        streamTask = Task { [weak self, client] in
            for await snapshot in client.streamEvents(statsInterval: "2s") {
                guard let self, !Task.isCancelled else { break }
                self.apply(snapshot)
            }
        }
    }

    private func apply(_ snapshot: VPNStatus) {
        // The daemon sequence starts again after a restart. An offline snapshot marks that point.
        if snapshot.state == .offline {
            lastSeq = 0
        } else {
            // A unary response can arrive after a newer stream event.
            guard snapshot.seq >= lastSeq else { return }
            lastSeq = snapshot.seq
        }

        traffic.ingest(snapshot)

        if let url = authGate.urlToOpen(for: snapshot) {
            NSWorkspace.shared.open(url)
        }
        if snapshot.state.isActiveSession, let profile = snapshot.profile {
            rememberLastProfile(profile)
        }

        // A stats tick changes the counters only. Do not publish it as a state change.
        guard !snapshot.isEquivalentIgnoringTelemetry(to: status) else { return }
        status = snapshot
    }

    // MARK: - Popover Lifecycle

    func setPopoverVisible(_ visible: Bool) {
        guard visible != isPopoverVisible else { return }
        isPopoverVisible = visible
        traffic.setLive(visible)
        if visible {
            presentationCount += 1
            refreshProfiles()
        }
    }

    // MARK: - Commands

    func refreshProfiles() {
        guard isLive else { return }
        let store = profileStore
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            let loaded = await Task.detached(priority: .userInitiated) {
                store.listProfiles()
            }.value
            guard let self, !Task.isCancelled else { return }
            if loaded != self.profiles {
                self.profiles = loaded
            }
        }
    }

    func setConnection(on: Bool) {
        if on {
            guard !status.state.isActiveSession, let profile = preferredProfile else { return }
            connect(profile)
        } else {
            disconnect()
        }
    }

    func perform(_ action: ProfileRowPresentation.Action, for profile: VPNProfile) {
        switch action {
        case .connect, .switchTo:
            connect(profile)
        case .disconnect, .cancel:
            disconnect()
        }
    }

    func connect(_ profile: VPNProfile) {
        guard pendingProfile == nil else { return }
        actionError = nil
        dismissedConnectionError = nil
        pendingProfile = profile.name
        rememberLastProfile(profile.name)
        let replace = status.state.isActiveSession

        Task { [weak self] in
            guard let self else { return }
            defer { self.pendingProfile = nil }
            do {
                try await self.profileStore.connect(profile: profile, replace: replace, client: self.client)
            } catch {
                self.actionError = error.localizedDescription
            }
        }
    }

    func disconnect() {
        guard !isDisconnecting else { return }
        actionError = nil
        isDisconnecting = true

        Task { [weak self] in
            guard let self else { return }
            defer { self.isDisconnecting = false }
            do {
                let updated = try await self.client.disconnect()
                self.apply(updated)
            } catch {
                self.actionError = error.localizedDescription
            }
        }
    }

    func openAuthURL() {
        guard let url = status.authWebURL else { return }
        NSWorkspace.shared.open(url)
    }

    func submitCredentials(username: String, password: String) {
        if let profile = status.profile {
            defaults.set(username, forKey: Self.usernameKeyPrefix + profile)
        }
        submitAuth(
            CredentialPrompt.credentialsRequest(
                sessionID: status.sessionID,
                username: username,
                password: password
            )
        )
    }

    func submitResponse(_ response: String, to prompt: CredentialPrompt) {
        submitAuth(prompt.responseRequest(sessionID: status.sessionID, response: response))
    }

    private func submitAuth(_ request: AuthRequest) {
        guard !isSubmittingAuth else { return }
        actionError = nil
        isSubmittingAuth = true

        Task { [weak self] in
            guard let self else { return }
            defer { self.isSubmittingAuth = false }
            do {
                try await self.client.submitAuth(request)
            } catch {
                self.actionError = error.localizedDescription
            }
        }
    }

    func dismissActionError() {
        actionError = nil
    }

    func dismissConnectionError() {
        dismissedConnectionError = status.lastError
    }

    func copyTunnelIP() {
        guard let address = tunnelAddress else { return }
        Pasteboard.copy(address)
    }

    func openProfilesFolder() {
        let folder = profileStore.profilesDir
        // Profiles can contain private keys. Keep a new folder private to the user.
        try? FileManager.default.createDirectory(
            at: folder,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        NSWorkspace.shared.open(folder)
    }

    func quit() {
        streamTask?.cancel()
        NSApplication.shared.terminate(nil)
    }

    private func rememberLastProfile(_ name: String) {
        guard defaults.string(forKey: Self.lastProfileKey) != name else { return }
        defaults.set(name, forKey: Self.lastProfileKey)
    }
}
