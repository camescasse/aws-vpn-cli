import AppKit
import AWSVPNMenuBarCore
import Foundation

@MainActor
final class VPNViewModel: ObservableObject {
    @Published private(set) var status: VPNStatus = .offline()
    @Published private(set) var profiles: [VPNProfile] = []
    @Published private(set) var busyProfile: String?
    @Published private(set) var isDisconnecting = false
    @Published private(set) var isSubmittingAuth = false
    @Published var actionError: String?
    @Published private(set) var copiedTunnelIP = false
    @Published private(set) var now = Date()

    let client: UnixSocketClient
    let profileStore: ProfileStore

    private var streamTask: Task<Void, Never>?
    private var uptimeTimer: Timer?
    private var lastOpenedAuthKey: String?

    init(
        client: UnixSocketClient = UnixSocketClient(),
        profileStore: ProfileStore = ProfileStore()
    ) {
        self.client = client
        self.profileStore = profileStore
        self.profiles = profileStore.listProfiles()
        start()
    }

    deinit {
        streamTask?.cancel()
        uptimeTimer?.invalidate()
    }

    func start() {
        guard streamTask == nil else { return }

        streamTask = Task { [weak self, client] in
            let stream = client.streamEvents(statsInterval: "2s")
            for await snapshot in stream {
                guard let self, !Task.isCancelled else { break }
                self.applyStatus(snapshot)
            }
        }

        uptimeTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.status.state == .connected, self.status.connectedSince != nil {
                    self.now = Date()
                }
            }
        }
    }

    private func applyStatus(_ snapshot: VPNStatus) {
        self.status = snapshot
        if snapshot.state != .awaitingAuth {
            if snapshot.state == .disconnected || snapshot.state == .connected || snapshot.state == .offline {
                lastOpenedAuthKey = nil
            }
        }
        if let dedupeKey = snapshot.authDedupeKey,
           dedupeKey != lastOpenedAuthKey,
           let urlStr = snapshot.authURL,
           let url = URL(string: urlStr)
        {
            lastOpenedAuthKey = dedupeKey
            NSWorkspace.shared.open(url)
        }
    }

    func refreshProfiles() {
        profiles = profileStore.listProfiles()
    }

    func connect(profile: VPNProfile) {
        actionError = nil
        busyProfile = profile.name
        let shouldReplace = status.state.isActiveSession

        Task { [weak self] in
            guard let self else { return }
            defer { self.busyProfile = nil }
            do {
                try await self.profileStore.connect(
                    profile: profile,
                    replace: shouldReplace,
                    client: self.client
                )
            } catch {
                self.actionError = error.localizedDescription
            }
        }
    }

    func disconnect() {
        actionError = nil
        isDisconnecting = true
        Task { [weak self] in
            guard let self else { return }
            defer { self.isDisconnecting = false }
            do {
                let updated = try await self.client.disconnect()
                self.applyStatus(updated)
            } catch {
                self.actionError = error.localizedDescription
            }
        }
    }

    func openAuthURL() {
        guard let urlStr = status.authURL, let url = URL(string: urlStr) else { return }
        NSWorkspace.shared.open(url)
    }

    func submitCredentials(username: String, password: String) {
        actionError = nil
        isSubmittingAuth = true
        let req = AuthRequest(
            sessionID: status.sessionID,
            username: username,
            password: password
        )
        Task { [weak self] in
            guard let self else { return }
            defer { self.isSubmittingAuth = false }
            do {
                try await self.client.submitAuth(req)
            } catch {
                self.actionError = error.localizedDescription
            }
        }
    }

    func submitChallenge(response: String) {
        actionError = nil
        isSubmittingAuth = true
        let isPassphrase = status.challengePrompt?.lowercased().contains("passphrase") ?? false
        let req = AuthRequest(
            sessionID: status.sessionID,
            password: response,
            keyPassphrase: isPassphrase ? response : nil
        )
        Task { [weak self] in
            guard let self else { return }
            defer { self.isSubmittingAuth = false }
            do {
                try await self.client.submitAuth(req)
            } catch {
                self.actionError = error.localizedDescription
            }
        }
    }

    func copyTunnelIP() {
        guard let ip = status.tunnelIP ?? status.tunnelIPv6, !ip.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ip, forType: .string)
        copiedTunnelIP = true
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            self?.copiedTunnelIP = false
        }
    }

    func quit() {
        streamTask?.cancel()
        NSApplication.shared.terminate(nil)
    }

    var uptimeText: String? {
        guard status.state == .connected, let since = status.connectedSince else { return nil }
        return VPNFormatters.formatDuration(max(0, now.timeIntervalSince(since)))
    }
}
