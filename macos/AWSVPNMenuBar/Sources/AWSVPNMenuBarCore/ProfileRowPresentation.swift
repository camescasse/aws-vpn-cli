import Foundation

/// View state of one row in the profile list.
public struct ProfileRowPresentation: Sendable, Equatable {
    public enum Action: String, Sendable, Equatable {
        /// No session is active. A click connects this profile.
        case connect
        /// A different profile is active. A click replaces that session.
        case switchTo
        /// This profile is connected. A click disconnects it.
        case disconnect
        /// This profile is in a connect sequence. A click stops it.
        case cancel

        public var title: String {
            switch self {
            case .connect: return "Connect"
            case .switchTo: return "Switch"
            case .disconnect: return "Disconnect"
            case .cancel: return "Cancel"
            }
        }
    }

    /// The daemon session uses this profile.
    public let isActive: Bool
    /// A request or a state transition is in progress for this profile.
    public let isBusy: Bool
    /// The row accepts a click.
    public let isEnabled: Bool
    public let action: Action
    /// Tone of the row badge. An inactive row is always `.inactive`.
    public let tone: VPNStatusTone

    public init(
        profileName: String,
        status: VPNStatus,
        pendingProfile: String?,
        isDisconnecting: Bool
    ) {
        let sessionIsActive = status.state.isActiveSession
        let isActive = sessionIsActive && status.profile == profileName
        let isPending = pendingProfile == profileName

        self.isActive = isActive
        self.isBusy = isPending || (isActive && (status.state.isTransitioning || isDisconnecting))
        self.tone = isActive ? status.state.tone : .inactive

        if isActive {
            self.action = status.state == .connected ? .disconnect : .cancel
        } else {
            self.action = sessionIsActive ? .switchTo : .connect
        }

        self.isEnabled = status.state != .offline
            && status.state != .disconnecting
            && pendingProfile == nil
            && !isDisconnecting
    }
}
