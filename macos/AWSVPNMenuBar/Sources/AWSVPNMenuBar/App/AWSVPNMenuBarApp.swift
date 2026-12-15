import AppKit
import AWSVPNMenuBarCore
import SwiftUI

@main
enum AWSVPNMenuBarMain {
    @MainActor
    static func main() {
        #if DEBUG
        if SnapshotRenderer.runIfRequested() {
            return
        }
        PopoverLiveCheck.prepareIfRequested()
        #endif
        AWSVPNMenuBarApp.main()
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // The bare binary has no Info.plist. Set the menu bar policy in code also.
        NSApplication.shared.setActivationPolicy(.accessory)
        #if DEBUG
        PopoverLiveCheck.startIfPrepared()
        #endif
    }
}

struct AWSVPNMenuBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AWSVPNMenuBarApp.makeModel()

    var body: some Scene {
        MenuBarExtra {
            MenuPopoverView(model: model)
        } label: {
            MenuBarIcon(status: model.status)
        }
        .menuBarExtraStyle(.window)
        // The default policy makes the window grow with the content, but the window
        // does not shrink (measured on macOS 27.2). The content then floats in the
        // middle of a window that is too tall. This policy sets the minimum and the
        // maximum window size to the content size, thus the window follows the
        // content in the two directions and its top edge stays below the menu bar.
        .windowResizability(.contentSize)
    }
}

extension AWSVPNMenuBarApp {
    @MainActor
    private static func makeModel() -> VPNViewModel {
        #if DEBUG
        // The live window check replaces the daemon with a fixture model.
        if let fixture = PopoverLiveCheck.model {
            return fixture
        }
        #endif
        return VPNViewModel()
    }
}

/// Template symbol of the status item. The system colors it for a light or dark menu bar.
struct MenuBarIcon: View {
    let status: VPNStatus

    var body: some View {
        Image(systemName: status.menuBarSymbol)
            .accessibilityLabel(status.accessibilitySummary)
    }
}
