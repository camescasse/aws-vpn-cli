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
        #endif
        AWSVPNMenuBarApp.main()
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // The bare binary has no Info.plist. Set the menu bar policy in code also.
        NSApplication.shared.setActivationPolicy(.accessory)
    }
}

struct AWSVPNMenuBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = VPNViewModel()

    var body: some Scene {
        MenuBarExtra {
            MenuPopoverView(model: model)
        } label: {
            MenuBarIcon(status: model.status)
        }
        .menuBarExtraStyle(.window)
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
