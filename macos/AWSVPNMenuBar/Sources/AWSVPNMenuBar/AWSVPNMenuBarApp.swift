import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.setActivationPolicy(.accessory)
    }
}

@main
struct AWSVPNMenuBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var viewModel = VPNViewModel()

    var body: some Scene {
        MenuBarExtra {
            MenuView(viewModel: viewModel)
        } label: {
            Image(systemName: viewModel.status.menuBarSymbol)
                .accessibilityLabel("AWS VPN: \(viewModel.status.state.displayTitle)")
        }
        .menuBarExtraStyle(.window)
    }
}
