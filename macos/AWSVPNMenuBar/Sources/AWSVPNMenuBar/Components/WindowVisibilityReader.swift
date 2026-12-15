import AppKit
import SwiftUI

/// Reports when the window that contains the view shows on screen or goes off screen.
///
/// `onAppear` and `onDisappear` are not reliable for a `MenuBarExtra` window, because
/// the system can keep the view tree while the window is closed. SwiftUI also keeps a
/// `TimelineView` active in a window that is not on screen. The window occlusion state
/// gives the correct answer. It is also `false` while the screen is locked or asleep.
struct WindowVisibilityReader: NSViewRepresentable {
    let onChange: (Bool) -> Void

    func makeNSView(context: Context) -> VisibilityView {
        let view = VisibilityView()
        view.onChange = onChange
        return view
    }

    func updateNSView(_ nsView: VisibilityView, context: Context) {
        nsView.onChange = onChange
    }

    final class VisibilityView: NSView {
        var onChange: ((Bool) -> Void)?
        private weak var observedWindow: NSWindow?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            stopObserving()
            if let window {
                observedWindow = window
                NotificationCenter.default.addObserver(
                    self,
                    selector: #selector(occlusionStateDidChange),
                    name: NSWindow.didChangeOcclusionStateNotification,
                    object: window
                )
            }
            // This method can run during a SwiftUI update. Report after the update.
            DispatchQueue.main.async { [weak self] in
                self?.report()
            }
        }

        @objc private func occlusionStateDidChange(_ notification: Notification) {
            report()
        }

        private func report() {
            onChange?(observedWindow?.occlusionState.contains(.visible) ?? false)
        }

        private func stopObserving() {
            guard let observedWindow else { return }
            NotificationCenter.default.removeObserver(
                self,
                name: NSWindow.didChangeOcclusionStateNotification,
                object: observedWindow
            )
            self.observedWindow = nil
        }
    }
}
