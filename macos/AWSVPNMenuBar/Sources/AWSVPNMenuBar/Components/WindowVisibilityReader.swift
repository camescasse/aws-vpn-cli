import AppKit
import SwiftUI

/// Reports when the window that contains the view shows on screen or goes off screen.
///
/// `onAppear` and `onDisappear` are not reliable for a `MenuBarExtra` window, because
/// the system can keep the view tree while the window is closed. SwiftUI also keeps a
/// `TimelineView` active in a window that is not on screen.
///
/// The source of truth is `NSWindow.isVisible`. The window occlusion state is not
/// used, because it does not report a visible panel of an accessory app on macOS 26
/// and later. Each window event below only starts a new read of `isVisible`.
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
        private var visibilityObservation: NSKeyValueObservation?

        private static let windowEvents: [Notification.Name] = [
            NSWindow.didBecomeKeyNotification,
            NSWindow.didResignKeyNotification,
            NSWindow.didChangeOcclusionStateNotification,
            NSWindow.willCloseNotification,
        ]

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            stopObserving()
            if let window {
                observedWindow = window
                // The observation block is not isolated to the main actor.
                visibilityObservation = window.observe(\.isVisible) { [weak self] _, _ in
                    Task { @MainActor [weak self] in
                        self?.report()
                    }
                }
                for name in Self.windowEvents {
                    NotificationCenter.default.addObserver(
                        self,
                        selector: #selector(windowEventDidOccur),
                        name: name,
                        object: window
                    )
                }
            }
            scheduleReport()
        }

        @objc private func windowEventDidOccur(_ notification: Notification) {
            scheduleReport()
        }

        /// Reads the state in the next main loop turn. An event can arrive during a
        /// SwiftUI update or before the window completes its change.
        private func scheduleReport() {
            Task { @MainActor [weak self] in
                self?.report()
            }
        }

        private func report() {
            onChange?(observedWindow?.isVisible ?? false)
        }

        private func stopObserving() {
            visibilityObservation?.invalidate()
            visibilityObservation = nil
            guard let observedWindow else { return }
            for name in Self.windowEvents {
                NotificationCenter.default.removeObserver(self, name: name, object: observedWindow)
            }
            self.observedWindow = nil
        }
    }
}
