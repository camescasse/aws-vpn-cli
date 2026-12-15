import AppKit
import Foundation

enum Pasteboard {
    static func copy(_ string: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(string, forType: .string)
    }
}

/// A flag that goes on for a short time. Views use it for copy confirmation.
@MainActor
final class TransientFlag: ObservableObject {
    @Published private(set) var isOn = false
    private var resetTask: Task<Void, Never>?

    func trigger(seconds: Double = 1.2) {
        isOn = true
        resetTask?.cancel()
        resetTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.isOn = false
        }
    }

    deinit {
        resetTask?.cancel()
    }
}
