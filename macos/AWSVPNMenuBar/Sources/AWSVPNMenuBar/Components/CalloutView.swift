import SwiftUI

/// Calm inline callout with a symbol, a title, a message and optional controls.
struct CalloutView<Actions: View>: View {
    let symbol: String
    let tint: Color
    let title: String
    var message: String?
    var showsProgress = false
    var onDismiss: (() -> Void)?
    @ViewBuilder var actions: () -> Actions

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(tint)
                    .frame(width: 16)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 12, weight: .semibold))
                        .fixedSize(horizontal: false, vertical: true)
                    if let message {
                        Text(message)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                            .lineLimit(6)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                }

                Spacer(minLength: 4)

                if showsProgress {
                    ProgressView()
                        .controlSize(.small)
                        .alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + 4 }
                }
                if let onDismiss {
                    Button(action: onDismiss) {
                        Image(systemName: "xmark")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(.secondary)
                            .frame(width: 16, height: 16)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Dismiss")
                    .accessibilityLabel("Dismiss")
                }
            }
            actions()
        }
        .padding(MenuMetrics.rowInset)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.05))
        )
    }
}

extension CalloutView where Actions == EmptyView {
    init(
        symbol: String,
        tint: Color,
        title: String,
        message: String? = nil,
        showsProgress: Bool = false,
        onDismiss: (() -> Void)? = nil
    ) {
        self.init(
            symbol: symbol,
            tint: tint,
            title: title,
            message: message,
            showsProgress: showsProgress,
            onDismiss: onDismiss,
            actions: { EmptyView() }
        )
    }
}
