import SwiftUI

/// Copy icon at the end of a row. It shows on hover and changes to a checkmark after a copy.
struct CopyGlyph: View {
    let isCopied: Bool

    @Environment(\.isMenuRowHovered) private var isHovered

    var body: some View {
        Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
            .font(.system(size: 10, weight: isCopied ? .bold : .regular))
            .foregroundStyle(isCopied ? AnyShapeStyle(Color.green) : AnyShapeStyle(.secondary))
            .frame(width: 14)
            .opacity(isCopied || isHovered ? 1 : 0)
            .accessibilityHidden(true)
    }
}

/// Label cell of a details row.
struct DetailLabel: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .frame(width: MenuMetrics.detailLabelWidth, alignment: .leading)
    }
}

/// Telemetry row with a label and a value. A click copies the value.
struct CopyableValueRow: View {
    let label: String
    let value: String
    /// Small secondary text after the value, for example the protocol.
    var tag: String?

    @StateObject private var copied = TransientFlag()

    var body: some View {
        Button {
            Pasteboard.copy(value)
            copied.trigger()
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 0) {
                DetailLabel(label)
                Text(value)
                    .font(.system(size: 12))
                    .monospacedDigit()
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let tag {
                    Text(tag)
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(.secondary)
                        .padding(.leading, 6)
                }
                Spacer(minLength: 6)
                CopyGlyph(isCopied: copied.isOn)
            }
            .frame(height: MenuMetrics.detailRowContentHeight)
        }
        .buttonStyle(MenuRowButtonStyle(verticalPadding: 3))
        .help("Copy \(label)")
        .accessibilityLabel("\(label): \(value)")
        .accessibilityHint("Copies the value")
    }
}

/// One monospaced line in an expanded list. A click copies the line.
struct CopyableLine: View {
    let text: String
    /// Text that goes to the pasteboard. The default is `text`.
    var copyValue: String?
    var isCommand = false

    @StateObject private var copied = TransientFlag()

    static let height: CGFloat = 18

    var body: some View {
        Button {
            Pasteboard.copy(copyValue ?? text)
            copied.trigger()
        } label: {
            HStack(spacing: 0) {
                Color.clear.frame(width: MenuMetrics.detailLabelWidth, height: 1)
                Text(text)
                    .font(isCommand ? .system(size: 11) : .system(size: 11, design: .monospaced))
                    .foregroundStyle(isCommand ? AnyShapeStyle(.secondary) : AnyShapeStyle(.primary))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 6)
                CopyGlyph(isCopied: copied.isOn)
            }
            .frame(height: Self.height - 4)
        }
        .buttonStyle(MenuRowButtonStyle(verticalPadding: 2))
        .accessibilityHint("Copies the value")
    }
}

/// Expanded list of copyable lines. A long list scrolls in a fixed height.
struct CopyableList: View {
    let items: [String]
    /// Title of the command that copies all lines.
    let copyAllTitle: String
    var maxVisibleLines = 8

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if items.count > maxVisibleLines {
                ScrollView {
                    lines
                }
                // The half line shows that more lines are below.
                .frame(height: (CGFloat(maxVisibleLines) + 0.5) * CopyableLine.height)
            } else {
                lines
            }
            if items.count > 1 {
                CopyableLine(
                    text: copyAllTitle,
                    copyValue: items.joined(separator: "\n"),
                    isCommand: true
                )
                .padding(.top, items.count > maxVisibleLines ? 2 : 0)
            }
        }
    }

    private var lines: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                CopyableLine(text: item)
            }
        }
    }
}

/// Details row that opens a section below it. The row shows a summary while closed.
struct ExpandableRow<Content: View>: View {
    let label: String
    let summary: String
    @Binding var isExpanded: Bool
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                isExpanded.toggle()
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: 0) {
                    DetailLabel(label)
                    Text(summary)
                        .font(.system(size: 12))
                        .monospacedDigit()
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 6)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(isExpanded ? 90 : 0))
                        .animation(.easeOut(duration: 0.15), value: isExpanded)
                        .frame(width: 14)
                        .accessibilityHidden(true)
                }
                .frame(height: MenuMetrics.detailRowContentHeight)
            }
            .buttonStyle(MenuRowButtonStyle(verticalPadding: 3))
            .accessibilityLabel("\(label): \(summary)")
            .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")

            if isExpanded {
                content()
            }
        }
    }
}
