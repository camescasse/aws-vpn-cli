import SwiftUI

/// Button style of an interactive menu row.
/// The row shows a rounded highlight on hover, the same as Control Center lists.
struct MenuRowButtonStyle: ButtonStyle {
    var verticalPadding: CGFloat = 4
    var dimsWhenDisabled = true

    func makeBody(configuration: Configuration) -> some View {
        RowBody(
            configuration: configuration,
            verticalPadding: verticalPadding,
            dimsWhenDisabled: dimsWhenDisabled
        )
    }

    private struct RowBody: View {
        let configuration: ButtonStyleConfiguration
        let verticalPadding: CGFloat
        let dimsWhenDisabled: Bool

        @Environment(\.isEnabled) private var isEnabled
        @Environment(\.popoverPresentationID) private var presentationID
        @State private var isHovered = false

        var body: some View {
            let isHighlighted = isHovered && isEnabled
            configuration.label
                .environment(\.isMenuRowHovered, isHighlighted)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, MenuMetrics.rowInset)
                .padding(.vertical, verticalPadding)
                .background(
                    RoundedRectangle(cornerRadius: MenuMetrics.rowCornerRadius, style: .continuous)
                        .fill(Color.primary.opacity(fillOpacity(isHighlighted: isHighlighted)))
                )
                .contentShape(Rectangle())
                .opacity(isEnabled || !dimsWhenDisabled ? 1 : 0.45)
                .onHover { isHovered = $0 }
                // The window does not send an exit event when it closes below the pointer.
                .onChange(of: presentationID) { _ in isHovered = false }
        }

        private func fillOpacity(isHighlighted: Bool) -> Double {
            guard isHighlighted else { return 0 }
            return configuration.isPressed ? 0.14 : 0.07
        }
    }
}
