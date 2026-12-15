import SwiftUI

/// Rounds the height of its content up to a whole point. The content stays at the top.
///
/// A text line height can have a fraction of a point. The sum of such heights gave
/// the popover a height with a fraction in some states. A window height is a whole
/// number, thus the content did not fill the window exactly. Each section of the
/// popover uses this layout, so the popover height is a whole number in all states.
struct WholePointHeightLayout: Layout {
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard let content = subviews.first else { return .zero }
        let size = content.sizeThatFits(proposal)
        return CGSize(width: size.width, height: size.height.rounded(.up))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        subviews.first?.place(
            at: CGPoint(x: bounds.minX, y: bounds.minY),
            anchor: .topLeading,
            proposal: proposal
        )
    }
}

extension View {
    /// Rounds the height of the view up to a whole point.
    func wholePointHeight() -> some View {
        WholePointHeightLayout {
            // One stack gives the layout one subview, also for an empty view.
            VStack(alignment: .leading, spacing: 0) { self }
        }
    }
}
