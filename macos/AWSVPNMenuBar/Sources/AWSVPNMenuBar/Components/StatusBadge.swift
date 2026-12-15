import AWSVPNMenuBarCore
import SwiftUI

/// Circular symbol badge. An emphasized tone fills the circle with the tone color.
struct StatusBadge: View {
    let symbol: String
    let tone: VPNStatusTone
    var diameter: CGFloat = 30

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: (diameter * 0.47).rounded(), weight: .semibold))
            .foregroundStyle(glyphStyle)
            .frame(width: diameter, height: diameter)
            .background(Circle().fill(fillStyle))
            .accessibilityHidden(true)
    }

    private var glyphStyle: AnyShapeStyle {
        tone.isEmphasized ? AnyShapeStyle(Color.white) : AnyShapeStyle(.secondary)
    }

    private var fillStyle: AnyShapeStyle {
        tone.isEmphasized ? AnyShapeStyle(tone.color.gradient) : AnyShapeStyle(Color.primary.opacity(0.1))
    }
}

/// Compact `SPLIT` / `FULL` capsule.
struct TunnelModePill: View {
    let mode: TunnelMode

    var body: some View {
        Text(mode.label)
            .font(.system(size: 9, weight: .bold))
            .kerning(0.4)
            .foregroundStyle(mode == .full ? AnyShapeStyle(Color.orange) : AnyShapeStyle(.secondary))
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(
                Capsule().fill(mode == .full ? Color.orange.opacity(0.16) : Color.primary.opacity(0.08))
            )
            .help(mode.explanation)
            .accessibilityLabel("\(mode.rawValue) tunnel")
    }
}
