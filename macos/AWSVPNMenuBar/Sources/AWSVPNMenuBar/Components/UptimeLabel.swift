import AWSVPNMenuBarCore
import SwiftUI

/// Connection duration that increments each second.
///
/// The timeline is in the view tree only while `isLive` is `true`. Thus a closed
/// popover has no timer and no view update.
struct UptimeLabel: View {
    let since: Date
    let isLive: Bool

    var body: some View {
        if isLive {
            TimelineView(.periodic(from: since, by: 1)) { context in
                Text(VPNFormatters.formatClock(context.date.timeIntervalSince(since)))
            }
        } else {
            Text(VPNFormatters.formatClock(Date().timeIntervalSince(since)))
        }
    }
}
