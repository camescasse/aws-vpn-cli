import AWSVPNMenuBarCore
import SwiftUI

/// Root view of the menu bar popover. It arranges the sections and reports its visibility.
///
/// The sections have no space between them. Each section owns its padding and has a
/// height of whole points. A section without content has no height.
struct MenuPopoverView: View {
    @ObservedObject var model: VPNViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StatusHeaderView(model: model)
                .wholePointHeight()
            StatusCalloutsView(model: model)
                .wholePointHeight()

            if model.status.showsConnectionDetails {
                MenuDivider()
                ConnectionDetailsView(
                    status: model.status,
                    traffic: model.traffic,
                    isLive: model.isPopoverVisible,
                    showsRoutes: $model.showsRoutes,
                    showsDNS: $model.showsDNS
                )
                .wholePointHeight()
            }

            MenuDivider()
            ProfileListView(model: model)
                .wholePointHeight()

            MenuDivider()
            MenuFooterView(model: model)
                .wholePointHeight()
        }
        .padding(.vertical, MenuMetrics.edgeInset)
        .frame(width: MenuMetrics.popoverWidth)
        // The minimum, ideal and maximum heights are equal. Thus the window, which
        // follows the content size, has only one possible height for each state.
        .fixedSize(horizontal: false, vertical: true)
        .environment(\.popoverPresentationID, model.presentationCount)
        .background(WindowVisibilityReader { model.setPopoverVisible($0) })
        .onDisappear { model.setPopoverVisible(false) }
    }
}

#if DEBUG
struct MenuPopoverView_Previews: PreviewProvider {
    @MainActor
    static var previews: some View {
        ForEach(PreviewFixtures.all, id: \.name) { fixture in
            MenuPopoverView(model: fixture.makeModel())
                .previewDisplayName(fixture.name)
        }
    }
}
#endif
