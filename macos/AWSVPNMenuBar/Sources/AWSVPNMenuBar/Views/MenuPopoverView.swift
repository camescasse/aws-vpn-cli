import AWSVPNMenuBarCore
import SwiftUI

/// Root view of the menu bar popover. It arranges the sections and reports its visibility.
struct MenuPopoverView: View {
    @ObservedObject var model: VPNViewModel
    var initiallyShowsRoutes = false
    var initiallyShowsDNS = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            StatusHeaderView(model: model)
            StatusCalloutsView(model: model)

            if model.status.showsConnectionDetails {
                MenuDivider()
                ConnectionDetailsView(
                    status: model.status,
                    traffic: model.traffic,
                    isLive: model.isPopoverVisible,
                    initiallyShowsRoutes: initiallyShowsRoutes,
                    initiallyShowsDNS: initiallyShowsDNS
                )
            }

            MenuDivider()
            ProfileListView(model: model)

            MenuDivider()
            MenuFooterView(model: model)
        }
        .padding(.vertical, MenuMetrics.edgeInset)
        .frame(width: MenuMetrics.popoverWidth)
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
            MenuPopoverView(
                model: fixture.makeModel(),
                initiallyShowsRoutes: fixture.showsRoutes,
                initiallyShowsDNS: fixture.showsDNS
            )
            .previewDisplayName(fixture.name)
        }
    }
}
#endif
