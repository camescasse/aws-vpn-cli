import XCTest
@testable import AWSVPNMenuBar
@testable import AWSVPNMenuBarCore

/// State of the view model that changes the layout.
@MainActor
final class ViewModelFixtureTests: XCTestCase {
    private func makeModel(_ status: VPNStatus = VPNStatus(state: .disconnected)) -> VPNViewModel {
        VPNViewModel(fixtureStatus: status, profiles: PreviewFixtures.profiles)
    }

    /// A fixture model must not talk to the daemon. The tests and the debug tools
    /// run on a computer that can have an active VPN session.
    func testFixtureModelSendsNoCommand() {
        let model = makeModel()
        model.setConnection(on: true)
        model.connect(PreviewFixtures.profiles[0])
        XCTAssertNil(model.pendingProfile)

        model.disconnect()
        model.setConnection(on: false)
        XCTAssertFalse(model.isDisconnecting)

        model.submitCredentials(username: "user", password: "secret")
        XCTAssertFalse(model.isSubmittingAuth)
        XCTAssertNil(model.actionError)
    }

    func testSessionEndLeavesNoLayoutState() {
        let model = makeModel()
        for step in PopoverScenarios.samlSession.steps {
            step.apply(model)
        }
        XCTAssertEqual(model.status.state, .disconnected)
        XCTAssertNil(model.pendingProfile)
        XCTAssertFalse(model.isDisconnecting)
        XCTAssertNil(model.connectionError)
        XCTAssertNil(model.actionError)
        XCTAssertEqual(model.callouts, [])
        XCTAssertFalse(model.status.showsConnectionDetails)
        XCTAssertEqual(model.status.routes, [])
        XCTAssertNil(model.status.tunnelIP)
        XCTAssertNil(model.tunnelAddress)
        XCTAssertFalse(model.showsRoutes)
        XCTAssertFalse(model.showsDNS)
        XCTAssertEqual(model.headerTitle, "AWS VPN")
        XCTAssertFalse(model.isConnectionOn)
        XCTAssertFalse(model.showsProgress)
    }

    func testListsCloseWhenTheSessionEnds() {
        let model = makeModel(PreviewFixtures.connected(mode: "full"))
        model.showsRoutes = true
        model.showsDNS = true

        var disconnecting = PreviewFixtures.connected(mode: "full")
        disconnecting.state = .disconnecting
        model.applyFixtureSnapshot(disconnecting)

        XCTAssertFalse(model.showsRoutes)
        XCTAssertFalse(model.showsDNS)
    }

    func testListsStayOpenOnAStatsTick() {
        let model = makeModel(PreviewFixtures.connected(mode: "full"))
        model.showsRoutes = true
        model.showsDNS = true

        var tick = PreviewFixtures.connected(mode: "full")
        tick.connectedSince = model.status.connectedSince
        tick.rxBytes += 4096
        tick.txBytes += 1024
        model.applyFixtureSnapshot(tick)

        XCTAssertTrue(model.showsRoutes)
        XCTAssertTrue(model.showsDNS)
    }

    func testListsCloseWhenThePopoverCloses() {
        let model = makeModel(PreviewFixtures.connected(mode: "full"))
        model.setPopoverVisible(true)
        model.showsRoutes = true
        model.showsDNS = true

        model.setPopoverVisible(false)

        XCTAssertFalse(model.showsRoutes)
        XCTAssertFalse(model.showsDNS)
    }

    func testCalloutsFollowTheErrorsAndTheirDismissal() {
        var failed = VPNStatus(state: .disconnected)
        failed.lastError = "timeout"
        let model = makeModel(failed)
        XCTAssertEqual(model.callouts, [.connectionError("timeout")])

        model.setFixtureActionError("conflict")
        XCTAssertEqual(model.callouts, [.connectionError("timeout"), .actionError("conflict")])

        model.dismissConnectionError()
        XCTAssertEqual(model.callouts, [.actionError("conflict")])

        model.dismissActionError()
        XCTAssertEqual(model.callouts, [])
    }

    func testFixtureCopyHasTheSameVisibleState() {
        let model = makeModel(PreviewFixtures.connected(mode: "full"))
        model.showsDNS = true
        model.setFixtureActionError("conflict")
        model.setFixtureActivity(isDisconnecting: true)

        let copy = model.makeFixtureCopy()

        XCTAssertEqual(copy.status, model.status)
        XCTAssertEqual(copy.profiles, model.profiles)
        XCTAssertEqual(copy.callouts, model.callouts)
        XCTAssertEqual(copy.isDisconnecting, model.isDisconnecting)
        XCTAssertEqual(copy.showsDNS, model.showsDNS)
        XCTAssertEqual(copy.showsRoutes, model.showsRoutes)
    }
}
