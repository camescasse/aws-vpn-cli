import AppKit
import SwiftUI
import XCTest
@testable import AWSVPNMenuBar
@testable import AWSVPNMenuBarCore

/// Layout of the popover across state changes in one window that stays open.
///
/// The test window follows the content size, the same policy that
/// `.windowResizability(.contentSize)` gives to the `MenuBarExtra` window.
/// `LiveWindowTests` checks the real window.
@MainActor
final class PopoverLayoutTests: XCTestCase {
    // MARK: - All Scenarios

    func testEachStepOfEachScenarioFitsTheWindowExactly() {
        for scenario in PopoverScenarios.all {
            let host = PopoverTestWindow(model: scenario.initial.makeModel())
            defer { host.close() }
            replay(scenario, in: host, topEdge: host.topEdge)
        }
    }

    /// One window shows all scenarios in sequence. A layout fault of one session
    /// must not stay for the next session.
    func testOneWindowReplaysAllScenariosInSequence() {
        let host = PopoverTestWindow(model: PopoverScenarios.all[0].initial.makeModel())
        defer { host.close() }
        let topEdge = host.topEdge
        // The reversed order puts each scenario after a different one.
        for scenario in PopoverScenarios.all + PopoverScenarios.all.reversed() {
            host.model.loadFixture(scenario.initial)
            host.settle()
            replay(scenario, in: host, topEdge: topEdge, checksFreshRender: false)
        }
    }

    private func replay(
        _ scenario: PopoverScenario,
        in host: PopoverTestWindow,
        topEdge: CGFloat,
        checksFreshRender: Bool = true
    ) {
        let initialHeight = host.windowHeight
        assertExactFit(
            host, topEdge: topEdge, "\(scenario.name)/\(scenario.initial.name)",
            checksFreshRender: checksFreshRender
        )

        for step in scenario.steps {
            step.apply(host.model)
            host.settle()
            let name = "\(scenario.name)/\(step.name)"
            assertExactFit(host, topEdge: topEdge, name, checksFreshRender: checksFreshRender)
            if step.restoresInitialLayout {
                XCTAssertEqual(host.windowHeight, initialHeight, "\(name): the height is not the initial height")
            }
        }
    }

    func testEachScenarioEndsInTheInitialLayout() {
        for scenario in PopoverScenarios.all {
            XCTAssertEqual(
                scenario.steps.last?.restoresInitialLayout, true,
                "\(scenario.name) must end with a step that restores the initial layout"
            )
        }
    }

    // MARK: - Reported Sequences

    /// "When I turn it on then off, the spacing is off."
    func testSwitchOnThenOffRestoresTheInitialLayout() throws {
        let host = PopoverTestWindow(model: PopoverScenarios.cancelDuringSignIn.initial.makeModel())
        defer { host.close() }
        let topEdge = host.topEdge
        let initialHeight = host.windowHeight
        let initialContent = try XCTUnwrap(host.contentFrame)

        var heights: [String: CGFloat] = [:]
        for step in PopoverScenarios.cancelDuringSignIn.steps {
            step.apply(host.model)
            host.settle()
            heights[step.name] = host.windowHeight
            XCTAssertEqual(host.topEdge, topEdge, step.name)
        }

        // The sign-in callout made the window taller.
        XCTAssertGreaterThan(try XCTUnwrap(heights["awaiting-auth"]), initialHeight)
        // After the switch goes off, no space of the callout stays.
        XCTAssertEqual(host.windowHeight, initialHeight)
        XCTAssertEqual(host.contentFrame, initialContent)
        XCTAssertEqual(host.gapAboveContent, 0)
        XCTAssertEqual(host.gapBelowContent, 0)
        XCTAssertEqual(host.model.callouts, [])
    }

    /// "Also when it resizes while authenticating."
    func testSignInSequenceChangesTheHeightOnlyForTheCalloutAndTheDetails() throws {
        let scenario = PopoverScenarios.samlSession
        let host = PopoverTestWindow(model: scenario.initial.makeModel())
        defer { host.close() }
        let topEdge = host.topEdge
        let base = host.windowHeight

        var heights: [String: CGFloat] = [:]
        for step in scenario.steps {
            step.apply(host.model)
            host.settle()
            heights[step.name] = host.windowHeight
            XCTAssertEqual(host.topEdge, topEdge, step.name)
            XCTAssertEqual(host.gapAboveContent, 0, step.name)
        }
        func height(_ step: String) throws -> CGFloat { try XCTUnwrap(heights[step], step) }

        // A spinner in the header does not change the height.
        XCTAssertEqual(try height("switch-on"), base)
        XCTAssertEqual(try height("connecting"), base)
        // The callout has the same height with no URL, a URL and a very long URL.
        let callout = try height("awaiting-auth")
        XCTAssertGreaterThan(callout, base)
        XCTAssertEqual(try height("awaiting-auth-without-url"), callout)
        XCTAssertEqual(try height("awaiting-auth-long-url"), callout)
        // The callout goes away and the window shrinks to the base height.
        XCTAssertEqual(try height("authenticating"), base)
        // The `configuring` state adds no section with only some of the rows.
        XCTAssertEqual(try height("configuring"), base)
        // The details come one time, with all rows.
        XCTAssertGreaterThan(try height("connected"), base)
        XCTAssertGreaterThan(try height("routes-open"), try height("connected"))
        XCTAssertEqual(try height("switch-off"), try height("routes-open"))
        XCTAssertEqual(try height("disconnecting"), base)
        XCTAssertEqual(try height("disconnected-after-toggle"), base)
    }

    func testCredentialPromptsResizeTheWindowExactly() throws {
        let scenario = PopoverScenarios.directorySignInWithMFA
        let host = PopoverTestWindow(model: scenario.initial.makeModel())
        defer { host.close() }
        let base = host.windowHeight

        var heights: [String: CGFloat] = [:]
        for step in scenario.steps {
            step.apply(host.model)
            host.settle()
            heights[step.name] = host.windowHeight
        }
        func height(_ step: String) throws -> CGFloat { try XCTUnwrap(heights[step], step) }

        // Username and password need one more field than a challenge.
        XCTAssertGreaterThan(try height("credentials"), try height("mfa-challenge"))
        XCTAssertEqual(try height("credentials-submit"), try height("credentials"))
        XCTAssertGreaterThan(try height("mfa-challenge-long-prompt"), try height("mfa-challenge"))
        XCTAssertEqual(try height("mfa-challenge-hidden-response"), try height("mfa-challenge"))
        XCTAssertEqual(try height("authenticating"), base)
        XCTAssertEqual(try height("authenticating-again"), base)
        XCTAssertEqual(try height("configuring"), base)
    }

    // MARK: - Fault of the Default Window Policy

    /// A window that only grows shows the reported fault. This test proves that
    /// the checks of this file find it.
    func testWindowThatOnlyGrowsKeepsEmptySpaceAfterSwitchOff() throws {
        let scenario = PopoverScenarios.cancelDuringSignIn
        let host = PopoverTestWindow(model: scenario.initial.makeModel(), policy: .growOnly)
        defer { host.close() }
        let initialHeight = host.windowHeight

        for step in scenario.steps {
            step.apply(host.model)
            host.settle()
        }

        let leftover = host.windowHeight - host.fittedHeight
        XCTAssertGreaterThan(leftover, 0, "the window kept the height of the sign-in callout")
        XCTAssertEqual(host.fittedHeight, initialHeight)
        // The content floats in the middle of the window.
        XCTAssertEqual(try XCTUnwrap(host.gapAboveContent), leftover / 2, accuracy: 0.5)
        XCTAssertEqual(try XCTUnwrap(host.gapBelowContent), leftover / 2, accuracy: 0.5)
    }

    // MARK: - Static Fixtures

    func testEachPreviewFixtureFitsItsWindowExactly() {
        for fixture in PreviewFixtures.all {
            let host = PopoverTestWindow(model: fixture.makeModel())
            defer { host.close() }
            assertExactFit(host, topEdge: host.topEdge, "fixture \(fixture.name)")
        }
    }
}
