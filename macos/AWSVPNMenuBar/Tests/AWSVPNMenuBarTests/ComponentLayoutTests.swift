import AppKit
import SwiftUI
import XCTest
@testable import AWSVPNMenuBar
@testable import AWSVPNMenuBarCore

/// Heights of the parts of the popover. A part must not change its height when
/// only its accessory or its text changes.
@MainActor
final class ComponentLayoutTests: XCTestCase {
    private func model(_ status: VPNStatus, profiles: [VPNProfile] = PreviewFixtures.profiles) -> VPNViewModel {
        VPNViewModel(fixtureStatus: status, profiles: profiles)
    }

    // MARK: - Separator

    func testSeparatorHeightIsTheMetric() {
        XCTAssertEqual(LayoutProbe.height(of: MenuDivider()), MenuMetrics.dividerHeight)
    }

    // MARK: - Header

    func testHeaderHasTheSameHeightInAllStates() {
        let reference = LayoutProbe.height(of: StatusHeaderView(model: model(VPNStatus(state: .disconnected))))
        let states: [VPNStatus] = [
            .offline(),
            PreviewFixtures.session(.connecting),
            PreviewFixtures.session(.awaitingAuth),
            PreviewFixtures.session(.awaitingCredentials),
            PreviewFixtures.session(.authenticating),
            PreviewFixtures.session(.configuring),
            PreviewFixtures.connected(mode: "split"),
            PreviewFixtures.connected(mode: "full"),
            PreviewFixtures.session(.reconnecting),
            PreviewFixtures.session(.disconnecting),
        ]
        for status in states {
            XCTAssertEqual(
                LayoutProbe.height(of: StatusHeaderView(model: model(status))), reference,
                "\(status.state)"
            )
        }

        let pending = VPNViewModel(
            fixtureStatus: VPNStatus(state: .disconnected),
            profiles: PreviewFixtures.profiles,
            pendingProfile: "manta"
        )
        XCTAssertEqual(LayoutProbe.height(of: StatusHeaderView(model: pending)), reference, "pending")
    }

    // MARK: - Callouts

    func testCalloutSectionWithoutCalloutHasNoHeight() {
        let quiet: [VPNStatus] = [
            VPNStatus(state: .disconnected),
            PreviewFixtures.session(.connecting),
            PreviewFixtures.session(.authenticating),
            PreviewFixtures.session(.configuring),
            PreviewFixtures.connected(mode: "split"),
            PreviewFixtures.session(.reconnecting),
            PreviewFixtures.session(.disconnecting),
        ]
        for status in quiet {
            let model = model(status)
            XCTAssertEqual(model.callouts, [], "\(status.state)")
            XCTAssertEqual(LayoutProbe.height(of: StatusCalloutsView(model: model)), 0, "\(status.state)")
        }
    }

    func testCalloutSectionWithCalloutHasHeight() {
        var failed = VPNStatus(state: .disconnected)
        failed.lastError = "timeout"
        for status in [.offline(), PreviewFixtures.session(.awaitingAuth), PreviewFixtures.session(.awaitingCredentials), failed] {
            let model = model(status)
            XCTAssertFalse(model.callouts.isEmpty, "\(status.state)")
            XCTAssertGreaterThan(LayoutProbe.height(of: StatusCalloutsView(model: model)), 0, "\(status.state)")
        }
    }

    func testTwoCalloutsAddTheirHeightsAndOneSpace() {
        var failed = VPNStatus(state: .disconnected)
        failed.lastError = "SAML authentication timed out after 120 seconds."
        let connectionOnly = model(failed)
        let actionOnly = VPNViewModel(
            fixtureStatus: VPNStatus(state: .disconnected),
            profiles: PreviewFixtures.profiles,
            actionError: "SAML authentication timed out after 120 seconds."
        )
        let both = VPNViewModel(
            fixtureStatus: failed,
            profiles: PreviewFixtures.profiles,
            actionError: "SAML authentication timed out after 120 seconds."
        )

        let one = LayoutProbe.height(of: StatusCalloutsView(model: connectionOnly))
        XCTAssertEqual(LayoutProbe.height(of: StatusCalloutsView(model: actionOnly)), one)
        // Each section has one bottom inset. Two callouts have one space between them.
        let callout = one - MenuMetrics.calloutsBottomInset
        XCTAssertEqual(
            LayoutProbe.height(of: StatusCalloutsView(model: both)),
            2 * callout + MenuMetrics.calloutSpacing + MenuMetrics.calloutsBottomInset
        )
    }

    // MARK: - Connection Details

    func testOneLineDetailRowsHaveTheSamePitch() {
        let pitch = MenuMetrics.detailRowContentHeight + 6
        XCTAssertEqual(LayoutProbe.height(of: CopyableValueRow(label: "IP Address", value: "10.101.0.139")), pitch)
        XCTAssertEqual(LayoutProbe.height(of: CopyableValueRow(label: "Server", value: "34.218.202.238:443", tag: "UDP")), pitch)
        XCTAssertEqual(
            LayoutProbe.height(
                of: ExpandableRow(label: "Routes", summary: "37", isExpanded: .constant(false)) { EmptyView() }
            ),
            pitch
        )
    }

    func testDetailsSectionAppearsOnlyWithTheFullSetOfRows() {
        var configuring = PreviewFixtures.session(.configuring)
        configuring.serverIP = "34.218.202.238"
        configuring.serverPort = 443
        XCTAssertFalse(configuring.showsConnectionDetails)
        XCTAssertTrue(PreviewFixtures.connected(mode: "split").showsConnectionDetails)
    }

    // MARK: - Profiles

    func testProfileRowHeightDoesNotDependOnItsContent() {
        let withSubtitle = PreviewFixtures.profiles[0]
        let withoutSubtitle = VPNProfile(name: "plain", path: "/Users/example/.vpn/plain.ovpn")
        XCTAssertNil(withoutSubtitle.subtitle)

        let idle = VPNStatus(state: .disconnected)
        let cases: [(String, VPNStatus, String?, Bool)] = [
            ("idle", idle, nil, false),
            ("pending", idle, "manta", false),
            ("connecting", PreviewFixtures.session(.connecting), nil, false),
            ("awaiting auth", PreviewFixtures.session(.awaitingAuth), nil, false),
            ("connected", PreviewFixtures.connected(mode: "split"), nil, false),
            ("disconnecting", PreviewFixtures.connected(mode: "split"), nil, true),
            ("offline", .offline(), nil, false),
        ]
        for profile in [withSubtitle, withoutSubtitle] {
            for (name, status, pending, isDisconnecting) in cases {
                let presentation = ProfileRowPresentation(
                    profileName: profile.name,
                    status: status,
                    pendingProfile: pending,
                    isDisconnecting: isDisconnecting
                )
                let row = ProfileRow(
                    profile: profile,
                    presentation: presentation,
                    badgeSymbol: "shield.fill",
                    dimsWhenDisabled: false,
                    action: {}
                )
                XCTAssertEqual(
                    LayoutProbe.height(of: row.padding(.horizontal, MenuMetrics.edgeInset)),
                    MenuMetrics.profileRowHeight,
                    "\(profile.name), \(name)"
                )
            }
        }
    }

    /// The accessory changes on hover and during a request. Each form must fit in the row.
    func testEachProfileRowAccessoryFitsInTheRow() {
        let idle = VPNStatus(state: .disconnected)
        let states: [(VPNStatus, String?)] = [
            (idle, nil),
            (idle, "manta"),
            (PreviewFixtures.session(.connecting), nil),
            (PreviewFixtures.session(.awaitingAuth), nil),
            (PreviewFixtures.connected(mode: "split"), nil),
        ]
        for (status, pending) in states {
            for profileName in ["manta", "corp-directory"] {
                let presentation = ProfileRowPresentation(
                    profileName: profileName,
                    status: status,
                    pendingProfile: pending,
                    isDisconnecting: false
                )
                for hovered in [false, true] {
                    let accessory = ProfileRowAccessory(presentation: presentation)
                        .environment(\.isMenuRowHovered, hovered)
                    XCTAssertLessThanOrEqual(
                        LayoutProbe.height(of: accessory),
                        MenuMetrics.profileRowContentHeight,
                        "\(status.state), \(profileName), hovered: \(hovered)"
                    )
                }
            }
        }
    }

    func testProfileListAddsOneRowHeightForEachProfile() {
        func listHeight(_ count: Int) -> CGFloat {
            let profiles = count == 0 ? [] : PreviewFixtures.manyProfiles(count)
            return LayoutProbe.height(of: ProfileListView(model: model(VPNStatus(state: .disconnected), profiles: profiles)))
        }
        let header = LayoutProbe.height(of: SectionHeader("Profiles"))
        for count in 1...6 {
            XCTAssertEqual(listHeight(count), header + CGFloat(count) * MenuMetrics.profileRowHeight, "\(count) profiles")
        }
        // A long list scrolls in a fixed area that shows six rows and one half row.
        let scrollArea = header + 6.5 * MenuMetrics.profileRowHeight
        XCTAssertEqual(listHeight(7), scrollArea)
        XCTAssertEqual(listHeight(40), scrollArea)
    }

    // MARK: - Footer

    func testFooterAddsOneRowForTheTunnelAddress() {
        let row = LayoutProbe.height(of: MenuRow(title: "Copy Tunnel IP", systemImage: "doc.on.doc", action: {}))
        let idle = LayoutProbe.height(of: MenuFooterView(model: model(VPNStatus(state: .disconnected))))
        let connected = LayoutProbe.height(of: MenuFooterView(model: model(PreviewFixtures.connected(mode: "split"))))
        XCTAssertEqual(connected, idle + row)
    }
}
