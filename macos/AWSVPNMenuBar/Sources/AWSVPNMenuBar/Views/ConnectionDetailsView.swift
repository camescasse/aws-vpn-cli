import AWSVPNMenuBarCore
import SwiftUI

/// Tunnel telemetry. The view is compact, and the long lists open on demand.
struct ConnectionDetailsView: View {
    let status: VPNStatus
    let traffic: TrafficMonitor
    let isLive: Bool

    @Environment(\.popoverPresentationID) private var presentationID
    @State private var showsRoutes: Bool
    @State private var showsDNS: Bool

    init(
        status: VPNStatus,
        traffic: TrafficMonitor,
        isLive: Bool,
        initiallyShowsRoutes: Bool = false,
        initiallyShowsDNS: Bool = false
    ) {
        self.status = status
        self.traffic = traffic
        self.isLive = isLive
        _showsRoutes = State(initialValue: initiallyShowsRoutes)
        _showsDNS = State(initialValue: initiallyShowsDNS)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let ip = status.tunnelIP {
                CopyableValueRow(label: "IP Address", value: ip)
            }
            if let ipv6 = status.tunnelIPv6 {
                CopyableValueRow(label: "IPv6 Address", value: ipv6)
            }
            if let server = status.serverAddress {
                CopyableValueRow(label: "Server", value: server, tag: status.proto?.uppercased())
            }
            if let interface = status.tunIface {
                CopyableValueRow(label: "Interface", value: interface)
            }
            dnsRow
            if status.state == .connected {
                TrafficRow(traffic: traffic, isLive: isLive)
            }
            routesRow
            if let notice = status.banners.first(where: { !$0.isEmpty }) {
                NoticeRow(text: notice)
            }
        }
        .padding(.horizontal, MenuMetrics.edgeInset)
        // Each new presentation starts with the lists closed.
        .onChange(of: presentationID) { _ in
            showsRoutes = false
            showsDNS = false
        }
    }

    // MARK: - DNS

    @ViewBuilder
    private var dnsRow: some View {
        let servers = status.dnsServers
        let domains = status.dnsDomains
        if servers.count == 1, domains.isEmpty {
            // One server needs no list.
            CopyableValueRow(label: "DNS", value: servers[0])
        } else if !servers.isEmpty || !domains.isEmpty {
            ExpandableRow(label: "DNS", summary: dnsSummary, isExpanded: $showsDNS) {
                VStack(alignment: .leading, spacing: 0) {
                    if !servers.isEmpty {
                        ListCaption("Servers")
                        CopyableList(items: servers, copyAllTitle: "Copy All Servers")
                    }
                    if !domains.isEmpty {
                        ListCaption("Search Domains")
                        CopyableList(items: domains, copyAllTitle: "Copy All Domains")
                    }
                }
            }
        }
    }

    private var dnsSummary: String {
        let servers = status.dnsServers
        let domains = status.dnsDomains
        var parts: [String] = []
        if let first = servers.first {
            parts.append(servers.count > 1 ? "\(first) +\(servers.count - 1)" : first)
        }
        if !domains.isEmpty {
            parts.append(domains.count == 1 ? "1 domain" : "\(domains.count) domains")
        }
        return parts.joined(separator: " · ")
    }

    // MARK: - Routes

    @ViewBuilder
    private var routesRow: some View {
        if !status.routes.isEmpty {
            ExpandableRow(label: "Routes", summary: "\(status.routes.count)", isExpanded: $showsRoutes) {
                CopyableList(
                    items: RouteFormatting.sorted(status.routes),
                    copyAllTitle: "Copy All \(status.routes.count) Routes"
                )
            }
        }
    }
}

/// Received and sent totals with the live rate below them.
private struct TrafficRow: View {
    @ObservedObject var traffic: TrafficMonitor
    let isLive: Bool

    /// Fixed start date. It keeps one schedule for the life of the view.
    private static let scheduleStart = Date(timeIntervalSinceReferenceDate: 0)

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 0) {
            DetailLabel("Traffic")
            if isLive {
                // The rate goes to zero when the daemon sends no new counters.
                // Only this view-scoped timeline can show that change.
                TimelineView(.periodic(from: Self.scheduleStart, by: 2)) { context in
                    cells(rate: traffic.rate(at: context.date))
                }
            } else {
                cells(rate: traffic.rate(at: Date()))
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, MenuMetrics.rowInset)
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }

    private func cells(rate: TrafficRate) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 0) {
            TrafficCell(
                symbol: "arrow.down",
                name: "Received",
                total: traffic.totals.rxBytes,
                rate: rate.rxBytesPerSec
            )
            TrafficCell(
                symbol: "arrow.up",
                name: "Sent",
                total: traffic.totals.txBytes,
                rate: rate.txBytesPerSec
            )
        }
    }
}

private struct TrafficCell: View {
    let symbol: String
    let name: String
    let total: UInt64
    let rate: Double

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 4) {
            Image(systemName: symbol)
                .font(.system(size: 9, weight: .bold))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text(VPNFormatters.formatBytes(total))
                    .font(.system(size: 12))
                Text(VPNFormatters.formatRate(rate))
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            .monospacedDigit()
            .lineLimit(1)
        }
        .frame(width: 100, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(name) \(VPNFormatters.formatBytes(total)), \(VPNFormatters.formatRate(rate))")
    }
}

/// Small caption above a list in an expanded section.
private struct ListCaption: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .medium))
            .foregroundStyle(.tertiary)
            .padding(.leading, MenuMetrics.rowInset + MenuMetrics.detailLabelWidth)
            .padding(.top, 3)
            .padding(.bottom, 1)
    }
}

/// Banner text that the VPN server pushed.
private struct NoticeRow: View {
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 0) {
            DetailLabel("Notice")
            Text(text)
                .font(.system(size: 12))
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, MenuMetrics.rowInset)
        .padding(.vertical, 3)
        .help(text)
    }
}
