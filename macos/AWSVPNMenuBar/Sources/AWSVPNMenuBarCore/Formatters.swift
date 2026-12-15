import Foundation

public enum VPNFormatters {
    /// Formats a byte count using binary IEC units (B, KiB, MiB, GiB, TiB).
    public static func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 {
            return "\(bytes) B"
        }
        let units = ["KiB", "MiB", "GiB", "TiB", "PiB"]
        var value = Double(bytes) / 1024.0
        var unitIndex = 0
        while value >= 1024.0 && unitIndex < units.count - 1 {
            value /= 1024.0
            unitIndex += 1
        }
        if value >= 100.0 {
            return String(format: "%.0f %@", value, units[unitIndex])
        } else if value >= 10.0 {
            return String(format: "%.1f %@", value, units[unitIndex])
        } else {
            return String(format: "%.2f %@", value, units[unitIndex])
        }
    }

    /// Formats an elapsed duration in seconds (e.g. `42s`, `3m 12s`, `1h 05m`, `2d 3h`).
    public static func formatDuration(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds.rounded(.down)))
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let minutes = (total % 3_600) / 60
        let secs = total % 60

        if days > 0 {
            return "\(days)d \(hours)h"
        }
        if hours > 0 {
            return String(format: "%dh %02dm", hours, minutes)
        }
        if minutes > 0 {
            return String(format: "%dm %02ds", minutes, secs)
        }
        return "\(secs)s"
    }

    /// Formats a traffic rate with the same units as `formatBytes` (e.g. `1.50 KiB/s`).
    public static func formatRate(_ bytesPerSecond: Double) -> String {
        guard bytesPerSecond.isFinite, bytesPerSecond > 0 else { return "0 B/s" }
        let clamped = min(bytesPerSecond.rounded(), 9.0e18)
        return formatBytes(UInt64(clamped)) + "/s"
    }

    /// Formats an elapsed duration as a clock for a live timer (e.g. `0:07`, `3:12`, `1:05:09`, `2d 3:04:05`).
    public static func formatClock(_ seconds: TimeInterval) -> String {
        let finite = seconds.isFinite ? min(max(0, seconds), 3.0e9) : 0
        let total = Int(finite.rounded(.down))
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let minutes = (total % 3_600) / 60
        let secs = total % 60

        if days > 0 {
            return String(format: "%dd %d:%02d:%02d", days, hours, minutes, secs)
        }
        if hours > 0 {
            return String(format: "%d:%02d:%02d", hours, minutes, secs)
        }
        return String(format: "%d:%02d", minutes, secs)
    }
}

public enum RouteFormatting {
    /// Sorts CIDR routes by numeric IPv4 address, then by prefix length.
    /// Entries that are not IPv4 CIDRs go after the IPv4 routes in text order.
    public static func sorted(_ routes: [String]) -> [String] {
        let keyed = routes.map { (route: $0, key: ipv4Key($0)) }
        return keyed.sorted { lhs, rhs in
            switch (lhs.key, rhs.key) {
            case let (l?, r?):
                if l.address != r.address { return l.address < r.address }
                if l.prefix != r.prefix { return l.prefix < r.prefix }
                return lhs.route < rhs.route
            case (.some, .none):
                return true
            case (.none, .some):
                return false
            case (.none, .none):
                return lhs.route < rhs.route
            }
        }
        .map(\.route)
    }

    private static func ipv4Key(_ route: String) -> (address: UInt32, prefix: Int)? {
        let pieces = route.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard let host = pieces.first else { return nil }
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var address: UInt32 = 0
        for octet in octets {
            guard let value = UInt8(octet) else { return nil }
            address = (address << 8) | UInt32(value)
        }
        var prefix = 32
        if pieces.count == 2 {
            guard let parsed = Int(pieces[1]), (0...32).contains(parsed) else { return nil }
            prefix = parsed
        }
        return (address, prefix)
    }
}
