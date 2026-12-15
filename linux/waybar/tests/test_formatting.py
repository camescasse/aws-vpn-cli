import support  # noqa: F401  (sets sys.path)

import unittest
from datetime import datetime, timedelta, timezone

from awsvpn_panel import formatting as fmt
from awsvpn_panel.models import Status


class ByteTests(unittest.TestCase):
    def test_format_bytes_agrees_with_go_cli(self) -> None:
        cases = [
            (0, "0 B"), (512, "512 B"), (1023, "1023 B"), (1024, "1.0 KiB"), (2048, "2.0 KiB"),
            (3 * 1024 ** 2, "3.0 MiB"), (26783335, "25.5 MiB"), (int(1.25 * 1024 ** 3), "1.25 GiB"),
            (2 * 1024 ** 4, "2.00 TiB"), (-5, "0 B"),
        ]
        for value, expected in cases:
            self.assertEqual(fmt.format_bytes(value), expected, value)

    def test_format_rate(self) -> None:
        self.assertEqual(fmt.format_rate(0), "0 B/s")
        self.assertEqual(fmt.format_rate(1536.7), "1.5 KiB/s")
        self.assertEqual(fmt.format_rate(-3), "0 B/s")


class UptimeTests(unittest.TestCase):
    def test_format_uptime(self) -> None:
        cases = [
            (-1, "0s"), (0, "0s"), (45, "45s"), (303, "5m 03s"), (3723, "1h 02m 03s"),
            (27 * 3600 + 5 * 60, "1d 03h 05m"), (59.9, "59s"),
        ]
        for value, expected in cases:
            self.assertEqual(fmt.format_uptime(value), expected, value)


class TimestampTests(unittest.TestCase):
    def test_go_nanosecond_timestamp(self) -> None:
        parsed = fmt.parse_timestamp("2026-12-15T18:32:55.286320385Z")
        self.assertEqual(parsed, datetime(2026, 12, 15, 18, 32, 55, 286320, tzinfo=timezone.utc))

    def test_offsets_and_short_fractions(self) -> None:
        self.assertEqual(
            fmt.parse_timestamp("2026-06-01T12:00:00+02:00"),
            datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=2))),
        )
        self.assertEqual(
            fmt.parse_timestamp("2026-06-01T12:00:00.5-0330").utcoffset(),
            -timedelta(hours=3, minutes=30),
        )
        self.assertEqual(fmt.parse_timestamp("2026-06-01T12:00:00.5Z").microsecond, 500000)

    def test_invalid_values(self) -> None:
        for value in (None, 12, "", "yesterday", "2026-13-40T00:00:00Z"):
            self.assertIsNone(fmt.parse_timestamp(value), value)


class EndpointTests(unittest.TestCase):
    def test_format_endpoint(self) -> None:
        self.assertEqual(fmt.format_endpoint("34.218.202.238", 443), "34.218.202.238:443")
        self.assertEqual(fmt.format_endpoint("2600:1f14::10", 443), "[2600:1f14::10]:443")
        self.assertEqual(fmt.format_endpoint("10.0.0.1"), "10.0.0.1")
        self.assertEqual(fmt.format_endpoint("", 443), "")

    def test_sort_routes_is_numeric(self) -> None:
        routes = ["172.18.32.0/19", "10.54.99.0/24", "::/0", "10.54.0.0/24", "bad", "104.18.0.0/16", "10.54.0.0/16"]
        self.assertEqual(
            fmt.sort_routes(routes),
            ["10.54.0.0/16", "10.54.0.0/24", "10.54.99.0/24", "104.18.0.0/16", "172.18.32.0/19", "::/0", "bad"],
        )


class StatusModelTests(unittest.TestCase):
    def test_from_json_reads_daemon_fields(self) -> None:
        status = Status.from_json({
            "seq": 6, "state": "connected", "session_id": "9164", "profile": "manta",
            "auth_mode": "saml", "server_ip": "34.218.202.238", "server_port": 443, "proto": "udp",
            "tun_iface": "awsvpn0", "tunnel_ip": "10.101.0.168", "tunnel_mode": "Split",
            "routes": ["172.18.32.0/19", "10.54.0.0/24"], "dns_servers": ["172.20.0.2"],
            "connected_since": "2026-12-15T18:32:55.286320385Z",
            "rx_bytes": 26783335, "tx_bytes": 8247373,
        })
        self.assertEqual(status.state, "connected")
        self.assertEqual(status.tunnel_mode, "split")
        self.assertEqual(status.routes, ("172.18.32.0/19", "10.54.0.0/24"))
        self.assertEqual(status.server_port, 443)
        self.assertEqual(status.connected_since.year, 2026)
        self.assertTrue(status.is_active and status.has_tunnel)
        self.assertFalse(status.is_full_tunnel)

    def test_from_json_ignores_wrong_types(self) -> None:
        status = Status.from_json({
            "state": None, "profile": 7, "routes": "10.0.0.0/8", "dns_servers": [1, "", " 10.0.0.2 "],
            "rx_bytes": "many", "tx_bytes": -4, "server_port": True, "challenge_echo": "yes",
            "connected_since": 123,
        })
        self.assertEqual(status.state, "disconnected")
        self.assertEqual(status.profile, "")
        self.assertEqual(status.routes, ())
        self.assertEqual(status.dns_servers, ("10.0.0.2",))
        self.assertEqual((status.rx_bytes, status.tx_bytes, status.server_port), (0, 0, 0))
        self.assertFalse(status.challenge_echo)
        self.assertIsNone(status.connected_since)
        self.assertFalse(status.is_active)

    def test_from_json_accepts_non_mapping(self) -> None:
        self.assertEqual(Status.from_json(None), Status())
        self.assertEqual(Status.from_json([1]).state, "disconnected")


if __name__ == "__main__":
    unittest.main()
