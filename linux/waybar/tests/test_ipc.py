import support  # noqa: F401  (sets sys.path)

import json
import os
import socket
import threading
import unittest

from awsvpn_panel import ipc
from awsvpn_panel.ipc import ApiError, DaemonClient, DaemonOffline, EventStream
from fake_daemon import SCENARIOS, FakeDaemon
from support import TempDirTestCase, wait_until


class Recorder:
    """Collect the event stream callbacks from the reader thread."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.events: list[tuple[str, object]] = []

    def on_status(self, status) -> None:
        with self.lock:
            self.events.append(("status", status))

    def on_offline(self, failure) -> None:
        with self.lock:
            self.events.append(("offline", failure))

    def statuses(self) -> list:
        with self.lock:
            return [item for kind, item in self.events if kind == "status"]

    def offline(self) -> list:
        with self.lock:
            return [item for kind, item in self.events if kind == "offline"]

    def kinds(self) -> list[str]:
        with self.lock:
            return [kind for kind, _ in self.events]


class DaemonTestCase(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.socket_path = str(self.tmp / "d.sock")

    def start_daemon(self, status=None, **kwargs) -> FakeDaemon:
        daemon = FakeDaemon(self.socket_path, status, **kwargs).start()
        self.addCleanup(daemon.stop)
        return daemon

    def start_stream(self, recorder: Recorder, **kwargs) -> EventStream:
        options = dict(backoff_initial=0.02, backoff_max=0.05, connect_timeout=1.0)
        options.update(kwargs)
        stream = EventStream(
            DaemonClient(self.socket_path), recorder.on_status, recorder.on_offline, **options
        )
        stream.start()
        self.addCleanup(stream.stop)
        return stream


class SocketPathTests(unittest.TestCase):
    def test_default_and_environment_override(self) -> None:
        self.assertEqual(ipc.default_socket_path({}), "/run/aws-vpn-cli/daemon.sock")
        self.assertEqual(ipc.default_socket_path({"AWS_VPN_CLI_SOCKET": " /tmp/x.sock "}), "/tmp/x.sock")
        self.assertEqual(ipc.default_socket_path({"AWS_VPN_CLI_SOCKET": "  "}), "/run/aws-vpn-cli/daemon.sock")


class RequestTests(DaemonTestCase):
    def test_status_and_health(self) -> None:
        self.start_daemon(SCENARIOS["connected"])
        client = DaemonClient(self.socket_path)

        status = client.status()
        self.assertEqual(status.state, "connected")
        self.assertEqual(status.profile, "manta")
        self.assertEqual(status.tunnel_ip, "10.101.0.168")
        self.assertEqual(status.rx_bytes, 26783335)
        self.assertIsNotNone(status.connected_since)

        health = client.health()
        self.assertEqual(health["version"], "v0.0.0-fake")

    def test_post_sends_json_body(self) -> None:
        daemon = self.start_daemon(SCENARIOS["credentials"])
        client = DaemonClient(self.socket_path)

        client.submit_auth({"session_id": "s1", "username": "ana", "password": "p@ss wörd"})

        self.assertEqual(
            daemon.requests[-1],
            ("POST", "/v1/auth", {"session_id": "s1", "username": "ana", "password": "p@ss wörd"}),
        )

    def test_disconnect_returns_status(self) -> None:
        daemon = self.start_daemon(SCENARIOS["connected"])
        daemon.interactive = True

        status = DaemonClient(self.socket_path).disconnect()

        self.assertEqual(status.state, "disconnected")
        self.assertEqual(daemon.requests[-1][:2], ("POST", "/v1/disconnect"))

    def test_api_error_has_code_and_message(self) -> None:
        daemon = self.start_daemon()
        daemon.responses[("POST", "/v1/connect")] = (
            409, {"code": "already_connected", "message": "a VPN session is already active"},
        )

        with self.assertRaises(ApiError) as caught:
            DaemonClient(self.socket_path).connect({"profile": "manta", "config": "x"})

        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(caught.exception.code, "already_connected")
        self.assertEqual(str(caught.exception), "a VPN session is already active")

    def test_unknown_endpoint_is_api_error(self) -> None:
        self.start_daemon()
        with self.assertRaises(ApiError) as caught:
            DaemonClient(self.socket_path).request("GET", "/v1/nope")
        self.assertEqual(caught.exception.status, 404)
        self.assertEqual(caught.exception.code, "not_found")

    def test_missing_socket_is_not_running(self) -> None:
        with self.assertRaises(DaemonOffline) as caught:
            DaemonClient(self.socket_path).status()
        self.assertEqual(caught.exception.reason, ipc.NOT_RUNNING)

    def test_stale_socket_is_not_running(self) -> None:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(self.socket_path)
        listener.close()

        with self.assertRaises(DaemonOffline) as caught:
            DaemonClient(self.socket_path).status()

        self.assertEqual(caught.exception.reason, ipc.NOT_RUNNING)

    @unittest.skipIf(os.geteuid() == 0, "root ignores the socket mode")
    def test_closed_permissions_is_permission(self) -> None:
        self.start_daemon()
        os.chmod(self.socket_path, 0)

        with self.assertRaises(DaemonOffline) as caught:
            DaemonClient(self.socket_path).status()

        self.assertEqual(caught.exception.reason, ipc.PERMISSION)

    def test_slow_daemon_is_timeout(self) -> None:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(self.socket_path)
        listener.listen(1)
        self.addCleanup(listener.close)

        with self.assertRaises(DaemonOffline) as caught:
            DaemonClient(self.socket_path).status(timeout=0.1)

        self.assertEqual(caught.exception.reason, ipc.TIMEOUT)


class EventStreamTests(DaemonTestCase):
    def test_initial_snapshot_then_live_events(self) -> None:
        daemon = self.start_daemon(SCENARIOS["connecting"])
        recorder = Recorder()
        self.start_stream(recorder)

        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))
        daemon.push(SCENARIOS["saml"])
        daemon.push(SCENARIOS["connected"])
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 3))

        states = [status.state for status in recorder.statuses()]
        self.assertEqual(states, ["connecting", "awaiting_auth", "connected"])
        self.assertTrue(recorder.statuses()[1].auth_url.startswith("https://portal.sso"))
        self.assertEqual(recorder.offline(), [])

    def test_request_uses_ndjson_and_stats_interval(self) -> None:
        daemon = self.start_daemon()
        recorder = Recorder()
        self.start_stream(recorder, stats_interval="2s")

        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))

        self.assertIn(("GET", "/v1/events?format=ndjson&stats_interval=2s", None), daemon.requests)

    def test_line_split_across_two_chunks(self) -> None:
        daemon = self.start_daemon(SCENARIOS["connected"], chunk_split=17)
        recorder = Recorder()
        self.start_stream(recorder)

        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))
        daemon.push({**SCENARIOS["connected"], "rx_bytes": 99})
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 2))

        self.assertEqual(recorder.statuses()[0].routes[0], "172.18.32.0/19")
        self.assertEqual(recorder.statuses()[1].rx_bytes, 99)

    def test_many_lines_in_one_chunk_and_bad_lines(self) -> None:
        daemon = self.start_daemon()
        recorder = Recorder()
        self.start_stream(recorder)
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))

        lines = [
            json.dumps({"state": "connecting", "profile": "a"}),
            "",
            "{not json",
            "[1, 2, 3]",
            json.dumps({"state": "connected", "profile": "a", "rx_bytes": 5}),
        ]
        daemon.push_raw(("\n".join(lines) + "\n").encode())
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 3))

        self.assertEqual([s.state for s in recorder.statuses()], ["disconnected", "connecting", "connected"])
        self.assertEqual(recorder.offline(), [])

    def test_reconnects_after_stream_end(self) -> None:
        daemon = self.start_daemon(SCENARIOS["connected"])
        recorder = Recorder()
        self.start_stream(recorder)
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))

        daemon.close_streams()
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) >= 2))

        self.assertEqual(recorder.kinds()[:3], ["status", "offline", "status"])
        self.assertEqual(recorder.offline()[0].reason, ipc.CLOSED)

    def test_reconnects_after_aborted_stream(self) -> None:
        daemon = self.start_daemon(SCENARIOS["connected"])
        recorder = Recorder()
        self.start_stream(recorder)
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))

        daemon.close_streams(abort=True)

        self.assertTrue(wait_until(lambda: len(recorder.statuses()) >= 2))
        self.assertEqual(len(recorder.offline()), 1)

    def test_offline_first_then_daemon_starts(self) -> None:
        recorder = Recorder()
        self.start_stream(recorder)
        self.assertTrue(wait_until(lambda: len(recorder.offline()) >= 1))
        self.assertEqual(recorder.offline()[0].reason, ipc.NOT_RUNNING)

        self.start_daemon(SCENARIOS["connected"])

        self.assertTrue(wait_until(lambda: len(recorder.statuses()) >= 1))
        self.assertEqual(recorder.statuses()[0].state, "connected")

    def test_error_status_from_events_endpoint(self) -> None:
        daemon = self.start_daemon()
        daemon.events_status = 503
        recorder = Recorder()
        self.start_stream(recorder)

        self.assertTrue(wait_until(lambda: len(recorder.offline()) >= 1))

        self.assertEqual(recorder.offline()[0].reason, ipc.FAILED)
        self.assertIn("shutting down", recorder.offline()[0].detail)
        self.assertEqual(recorder.statuses(), [])

    def test_stop_ends_thread_and_closes_socket(self) -> None:
        daemon = self.start_daemon(SCENARIOS["connected"])
        descriptors_before = len(os.listdir("/proc/self/fd"))
        recorder = Recorder()
        stream = self.start_stream(recorder)
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))
        self.assertEqual(daemon.stream_count, 1)

        # The reader is blocked in recv at this point.
        self.assertTrue(stream.stop(timeout=2.0))

        self.assertFalse(stream.running)
        self.assertTrue(wait_until(lambda: daemon.stream_count == 0))
        # The fake daemon closes its side a moment after the client.
        self.assertTrue(wait_until(lambda: len(os.listdir("/proc/self/fd")) == descriptors_before))
        self.assertEqual(recorder.offline(), [])

    def test_stop_during_backoff_is_fast(self) -> None:
        recorder = Recorder()
        stream = self.start_stream(recorder, backoff_initial=30.0, backoff_max=30.0)
        self.assertTrue(wait_until(lambda: len(recorder.offline()) == 1))

        self.assertTrue(stream.stop(timeout=1.0))
        self.assertFalse(stream.running)

    def test_no_callback_after_stop(self) -> None:
        daemon = self.start_daemon(SCENARIOS["connected"])
        recorder = Recorder()
        stream = self.start_stream(recorder)
        self.assertTrue(wait_until(lambda: len(recorder.statuses()) == 1))

        stream.stop()
        daemon.push(SCENARIOS["disconnected"])

        self.assertFalse(wait_until(lambda: len(recorder.kinds()) > 1, timeout=0.2))


if __name__ == "__main__":
    unittest.main()
