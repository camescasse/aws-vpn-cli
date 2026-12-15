"""Run the real panel process on this desktop against the fake daemon.

These tests show the panel for a moment. Thus they run only on request:

    AWSVPN_PANEL_E2E=1 python3 -m unittest discover -s linux/waybar/tests

Set AWSVPN_PANEL_E2E_MONITOR to a monitor name to select the monitor.
The panel runs in passive mode: it takes no keyboard focus and no clicks.
"""

import support  # noqa: F401  (sets sys.path)

import os
import signal
import subprocess
import sys
import time
import unittest

from fake_daemon import SCENARIOS, FakeDaemon
from support import ROOT, TempDirTestCase, wait_until

ENABLED = os.environ.get("AWSVPN_PANEL_E2E") == "1"
LAUNCHER = str(ROOT / "aws-vpn-panel")


@unittest.skipUnless(ENABLED, "set AWSVPN_PANEL_E2E=1 to show the panel on this desktop")
class PanelProcessTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.socket_path = str(self.tmp / "d.sock")
        self.daemon = FakeDaemon(self.socket_path, SCENARIOS["connected"]).start()
        self.addCleanup(self.daemon.stop)
        (self.tmp / ".vpn").mkdir()
        (self.tmp / ".vpn" / "manta.ovpn").write_text("remote vpn.example 443 udp\nauth-federate\n")
        self.env = dict(
            os.environ, HOME=str(self.tmp), XDG_CONFIG_HOME=str(self.tmp / "config"),
            XDG_STATE_HOME=str(self.tmp / "state"), AWS_VPN_CLI_BIN=str(self.tmp / "no-cli"),
        )

    def panel(self, command: str, *extra: str) -> subprocess.Popen:
        args = [sys.executable, LAUNCHER, command, "--passive", "--socket", self.socket_path, *extra]
        monitor = os.environ.get("AWSVPN_PANEL_E2E_MONITOR")
        if monitor:
            args += ["--monitor", monitor]
        process = subprocess.Popen(args, env=self.env, stderr=subprocess.PIPE, text=True)
        self.addCleanup(process.stderr.close)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        return process

    def wait_for_stream(self) -> None:
        self.assertTrue(wait_until(lambda: self.daemon.stream_count == 1, timeout=10), "the panel did not start")

    def assert_clean_exit(self, process: subprocess.Popen, limit: float = 3.0) -> None:
        started = time.monotonic()
        try:
            code = process.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            process.kill()
            self.fail(f"the panel did not stop in {limit} seconds")
        self.assertEqual(code, 0, process.stderr.read())
        self.assertLess(time.monotonic() - started, limit)
        # The reader thread closed its socket.
        self.assertTrue(wait_until(lambda: self.daemon.stream_count == 0))

    def test_reads_status_and_stops_after_time_limit(self) -> None:
        process = self.panel("show", "--exit-after", "1.0")
        self.wait_for_stream()
        self.assert_clean_exit(process)
        paths = [path for method, path, _ in self.daemon.requests if method == "GET"]
        self.assertIn("/v1/status", paths)
        self.assertIn("/v1/events?format=ndjson&stats_interval=2s", paths)
        self.assertEqual([r for r in self.daemon.requests if r[0] == "POST"], [])

    def test_signals_close_the_panel(self) -> None:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(signal=signum.name):
                process = self.panel("show", "--exit-after", "20")
                self.wait_for_stream()
                time.sleep(0.3)
                process.send_signal(signum)
                self.assert_clean_exit(process)

    def test_second_toggle_closes_the_open_panel(self) -> None:
        first = self.panel("toggle", "--exit-after", "20")
        self.wait_for_stream()
        time.sleep(0.3)

        second = self.panel("toggle")
        self.assertEqual(second.wait(timeout=5), 0)

        self.assert_clean_exit(first)

    def test_show_does_not_close_the_open_panel(self) -> None:
        first = self.panel("show", "--exit-after", "1.5")
        self.wait_for_stream()

        second = self.panel("show")
        self.assertEqual(second.wait(timeout=5), 0)

        self.assertIsNone(first.poll())
        self.assert_clean_exit(first)

    def script(self, name: str, body: str) -> str:
        path = self.tmp / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
        return str(path)

    def test_connect_runs_the_cli_and_opens_the_sign_in_page_one_time(self) -> None:
        cli_log, browser_log = self.tmp / "cli.log", self.tmp / "browser.log"
        self.env["AWS_VPN_CLI_BIN"] = self.script("aws-vpn-cli", f'echo "$@" >> {cli_log}\n')
        self.env["AWS_VPN_CLI_BROWSER"] = self.script("browser", f'echo "$1" >> {browser_log}\n')
        self.daemon.push(SCENARIOS["disconnected"])

        process = self.panel("show", "--connect", "manta", "--exit-after", "20")
        self.wait_for_stream()
        expected = f"up manta --detach --socket {self.socket_path}"
        self.assertTrue(wait_until(lambda: cli_log.exists() and expected in cli_log.read_text(), timeout=5))

        self.daemon.push(SCENARIOS["connecting"])
        self.daemon.push(SCENARIOS["saml"])
        self.daemon.push(SCENARIOS["saml"])
        self.assertTrue(wait_until(browser_log.exists, timeout=5))
        time.sleep(0.4)
        self.assertEqual(browser_log.read_text().splitlines(), [SCENARIOS["saml"]["auth_url"]])

        # A new session with the same URL is a new sign-in.
        self.daemon.push({**SCENARIOS["saml"], "session_id": "s9"})
        self.assertTrue(wait_until(lambda: len(browser_log.read_text().splitlines()) == 2, timeout=5))

        state = self.tmp / "state" / "aws-vpn-cli" / "panel.json"
        self.assertIn('"manta"', state.read_text())
        process.terminate()
        self.assert_clean_exit(process)

    def test_no_sign_in_page_for_a_connection_from_elsewhere(self) -> None:
        browser_log = self.tmp / "browser.log"
        self.env["AWS_VPN_CLI_BROWSER"] = self.script("browser", f'echo "$1" >> {browser_log}\n')
        process = self.panel("show", "--exit-after", "20")
        self.wait_for_stream()

        self.daemon.push(SCENARIOS["saml"])
        time.sleep(0.6)

        self.assertFalse(browser_log.exists())
        process.terminate()
        self.assert_clean_exit(process)

    def test_panel_follows_live_events_and_daemon_restart(self) -> None:
        process = self.panel("show", "--exit-after", "20")
        self.wait_for_stream()
        self.daemon.push(SCENARIOS["saml"])
        self.daemon.push(SCENARIOS["credentials"])
        self.daemon.close_streams()
        # The panel connects again after the stream ends.
        self.assertTrue(wait_until(lambda: self.daemon.stream_count == 1, timeout=5))
        self.assertIsNone(process.poll())
        process.terminate()
        self.assert_clean_exit(process)


if __name__ == "__main__":
    unittest.main()
