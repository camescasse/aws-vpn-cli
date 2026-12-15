"""Tests for the actions, the Hyprland placement, the lock, and the commands."""

import support  # noqa: F401  (sets sys.path)

import argparse
import contextlib
import io
import os
import signal
import subprocess
import sys
import textwrap
import unittest
from unittest import mock

from awsvpn_panel import actions, cli, hypr
from awsvpn_panel.instance import InstanceLock, is_panel_process
from awsvpn_panel.ipc import DaemonClient
from awsvpn_panel.options import PanelOptions
from awsvpn_panel.profiles import Profile, ProfileSet
from awsvpn_panel.watchdog import Watchdog
from fake_daemon import SCENARIOS, FakeDaemon
from support import ROOT, TempDirTestCase, wait_until


class CliLookupTests(TempDirTestCase):
    def test_environment_override(self) -> None:
        self.assertEqual(actions.find_cli({"AWS_VPN_CLI_BIN": "/opt/x/aws-vpn-cli", "PATH": ""}), ["/opt/x/aws-vpn-cli"])

    def test_search_in_path(self) -> None:
        tool = self.tmp / "aws-vpn-cli"
        tool.write_text("#!/bin/sh\n")
        tool.chmod(0o755)
        self.assertEqual(actions.find_cli({"PATH": str(self.tmp)}), [str(tool)])

    def test_clean_cli_error(self) -> None:
        output = (
            "warning: could not load user config\n"
            "error: a VPN session is already active\n"
            "\n"
            "hint: run `aws-vpn-cli down` first\n"
        )
        self.assertEqual(actions.clean_cli_error(output), "a VPN session is already active")
        self.assertEqual(actions.clean_cli_error("read profile /x: no such file\n"), "read profile /x: no such file")
        self.assertEqual(actions.clean_cli_error(""), "")

    def test_connect_command(self) -> None:
        self.assertEqual(actions.connect_command(["cli"], "manta"), ["cli", "up", "manta", "--detach"])
        self.assertEqual(
            actions.connect_command(["cli"], "manta", replace=True, socket_path="/tmp/s"),
            ["cli", "up", "manta", "--detach", "--replace", "--socket", "/tmp/s"],
        )


class ConnectProfileTests(TempDirTestCase):
    def stub(self, body: str) -> list[str]:
        script = self.tmp / "aws-vpn-cli"
        script.write_text("#!/bin/sh\n" + textwrap.dedent(body))
        script.chmod(0o755)
        return [str(script)]

    def test_runs_up_detach(self) -> None:
        log = self.tmp / "args.txt"
        cli_path = self.stub(f"""\
            echo "$@" > {log}
            echo 'Connection started for "manta"'
            echo 'warning: this profile uses SAML authentication' >&2
        """)
        actions.connect_profile("manta", replace=True, cli=cli_path)
        self.assertEqual(log.read_text().strip(), "up manta --detach --replace")

    def test_failure_gives_clean_message(self) -> None:
        cli_path = self.stub("""\
            echo 'error: read profile /home/a/.vpn/x.ovpn: no such file' >&2
            echo >&2
            echo 'hint: something long' >&2
            exit 1
        """)
        with self.assertRaises(actions.ActionError) as caught:
            actions.connect_profile("x", cli=cli_path)
        self.assertEqual(str(caught.exception), "read profile /home/a/.vpn/x.ovpn: no such file")

    def test_failure_without_output(self) -> None:
        with self.assertRaises(actions.ActionError) as caught:
            actions.connect_profile("x", cli=self.stub("exit 3\n"))
        self.assertIn("code 3", str(caught.exception))

    def test_missing_binary(self) -> None:
        with self.assertRaises(actions.ActionError):
            actions.connect_profile("x", cli=[str(self.tmp / "none")])

    def test_timeout(self) -> None:
        with self.assertRaises(actions.ActionError) as caught:
            actions.connect_profile("x", cli=self.stub("sleep 5\n"), timeout=0.2)
        self.assertIn("did not answer", str(caught.exception))


class BrowserTests(TempDirTestCase):
    def test_only_web_urls_are_accepted(self) -> None:
        for url in ("https://portal.sso.us-west-2.amazonaws.com/saml?a=1&b=2", "http://127.0.0.1:35001/"):
            self.assertTrue(actions.is_web_url(url), url)
        for url in ("", "file:///etc/passwd", "javascript:alert(1)", "https://", "portal.example.com", "ftp://x/y"):
            self.assertFalse(actions.is_web_url(url), url)

    def test_browser_command(self) -> None:
        self.assertEqual(actions.browser_command("https://a", {}), ["xdg-open", "https://a"])
        self.assertEqual(
            actions.browser_command("https://a", {"AWS_VPN_CLI_BROWSER": "firefox --private-window"}),
            ["firefox", "--private-window", "https://a"],
        )
        tool = self.tmp / "my browser"
        tool.write_text("")
        self.assertEqual(
            actions.browser_command("https://a", {"AWS_VPN_CLI_BROWSER": str(tool)}), [str(tool), "https://a"]
        )

    def test_open_url_refuses_other_schemes(self) -> None:
        with mock.patch.object(actions, "_spawn_detached") as spawn:
            with self.assertRaises(actions.ActionError):
                actions.open_url("file:///etc/passwd")
            spawn.assert_not_called()

    def test_open_url_starts_browser(self) -> None:
        with mock.patch.object(actions, "_spawn_detached") as spawn:
            actions.open_url(" https://idp.example/saml?x=1&y=2 ", {})
        spawn.assert_called_once_with(["xdg-open", "https://idp.example/saml?x=1&y=2"])

    def test_spawned_child_is_collected(self) -> None:
        marker = self.tmp / "ran"
        process = actions._spawn_detached(["sh", "-c", f"touch {marker}"])
        self.assertTrue(wait_until(marker.exists))
        # A zombie keeps its /proc entry until the parent collects it.
        self.assertTrue(wait_until(lambda: not os.path.exists(f"/proc/{process.pid}")))


class QuickProfileTests(TempDirTestCase):
    def test_last_profile_round_trip(self) -> None:
        path = self.tmp / "state" / "panel.json"
        self.assertEqual(actions.load_last_profile(path), "")
        actions.save_last_profile("manta", path)
        self.assertEqual(actions.load_last_profile(path), "manta")
        path.write_text("{broken")
        self.assertEqual(actions.load_last_profile(path), "")

    def test_state_path(self) -> None:
        self.assertEqual(str(actions.state_path({"XDG_STATE_HOME": "/s"})), "/s/aws-vpn-cli/panel.json")
        self.assertEqual(
            str(actions.state_path({"HOME": "/home/ana"})), "/home/ana/.local/state/aws-vpn-cli/panel.json"
        )

    def test_pick_quick_profile(self) -> None:
        self.assertEqual(actions.pick_quick_profile(["corp", "manta"], "manta"), "manta")
        self.assertEqual(actions.pick_quick_profile(["manta"], ""), "manta")
        self.assertEqual(actions.pick_quick_profile(["manta"], "gone"), "manta")
        self.assertEqual(actions.pick_quick_profile(["corp", "manta"], "gone"), "")
        self.assertEqual(actions.pick_quick_profile([], "manta"), "")


MONITORS_JSON = [
    {"id": 0, "name": "DP-5", "width": 1920, "height": 1080, "x": 0, "y": 0, "scale": 1,
     "reserved": [0, 26, 0, 0], "transform": 0, "focused": False},
    {"id": 1, "name": "DP-6", "width": 3840, "height": 2160, "x": 1920, "y": 0, "scale": 2.0,
     "reserved": [0, 30, 0, 0], "transform": 0, "focused": True},
    {"id": 2, "name": "TALL", "width": 1920, "height": 1080, "x": 3840, "y": 0, "scale": 1,
     "reserved": [0, 0, 0, 0], "transform": 1, "focused": False},
    {"id": 3, "name": "OFF", "width": 1, "height": 1, "x": 0, "y": 0, "disabled": True},
    {"name": "broken"},
]


class HyprTests(unittest.TestCase):
    def test_parse_monitors(self) -> None:
        monitors = hypr.parse_monitors(MONITORS_JSON)
        self.assertEqual([m.name for m in monitors], ["DP-5", "DP-6", "TALL"])
        self.assertEqual((monitors[1].width, monitors[1].height), (1920, 1080))
        self.assertEqual((monitors[2].width, monitors[2].height), (1080, 1920))
        self.assertEqual(monitors[1].reserved_top, 30)
        self.assertEqual(hypr.parse_monitors(None), [])

    def test_parse_cursor(self) -> None:
        self.assertEqual(hypr.parse_cursor({"x": 2164, "y": 609}), (2164, 609))
        self.assertIsNone(hypr.parse_cursor({"x": "a"}))
        self.assertIsNone(hypr.parse_cursor(None))

    def test_placement_uses_cursor_monitor_and_bar_height(self) -> None:
        monitors = hypr.parse_monitors(MONITORS_JSON)
        placement = hypr.compute_placement(monitors, (100, 10))
        self.assertEqual(placement.monitor_name, "DP-5")
        self.assertEqual((placement.monitor_x, placement.monitor_y), (0, 0))
        self.assertEqual(placement.margin_top, 26 + hypr.GAP_BELOW_BAR)
        self.assertEqual(placement.margin_end, hypr.MARGIN_END)

    def test_placement_order_name_cursor_focus(self) -> None:
        monitors = hypr.parse_monitors(MONITORS_JSON)
        self.assertEqual(hypr.compute_placement(monitors, (100, 10), "TALL").monitor_name, "TALL")
        self.assertEqual(hypr.compute_placement(monitors, None).monitor_name, "DP-6")
        self.assertEqual(hypr.compute_placement(monitors, (99999, 5)).monitor_name, "DP-6")
        self.assertEqual(hypr.compute_placement(monitors, (2000, 500)).margin_top, 30 + hypr.GAP_BELOW_BAR)

    def test_placement_without_bar_or_monitors(self) -> None:
        monitors = hypr.parse_monitors(MONITORS_JSON)
        tall = hypr.compute_placement(monitors, None, "TALL")
        self.assertEqual(tall.margin_top, hypr.DEFAULT_BAR_HEIGHT + hypr.GAP_BELOW_BAR)
        empty = hypr.compute_placement([], None, "DP-9")
        self.assertEqual((empty.monitor_name, empty.monitor_x), ("DP-9", None))


class InstanceLockTests(TempDirTestCase):
    def test_second_lock_fails_until_release(self) -> None:
        path = self.tmp / "panel.lock"
        first, second = InstanceLock(path), InstanceLock(path)

        self.assertTrue(first.acquire())
        self.assertEqual(first.holder_pid(), os.getpid())
        self.assertFalse(second.acquire())

        first.release()
        self.assertTrue(second.acquire())
        second.release()

    def test_no_holder_gives_no_signal(self) -> None:
        lock = InstanceLock(self.tmp / "panel.lock", verify=lambda _pid: True)
        self.assertIsNone(lock.holder_pid(attempts=2, pause=0.0))
        self.assertFalse(lock.signal_holder())

    def test_default_check_refuses_other_processes(self) -> None:
        self.assertFalse(is_panel_process(1))

    def test_signal_closes_the_holder(self) -> None:
        path = self.tmp / "panel.lock"
        holder = subprocess.Popen(
            [sys.executable, "-c", textwrap.dedent(f"""\
                import sys, time
                sys.path.insert(0, {str(ROOT)!r})
                from awsvpn_panel.instance import InstanceLock
                lock = InstanceLock({str(path)!r})
                assert lock.acquire()
                print("ready", flush=True)
                time.sleep(30)
            """)],
            stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline().strip(), "ready")

        lock = InstanceLock(path)
        self.assertFalse(lock.acquire())
        self.assertEqual(lock.holder_pid(), holder.pid)
        self.assertTrue(lock.signal_holder())

        self.assertEqual(holder.wait(timeout=5), -signal.SIGTERM)
        holder.stdout.close()
        self.assertTrue(lock.acquire())
        lock.release()


class WatchdogTests(unittest.TestCase):
    def make(self, **kwargs):
        self.now = 100.0
        self.posted = []
        self.dead = []
        return Watchdog(self.posted.append, lambda: self.dead.append(True), clock=lambda: self.now, **kwargs)

    def test_live_main_loop_passes_each_check(self) -> None:
        dog = self.make(limit=5.0)
        for _ in range(10):
            self.now += 1.0
            self.assertTrue(dog.check())
            # The main loop runs the posted callback.
            self.assertFalse(self.posted.pop()())

    def test_dead_main_loop_fails_after_the_limit(self) -> None:
        dog = self.make(limit=5.0)
        self.now += 4.0
        self.assertTrue(dog.check())
        self.now += 2.0
        self.assertFalse(dog.check())

    def test_thread_calls_on_dead_when_no_beat_comes(self) -> None:
        self.dead = []
        dog = Watchdog(lambda _beat: None, lambda: self.dead.append(True), limit=0.05, interval=0.01)
        dog.start()
        self.assertTrue(wait_until(lambda: self.dead == [True], timeout=2))

    def test_stop_ends_the_thread(self) -> None:
        dog = Watchdog(lambda beat: beat(), lambda: self.fail("dead"), limit=1.0, interval=0.01)
        dog.start()
        dog.stop()
        self.assertTrue(wait_until(lambda: not dog._thread.is_alive(), timeout=2))


class Notes:
    """Record the notifications of a command."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def __call__(self, summary, body="", **kwargs) -> bool:
        self.calls.append((summary, body, kwargs.get("urgency", "low")))
        return True


class CommandTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.socket_path = str(self.tmp / "d.sock")
        self.client = DaemonClient(self.socket_path)
        self.notes = Notes()

    def daemon(self, scenario: str) -> FakeDaemon:
        fake = FakeDaemon(self.socket_path, SCENARIOS[scenario]).start()
        fake.interactive = True
        self.addCleanup(fake.stop)
        return fake

    def test_copy_ip_when_connected(self) -> None:
        self.daemon("connected")
        copied = []
        code = cli.copy_tunnel_ip(self.client, copy=lambda text: copied.append(text) or True, notify=self.notes)
        self.assertEqual(code, 0)
        self.assertEqual(copied, ["10.101.0.168"])
        self.assertEqual(self.notes.calls, [("Tunnel IP copied", "10.101.0.168", "low")])

    def test_copy_ip_when_not_connected(self) -> None:
        self.daemon("saml")
        copied = []
        code = cli.copy_tunnel_ip(self.client, copy=copied.append, notify=self.notes)
        self.assertEqual((code, copied), (1, []))
        self.assertEqual(self.notes.calls[0][0], "VPN not connected")

    def test_copy_ip_without_clipboard_tool(self) -> None:
        self.daemon("connected")
        code = cli.copy_tunnel_ip(self.client, copy=lambda _text: False, notify=self.notes)
        self.assertEqual(code, 1)
        self.assertEqual(self.notes.calls[0][0], "Tunnel IP not copied")

    def test_copy_ip_when_offline(self) -> None:
        code = cli.copy_tunnel_ip(self.client, copy=lambda _text: True, notify=self.notes)
        self.assertEqual(code, 1)
        self.assertEqual(self.notes.calls[0][0], "VPN daemon offline")

    def test_disconnect_active_session(self) -> None:
        fake = self.daemon("connected")
        self.assertEqual(cli.disconnect(self.client, notify=self.notes), 0)
        self.assertIn(("POST", "/v1/disconnect", None), fake.requests)
        self.assertEqual(self.notes.calls, [("VPN disconnected", "manta", "low")])

    def test_disconnect_without_session_sends_nothing(self) -> None:
        fake = self.daemon("disconnected")
        self.assertEqual(cli.disconnect(self.client, notify=self.notes), 0)
        self.assertNotIn(("POST", "/v1/disconnect", None), fake.requests)

    def test_disconnect_failure_is_critical(self) -> None:
        fake = self.daemon("connected")
        fake.responses[("POST", "/v1/disconnect")] = (403, {"code": "forbidden", "message": "uid 1001 is not permitted"})
        self.assertEqual(cli.disconnect(self.client, notify=self.notes), 1)
        self.assertEqual(self.notes.calls[0], ("VPN disconnect failed", "uid 1001 is not permitted", "critical"))

    def args(self, *argv: str) -> argparse.Namespace:
        return cli.build_parser().parse_args(list(argv))

    def test_quick_toggle_disconnects_active_session(self) -> None:
        fake = self.daemon("connecting")
        with mock.patch.object(actions, "notify", self.notes):
            result = cli.quick_toggle(self.args("quick-toggle"), self.client)
        self.assertEqual(result, 0)
        self.assertIn(("POST", "/v1/disconnect", None), fake.requests)

    def test_quick_toggle_connects_usual_profile_in_panel(self) -> None:
        fake = self.daemon("disconnected")
        profiles = ProfileSet(profiles=(Profile("corp"), Profile("manta"), Profile("bad", error="x")))
        with mock.patch.object(cli, "ProfileStore") as store, \
                mock.patch.object(actions, "load_last_profile", return_value="manta"):
            store.return_value.load.return_value = profiles
            result = cli.quick_toggle(self.args("quick-toggle", "--socket", self.socket_path), self.client)
        self.assertEqual(
            result, PanelOptions(socket_path=self.socket_path, connect="manta", close_on_connect=True)
        )
        self.assertEqual([r for r in fake.requests if r[0] == "POST"], [])

    def test_quick_toggle_without_usual_profile_opens_panel(self) -> None:
        self.daemon("disconnected")
        profiles = ProfileSet(profiles=(Profile("corp"), Profile("manta")))
        with mock.patch.object(cli, "ProfileStore") as store, \
                mock.patch.object(actions, "load_last_profile", return_value=""):
            store.return_value.load.return_value = profiles
            result = cli.quick_toggle(self.args("quick-toggle"), self.client)
        self.assertEqual(result, PanelOptions())

    def test_quick_toggle_when_offline_opens_panel(self) -> None:
        self.assertEqual(cli.quick_toggle(self.args("quick-toggle"), self.client), PanelOptions())

    def test_parser_defaults(self) -> None:
        args = self.args()
        self.assertEqual((args.command, args.socket, args.passive, args.exit_after), ("toggle", "", False, 0.0))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.args("explode")


if __name__ == "__main__":
    unittest.main()
