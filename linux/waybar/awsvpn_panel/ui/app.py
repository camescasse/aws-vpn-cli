"""Application controller: connect the daemon stream to the widgets."""

from __future__ import annotations

import dataclasses
import os
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import gi
from gi.repository import Gdk, GLib, Gtk

from .. import actions, hypr
from ..formatting import format_uptime
from ..ipc import FAILED, ApiError, DaemonClient, DaemonError, DaemonOffline, EventStream
from ..models import CONNECTED, Status
from ..options import PanelOptions
from ..profiles import ProfileSet, ProfileStore, user_config_path
from ..viewstate import (
    ACTION_CONNECT, ACTION_SWITCH, AuthOpenGuard, RateMeter, build_auth_request, derive_view,
    profile_rows,
)
from ..watchdog import Watchdog
from .content import PanelContent
from .shell import PanelShell

STYLESHEET = Path(__file__).resolve().parent.parent / "vpn-panel.css"
AUTO_CLOSE_MS = 1100


def user_stylesheet() -> Path:
    """Return the optional user stylesheet next to config.json."""
    return user_config_path().with_name("panel.css")


def load_styles() -> list[str]:
    """Load the panel stylesheet and the user stylesheet. Return the errors."""
    errors: list[str] = []
    screen = Gdk.Screen.get_default()
    sources = [(STYLESHEET, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)]
    if user_stylesheet().is_file():
        sources.append((user_stylesheet(), Gtk.STYLE_PROVIDER_PRIORITY_USER))
    for path, priority in sources:
        provider = Gtk.CssProvider()
        provider.connect(
            "parsing-error",
            lambda _provider, section, error, path=path: errors.append(
                f"{path.name}:{section.get_start_line() + 1}: {error.message}"
            ),
        )
        try:
            provider.load_from_path(str(path))
        except GLib.Error as exc:
            errors.append(f"{path.name}: {exc.message}")
            continue
        Gtk.StyleContext.add_provider_for_screen(screen, provider, priority)
    return errors


def add_unix_signal(signum: int, handler: Callable[[], bool]) -> None:
    """Call the handler on the GTK main loop when the signal comes."""
    try:
        gi.require_version("GLibUnix", "2.0")
        from gi.repository import GLibUnix
    except (ImportError, ValueError):
        # GLib versions before 2.80 have only the old name.
        GLib.unix_signal_add(GLib.PRIORITY_HIGH, signum, handler)
    else:
        GLibUnix.signal_add(GLib.PRIORITY_HIGH, signum, handler)


def describe_error(error: BaseException) -> str:
    """Change an exception into a message for the error banner."""
    if isinstance(error, DaemonOffline):
        return "The daemon does not answer."
    if isinstance(error, ApiError):
        return error.message
    return str(error) or error.__class__.__name__


class PanelApp:
    def __init__(self, options: PanelOptions) -> None:
        self.options = options
        self.client = DaemonClient(options.socket_path or None)
        self.store = ProfileStore(cli=actions.find_cli())
        self.status: Status | None = None
        self.offline: DaemonOffline | None = None
        self.profiles = ProfileSet(directory=str(self.store.directory))
        self.action_error = ""
        self.dismissed_error = ""
        self.busy = False
        self.loading_profiles = False
        self.meter = RateMeter()
        self.guard = AuthOpenGuard()
        self.content: PanelContent | None = None
        self.shell: PanelShell | None = None
        self.stream: EventStream | None = None
        self.watchdog: Watchdog | None = None
        self._alive = False
        self._tick_source = 0
        self._close_source = 0

    # Lifecycle ------------------------------------------------------------

    def run(self) -> int:
        if not Gtk.init_check([])[0]:
            print("aws-vpn-panel: no Wayland display is available", file=sys.stderr)
            return 1
        for message in load_styles():
            print(f"aws-vpn-panel: stylesheet: {message}", file=sys.stderr)

        self._alive = True
        self.content = PanelContent(self)
        self.shell = PanelShell(
            self.content, hypr.current_placement(self.options.monitor),
            passive=self.options.passive, on_dismiss=self.quit, on_interact=self._cancel_auto_close,
        )
        self._read_first_status()
        self.render()
        # A dead main loop must not keep the keyboard and the pointer.
        self.watchdog = Watchdog(
            lambda beat: GLib.idle_add(beat, priority=GLib.PRIORITY_HIGH), lambda: os._exit(70)
        )
        self.watchdog.start()
        self.shell.present()

        self.stream = EventStream(
            self.client,
            lambda status: self._post(self._on_status, status),
            lambda failure: self._post(self._on_offline, failure),
        )
        self.stream.start()
        self.on_refresh_profiles()

        display = Gdk.Display.get_default()
        display.connect("monitor-added", lambda *_: self.quit())
        display.connect("monitor-removed", lambda *_: self.quit())
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            add_unix_signal(signum, self._on_signal)
        if self.options.exit_after > 0:
            GLib.timeout_add(int(self.options.exit_after * 1000), self._on_timeout)
        if self.options.connect:
            self._connect(self.options.connect, replace=False)

        try:
            Gtk.main()
        finally:
            self.shutdown()
        return 0

    def quit(self) -> None:
        if Gtk.main_level() > 0:
            Gtk.main_quit()

    def _on_signal(self) -> bool:
        # Stop from an idle callback and keep the signal source. GLib stops
        # in a deadlock if a signal handler stops the main loop directly.
        GLib.idle_add(self._on_timeout)
        return GLib.SOURCE_CONTINUE

    def _on_timeout(self) -> bool:
        self.quit()
        return GLib.SOURCE_REMOVE

    def shutdown(self) -> None:
        """Stop the reader thread and close the windows."""
        if not self._alive:
            return
        self._alive = False
        for source in (self._tick_source, self._close_source):
            if source:
                GLib.source_remove(source)
        self._tick_source = self._close_source = 0
        if self.watchdog is not None:
            self.watchdog.stop()
        if self.stream is not None:
            self.stream.stop()
        if self.shell is not None:
            self.shell.destroy()

    def _read_first_status(self) -> None:
        # One fast request gives real data for the first frame.
        try:
            self._accept_status(self.client.status(timeout=0.4))
        except DaemonOffline as failure:
            self.offline = failure
        except DaemonError as error:
            self.offline = DaemonOffline(FAILED, str(error))

    # Thread bridge --------------------------------------------------------

    def _post(self, handler: Callable[..., None], *args: Any) -> None:
        """Run a handler on the GTK main loop. Other threads call this."""
        GLib.idle_add(self._deliver, handler, args)

    def _deliver(self, handler: Callable[..., None], args: tuple) -> bool:
        if self._alive:
            handler(*args)
        return GLib.SOURCE_REMOVE

    def _run_async(self, work: Callable[[], Any], done: Callable[[Any, BaseException | None], None]) -> None:
        def target() -> None:
            try:
                result, error = work(), None
            except Exception as exc:  # noqa: BLE001 - the banner shows each failure
                result, error = None, exc
            self._post(done, result, error)

        threading.Thread(target=target, name="awsvpn-action", daemon=True).start()

    # Daemon events --------------------------------------------------------

    def _accept_status(self, status: Status) -> None:
        self.offline = None
        self.status = status
        self.meter.update(status.session_id, status.rx_bytes, status.tx_bytes, time.monotonic())

    def _on_status(self, status: Status) -> None:
        self._accept_status(status)
        if self.guard.should_open(status, time.monotonic()):
            self._open_browser(status)
        self.render()
        if (
            self.options.close_on_connect
            and status.state == CONNECTED
            and status.profile == self.options.connect
            and not self._close_source
        ):
            self._close_source = GLib.timeout_add(AUTO_CLOSE_MS, self._on_auto_close)

    def _on_auto_close(self) -> bool:
        self._close_source = 0
        self.quit()
        return GLib.SOURCE_REMOVE

    def _on_offline(self, failure: DaemonOffline) -> None:
        self.offline = failure
        self.meter.reset()
        self.render()

    def _cancel_auto_close(self) -> None:
        if self._close_source:
            GLib.source_remove(self._close_source)
            self._close_source = 0
        self.options = dataclasses.replace(self.options, close_on_connect=False)

    # Rendering ------------------------------------------------------------

    def render(self) -> None:
        if not self._alive or self.content is None:
            return
        view = derive_view(
            self.status, self.offline, self.client.socket_path, self.action_error, self.dismissed_error
        )
        rows = profile_rows(
            self.profiles.profiles, None if self.offline else self.status,
            offline=self.offline is not None or self.status is None, busy=self.busy,
        )
        self.content.render(view, self.status, rows, self.profiles, self.busy, self.loading_profiles)
        self._refresh_live_values()
        self._schedule_tick()

    def _uptime(self) -> float | None:
        status = self.status
        if self.offline or status is None or status.state != CONNECTED or status.connected_since is None:
            return None
        return (datetime.now(timezone.utc) - status.connected_since).total_seconds()

    def _refresh_live_values(self) -> None:
        uptime = self._uptime()
        self.content.tick(
            "" if uptime is None else format_uptime(uptime), self.meter.rates(time.monotonic())
        )

    def _schedule_tick(self) -> None:
        uptime = self._uptime()
        if uptime is None or self._tick_source:
            return
        # Wake up immediately after the next full second of uptime.
        delay = int((1.0 - (uptime % 1.0)) * 1000) + 15
        self._tick_source = GLib.timeout_add(delay, self._on_tick)

    def _on_tick(self) -> bool:
        self._tick_source = 0
        if self._alive:
            self._refresh_live_values()
            self._schedule_tick()
        return GLib.SOURCE_REMOVE

    # Actions from the widgets ---------------------------------------------

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.render()

    def _fail(self, error: BaseException) -> None:
        self.action_error = describe_error(error)
        self.dismissed_error = ""

    def _connect(self, profile: str, replace: bool) -> None:
        if self.busy:
            return
        self.action_error = ""
        self.guard.arm(profile, time.monotonic())
        actions.save_last_profile(profile)
        socket_path = self.options.socket_path or None

        def done(_result: Any, error: BaseException | None) -> None:
            if error is not None:
                self.guard.disarm()
                self._fail(error)
            self._set_busy(False)

        self._set_busy(True)
        self._run_async(lambda: actions.connect_profile(profile, replace, socket_path), done)

    def _disconnect(self) -> None:
        if self.busy:
            return
        self.guard.disarm()
        self.action_error = ""

        def done(_result: Any, error: BaseException | None) -> None:
            if error is not None:
                self._fail(error)
            self._set_busy(False)

        self._set_busy(True)
        self._run_async(lambda: self.client.disconnect(timeout=30.0), done)

    def _open_browser(self, status: Status) -> None:
        try:
            actions.open_url(status.auth_url)
        except actions.ActionError as error:
            self._fail(error)
        else:
            self.guard.mark_opened(status)

    def on_header_action(self) -> None:
        self._disconnect()

    def on_profile_action(self, action: str, name: str) -> None:
        if action in (ACTION_CONNECT, ACTION_SWITCH):
            self._connect(name, replace=action == ACTION_SWITCH)
        else:
            self._disconnect()

    def on_open_sso(self) -> None:
        if self.status is not None and self.status.auth_url:
            self._open_browser(self.status)
            self.render()

    def on_submit_credentials(self, values: Mapping[str, str]) -> None:
        if self.busy or self.status is None:
            return
        request = build_auth_request(self.status, values)
        self.action_error = ""

        def done(_result: Any, error: BaseException | None) -> None:
            if error is not None:
                self._fail(error)
            self._set_busy(False)

        self._set_busy(True)
        self._run_async(lambda: self.client.submit_auth(request, timeout=15.0), done)

    def on_copy(self, value: str) -> bool:
        if actions.copy_text(value):
            return True
        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        clipboard.set_text(value, -1)
        clipboard.store()
        return True

    def on_dismiss_error(self) -> None:
        self.dismissed_error = self.action_error or (self.status.last_error if self.status else "")
        self.action_error = ""
        self.render()

    def on_refresh_profiles(self) -> None:
        if self.loading_profiles:
            return

        def done(result: ProfileSet | None, error: BaseException | None) -> None:
            self.loading_profiles = False
            if result is not None:
                self.profiles = result
            elif error is not None:
                self.profiles = ProfileSet(directory=str(self.store.directory), warning=str(error))
            self.render()

        self.loading_profiles = True
        self.render()
        self._run_async(self.store.load, done)
