"""Command line entry point for the Waybar click actions."""

from __future__ import annotations

import argparse
from typing import Callable, Sequence

from . import __version__, actions
from .instance import InstanceLock, lock_path
from .ipc import DaemonClient, DaemonError, DaemonOffline
from .models import CONNECTED
from .options import PanelOptions
from .profiles import ProfileStore

COMMANDS = ("toggle", "show", "quick-toggle", "disconnect", "copy-ip")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-vpn-panel",
        description="Waybar popover panel and click actions for aws-vpn-cli.",
    )
    parser.add_argument(
        "command", nargs="?", default="toggle", choices=COMMANDS,
        help="toggle: open or close the panel (default). show: open the panel. "
             "quick-toggle: disconnect, or connect the usual profile. "
             "disconnect: stop the session. copy-ip: copy the tunnel IP.",
    )
    parser.add_argument("--socket", default="", metavar="PATH", help="daemon Unix socket path")
    parser.add_argument("--monitor", default="", metavar="NAME", help="show the panel on this monitor")
    parser.add_argument("--connect", default="", metavar="PROFILE", help="connect this profile when the panel opens")
    parser.add_argument(
        "--passive", action="store_true",
        help="take no keyboard focus and add no click backdrop (for screenshots)",
    )
    parser.add_argument(
        "--exit-after", type=float, default=0.0, metavar="SECONDS",
        help="close the panel after this time (for tests)",
    )
    parser.add_argument("--version", action="version", version=f"aws-vpn-panel {__version__}")
    return parser


def run_panel(options: PanelOptions, toggle: bool = True) -> int:
    """Open the panel. If a panel is open, close it when `toggle` is set."""
    name = "aws-vpn-panel-passive.lock" if options.passive else "aws-vpn-panel.lock"
    lock = InstanceLock(lock_path(name))
    if not lock.acquire():
        if toggle:
            lock.signal_holder()
        return 0
    try:
        # Import GTK only for the panel. The click actions stay fast.
        from .ui.app import PanelApp

        return PanelApp(options).run()
    finally:
        lock.release()


def copy_tunnel_ip(
    client: DaemonClient,
    copy: Callable[[str], bool] = actions.copy_text,
    notify: Callable[..., bool] = actions.notify,
) -> int:
    """Copy the tunnel IP to the clipboard and show a short notification."""
    try:
        status = client.status(timeout=2.0)
    except DaemonOffline:
        notify("VPN daemon offline", urgency="normal")
        return 1
    except DaemonError as exc:
        notify("VPN status not available", str(exc), urgency="normal")
        return 1
    address = status.tunnel_ip or status.tunnel_ipv6
    if status.state != CONNECTED or not address:
        notify("VPN not connected")
        return 1
    if not copy(address):
        notify("Tunnel IP not copied", "wl-copy is not available.", urgency="normal")
        return 1
    notify("Tunnel IP copied", address, timeout_ms=1800)
    return 0


def disconnect(client: DaemonClient, notify: Callable[..., bool] = actions.notify) -> int:
    """Stop the active session and show the result."""
    try:
        before = client.status(timeout=2.0)
        if not before.is_active:
            notify("VPN not connected")
            return 0
        client.disconnect(timeout=30.0)
    except DaemonOffline:
        notify("VPN daemon offline", urgency="normal")
        return 1
    except DaemonError as exc:
        notify("VPN disconnect failed", str(exc), urgency="critical", timeout_ms=6000)
        return 1
    notify("VPN disconnected", before.profile)
    return 0


def quick_toggle(args: argparse.Namespace, client: DaemonClient) -> int | PanelOptions:
    """Disconnect an active session. If there is none, return panel options.

    The panel then connects the usual profile and shows the progress.
    """
    try:
        status = client.status(timeout=2.0)
    except DaemonError:
        # The panel shows why the daemon does not answer.
        return _options(args)
    if status.is_active:
        return disconnect(client)
    profiles = ProfileStore(cli=actions.find_cli()).load().profiles
    names = [profile.name for profile in profiles if not profile.error]
    target = actions.pick_quick_profile(names, actions.load_last_profile())
    return _options(args, connect=target, close_on_connect=bool(target))


def _options(args: argparse.Namespace, **overrides) -> PanelOptions:
    values = dict(
        socket_path=args.socket, monitor=args.monitor, passive=args.passive,
        exit_after=max(0.0, args.exit_after), connect=args.connect,
    )
    values.update(overrides)
    return PanelOptions(**values)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in ("toggle", "show"):
        return run_panel(_options(args), toggle=args.command == "toggle")

    # One click action runs at a time.
    with InstanceLock(lock_path("aws-vpn-panel-action.lock")) as guard:
        if not guard.acquire():
            return 0
        client = DaemonClient(args.socket or None)
        if args.command == "copy-ip":
            return copy_tunnel_ip(client)
        if args.command == "disconnect":
            return disconnect(client)
        result = quick_toggle(args, client)
    # Release the action lock before the panel opens.
    if isinstance(result, PanelOptions):
        return run_panel(result, toggle=False)
    return result
