"""Desktop side effects: the CLI, the browser, the clipboard, notifications.

This module has no GTK dependency.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Mapping, Sequence
from urllib.parse import urlsplit

ENV_CLI = "AWS_VPN_CLI_BIN"
ENV_BROWSER = "AWS_VPN_CLI_BROWSER"
APP_NAME = "AWS VPN"
_CLI_FALLBACKS = ("/usr/local/bin/aws-vpn-cli", "/usr/bin/aws-vpn-cli")
# One notification replaces the previous one.
_NOTIFY_SLOT = "string:x-canonical-private-synchronous:aws-vpn-cli"


class ActionError(Exception):
    """An action failed. The message is safe to show to the user."""


def find_cli(environ: Mapping[str, str] | None = None) -> list[str] | None:
    """Find the aws-vpn-cli command. Return None if it is not installed."""
    environ = os.environ if environ is None else environ
    explicit = environ.get(ENV_CLI, "").strip()
    if explicit:
        return [explicit]
    found = shutil.which("aws-vpn-cli", path=environ.get("PATH"))
    if found:
        return [found]
    for candidate in _CLI_FALLBACKS:
        if os.access(candidate, os.X_OK):
            return [candidate]
    return None


def clean_cli_error(output: str) -> str:
    """Keep the first paragraph of a CLI error. Remove the hint text."""
    lines = []
    for raw in (output or "").strip().splitlines():
        line = raw.strip()
        if not line:
            if lines:
                break
            continue
        if line.lower().startswith(("warning:", "note:")):
            continue
        lines.append(line)
    text = " ".join(lines)
    for prefix in ("aws-vpn-cli: ", "error: ", "Error: "):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text


def connect_command(
    cli: Sequence[str], profile: str, replace: bool = False, socket_path: str | None = None
) -> list[str]:
    """Build the `up --detach` command for a profile."""
    command = [*cli, "up", profile, "--detach"]
    if replace:
        command.append("--replace")
    if socket_path:
        command += ["--socket", socket_path]
    return command


def connect_profile(
    profile: str,
    replace: bool = False,
    socket_path: str | None = None,
    cli: Sequence[str] | None = None,
    timeout: float = 20.0,
) -> None:
    """Start a connection with the CLI. The CLI merges the profile config."""
    cli = cli or find_cli()
    if not cli:
        raise ActionError("aws-vpn-cli is not installed or not in PATH.")
    command = connect_command(cli, profile, replace, socket_path)
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ActionError(f"aws-vpn-cli did not answer in {timeout:.0f} seconds.") from exc
    except OSError as exc:
        raise ActionError(f"Cannot run aws-vpn-cli: {exc.strerror or exc}") from exc
    if result.returncode != 0:
        message = clean_cli_error(result.stderr) or clean_cli_error(result.stdout)
        raise ActionError(message or f"aws-vpn-cli stopped with code {result.returncode}.")


def is_web_url(url: str) -> bool:
    """Return True only for an http or https URL with a host."""
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


def browser_command(url: str, environ: Mapping[str, str] | None = None) -> list[str]:
    """Build the browser command. AWS_VPN_CLI_BROWSER has priority."""
    environ = os.environ if environ is None else environ
    custom = environ.get(ENV_BROWSER, "").strip()
    if custom:
        if os.path.isfile(custom):
            return [custom, url]
        return [*custom.split(), url]
    return ["xdg-open", url]


def _spawn_detached(command: Sequence[str]) -> subprocess.Popen:
    process = subprocess.Popen(
        list(command), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True,
    )
    # Wait in a thread. Then a finished child does not stay as a zombie.
    threading.Thread(target=process.wait, daemon=True).start()
    return process


def open_url(url: str, environ: Mapping[str, str] | None = None) -> None:
    """Open a sign-in URL in the browser. Refuse other URL schemes."""
    if not is_web_url(url):
        raise ActionError("The sign-in URL is not an HTTP(S) address.")
    try:
        _spawn_detached(browser_command(url.strip(), environ))
    except OSError as exc:
        raise ActionError(f"Cannot start the browser: {exc.strerror or exc}") from exc


def copy_text(text: str) -> bool:
    """Copy text with wl-copy. The copy stays after this process stops."""
    tool = shutil.which("wl-copy")
    if not tool or not text:
        return False
    try:
        result = subprocess.run(
            [tool, "--type", "text/plain"], input=text.encode("utf-8"),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def notify(summary: str, body: str = "", urgency: str = "low", timeout_ms: int = 2500) -> bool:
    """Show a desktop notification if notify-send is available."""
    tool = shutil.which("notify-send")
    if not tool:
        return False
    command = [
        tool, "--app-name", APP_NAME, "--urgency", urgency,
        "--expire-time", str(timeout_ms), "--hint", _NOTIFY_SLOT, summary,
    ]
    if body:
        command.append(body)
    try:
        _spawn_detached(command)
    except OSError:
        return False
    return True


# Remembered profile for the quick toggle ----------------------------------


def state_path(environ: Mapping[str, str] | None = None) -> Path:
    environ = os.environ if environ is None else environ
    base = environ.get("XDG_STATE_HOME", "").strip()
    root = Path(base) if base else Path(environ.get("HOME") or Path.home()) / ".local" / "state"
    return root / "aws-vpn-cli" / "panel.json"


def load_last_profile(path: Path | None = None) -> str:
    """Return the profile of the last connection from the panel."""
    try:
        data = json.loads((path or state_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    value = data.get("last_profile") if isinstance(data, dict) else ""
    return value if isinstance(value, str) else ""


def save_last_profile(profile: str, path: Path | None = None) -> None:
    """Record the profile for the quick toggle. Ignore write errors."""
    target = path or state_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_suffix(".tmp")
        temporary.write_text(json.dumps({"last_profile": profile}) + "\n", encoding="utf-8")
        temporary.replace(target)
    except OSError:
        pass


def pick_quick_profile(names: Sequence[str], last: str) -> str:
    """Select the profile for the quick toggle, or an empty string."""
    if last and last in names:
        return last
    return names[0] if len(names) == 1 else ""
