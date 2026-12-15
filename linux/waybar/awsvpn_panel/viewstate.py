"""Presentation logic. This module has no GTK dependency.

The functions change a daemon status into the data that the widgets show.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Mapping
from urllib.parse import urlsplit

from . import glyphs
from .ipc import NOT_RUNNING, PERMISSION, TIMEOUT, DaemonOffline
from .models import (
    AUTHENTICATING, AWAITING_AUTH, AWAITING_CREDENTIALS, CONFIGURING, CONNECTED,
    CONNECTING, DISCONNECTED, DISCONNECTING, RECONNECTING, Status,
)
from .profiles import Profile, ProfileConfig

ACTION_CONNECT = "connect"
ACTION_SWITCH = "switch"
ACTION_DISCONNECT = "disconnect"
ACTION_CANCEL = "cancel"

TONE_ACCENT = "accent"
TONE_BRIGHT = "bright"
TONE_MUTED = "muted"
TONE_RED = "red"

FRAME_IDLE = "idle"
FRAME_CONNECTED = "connected"
FRAME_ERROR = "error"

AUTH_MODE_LABELS = {
    "saml": "SAML",
    "user-pass": "AD",
    "mutual-tls": "MTLS",
    "mutual-tls+saml": "MTLS + SAML",
    "mutual-tls+user-pass": "MTLS + AD",
}

_AWS_ENDPOINT = re.compile(
    r"^(?:[^.]+\.)?(cvpn-endpoint-[0-9a-f]+)\.[a-z]+\.clientvpn\.([a-z0-9-]+)\.amazonaws\.com",
    re.IGNORECASE,
)

# (glyph, tone, pulsing, title, header action)
_STATE_TABLE = {
    DISCONNECTED: (glyphs.SHIELD_OUTLINE, TONE_MUTED, False, "Disconnected", ""),
    CONNECTING: (glyphs.SHIELD_SYNC, TONE_BRIGHT, True, "Connecting…", ACTION_CANCEL),
    AWAITING_AUTH: (glyphs.SHIELD_KEY, TONE_ACCENT, True, "Sign-in required", ACTION_CANCEL),
    AWAITING_CREDENTIALS: (glyphs.SHIELD_KEY, TONE_ACCENT, True, "Credentials required", ACTION_CANCEL),
    AUTHENTICATING: (glyphs.SHIELD_SYNC, TONE_BRIGHT, True, "Authenticating…", ACTION_CANCEL),
    CONFIGURING: (glyphs.SHIELD_SYNC, TONE_BRIGHT, True, "Configuring tunnel…", ACTION_CANCEL),
    CONNECTED: (glyphs.SHIELD_CHECK, TONE_ACCENT, False, "Connected", ACTION_DISCONNECT),
    RECONNECTING: (glyphs.SHIELD_SYNC, TONE_BRIGHT, True, "Reconnecting…", ACTION_DISCONNECT),
    DISCONNECTING: (glyphs.SHIELD_SYNC, TONE_MUTED, True, "Disconnecting…", ""),
}


@dataclass(frozen=True)
class HeaderView:
    glyph: str
    tone: str
    pulsing: bool
    title: str
    profile: str = ""
    detail: str = ""
    mode: str = ""
    show_uptime: bool = False
    action: str = ""


@dataclass(frozen=True)
class OfflineView:
    socket_path: str
    detail: str
    hint_command: str


@dataclass(frozen=True)
class CredentialField:
    key: str
    label: str
    secret: bool


@dataclass(frozen=True)
class CredentialForm:
    key: str
    title: str
    fields: tuple[CredentialField, ...]
    submit_label: str


@dataclass(frozen=True)
class PanelView:
    frame: str
    header: HeaderView
    show_telemetry: bool = False
    error: str = ""
    offline: OfflineView | None = None
    saml_host: str | None = None
    credentials: CredentialForm | None = None


def auth_mode_label(mode: str) -> str:
    mode = (mode or "").strip().lower()
    return AUTH_MODE_LABELS.get(mode, mode.upper())


def offline_view(failure: DaemonOffline, socket_path: str) -> OfflineView:
    """Describe an offline daemon, with one command that helps."""
    if failure.reason == PERMISSION:
        return OfflineView(
            socket_path,
            "Your user cannot open the daemon socket.",
            'sudo aws-vpn-cli service install --group "$(id -gn)"',
        )
    if failure.reason == NOT_RUNNING:
        return OfflineView(
            socket_path,
            "No daemon answers on the socket.",
            "sudo systemctl start aws-vpn-cli.service",
        )
    if failure.reason == TIMEOUT:
        detail = "The daemon did not answer in time."
    else:
        detail = failure.detail or "The connection to the daemon stopped."
    return OfflineView(socket_path, detail, "systemctl status aws-vpn-cli.service")


def credential_form(status: Status) -> CredentialForm | None:
    """Return the form for the `awaiting_credentials` state."""
    if status.state != AWAITING_CREDENTIALS:
        return None
    prompt = status.challenge_prompt.strip()
    key = f"{status.session_id}|{prompt}|{status.challenge_echo}"
    if not prompt:
        # The header names the profile. The field labels are sufficient.
        return CredentialForm(
            key=key,
            title="",
            fields=(
                CredentialField("username", "Username", False),
                CredentialField("password", "Password", True),
            ),
            submit_label="Sign In",
        )
    return CredentialForm(
        key=key,
        title=prompt.rstrip(": ").strip() or "Response",
        fields=(CredentialField("response", "Response", not status.challenge_echo),),
        submit_label="Submit",
    )


def build_auth_request(status: Status, values: Mapping[str, str]) -> dict:
    """Build the POST /v1/auth body. The rules agree with `aws-vpn-cli up`."""
    request = {"session_id": status.session_id}
    prompt = status.challenge_prompt.strip()
    if not prompt:
        request["username"] = values.get("username", "")
        request["password"] = values.get("password", "")
        return request
    response = values.get("response", "")
    request["password"] = response
    if "passphrase" in prompt.lower():
        request["key_passphrase"] = response
    return request


def auth_request_ready(form: CredentialForm, values: Mapping[str, str]) -> bool:
    """Return True when each field of the form has a value."""
    return all(values.get(field.key, "") != "" for field in form.fields)


def saml_host(auth_url: str) -> str:
    """Return the host of the sign-in URL, or an empty string."""
    try:
        return urlsplit(auth_url).hostname or ""
    except ValueError:
        return ""


def derive_view(
    status: Status | None,
    offline: DaemonOffline | None = None,
    socket_path: str = "",
    action_error: str = "",
    dismissed_error: str = "",
) -> PanelView:
    """Compute what the panel shows for the current data."""
    if offline is not None or status is None:
        failure = offline or DaemonOffline(NOT_RUNNING)
        return PanelView(
            frame=FRAME_ERROR,
            header=HeaderView(glyphs.SHIELD_OFF, TONE_RED, False, "Daemon offline"),
            offline=offline_view(failure, socket_path),
            error="" if action_error == dismissed_error else action_error,
        )

    glyph, tone, pulsing, title, action = _STATE_TABLE.get(
        status.state, _STATE_TABLE[DISCONNECTED]
    )
    connected = status.state == CONNECTED
    if connected and status.is_full_tunnel:
        glyph = glyphs.SHIELD_LOCK

    mode = ""
    if status.has_tunnel and status.tunnel_mode:
        mode = "FULL" if status.is_full_tunnel else status.tunnel_mode.upper()

    detail = ""
    if status.state in (AWAITING_AUTH, AWAITING_CREDENTIALS, AUTHENTICATING) and status.auth_mode:
        detail = auth_mode_label(status.auth_mode)

    error = action_error or status.last_error
    if error == dismissed_error:
        error = ""

    header = HeaderView(
        glyph=glyph,
        tone=tone,
        pulsing=pulsing,
        title=title,
        profile=status.profile if status.is_active else "",
        detail=detail,
        mode=mode,
        show_uptime=connected and status.connected_since is not None,
        action=action,
    )
    if connected:
        frame = FRAME_CONNECTED
    elif error:
        frame = FRAME_ERROR
    else:
        frame = FRAME_IDLE
    return PanelView(
        frame=frame,
        header=header,
        show_telemetry=status.has_tunnel,
        error=error,
        saml_host=saml_host(status.auth_url) if status.state == AWAITING_AUTH else None,
        credentials=credential_form(status),
    )


# Profile rows -------------------------------------------------------------

MARKER_ON = "on"
MARKER_PENDING = "pending"
MARKER_OFF = "off"
MARKER_INVALID = "invalid"


@dataclass(frozen=True)
class Badge:
    text: str
    tone: str = TONE_MUTED


@dataclass(frozen=True)
class ProfileRowView:
    name: str
    marker: str
    badges: tuple[Badge, ...]
    endpoint: str
    summary: str
    action: str
    action_label: str
    enabled: bool
    tooltip: str = ""


def describe_remote(remote: str, proto: str = "") -> str:
    """Shorten a remote. Show the region and the ID of an AWS endpoint."""
    remote = (remote or "").strip()
    parts = [proto.lower()] if proto else []
    match = _AWS_ENDPOINT.match(remote)
    if match:
        parts += [match.group(2).lower(), match.group(1).lower()]
    elif remote:
        parts.append(remote)
    return " · ".join(parts)


def describe_config(config: ProfileConfig) -> str:
    """Summarize the saved configuration of a profile in one line."""
    parts = []
    if config.dns_domains:
        shown = ", ".join(config.dns_domains[:2])
        extra = len(config.dns_domains) - 2
        parts.append(f"dns {shown}" + (f" +{extra}" if extra > 0 else ""))
    if config.saml_port:
        parts.append(f"saml port {config.saml_port}")
    if config.timeout_sec:
        parts.append(f"timeout {config.timeout_sec}s")
    return " · ".join(parts)


def _badges(profile: Profile) -> tuple[Badge, ...]:
    if profile.error:
        return (Badge("INVALID", TONE_RED),)
    badges = []
    if profile.auth_mode:
        badges.append(Badge(auth_mode_label(profile.auth_mode)))
    if profile.config.no_dns:
        badges.append(Badge("DNS OFF"))
    elif profile.config.dns_domains:
        badges.append(Badge("SPLIT DNS"))
    return tuple(badges)


def profile_rows(
    profiles: Iterable[Profile],
    status: Status | None,
    offline: bool = False,
    busy: bool = False,
) -> tuple[ProfileRowView, ...]:
    """Compute the marker and the action of each profile row."""
    active = status is not None and status.is_active
    stopping = status is not None and status.state == DISCONNECTING
    rows = []
    for profile in profiles:
        current = active and status.profile == profile.name
        if profile.error:
            marker = MARKER_INVALID
        elif current and status.state == CONNECTED:
            marker = MARKER_ON
        elif current:
            marker = MARKER_PENDING
        else:
            marker = MARKER_OFF

        if current and status.state in (CONNECTED, RECONNECTING, CONFIGURING):
            action, label = ACTION_DISCONNECT, "Disconnect"
        elif current and stopping:
            action, label = "", "Stopping…"
        elif current:
            action, label = ACTION_CANCEL, "Cancel"
        elif active:
            action, label = ACTION_SWITCH, "Switch"
        else:
            action, label = ACTION_CONNECT, "Connect"

        usable = bool(action) and not offline and not busy
        if action in (ACTION_CONNECT, ACTION_SWITCH):
            usable = usable and not profile.error and not stopping

        rows.append(ProfileRowView(
            name=profile.name,
            marker=marker,
            badges=_badges(profile),
            endpoint=describe_remote(profile.remote, profile.proto),
            summary=describe_config(profile.config),
            action=action,
            action_label=label,
            enabled=usable,
            tooltip=profile.error,
        ))
    return tuple(rows)


# Live counters ------------------------------------------------------------


class RateMeter:
    """Compute the receive and transmit rates from the byte counters.

    The daemon sends a counter event only when a counter changes. Thus the
    rate goes to zero when no event comes for `stale_after` seconds.
    """

    def __init__(self, stale_after: float = 5.0) -> None:
        self.stale_after = stale_after
        self.reset()

    def reset(self) -> None:
        self._session = None
        self._rx = self._tx = 0
        self._at = 0.0
        self._rates: tuple[float, float] | None = None

    def update(self, session_id: str, rx: int, tx: int, now: float) -> None:
        """Record a counter sample. `now` is a monotonic time in seconds."""
        if session_id != self._session or rx < self._rx or tx < self._tx:
            self.reset()
            self._session, self._rx, self._tx, self._at = session_id, rx, tx, now
            return
        if rx == self._rx and tx == self._tx:
            return
        elapsed = now - self._at
        if elapsed <= 0:
            return
        self._rates = ((rx - self._rx) / elapsed, (tx - self._tx) / elapsed)
        self._rx, self._tx, self._at = rx, tx, now

    def rates(self, now: float) -> tuple[float, float] | None:
        """Return (rx, tx) in bytes for each second. Return None before data."""
        if self._session is None:
            return None
        if now - self._at > self.stale_after:
            return (0.0, 0.0)
        return self._rates


class AuthOpenGuard:
    """Decide when the panel opens the sign-in URL automatically.

    The panel opens a URL only for a connection that the panel started,
    and only one time for each (session_id, auth_url) pair.
    """

    def __init__(self, armed_seconds: float = 300.0) -> None:
        self.armed_seconds = armed_seconds
        self._profile = ""
        self._deadline = 0.0
        self._opened: set[tuple[str, str]] = set()

    @property
    def armed_profile(self) -> str:
        return self._profile

    def arm(self, profile: str, now: float) -> None:
        self._profile = profile
        self._deadline = now + self.armed_seconds

    def disarm(self) -> None:
        self._profile = ""
        self._deadline = 0.0

    def mark_opened(self, status: Status) -> None:
        if status.auth_url:
            self._opened.add((status.session_id, status.auth_url))

    def was_opened(self, status: Status) -> bool:
        return (status.session_id, status.auth_url) in self._opened

    def should_open(self, status: Status, now: float) -> bool:
        """Return True one time for a new sign-in URL of the armed profile."""
        if status.state == CONNECTED:
            self.disarm()
            return False
        if not self._profile or now > self._deadline:
            return False
        if status.state != AWAITING_AUTH or not status.auth_url:
            return False
        if status.profile != self._profile or self.was_opened(status):
            return False
        self.mark_opened(status)
        return True
