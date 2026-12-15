"""Data model for a daemon status snapshot."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from .formatting import parse_timestamp

DISCONNECTED = "disconnected"
CONNECTING = "connecting"
AWAITING_AUTH = "awaiting_auth"
AWAITING_CREDENTIALS = "awaiting_credentials"
AUTHENTICATING = "authenticating"
CONFIGURING = "configuring"
CONNECTED = "connected"
RECONNECTING = "reconnecting"
DISCONNECTING = "disconnecting"

# States in which the daemon has a session.
ACTIVE_STATES = frozenset({
    CONNECTING, AWAITING_AUTH, AWAITING_CREDENTIALS, AUTHENTICATING,
    CONFIGURING, CONNECTED, RECONNECTING, DISCONNECTING,
})

# States in which the tunnel data is valid.
TUNNEL_STATES = frozenset({CONFIGURING, CONNECTED, RECONNECTING})


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _number(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return max(0, int(value))


def _strings(value: Any) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())


@dataclass(frozen=True)
class Status:
    """One `Status` object from GET /v1/status or GET /v1/events."""

    state: str = DISCONNECTED
    seq: int = 0
    session_id: str = ""
    profile: str = ""
    auth_mode: str = ""
    server_ip: str = ""
    server_port: int = 0
    proto: str = ""
    tun_iface: str = ""
    tunnel_ip: str = ""
    tunnel_ipv6: str = ""
    tunnel_mode: str = ""
    routes: tuple[str, ...] = ()
    dns_servers: tuple[str, ...] = ()
    dns_domains: tuple[str, ...] = ()
    banners: tuple[str, ...] = ()
    connected_since: datetime | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    auth_url: str = ""
    challenge_prompt: str = ""
    challenge_echo: bool = False
    last_error: str = ""

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Status":
        """Build a status from decoded JSON. Ignore fields with a wrong type."""
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            state=_text(data.get("state")) or DISCONNECTED,
            seq=_number(data.get("seq")),
            session_id=_text(data.get("session_id")),
            profile=_text(data.get("profile")),
            auth_mode=_text(data.get("auth_mode")),
            server_ip=_text(data.get("server_ip")),
            server_port=_number(data.get("server_port")),
            proto=_text(data.get("proto")),
            tun_iface=_text(data.get("tun_iface")),
            tunnel_ip=_text(data.get("tunnel_ip")),
            tunnel_ipv6=_text(data.get("tunnel_ipv6")),
            tunnel_mode=_text(data.get("tunnel_mode")).lower(),
            routes=_strings(data.get("routes")),
            dns_servers=_strings(data.get("dns_servers")),
            dns_domains=_strings(data.get("dns_domains")),
            banners=_strings(data.get("banners")),
            connected_since=parse_timestamp(data.get("connected_since")),
            rx_bytes=_number(data.get("rx_bytes")),
            tx_bytes=_number(data.get("tx_bytes")),
            auth_url=_text(data.get("auth_url")),
            challenge_prompt=_text(data.get("challenge_prompt")),
            challenge_echo=data.get("challenge_echo") is True,
            last_error=_text(data.get("last_error")),
        )

    @property
    def is_active(self) -> bool:
        return self.state in ACTIVE_STATES

    @property
    def has_tunnel(self) -> bool:
        return self.state in TUNNEL_STATES

    @property
    def is_full_tunnel(self) -> bool:
        return self.tunnel_mode == "full"
