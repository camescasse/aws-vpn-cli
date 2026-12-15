"""Text formatters for byte counts, rates, durations, and endpoints."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone

_KIB = 1024
_MIB = 1024 * _KIB
_GIB = 1024 * _MIB
_TIB = 1024 * _GIB

_TIMESTAMP = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})"
    r"(?:[.,](\d+))?\s*(Z|z|[+-]\d{2}:?\d{2})?$"
)


def format_bytes(count: int) -> str:
    """Format a byte count with IEC units. The output agrees with the Go CLI."""
    count = max(0, int(count))
    if count < _KIB:
        return f"{count} B"
    if count < _MIB:
        return f"{count / _KIB:.1f} KiB"
    if count < _GIB:
        return f"{count / _MIB:.1f} MiB"
    if count < _TIB:
        return f"{count / _GIB:.2f} GiB"
    return f"{count / _TIB:.2f} TiB"


def format_rate(bytes_per_second: float) -> str:
    """Format a throughput value in bytes for each second."""
    return f"{format_bytes(int(max(0.0, bytes_per_second)))}/s"


def format_uptime(seconds: float) -> str:
    """Format an elapsed time. Examples: 42s, 5m 03s, 1h 02m 03s, 2d 05h 30m."""
    total = max(0, int(seconds))
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days}d {hours:02d}h {minutes:02d}m"
    if hours:
        return f"{hours}h {minutes:02d}m {secs:02d}s"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


def parse_timestamp(value: object) -> datetime | None:
    """Parse an RFC 3339 timestamp. Go writes nanoseconds, thus cut the fraction."""
    if not isinstance(value, str):
        return None
    match = _TIMESTAMP.match(value.strip())
    if not match:
        return None
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    micros = int((fraction or "0")[:6].ljust(6, "0"))
    if zone is None or zone in ("Z", "z"):
        tzinfo = timezone.utc
    else:
        sign = -1 if zone[0] == "-" else 1
        digits = zone[1:].replace(":", "")
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        tzinfo = timezone(sign * offset)
    try:
        return datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second),
            micros, tzinfo=tzinfo,
        )
    except ValueError:
        return None


def format_endpoint(host: str, port: int = 0) -> str:
    """Join a host and a port. Put an IPv6 address in brackets."""
    host = (host or "").strip()
    if not host:
        return ""
    if not port:
        return host
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def route_sort_key(route: str) -> tuple:
    """Sort key for CIDR routes: IPv4 first, then by address and prefix."""
    try:
        network = ipaddress.ip_network(route.strip(), strict=False)
    except ValueError:
        return (9, 0, 0, route)
    return (network.version, int(network.network_address), network.prefixlen, route)


def sort_routes(routes) -> list[str]:
    """Return the routes in numeric order."""
    return sorted((str(route) for route in routes), key=route_sort_key)
