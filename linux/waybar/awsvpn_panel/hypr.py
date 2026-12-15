"""Hyprland queries and the panel placement."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Any, Sequence

# The offsets agree with mako and the peripheral battery panel.
GAP_BELOW_BAR = 32
MARGIN_END = 16
DEFAULT_BAR_HEIGHT = 26


@dataclass(frozen=True)
class Monitor:
    name: str
    x: int
    y: int
    width: int
    height: int
    reserved_top: int = 0
    focused: bool = False

    def contains(self, x: float, y: float) -> bool:
        return self.x <= x < self.x + self.width and self.y <= y < self.y + self.height


@dataclass(frozen=True)
class Placement:
    """Where the panel goes: the monitor origin and the two margins."""

    monitor_name: str = ""
    monitor_x: int | None = None
    monitor_y: int | None = None
    margin_top: int = DEFAULT_BAR_HEIGHT + GAP_BELOW_BAR
    margin_end: int = MARGIN_END


def hyprctl_json(*args: str, timeout: float = 2.0) -> Any:
    """Run `hyprctl <args> -j`. Return None if the command fails."""
    try:
        result = subprocess.run(
            ["hyprctl", *args, "-j"], capture_output=True, text=True, timeout=timeout, check=True,
        )
        return json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def parse_monitors(data: Any) -> list[Monitor]:
    """Decode `hyprctl monitors -j`. The sizes are in layout coordinates."""
    monitors = []
    if not isinstance(data, list):
        return monitors
    for item in data:
        if not isinstance(item, dict) or item.get("disabled") is True:
            continue
        try:
            scale = float(item.get("scale") or 1) or 1.0
            width, height = int(item["width"]), int(item["height"])
            # Transforms 1, 3, 5, and 7 turn the output by 90 degrees.
            if int(item.get("transform") or 0) % 2 == 1:
                width, height = height, width
            reserved = item.get("reserved") or [0, 0, 0, 0]
            monitors.append(Monitor(
                name=str(item.get("name") or ""),
                x=int(item["x"]),
                y=int(item["y"]),
                width=round(width / scale),
                height=round(height / scale),
                reserved_top=int(reserved[1]) if len(reserved) > 1 else 0,
                focused=item.get("focused") is True,
            ))
        except (KeyError, TypeError, ValueError):
            continue
    return monitors


def parse_cursor(data: Any) -> tuple[int, int] | None:
    if not isinstance(data, dict):
        return None
    try:
        return int(data["x"]), int(data["y"])
    except (KeyError, TypeError, ValueError):
        return None


def choose_monitor(
    monitors: Sequence[Monitor], cursor: tuple[int, int] | None, name: str = ""
) -> Monitor | None:
    """Select the monitor: by name, then by cursor, then by focus."""
    if name:
        for monitor in monitors:
            if monitor.name == name:
                return monitor
    if cursor is not None:
        for monitor in monitors:
            if monitor.contains(*cursor):
                return monitor
    for monitor in monitors:
        if monitor.focused:
            return monitor
    return monitors[0] if monitors else None


def compute_placement(
    monitors: Sequence[Monitor], cursor: tuple[int, int] | None, name: str = ""
) -> Placement:
    """Put the panel below the bar, at the right side of the monitor."""
    monitor = choose_monitor(monitors, cursor, name)
    if monitor is None:
        return Placement(monitor_name=name)
    bar = monitor.reserved_top if monitor.reserved_top > 0 else DEFAULT_BAR_HEIGHT
    return Placement(
        monitor_name=monitor.name,
        monitor_x=monitor.x,
        monitor_y=monitor.y,
        margin_top=bar + GAP_BELOW_BAR,
        margin_end=MARGIN_END,
    )


def current_placement(monitor_name: str = "") -> Placement:
    """Ask Hyprland for the monitors and the cursor. Compute the placement."""
    monitors = parse_monitors(hyprctl_json("monitors"))
    cursor = None if monitor_name else parse_cursor(hyprctl_json("cursorpos"))
    return compute_placement(monitors, cursor, monitor_name)
