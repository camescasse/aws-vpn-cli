"""Options for one panel run."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PanelOptions:
    socket_path: str = ""
    # Monitor name. Empty selects the monitor below the cursor.
    monitor: str = ""
    # Passive mode takes no keyboard focus and adds no click backdrop.
    passive: bool = False
    # Stop after this number of seconds. Zero disables the limit.
    exit_after: float = 0.0
    # Start a connection to this profile when the panel opens.
    connect: str = ""
    # Close the panel after the connection from `connect` is complete.
    close_on_connect: bool = False
