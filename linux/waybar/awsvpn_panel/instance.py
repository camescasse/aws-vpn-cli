"""Single-instance lock with toggle behavior.

The open panel holds a `flock` on a file that contains its process ID.
A second start finds the lock and tells the first process to close.
"""

from __future__ import annotations

import fcntl
import os
import signal
import time
from pathlib import Path
from typing import Callable

LOCK_NAME = "aws-vpn-panel.lock"
_PROCESS_MARKERS = (b"aws-vpn-panel", b"awsvpn_panel")


def lock_path(name: str = LOCK_NAME) -> Path:
    return Path(os.environ.get("XDG_RUNTIME_DIR") or "/tmp") / name


def is_panel_process(pid: int) -> bool:
    """Make sure that the process ID is a panel process."""
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return any(marker in command for marker in _PROCESS_MARKERS)


class InstanceLock:
    def __init__(
        self, path: Path | None = None, verify: Callable[[int], bool] = is_panel_process
    ) -> None:
        self.path = Path(path) if path else lock_path()
        self._verify = verify
        self._file = None

    def acquire(self) -> bool:
        """Take the lock. Return False if a different process holds it."""
        handle = open(self.path, "a+", encoding="ascii")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            return False
        handle.seek(0)
        handle.truncate()
        handle.write(f"{os.getpid()}\n")
        handle.flush()
        self._file = handle
        return True

    def release(self) -> None:
        if self._file is None:
            return
        try:
            self._file.seek(0)
            self._file.truncate()
            fcntl.flock(self._file, fcntl.LOCK_UN)
        except OSError:
            pass
        self._file.close()
        self._file = None

    def holder_pid(self, attempts: int = 5, pause: float = 0.03) -> int | None:
        """Read the process ID of the lock holder."""
        for _ in range(attempts):
            try:
                text = self.path.read_text(encoding="ascii").strip()
            except (OSError, UnicodeDecodeError):
                text = ""
            if text.isdigit() and int(text) > 1:
                return int(text)
            # The holder writes its ID immediately after it takes the lock.
            time.sleep(pause)
        return None

    def signal_holder(self, signum: int = signal.SIGTERM) -> bool:
        """Tell the lock holder to close. Return True if the signal went out."""
        pid = self.holder_pid()
        if pid is None or pid == os.getpid() or not self._verify(pid):
            return False
        try:
            os.kill(pid, signum)
        except OSError:
            return False
        return True

    def __enter__(self) -> "InstanceLock":
        return self

    def __exit__(self, *_exc) -> None:
        self.release()
