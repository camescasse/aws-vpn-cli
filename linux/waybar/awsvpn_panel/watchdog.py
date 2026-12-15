"""Watchdog for the GTK main loop.

The open panel holds the keyboard and covers each monitor with a click
backdrop. If the main loop stops, the user cannot close the panel. The
watchdog then stops the process, and the compositor removes the windows.
"""

from __future__ import annotations

import threading
import time
from typing import Callable


class Watchdog:
    def __init__(
        self,
        post: Callable[[Callable[[], bool]], object],
        on_dead: Callable[[], None],
        limit: float = 5.0,
        interval: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # `post` schedules a callback on the main loop from a different thread.
        self._post = post
        self._on_dead = on_dead
        self._limit = limit
        self._interval = interval
        self._clock = clock
        self._seen = clock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._seen = self._clock()
        self._thread = threading.Thread(target=self._run, name="awsvpn-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _beat(self) -> bool:
        self._seen = self._clock()
        return False

    def check(self) -> bool:
        """Do one check. Return False if the main loop is dead."""
        if self._clock() - self._seen > self._limit:
            return False
        self._post(self._beat)
        return True

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            if not self.check():
                self._on_dead()
                return
