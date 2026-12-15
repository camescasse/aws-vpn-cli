"""Shared test setup. Import this module first in each test file."""

import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TempDirTestCase(unittest.TestCase):
    """Test case with a short temporary directory.

    A Unix socket path has a small maximum length. Thus use /tmp directly.
    """

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="avp-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


def wait_until(predicate, timeout: float = 3.0, interval: float = 0.01) -> bool:
    """Call the predicate until it returns True or the time is over."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())
