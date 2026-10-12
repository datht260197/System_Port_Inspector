"""Permission and privilege checks."""

from __future__ import annotations

import ctypes
import logging
import os
import sys

logger = logging.getLogger(__name__)


def is_administrator() -> bool:
    """Return True when running with elevated (Administrator) privileges.

    Uses ``ctypes`` to call ``IsUserAnAdmin`` on Windows.
    Falls back to UID check on other platforms (for testing).
    """
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            logger.debug("Could not determine admin status via ctypes", exc_info=True)
            return False
    # Unix-like fallback (useful during cross-platform testing)
    return os.getuid() == 0  # type: ignore[attr-defined]


def check_write_permission(path: str) -> bool:
    """Check whether the current user can write to *path*."""
    try:
        from pathlib import Path

        p = Path(path)
        if p.is_dir():
            test_file = p / ".spi_write_test"
            try:
                test_file.touch()
                test_file.unlink()
                return True
            except OSError:
                return False
        else:
            # Check parent directory
            return check_write_permission(str(p.parent))
    except Exception:
        return False
