"""System information collector.

Collects host identity, OS name/version, and privileges.
"""

from __future__ import annotations

import platform
import socket
import sys

from spi.utils.permissions import is_administrator


class SystemCollector:
    """Collects host metadata and privileges without altering system state."""

    def collect(self) -> dict[str, str | bool]:
        """Collect host metadata."""
        hostname = socket.gethostname()
        os_name = platform.system()
        os_version = platform.version()
        os_release = platform.release()

        # Detailed Windows version if on Windows
        if sys.platform == "win32":
            os_display = f"Windows {os_release} ({os_version})"
        else:
            os_display = f"{os_name} {os_release}"

        admin = is_administrator()

        return {
            "hostname": hostname,
            "operating_system": os_name,
            "os_version": os_display,
            "is_administrator": admin,
        }
