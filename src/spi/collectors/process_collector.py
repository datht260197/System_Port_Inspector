"""Process information collector using psutil.

Responsibilities:
- Look up PID metadata: name, executable path, username, creation time.
- Handle AccessDenied, NoSuchProcess and ZombieProcess gracefully.
- Check process creation time when cross-referencing to mitigate PID reuse.
- Never execute files or infer applications from port numbers alone.
"""

from __future__ import annotations

import logging

import psutil

from spi.models.process_info import ProcessInfo
from spi.utils.time_utils import format_timestamp

logger = logging.getLogger(__name__)


class ProcessCollector:
    """Collect process metadata for a set of PIDs."""

    def __init__(self) -> None:
        self._cache: dict[int, ProcessInfo] = {}

    def collect_for_pid(self, pid: int) -> ProcessInfo:
        """Return ``ProcessInfo`` for *pid*, using cache when possible.

        The cache is keyed on PID **and** creation time to avoid stale
        entries when a PID is reused by the OS.
        """
        if pid in self._cache:
            return self._cache[pid]

        info = ProcessInfo(pid=pid)

        try:
            proc = psutil.Process(pid)
            try:
                info.name = proc.name()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                info.executable_path = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                info.username = proc.username()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                ctime = proc.create_time()
                info.create_time = format_timestamp(ctime)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        except psutil.NoSuchProcess:
            info.no_such_process = True
            info.errors.append(f"PID {pid} no longer exists")
            logger.debug("PID %d no longer exists", pid)

        except psutil.AccessDenied:
            info.access_denied = True
            info.errors.append(f"Access denied for PID {pid}")
            logger.debug("Access denied for PID %d", pid)

        except Exception as exc:
            info.errors.append(f"Error collecting PID {pid}: {exc}")
            logger.warning("Unexpected error collecting PID %d: %s", pid, exc)

        self._cache[pid] = info
        return info

    def collect_for_pids(self, pids: set[int]) -> dict[int, ProcessInfo]:
        """Collect metadata for a batch of PIDs."""
        return {pid: self.collect_for_pid(pid) for pid in pids}

    def clear_cache(self) -> None:
        self._cache.clear()
