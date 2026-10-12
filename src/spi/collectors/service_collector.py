"""Windows Service collector.

Uses ``sc query`` / WMI via PowerShell to map PIDs to Windows Services
without depending on pywin32 (which may not be available on all Python
builds for Windows).

Responsibilities:
- Map PIDs to one or more Windows Service names.
- Distinguish "no service", "unable to determine" and "access denied".
- Never stop/restart/modify any service.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys

from spi.models.service_info import ServiceInfo

logger = logging.getLogger(__name__)


class ServiceCollector:
    """Collect Windows Service → PID mapping."""

    def __init__(self) -> None:
        self._pid_to_services: dict[int, list[ServiceInfo]] | None = None
        self._errors: list[str] = []

    @property
    def available(self) -> bool:
        return sys.platform == "win32"

    def _build_service_map(self) -> None:
        """Build the full PID → services lookup table once."""
        if self._pid_to_services is not None:
            return

        self._pid_to_services = {}

        if not self.available:
            self._errors.append("Service collection is only supported on Windows")
            return

        try:
            # Use PowerShell Get-CimInstance (read-only) to list services
            # with their PIDs — specify UTF-8 encoding so description strings don't crash
            ps_cmd = (
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
                "Get-CimInstance Win32_Service | "
                "Select-Object Name, DisplayName, State, StartMode, ProcessId, Description | "
                "ConvertTo-Json -Compress"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=False,
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            if result.returncode != 0:
                stderr_text = result.stderr.decode("utf-8", errors="replace") if result.stderr else ""
                msg = f"PowerShell service query failed (rc={result.returncode}): {stderr_text[:500]}"
                logger.warning(msg)
                self._errors.append(msg)
                return

            raw = result.stdout.decode("utf-8", errors="replace").strip() if result.stdout else ""
            if not raw:
                self._errors.append("PowerShell service query returned empty output")
                return

            data = json.loads(raw)
            # PowerShell returns a single object if there's only one service,
            # or a list if there are multiple.
            if isinstance(data, dict):
                data = [data]

            for svc_data in data:
                svc = ServiceInfo(
                    name=svc_data.get("Name", ""),
                    display_name=svc_data.get("DisplayName"),
                    status=svc_data.get("State"),
                    start_type=svc_data.get("StartMode"),
                    pid=svc_data.get("ProcessId"),
                    description=svc_data.get("Description"),
                )
                if svc.pid is not None and svc.pid > 0:
                    self._pid_to_services.setdefault(svc.pid, []).append(svc)

            logger.info(
                "Service map built: %d services across %d PIDs",
                sum(len(v) for v in self._pid_to_services.values()),
                len(self._pid_to_services),
            )

        except subprocess.TimeoutExpired:
            msg = "PowerShell service query timed out after 30s"
            logger.warning(msg)
            self._errors.append(msg)
        except json.JSONDecodeError as exc:
            msg = f"Failed to parse service JSON: {exc}"
            logger.warning(msg)
            self._errors.append(msg)
        except Exception as exc:
            msg = f"Unexpected error collecting services: {exc}"
            logger.warning(msg, exc_info=True)
            self._errors.append(msg)

    def get_services_for_pid(self, pid: int) -> list[ServiceInfo]:
        """Return services associated with *pid* (may be empty)."""
        self._build_service_map()
        if self._pid_to_services is None:
            return []
        return self._pid_to_services.get(pid, [])

    def get_service_names_for_pid(self, pid: int) -> list[str]:
        """Return just the service names for *pid*."""
        return [svc.name for svc in self.get_services_for_pid(pid)]

    @property
    def errors(self) -> list[str]:
        return list(self._errors)
