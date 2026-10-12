"""Windows Service information model."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ServiceInfo:
    """Metadata about a Windows Service associated with a PID."""

    name: str  # short service name
    display_name: str | None = None
    status: str | None = None  # Running, Stopped, etc.
    start_type: str | None = None
    pid: int | None = None
    description: str | None = None

    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "status": self.status,
            "start_type": self.start_type,
            "pid": self.pid,
            "description": self.description,
            "errors": self.errors,
        }
