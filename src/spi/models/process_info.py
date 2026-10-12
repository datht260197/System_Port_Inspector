"""Process information model."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ProcessInfo:
    """Metadata about an operating-system process that owns one or more sockets.

    Fields are ``None`` when data could not be obtained (e.g. access denied).
    """

    pid: int
    name: str | None = None
    executable_path: str | None = None
    username: str | None = None
    create_time: str | None = None  # ISO 8601
    cmdline: list[str] | None = None  # optional, privacy-sensitive

    # Collection metadata
    access_denied: bool = False
    no_such_process: bool = False
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "name": self.name,
            "executable_path": self.executable_path,
            "username": self.username,
            "create_time": self.create_time,
            "access_denied": self.access_denied,
            "no_such_process": self.no_such_process,
            "errors": self.errors,
        }
