"""Endpoint model — represents a single network socket entry."""

from __future__ import annotations

from dataclasses import dataclass, field

from spi.config import CollectionStatus, Protocol


@dataclass
class Endpoint:
    """A single TCP or UDP socket endpoint observed on the system.

    Design rules:
    - ``None`` means *genuinely unknown*; never use sentinel strings like
      ``"Unknown"`` in machine-readable fields.
    - UDP endpoints have ``state = None`` — we never fabricate a TCP-like
      state for UDP.
    - Two endpoints are **not** merged just because they share the same
      local port; differences in protocol, address, state or socket-level
      metadata must be preserved.
    """

    protocol: Protocol
    local_address: str
    local_port: int

    remote_address: str | None = None
    remote_port: int | None = None
    state: str | None = None  # TCP state string or None for UDP

    pid: int | None = None
    process_name: str | None = None
    executable_path: str | None = None
    process_username: str | None = None
    process_create_time: str | None = None  # ISO 8601

    service_names: list[str] = field(default_factory=list)

    collection_status: CollectionStatus = CollectionStatus.COMPLETE
    collection_errors: list[str] = field(default_factory=list)

    # --- helpers ----------------------------------------------------------

    @property
    def endpoint_id(self) -> str:
        """Stable identifier for baseline comparison.

        Format: ``<PROTO>/<local_addr>:<local_port>``
        For TCP connections with remote info:
        ``<PROTO>/<local_addr>:<local_port>-><remote_addr>:<remote_port>/<state>``
        """
        base = f"{self.protocol.value}/{self.local_address}:{self.local_port}"
        if self.remote_address and self.remote_port is not None:
            base += f"->{self.remote_address}:{self.remote_port}"
        if self.state:
            base += f"/{self.state}"
        return base

    def is_listening(self) -> bool:
        return self.protocol == Protocol.TCP and self.state == "LISTEN"

    def is_wildcard_bind(self) -> bool:
        """True when bound to 0.0.0.0 or [::] (IPv4/IPv6 wildcard)."""
        return self.local_address in ("0.0.0.0", "::", "::0", "*")

    def is_loopback(self) -> bool:
        return self.local_address in ("127.0.0.1", "::1")

    def to_dict(self) -> dict:
        """Serialize to a JSON-safe dictionary."""
        return {
            "protocol": self.protocol.value,
            "local_address": self.local_address,
            "local_port": self.local_port,
            "remote_address": self.remote_address,
            "remote_port": self.remote_port,
            "state": self.state,
            "pid": self.pid,
            "process_name": self.process_name,
            "executable_path": self.executable_path,
            "process_username": self.process_username,
            "process_create_time": self.process_create_time,
            "service_names": self.service_names,
            "collection_status": self.collection_status.value,
            "collection_errors": self.collection_errors,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Endpoint:
        """Deserialize from a JSON dictionary."""
        return cls(
            protocol=Protocol(data["protocol"]),
            local_address=data["local_address"],
            local_port=data["local_port"],
            remote_address=data.get("remote_address"),
            remote_port=data.get("remote_port"),
            state=data.get("state"),
            pid=data.get("pid"),
            process_name=data.get("process_name"),
            executable_path=data.get("executable_path"),
            process_username=data.get("process_username"),
            process_create_time=data.get("process_create_time"),
            service_names=data.get("service_names", []),
            collection_status=CollectionStatus(data.get("collection_status", "complete")),
            collection_errors=data.get("collection_errors", []),
        )
