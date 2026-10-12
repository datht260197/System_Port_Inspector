"""ScanResult — top-level container for a complete port-inspection run."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from spi.config import CollectionStatus
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding


@dataclass
class ScanSummary:
    """Aggregated statistics for quick review."""

    total_endpoints: int = 0
    tcp_listen: int = 0
    tcp_established: int = 0
    tcp_other: int = 0
    udp_endpoints: int = 0
    unique_pids: int = 0
    unidentified_endpoints: int = 0
    collection_errors: int = 0
    findings_by_severity: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "total_endpoints": self.total_endpoints,
            "tcp_listen": self.tcp_listen,
            "tcp_established": self.tcp_established,
            "tcp_other": self.tcp_other,
            "udp_endpoints": self.udp_endpoints,
            "unique_pids": self.unique_pids,
            "unidentified_endpoints": self.unidentified_endpoints,
            "collection_errors": self.collection_errors,
            "findings_by_severity": self.findings_by_severity,
        }


@dataclass
class ScanResult:
    """Complete result of one SPI scan run.

    Includes host metadata, endpoints, findings and scan-level errors.
    Never claims completeness if any collector had significant failures.
    """

    schema_version: str
    scan_id: str
    scan_started_at: str  # ISO 8601 UTC
    scan_completed_at: str | None = None
    hostname: str = ""
    operating_system: str = ""
    os_version: str = ""
    application_version: str = ""
    is_administrator: bool = False

    collectors_status: dict[str, str] = field(default_factory=dict)
    endpoints: list[Endpoint] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: ScanSummary = field(default_factory=ScanSummary)
    errors: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------

    @property
    def overall_collection_status(self) -> CollectionStatus:
        statuses = set(self.collectors_status.values())
        if not statuses or statuses == {"complete"}:
            return CollectionStatus.COMPLETE
        if "unavailable" in statuses and statuses == {"unavailable"}:
            return CollectionStatus.UNAVAILABLE
        return CollectionStatus.PARTIAL

    def compute_summary(self) -> None:
        """Recompute summary statistics from current endpoints / findings."""
        s = ScanSummary()
        s.total_endpoints = len(self.endpoints)
        pids: set[int] = set()
        for ep in self.endpoints:
            if ep.protocol.value == "TCP":
                if ep.state == "LISTEN":
                    s.tcp_listen += 1
                elif ep.state == "ESTABLISHED":
                    s.tcp_established += 1
                else:
                    s.tcp_other += 1
            else:
                s.udp_endpoints += 1
            if ep.pid is not None:
                pids.add(ep.pid)
            if ep.pid is None or ep.process_name is None:
                s.unidentified_endpoints += 1
            s.collection_errors += len(ep.collection_errors)

        s.unique_pids = len(pids)
        for f in self.findings:
            s.findings_by_severity[f.severity.value] = (
                s.findings_by_severity.get(f.severity.value, 0) + 1
            )
        self.summary = s

    def finalize(self) -> None:
        """Mark scan as completed and recompute summary."""
        self.scan_completed_at = datetime.now(timezone.utc).isoformat()
        self.compute_summary()

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "scan_id": self.scan_id,
            "scan_started_at": self.scan_started_at,
            "scan_completed_at": self.scan_completed_at,
            "hostname": self.hostname,
            "operating_system": self.operating_system,
            "os_version": self.os_version,
            "application_version": self.application_version,
            "is_administrator": self.is_administrator,
            "collectors_status": self.collectors_status,
            "endpoints": [ep.to_dict() for ep in self.endpoints],
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary.to_dict(),
            "errors": self.errors,
        }

    @classmethod
    def from_dict(cls, data: dict) -> ScanResult:
        result = cls(
            schema_version=data["schema_version"],
            scan_id=data["scan_id"],
            scan_started_at=data["scan_started_at"],
            scan_completed_at=data.get("scan_completed_at"),
            hostname=data.get("hostname", ""),
            operating_system=data.get("operating_system", ""),
            os_version=data.get("os_version", ""),
            application_version=data.get("application_version", ""),
            is_administrator=data.get("is_administrator", False),
            collectors_status=data.get("collectors_status", {}),
            endpoints=[Endpoint.from_dict(e) for e in data.get("endpoints", [])],
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
            errors=data.get("errors", []),
        )
        summary_data = data.get("summary")
        if summary_data:
            result.summary = ScanSummary(**summary_data)
        return result
