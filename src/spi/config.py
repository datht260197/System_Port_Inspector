"""Configuration constants and defaults for SPI."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

# ---------------------------------------------------------------------------
# Exit codes — stable contract for scripting
# ---------------------------------------------------------------------------

class ExitCode(int, Enum):
    """CLI exit codes. Documented in README and architecture.md."""

    SUCCESS = 0
    CLI_ERROR = 1
    RUNTIME_ERROR = 2
    COLLECTION_FAILED = 3
    FINDINGS_ABOVE_THRESHOLD = 4


# ---------------------------------------------------------------------------
# Severity / Confidence enums
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    """Risk severity levels, ordered lowest → highest."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

    def __ge__(self, other: "Severity") -> bool:
        order = list(Severity)
        return order.index(self) >= order.index(other)

    def __gt__(self, other: "Severity") -> bool:
        order = list(Severity)
        return order.index(self) > order.index(other)

    def __le__(self, other: "Severity") -> bool:
        order = list(Severity)
        return order.index(self) <= order.index(other)

    def __lt__(self, other: "Severity") -> bool:
        order = list(Severity)
        return order.index(self) < order.index(other)


class Confidence(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class CollectionStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"


# ---------------------------------------------------------------------------
# Report formats
# ---------------------------------------------------------------------------

class ReportFormat(str, Enum):
    JSON = "json"
    CSV = "csv"
    HTML = "html"
    TERMINAL = "terminal"


# ---------------------------------------------------------------------------
# Default configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SPIConfig:
    """Immutable runtime configuration."""

    # Severity threshold for exit code 4
    severity_threshold: Severity = Severity.MEDIUM

    # Report output directory
    report_dir: Path = field(default_factory=lambda: Path("reports"))

    # Sensitive port registry — signal only, NOT evidence of vulnerability
    sensitive_ports: dict[int, str] = field(default_factory=lambda: {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        135: "RPC/DCOM",
        137: "NetBIOS Name",
        138: "NetBIOS Datagram",
        139: "NetBIOS Session",
        445: "SMB",
        1433: "MS SQL Server",
        1434: "MS SQL Browser",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        5985: "WinRM HTTP",
        5986: "WinRM HTTPS",
        6379: "Redis",
        8080: "HTTP Proxy/Alt",
        8443: "HTTPS Alt",
        9200: "Elasticsearch",
        27017: "MongoDB",
    })

    # Paths considered suspicious for running executables
    suspicious_paths: list[str] = field(default_factory=lambda: [
        r"%TEMP%",
        r"%TMP%",
        r"%APPDATA%",
        r"%LOCALAPPDATA%\Temp",
        r"C:\Users\Public",
        r"C:\ProgramData",  # context-dependent
    ])

    # Schema version for JSON reports
    schema_version: str = "1.0.0"


DEFAULT_CONFIG = SPIConfig()
