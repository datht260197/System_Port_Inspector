"""Unit tests for BaselineAnalyzer (SPI-BASELINE-001, diff logic)."""

import pytest

from spi.analyzers.baseline_analyzer import BaselineAnalyzer
from spi.config import Protocol, Severity
from spi.models.endpoint import Endpoint
from spi.models.scan_result import ScanResult


def test_baseline_diff_new_and_removed_endpoints():
    ep_common = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=80, state="LISTEN", pid=100)
    ep_old = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=8080, state="LISTEN", pid=200)
    ep_new = Endpoint(protocol=Protocol.TCP, local_address="0.0.0.0", local_port=9999, state="LISTEN", pid=300)

    scan1 = ScanResult(
        schema_version="1.0.0",
        scan_id="scan-base",
        scan_started_at="2026-10-12T10:00:00+00:00",
        endpoints=[ep_common, ep_old],
    )
    scan2 = ScanResult(
        schema_version="1.0.0",
        scan_id="scan-curr",
        scan_started_at="2026-10-12T11:00:00+00:00",
        endpoints=[ep_common, ep_new],
    )

    analyzer = BaselineAnalyzer()
    diff = analyzer.compare(scan1, scan2)

    assert len(diff.new_endpoints) == 1
    assert diff.new_endpoints[0].local_port == 9999
    assert len(diff.removed_endpoints) == 1
    assert diff.removed_endpoints[0].local_port == 8080

    # Check SPI-BASELINE-001 finding generation
    f_base = [f for f in diff.findings if f.rule_id == "SPI-BASELINE-001"]
    assert len(f_base) == 1
    assert f_base[0].severity == Severity.MEDIUM  # Wildcard listen is MEDIUM
    assert "9999" in f_base[0].title


def test_baseline_diff_modified_endpoint_attributes():
    ep1 = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=5000,
        state="LISTEN",
        pid=1111,
        process_name="old_app.exe",
    )
    ep2 = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=5000,
        state="LISTEN",
        pid=2222,  # PID changed (process restarted)
        process_name="new_app.exe",  # Process changed
    )

    scan1 = ScanResult(schema_version="1.0.0", scan_id="base", scan_started_at="2026-10-12T10:00:00Z", endpoints=[ep1])
    scan2 = ScanResult(schema_version="1.0.0", scan_id="curr", scan_started_at="2026-10-12T11:00:00Z", endpoints=[ep2])

    analyzer = BaselineAnalyzer()
    diff = analyzer.compare(scan1, scan2)

    assert len(diff.new_endpoints) == 0
    assert len(diff.removed_endpoints) == 0
    assert len(diff.modified_endpoints) == 2

    attrs = {c.attribute for c in diff.modified_endpoints}
    assert "pid" in attrs
    assert "process_name" in attrs
