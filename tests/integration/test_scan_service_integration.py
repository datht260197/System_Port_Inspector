"""Integration test for live ScanService execution."""

import pytest

from spi.models.scan_result import ScanResult
from spi.services.scan_service import ScanService


@pytest.mark.integration
def test_live_scan_service_execution():
    service = ScanService()
    result = service.run_scan()

    assert isinstance(result, ScanResult)
    assert result.schema_version == "1.0.0"
    assert len(result.scan_id) > 0
    assert result.scan_started_at is not None
    assert result.scan_completed_at is not None
    assert len(result.hostname) > 0
    assert len(result.endpoints) > 0

    # Verify summary consistency
    assert result.summary.total_endpoints == len(result.endpoints)
    assert result.summary.total_endpoints == (
        result.summary.tcp_listen
        + result.summary.tcp_established
        + result.summary.tcp_other
        + result.summary.udp_endpoints
    )

    # Verify round-trip serialization
    d = result.to_dict()
    restored = ScanResult.from_dict(d)
    assert restored.scan_id == result.scan_id
    assert len(restored.endpoints) == len(result.endpoints)
