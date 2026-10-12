"""Pytest configuration and shared fixtures for SPI test suite."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from spi.config import CollectionStatus, Protocol, Severity, SPIConfig
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding
from spi.models.scan_result import ScanResult


@pytest.fixture
def sample_config() -> SPIConfig:
    return SPIConfig()


@pytest.fixture
def loopback_listener_endpoint() -> Endpoint:
    return Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=8080,
        state="LISTEN",
        pid=1234,
        process_name="test_app.exe",
        executable_path=r"C:\Program Files\TestApp\test_app.exe",
        process_username=r"CORP\testuser",
        process_create_time="2026-10-12T10:00:00+00:00",
        service_names=["TestAppService"],
        collection_status=CollectionStatus.COMPLETE,
    )


@pytest.fixture
def wildcard_listener_endpoint() -> Endpoint:
    return Endpoint(
        protocol=Protocol.TCP,
        local_address="0.0.0.0",
        local_port=445,
        state="LISTEN",
        pid=4,
        process_name="System",
        executable_path=None,
        process_username=r"NT AUTHORITY\SYSTEM",
        process_create_time="1970-01-01T00:00:00+00:00",
        service_names=["LanmanServer"],
        collection_status=CollectionStatus.COMPLETE,
    )


@pytest.fixture
def udp_endpoint() -> Endpoint:
    return Endpoint(
        protocol=Protocol.UDP,
        local_address="0.0.0.0",
        local_port=53,
        state=None,  # UDP has no state
        pid=1000,
        process_name="dns.exe",
        executable_path=r"C:\Windows\System32\dns.exe",
        process_username=r"NT AUTHORITY\SYSTEM",
        collection_status=CollectionStatus.COMPLETE,
    )


@pytest.fixture
def sample_scan_result(loopback_listener_endpoint, wildcard_listener_endpoint, udp_endpoint) -> ScanResult:
    r = ScanResult(
        schema_version="1.0.0",
        scan_id="test-scan-001",
        scan_started_at="2026-10-12T10:00:00+00:00",
        hostname="TEST-HOST",
        operating_system="Windows",
        os_version="Windows 11 (10.0.26300)",
        application_version="1.0.0",
        is_administrator=True,
        collectors_status={"network": "complete", "process": "complete", "service": "complete"},
        endpoints=[loopback_listener_endpoint, wildcard_listener_endpoint, udp_endpoint],
    )
    r.finalize()
    return r
