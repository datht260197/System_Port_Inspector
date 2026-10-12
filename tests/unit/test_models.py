"""Unit tests for SPI data models."""

import pytest

from spi.config import CollectionStatus, Protocol, Severity
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding
from spi.models.process_info import ProcessInfo
from spi.models.scan_result import ScanResult, ScanSummary
from spi.models.service_info import ServiceInfo


def test_endpoint_properties():
    ep = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=8080,
        state="LISTEN",
        pid=100,
    )
    assert ep.is_listening() is True
    assert ep.is_loopback() is True
    assert ep.is_wildcard_bind() is False
    assert ep.endpoint_id == "TCP/127.0.0.1:8080/LISTEN"

    # Wildcard IPv4 and IPv6
    ep_wc4 = Endpoint(protocol=Protocol.TCP, local_address="0.0.0.0", local_port=80, state="LISTEN")
    assert ep_wc4.is_wildcard_bind() is True
    assert ep_wc4.is_loopback() is False

    ep_wc6 = Endpoint(protocol=Protocol.TCP, local_address="::", local_port=80, state="LISTEN")
    assert ep_wc6.is_wildcard_bind() is True

    # Connected socket endpoint_id
    ep_conn = Endpoint(
        protocol=Protocol.TCP,
        local_address="192.168.1.10",
        local_port=54321,
        remote_address="93.184.216.34",
        remote_port=443,
        state="ESTABLISHED",
    )
    assert ep_conn.is_listening() is False
    assert "->93.184.216.34:443" in ep_conn.endpoint_id


def test_endpoint_serialization_roundtrip(loopback_listener_endpoint):
    d = loopback_listener_endpoint.to_dict()
    assert d["protocol"] == "TCP"
    assert d["local_port"] == 8080
    assert d["process_name"] == "test_app.exe"

    restored = Endpoint.from_dict(d)
    assert restored.protocol == loopback_listener_endpoint.protocol
    assert restored.local_port == loopback_listener_endpoint.local_port
    assert restored.pid == loopback_listener_endpoint.pid
    assert restored.service_names == ["TestAppService"]


def test_udp_endpoint_state_is_none():
    udp_ep = Endpoint(protocol=Protocol.UDP, local_address="0.0.0.0", local_port=53)
    assert udp_ep.state is None
    assert udp_ep.is_listening() is False


def test_finding_model_and_severity_ordering():
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW > Severity.INFO
    assert Severity.HIGH >= Severity.HIGH
    assert Severity.INFO <= Severity.LOW

    f = Finding(
        finding_id="F-1",
        rule_id="SPI-TEST-001",
        severity=Severity.MEDIUM,
        title="Test Finding",
        description="Description",
        evidence=["Ev 1"],
        affected_endpoints=["TCP/0.0.0.0:80"],
    )
    d = f.to_dict()
    assert d["severity"] == "MEDIUM"

    f_restored = Finding.from_dict(d)
    assert f_restored.finding_id == "F-1"
    assert f_restored.severity == Severity.MEDIUM


def test_scan_result_summary_computation(loopback_listener_endpoint, wildcard_listener_endpoint, udp_endpoint):
    sr = ScanResult(
        schema_version="1.0.0",
        scan_id="test-123",
        scan_started_at="2026-10-12T10:00:00+00:00",
        endpoints=[loopback_listener_endpoint, wildcard_listener_endpoint, udp_endpoint],
    )
    sr.finalize()
    assert sr.summary.total_endpoints == 3
    assert sr.summary.tcp_listen == 2
    assert sr.summary.udp_endpoints == 1
    assert sr.summary.unique_pids == 3
    assert sr.scan_completed_at is not None

    d = sr.to_dict()
    restored = ScanResult.from_dict(d)
    assert restored.scan_id == "test-123"
    assert len(restored.endpoints) == 3
