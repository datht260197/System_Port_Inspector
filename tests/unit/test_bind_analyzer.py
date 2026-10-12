"""Unit tests for BindAnalyzer (SPI-NET-001, SPI-NET-002, SPI-NET-003)."""

import pytest

from spi.analyzers.bind_analyzer import BindAnalyzer
from spi.config import Protocol, Severity, SPIConfig
from spi.models.endpoint import Endpoint


def test_spi_net_001_wildcard_listen_positive():
    ep_ipv4 = Endpoint(
        protocol=Protocol.TCP,
        local_address="0.0.0.0",
        local_port=8080,
        state="LISTEN",
        pid=123,
        process_name="web.exe",
    )
    ep_ipv6 = Endpoint(
        protocol=Protocol.TCP,
        local_address="::",
        local_port=8080,
        state="LISTEN",
        pid=123,
        process_name="web.exe",
    )
    analyzer = BindAnalyzer()
    findings = analyzer.analyze([ep_ipv4, ep_ipv6])

    f_001 = [f for f in findings if f.rule_id == "SPI-NET-001"]
    assert len(f_001) == 2
    for f in f_001:
        assert f.severity == Severity.MEDIUM
        assert "wildcard" in f.title.lower()
        assert len(f.evidence) > 0
        assert len(f.limitations) > 0
        assert "Windows Firewall" in f.recommendation


def test_spi_net_001_wildcard_listen_negative():
    # Loopback listener should NOT trigger SPI-NET-001
    ep_loop = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=8080, state="LISTEN")
    # Established connection should NOT trigger SPI-NET-001
    ep_estab = Endpoint(protocol=Protocol.TCP, local_address="0.0.0.0", local_port=50000, state="ESTABLISHED")
    # UDP endpoint should NOT trigger SPI-NET-001 (only TCP LISTEN)
    ep_udp = Endpoint(protocol=Protocol.UDP, local_address="0.0.0.0", local_port=53)

    analyzer = BindAnalyzer()
    findings = analyzer.analyze([ep_loop, ep_estab, ep_udp])
    f_001 = [f for f in findings if f.rule_id == "SPI-NET-001"]
    assert len(f_001) == 0


def test_spi_net_002_non_loopback_listen():
    # Specific LAN IP listener triggers SPI-NET-002
    ep_lan = Endpoint(protocol=Protocol.TCP, local_address="192.168.1.100", local_port=8000, state="LISTEN")
    analyzer = BindAnalyzer()
    findings = analyzer.analyze([ep_lan])

    f_002 = [f for f in findings if f.rule_id == "SPI-NET-002"]
    assert len(f_002) == 1
    assert f_002[0].severity == Severity.LOW

    # Wildcard and loopback should NOT trigger SPI-NET-002
    ep_wc = Endpoint(protocol=Protocol.TCP, local_address="0.0.0.0", local_port=8000, state="LISTEN")
    ep_lb = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=8000, state="LISTEN")
    findings2 = analyzer.analyze([ep_wc, ep_lb])
    f_002_none = [f for f in findings2 if f.rule_id == "SPI-NET-002"]
    assert len(f_002_none) == 0


def test_spi_net_003_sensitive_ports():
    # Port 3389 (RDP) and 445 (SMB)
    ep_rdp = Endpoint(protocol=Protocol.TCP, local_address="0.0.0.0", local_port=3389, state="LISTEN")
    ep_smb = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=445, state="LISTEN")
    ep_custom = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=49152, state="LISTEN")

    analyzer = BindAnalyzer()
    findings = analyzer.analyze([ep_rdp, ep_smb, ep_custom])

    f_003 = [f for f in findings if f.rule_id == "SPI-NET-003"]
    assert len(f_003) == 2
    ports_flagged = {f.affected_endpoints[0] for f in f_003}
    assert ep_rdp.endpoint_id in ports_flagged
    assert ep_smb.endpoint_id in ports_flagged
