"""Unit tests for RiskAnalyzer (SPI-SVC-001, SPI-COLLECT-001, orchestration)."""

import pytest

from spi.analyzers.risk_analyzer import RiskAnalyzer
from spi.config import Protocol, Severity
from spi.models.endpoint import Endpoint


def test_spi_svc_001_service_associated_listener():
    ep_svc = Endpoint(
        protocol=Protocol.TCP,
        local_address="0.0.0.0",
        local_port=3389,
        state="LISTEN",
        pid=1500,
        process_name="svchost.exe",
        service_names=["TermService"],
    )
    analyzer = RiskAnalyzer()
    findings = analyzer.analyze([ep_svc], is_admin=True)

    f_svc = [f for f in findings if f.rule_id == "SPI-SVC-001"]
    assert len(f_svc) == 1
    assert f_svc[0].severity == Severity.INFO
    assert "TermService" in f_svc[0].title


def test_spi_svc_001_shared_host_services():
    ep_multi_svc = Endpoint(
        protocol=Protocol.TCP,
        local_address="0.0.0.0",
        local_port=135,
        state="LISTEN",
        pid=2000,
        process_name="svchost.exe",
        service_names=["RpcSs", "DcomLaunch"],
    )
    analyzer = RiskAnalyzer()
    findings = analyzer.analyze([ep_multi_svc], is_admin=True)

    f_svc = [f for f in findings if f.rule_id == "SPI-SVC-001"]
    assert len(f_svc) == 1
    assert "2 Windows Services" in f_svc[0].description


def test_spi_collect_001_standard_user_integrity_finding():
    ep = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=8080, state="LISTEN", pid=10)
    analyzer = RiskAnalyzer()
    # is_admin=False should trigger SPI-COLLECT-001
    findings = analyzer.analyze([ep], collector_errors=["Access denied on PID 4"], is_admin=False)

    f_col = [f for f in findings if f.rule_id == "SPI-COLLECT-001"]
    assert len(f_col) == 1
    assert f_col[0].severity == Severity.LOW
    assert "administrator" in f_col[0].recommendation.lower()
