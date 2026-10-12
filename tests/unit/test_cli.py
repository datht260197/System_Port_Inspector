"""Unit tests for CLI commands and exit codes."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
from typer.testing import CliRunner

from spi.cli import app
from spi.config import CollectionStatus, ExitCode, Protocol, Severity
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding
from spi.models.scan_result import ScanResult

runner = CliRunner()


def test_cli_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == ExitCode.SUCCESS.value
    assert "System Port Inspector" in result.stdout


def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == ExitCode.SUCCESS.value
    assert "scan" in result.stdout
    assert "ports" in result.stdout
    assert "doctor" in result.stdout


def test_cli_doctor():
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == ExitCode.SUCCESS.value
    assert "Doctor" in result.stdout


def test_cli_scan_exit_code_0_when_no_medium_findings(loopback_listener_endpoint):
    clean_scan = ScanResult(
        schema_version="1.0.0",
        scan_id="clean",
        scan_started_at="2026-10-12T10:00:00Z",
        endpoints=[loopback_listener_endpoint],
        findings=[],  # No findings
    )
    clean_scan.finalize()

    with patch("spi.services.scan_service.ScanService.run_scan", return_value=clean_scan):
        result = runner.invoke(app, ["scan"])
        assert result.exit_code == ExitCode.SUCCESS.value


def test_cli_scan_exit_code_4_when_findings_above_threshold(wildcard_listener_endpoint):
    medium_finding = Finding(
        finding_id="F-1",
        rule_id="SPI-NET-001",
        severity=Severity.MEDIUM,
        title="Wildcard listen",
        description="Desc",
    )
    scan_with_medium = ScanResult(
        schema_version="1.0.0",
        scan_id="med",
        scan_started_at="2026-10-12T10:00:00Z",
        endpoints=[wildcard_listener_endpoint],
        findings=[medium_finding],
    )
    scan_with_medium.finalize()

    with patch("spi.services.scan_service.ScanService.run_scan", return_value=scan_with_medium):
        # Default threshold is MEDIUM -> should exit with code 4
        result = runner.invoke(app, ["scan"])
        assert result.exit_code == ExitCode.FINDINGS_ABOVE_THRESHOLD.value

        # If threshold is HIGH -> should exit with code 0
        result_high = runner.invoke(app, ["scan", "--severity-threshold", "HIGH"])
        assert result_high.exit_code == ExitCode.SUCCESS.value


def test_cli_ports_filter():
    ep1 = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=80, state="LISTEN")
    ep2 = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=443, state="ESTABLISHED")
    ep3 = Endpoint(protocol=Protocol.UDP, local_address="0.0.0.0", local_port=53)

    sr = ScanResult(schema_version="1.0.0", scan_id="s", scan_started_at="2026-10-12T10:00:00Z", endpoints=[ep1, ep2, ep3])
    sr.finalize()

    with patch("spi.services.scan_service.ScanService.run_scan", return_value=sr):
        res = runner.invoke(app, ["ports", "--state", "LISTEN"])
        assert res.exit_code == ExitCode.SUCCESS.value
        assert "80" in res.stdout
        assert "ESTABLISHED" not in res.stdout


def test_cli_diff_command(tmp_path, sample_scan_result):
    base_file = tmp_path / "baseline.json"
    curr_file = tmp_path / "current.json"

    with open(base_file, "w", encoding="utf-8") as f:
        json.dump(sample_scan_result.to_dict(), f)

    curr_res = sample_scan_result
    # Add a new endpoint to current
    new_ep = Endpoint(protocol=Protocol.TCP, local_address="127.0.0.1", local_port=9999, state="LISTEN")
    curr_res.endpoints.append(new_ep)
    curr_res.finalize()

    with open(curr_file, "w", encoding="utf-8") as f:
        json.dump(curr_res.to_dict(), f)

    res = runner.invoke(app, ["diff", "--baseline", str(base_file), "--current", str(curr_file)])
    assert res.exit_code == ExitCode.SUCCESS.value
    assert "9999" in res.stdout
