"""Unit tests for ProcessAnalyzer (SPI-PROC-001, SPI-PROC-002, SPI-PROC-003)."""

from pathlib import Path
from unittest.mock import patch
import pytest

from spi.analyzers.process_analyzer import ProcessAnalyzer
from spi.config import Protocol, Severity, SPIConfig
from spi.models.endpoint import Endpoint


def test_spi_proc_001_unidentified_process():
    ep_no_pid = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=9000,
        pid=None,
        collection_errors=["Access denied on net connections"],
    )
    ep_normal = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=8080,
        pid=123,
        process_name="app.exe",
        executable_path=r"C:\Program Files\App\app.exe",
    )
    analyzer = ProcessAnalyzer()
    findings = analyzer.analyze([ep_no_pid, ep_normal])

    f_001 = [f for f in findings if f.rule_id == "SPI-PROC-001"]
    assert len(f_001) == 1
    assert f_001[0].severity == Severity.LOW
    assert len(f_001[0].limitations) > 0


def test_spi_proc_002_undetermined_exe_path():
    ep_no_path = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=1234,
        pid=456,
        process_name="hidden_service.exe",
        executable_path=None,
    )
    analyzer = ProcessAnalyzer()
    findings = analyzer.analyze([ep_no_path])

    f_002 = [f for f in findings if f.rule_id == "SPI-PROC-002"]
    assert len(f_002) == 1
    assert f_002[0].severity == Severity.LOW
    assert "PID 456" in f_002[0].title


def test_spi_proc_003_suspicious_executable_path(tmp_path):
    # Create fake temp dir in config
    temp_dir = tmp_path / "Temp"
    temp_dir.mkdir()
    bad_exe = temp_dir / "temp_miner.exe"

    good_dir = tmp_path / "ProgramFiles"
    good_dir.mkdir()
    good_exe = good_dir / "legit.exe"

    config = SPIConfig(suspicious_paths=[str(temp_dir)])
    analyzer = ProcessAnalyzer(config=config)

    ep_bad = Endpoint(
        protocol=Protocol.TCP,
        local_address="0.0.0.0",
        local_port=4444,
        state="LISTEN",
        pid=789,
        process_name="temp_miner.exe",
        executable_path=str(bad_exe),
    )
    ep_good = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=80,
        state="LISTEN",
        pid=100,
        process_name="legit.exe",
        executable_path=str(good_exe),
    )

    findings = analyzer.analyze([ep_bad, ep_good])
    f_003 = [f for f in findings if f.rule_id == "SPI-PROC-003"]
    assert len(f_003) == 1
    assert f_003[0].severity == Severity.MEDIUM
    assert "PID 789" in f_003[0].title
