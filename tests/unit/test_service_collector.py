"""Unit tests for ServiceCollector."""

import json
import subprocess
from unittest.mock import MagicMock, patch
import pytest

from spi.collectors.service_collector import ServiceCollector


def test_service_collector_non_windows():
    with patch("sys.platform", "linux"):
        collector = ServiceCollector()
        svcs = collector.get_services_for_pid(100)
        assert len(svcs) == 0
        assert any("only supported on Windows" in e for e in collector.errors)


def test_service_collector_single_and_multiple_services():
    sample_json = json.dumps([
        {
            "Name": "Dnscache",
            "DisplayName": "DNS Client",
            "State": "Running",
            "StartMode": "Auto",
            "ProcessId": 1200,
            "Description": "Caches DNS names",
        },
        {
            "Name": "Dhcp",
            "DisplayName": "DHCP Client",
            "State": "Running",
            "StartMode": "Auto",
            "ProcessId": 1200,  # Same PID hosts multiple services (svchost)
            "Description": "DHCP Client",
        },
        {
            "Name": "W3SVC",
            "DisplayName": "World Wide Web Publishing Service",
            "State": "Running",
            "StartMode": "Auto",
            "ProcessId": 3400,
            "Description": "Web server",
        },
    ]).encode("utf-8")

    mock_res = MagicMock()
    mock_res.returncode = 0
    mock_res.stdout = sample_json
    mock_res.stderr = b""

    with patch("sys.platform", "win32"), patch("subprocess.run", return_value=mock_res):
        collector = ServiceCollector()
        # Test PID with multiple services
        svcs_1200 = collector.get_services_for_pid(1200)
        assert len(svcs_1200) == 2
        names_1200 = collector.get_service_names_for_pid(1200)
        assert set(names_1200) == {"Dnscache", "Dhcp"}

        # Test PID with single service
        names_3400 = collector.get_service_names_for_pid(3400)
        assert names_3400 == ["W3SVC"]

        # Test PID with no services
        names_9999 = collector.get_service_names_for_pid(9999)
        assert names_9999 == []


def test_service_collector_subprocess_failure():
    mock_res = MagicMock()
    mock_res.returncode = 1
    mock_res.stdout = b""
    mock_res.stderr = b"Permission denied"

    with patch("sys.platform", "win32"), patch("subprocess.run", return_value=mock_res):
        collector = ServiceCollector()
        svcs = collector.get_services_for_pid(1200)
        assert len(svcs) == 0
        assert len(collector.errors) == 1
        assert "rc=1" in collector.errors[0]
