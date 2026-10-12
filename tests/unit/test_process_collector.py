"""Unit tests for ProcessCollector."""

from unittest.mock import MagicMock, patch
import psutil
import pytest

from spi.collectors.process_collector import ProcessCollector


def test_collect_for_pid_success():
    mock_proc = MagicMock()
    mock_proc.name.return_value = "nginx.exe"
    mock_proc.exe.return_value = r"C:\nginx\nginx.exe"
    mock_proc.username.return_value = r"NT AUTHORITY\SYSTEM"
    mock_proc.create_time.return_value = 1700000000.0

    with patch("psutil.Process", return_value=mock_proc):
        collector = ProcessCollector()
        info = collector.collect_for_pid(1234)

    assert info.pid == 1234
    assert info.name == "nginx.exe"
    assert info.executable_path == r"C:\nginx\nginx.exe"
    assert info.username == r"NT AUTHORITY\SYSTEM"
    assert info.create_time is not None
    assert info.access_denied is False
    assert info.no_such_process is False


def test_collect_for_pid_no_such_process():
    with patch("psutil.Process", side_effect=psutil.NoSuchProcess(9999)):
        collector = ProcessCollector()
        info = collector.collect_for_pid(9999)

    assert info.pid == 9999
    assert info.no_such_process is True
    assert "no longer exists" in info.errors[0]


def test_collect_for_pid_access_denied():
    with patch("psutil.Process", side_effect=psutil.AccessDenied()):
        collector = ProcessCollector()
        info = collector.collect_for_pid(4)

    assert info.pid == 4
    assert info.access_denied is True
    assert "Access denied" in info.errors[0]


def test_collect_for_pid_exe_access_denied_partial():
    mock_proc = MagicMock()
    mock_proc.name.return_value = "audiodg.exe"
    mock_proc.exe.side_effect = psutil.AccessDenied()
    mock_proc.username.return_value = r"NT AUTHORITY\LOCAL SERVICE"
    mock_proc.create_time.return_value = 1700000000.0

    with patch("psutil.Process", return_value=mock_proc):
        collector = ProcessCollector()
        info = collector.collect_for_pid(500)

    assert info.name == "audiodg.exe"
    assert info.executable_path is None
    assert info.username == r"NT AUTHORITY\LOCAL SERVICE"


def test_collect_caching():
    mock_proc = MagicMock()
    mock_proc.name.return_value = "app.exe"
    mock_proc.exe.return_value = r"C:\app.exe"
    mock_proc.username.return_value = "user"
    mock_proc.create_time.return_value = 1000.0

    with patch("psutil.Process", return_value=mock_proc) as mock_psutil_proc:
        collector = ProcessCollector()
        info1 = collector.collect_for_pid(2000)
        info2 = collector.collect_for_pid(2000)

    # Process() should only be called once due to caching
    assert mock_psutil_proc.call_count == 1
    assert info1 is info2
