"""Unit tests for NetworkCollector."""

import socket
from unittest.mock import MagicMock, patch
import psutil
import pytest

from spi.collectors.network_collector import NetworkCollector
from spi.config import CollectionStatus, Protocol


def make_mock_conn(
    sock_type=socket.SOCK_STREAM,
    laddr=("127.0.0.1", 8080),
    raddr=(),
    status="LISTEN",
    pid=1234,
):
    conn = MagicMock()
    conn.type = sock_type
    conn.laddr = MagicMock(ip=laddr[0], port=laddr[1]) if laddr else None
    conn.raddr = MagicMock(ip=raddr[0], port=raddr[1]) if raddr else None
    conn.status = status
    conn.pid = pid
    return conn


def test_collect_tcp_listen_loopback():
    mock_conn = make_mock_conn(
        sock_type=socket.SOCK_STREAM,
        laddr=("127.0.0.1", 8080),
        status="LISTEN",
        pid=1234,
    )
    with patch("psutil.net_connections", return_value=[mock_conn]):
        collector = NetworkCollector()
        endpoints, errors = collector.collect()

    assert len(errors) == 0
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.protocol == Protocol.TCP
    assert ep.local_address == "127.0.0.1"
    assert ep.local_port == 8080
    assert ep.state == "LISTEN"
    assert ep.pid == 1234
    assert ep.collection_status == CollectionStatus.COMPLETE


def test_collect_tcp_listen_wildcard_ipv4_and_ipv6():
    conn4 = make_mock_conn(sock_type=socket.SOCK_STREAM, laddr=("0.0.0.0", 80), status="LISTEN", pid=10)
    conn6 = make_mock_conn(sock_type=socket.SOCK_STREAM, laddr=("::", 80), status="LISTEN", pid=10)

    with patch("psutil.net_connections", return_value=[conn4, conn6]):
        collector = NetworkCollector()
        endpoints, errors = collector.collect()

    assert len(endpoints) == 2
    assert endpoints[0].local_address == "0.0.0.0"
    assert endpoints[0].is_wildcard_bind() is True
    assert endpoints[1].local_address == "::"
    assert endpoints[1].is_wildcard_bind() is True


def test_collect_tcp_established():
    conn = make_mock_conn(
        sock_type=socket.SOCK_STREAM,
        laddr=("192.168.1.5", 50000),
        raddr=("1.1.1.1", 443),
        status="ESTABLISHED",
        pid=200,
    )
    with patch("psutil.net_connections", return_value=[conn]):
        collector = NetworkCollector()
        endpoints, errors = collector.collect()

    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.state == "ESTABLISHED"
    assert ep.remote_address == "1.1.1.1"
    assert ep.remote_port == 443


def test_collect_udp_endpoint_has_no_state():
    conn_udp = make_mock_conn(
        sock_type=socket.SOCK_DGRAM,
        laddr=("0.0.0.0", 5353),
        status="NONE",
        pid=300,
    )
    with patch("psutil.net_connections", return_value=[conn_udp]):
        collector = NetworkCollector()
        endpoints, errors = collector.collect()

    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.protocol == Protocol.UDP
    assert ep.state is None  # Never fabricated for UDP


def test_collect_missing_pid_marks_partial():
    conn = make_mock_conn(
        sock_type=socket.SOCK_STREAM,
        laddr=("127.0.0.1", 9000),
        status="TIME_WAIT",
        pid=None,
    )
    with patch("psutil.net_connections", return_value=[conn]):
        collector = NetworkCollector()
        endpoints, errors = collector.collect()

    assert len(endpoints) == 1
    assert endpoints[0].pid is None
    assert endpoints[0].collection_status == CollectionStatus.PARTIAL
    assert len(endpoints[0].collection_errors) > 0


def test_collect_handles_access_denied():
    with patch("psutil.net_connections", side_effect=psutil.AccessDenied()):
        collector = NetworkCollector()
        endpoints, errors = collector.collect()

    assert len(endpoints) == 0
    assert len(errors) == 1
    assert "Access denied" in errors[0]
