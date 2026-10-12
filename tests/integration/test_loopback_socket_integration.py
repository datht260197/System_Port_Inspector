"""Integration tests using temporary dynamic loopback sockets.

Adheres strictly to safety rules:
- Uses dynamic port (bind to port 0) to avoid conflicts.
- Read-only; does not kill or alter any system processes.
- Cleans up socket in a try/finally block.
"""

import os
import socket
import pytest

from spi.collectors.network_collector import NetworkCollector
from spi.collectors.process_collector import ProcessCollector
from spi.config import Protocol


@pytest.mark.integration
def test_temporary_loopback_tcp_listener_collection():
    # Bind to dynamic loopback port 0
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(1)
        assigned_port = server_sock.getsockname()[1]
        my_pid = os.getpid()

        # Run live NetworkCollector
        collector = NetworkCollector()
        endpoints, errors = collector.collect()

        # Find our listening socket
        matching = [
            ep for ep in endpoints
            if ep.protocol == Protocol.TCP
            and ep.local_port == assigned_port
            and ep.local_address == "127.0.0.1"
        ]

        assert len(matching) == 1, f"Expected 1 matching endpoint for port {assigned_port}, found {len(matching)}"
        our_ep = matching[0]
        assert our_ep.state == "LISTEN"
        assert our_ep.pid == my_pid

        # Test ProcessCollector on our own process
        p_collector = ProcessCollector()
        p_info = p_collector.collect_for_pid(my_pid)
        assert p_info.pid == my_pid
        assert p_info.name is not None
        assert "python" in p_info.name.lower() or "pytest" in p_info.name.lower()

    finally:
        server_sock.close()


@pytest.mark.integration
def test_temporary_loopback_udp_socket_collection():
    # Bind to dynamic UDP port
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp_sock.bind(("127.0.0.1", 0))
        assigned_port = udp_sock.getsockname()[1]
        my_pid = os.getpid()

        collector = NetworkCollector()
        endpoints, errors = collector.collect()

        matching = [
            ep for ep in endpoints
            if ep.protocol == Protocol.UDP
            and ep.local_port == assigned_port
        ]

        assert len(matching) >= 1
        found = matching[0]
        assert found.state is None  # UDP has no state
        assert found.pid == my_pid

    finally:
        udp_sock.close()
