"""Network endpoint collector using psutil.

Responsibilities:
- Collect TCP and UDP endpoints via ``psutil.net_connections``.
- Normalise protocol, address, port and state.
- Record errors or missing data per-endpoint.
- Never draw security conclusions.
"""

from __future__ import annotations

import logging

import psutil

from spi.config import CollectionStatus, Protocol
from spi.models.endpoint import Endpoint

logger = logging.getLogger(__name__)

# psutil connection kind → our Protocol enum
_KIND_MAP: dict[str, Protocol] = {
    "tcp": Protocol.TCP,
    "tcp4": Protocol.TCP,
    "tcp6": Protocol.TCP,
    "udp": Protocol.UDP,
    "udp4": Protocol.UDP,
    "udp6": Protocol.UDP,
}

# psutil status string → normalised state (uppercase)
_STATE_MAP: dict[str, str] = {
    "LISTEN": "LISTEN",
    "ESTABLISHED": "ESTABLISHED",
    "SYN_SENT": "SYN_SENT",
    "SYN_RECV": "SYN_RECV",
    "FIN_WAIT1": "FIN_WAIT1",
    "FIN_WAIT2": "FIN_WAIT2",
    "TIME_WAIT": "TIME_WAIT",
    "CLOSE_WAIT": "CLOSE_WAIT",
    "LAST_ACK": "LAST_ACK",
    "CLOSING": "CLOSING",
    "CLOSE": "CLOSE",
    "NONE": None,
}


class NetworkCollector:
    """Collect TCP and UDP endpoints from the local system."""

    def collect(self) -> tuple[list[Endpoint], list[str]]:
        """Return ``(endpoints, errors)``."""
        endpoints: list[Endpoint] = []
        errors: list[str] = []

        try:
            connections = psutil.net_connections(kind="all")
        except psutil.AccessDenied as exc:
            msg = f"Access denied when reading network connections: {exc}"
            logger.warning(msg)
            errors.append(msg)
            return endpoints, errors
        except Exception as exc:
            msg = f"Failed to read network connections: {exc}"
            logger.error(msg, exc_info=True)
            errors.append(msg)
            return endpoints, errors

        for conn in connections:
            try:
                ep = self._normalise(conn)
                if ep is not None:
                    endpoints.append(ep)
            except Exception as exc:
                msg = f"Error normalising connection {conn}: {exc}"
                logger.debug(msg, exc_info=True)
                errors.append(msg)

        logger.info("Collected %d endpoints (%d errors)", len(endpoints), len(errors))
        return endpoints, errors

    # ------------------------------------------------------------------

    @staticmethod
    def _normalise(conn: psutil._common.sconn) -> Endpoint | None:  # type: ignore[name-defined]
        """Convert a psutil connection to an ``Endpoint``."""
        kind_raw = conn.type  # socket.SOCK_STREAM or SOCK_DGRAM
        # Determine protocol from socket type
        import socket as _socket

        if kind_raw == _socket.SOCK_STREAM:
            proto = Protocol.TCP
        elif kind_raw == _socket.SOCK_DGRAM:
            proto = Protocol.UDP
        else:
            return None  # skip raw sockets etc.

        # Local address
        laddr = conn.laddr
        if not laddr:
            return None
        local_address = str(laddr.ip) if laddr.ip else "*"
        local_port = int(laddr.port)

        # Remote address (may be empty for listeners / UDP)
        remote_address: str | None = None
        remote_port: int | None = None
        if conn.raddr:
            remote_address = str(conn.raddr.ip) if conn.raddr.ip else None
            remote_port = int(conn.raddr.port) if conn.raddr.port is not None else None

        # State
        state: str | None = None
        if proto == Protocol.TCP:
            raw_state = str(conn.status).upper() if conn.status else "NONE"
            state = _STATE_MAP.get(raw_state, raw_state)
        # UDP has no state — leave as None

        # PID
        pid = conn.pid if conn.pid and conn.pid > 0 else None

        coll_errors: list[str] = []
        coll_status = CollectionStatus.COMPLETE
        if pid is None:
            coll_status = CollectionStatus.PARTIAL
            coll_errors.append("PID not available from network data source")

        return Endpoint(
            protocol=proto,
            local_address=local_address,
            local_port=local_port,
            remote_address=remote_address,
            remote_port=remote_port,
            state=state,
            pid=pid,
            collection_status=coll_status,
            collection_errors=coll_errors,
        )
