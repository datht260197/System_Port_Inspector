"""Time utilities."""

from __future__ import annotations

from datetime import datetime, timezone


def utc_now_iso() -> str:
    """Return current UTC time as ISO 8601 string with timezone."""
    return datetime.now(timezone.utc).isoformat()


def format_timestamp(ts: float | None) -> str | None:
    """Convert a POSIX timestamp to ISO 8601 UTC string, or None."""
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except (OSError, ValueError, OverflowError):
        return None
