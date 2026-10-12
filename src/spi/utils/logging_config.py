"""Logging configuration for SPI."""

from __future__ import annotations

import logging
import sys


def setup_logging(verbose: bool = False) -> None:
    """Configure root logger for SPI.

    - Default: WARNING+ to stderr.
    - ``verbose=True``: DEBUG+ to stderr.
    """
    level = logging.DEBUG if verbose else logging.WARNING
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
    )
    root = logging.getLogger("spi")
    root.setLevel(level)
    root.handlers.clear()
    root.addHandler(handler)
