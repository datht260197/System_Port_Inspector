"""Custom exception hierarchy for SPI."""

from __future__ import annotations


class SPIError(Exception):
    """Base exception for all SPI errors."""


class CollectionError(SPIError):
    """Raised when a data collector encounters an unrecoverable error."""


class ReportError(SPIError):
    """Raised when report generation fails."""


class BaselineError(SPIError):
    """Raised when baseline comparison encounters invalid data."""
