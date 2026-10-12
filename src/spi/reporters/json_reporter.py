"""JSON report generator."""

from __future__ import annotations

import json
from pathlib import Path

from spi.models.scan_result import ScanResult
from spi.utils.errors import ReportError


class JSONReporter:
    """Generates machine-readable, schema-compliant JSON reports."""

    def export(self, result: ScanResult, output_path: Path | str, overwrite: bool = False) -> Path:
        """Serialize ScanResult to a JSON file.

        Raises:
            ReportError: if output file exists and overwrite is False, or on write failure.
        """
        path = Path(output_path)

        if path.exists() and not overwrite:
            raise ReportError(f"Tệp đã tồn tại: '{path}'. Hãy sử dụng cờ '--overwrite' để cho phép ghi đè.")

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = result.to_dict()
            with open(path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
            return path
        except Exception as exc:
            raise ReportError(f"Không thể ghi báo cáo JSON ra '{path}': {exc}") from exc
