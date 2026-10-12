"""Baseline comparison service."""

from __future__ import annotations

import json
from pathlib import Path

from spi.analyzers.baseline_analyzer import BaselineAnalyzer, BaselineDiffResult
from spi.models.scan_result import ScanResult
from spi.utils.errors import BaselineError


class BaselineService:
    """Service for comparing two scan results or saved JSON reports."""

    def __init__(self, analyzer: BaselineAnalyzer | None = None) -> None:
        self.analyzer = analyzer or BaselineAnalyzer()

    def load_scan_from_file(self, path: Path | str) -> ScanResult:
        """Load and validate a ScanResult from a JSON file."""
        file_path = Path(path)
        if not file_path.exists():
            raise BaselineError(f"Tệp không tồn tại: {file_path}")

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as exc:
            raise BaselineError(f"Định dạng JSON không hợp lệ tại {file_path}: {exc}") from exc
        except Exception as exc:
            raise BaselineError(f"Không thể đọc tệp {file_path}: {exc}") from exc

        if not isinstance(data, dict) or "schema_version" not in data or "endpoints" not in data:
            raise BaselineError(
                f"Tệp {file_path} không phải là báo cáo JSON hợp lệ của System Port Inspector."
            )

        try:
            return ScanResult.from_dict(data)
        except Exception as exc:
            raise BaselineError(f"Lỗi phân tích cú pháp dữ liệu ScanResult từ {file_path}: {exc}") from exc

    def diff_files(self, baseline_path: Path | str, current_path: Path | str) -> BaselineDiffResult:
        """Load two JSON reports and compute differences."""
        baseline = self.load_scan_from_file(baseline_path)
        current = self.load_scan_from_file(current_path)
        return self.analyzer.compare(baseline, current)
