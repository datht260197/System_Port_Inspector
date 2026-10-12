"""CSV report generator."""

from __future__ import annotations

import csv
from pathlib import Path

from spi.models.scan_result import ScanResult
from spi.utils.errors import ReportError


class CSVReporter:
    """Generates endpoints.csv and findings.csv reports."""

    def export(
        self,
        result: ScanResult,
        output_path: Path | str,
        overwrite: bool = False,
    ) -> tuple[Path, Path]:
        """Export ScanResult to endpoints.csv and findings.csv.

        If *output_path* ends with '.csv', stems it (e.g. 'scan_endpoints.csv', 'scan_findings.csv').
        Otherwise treats *output_path* as directory and creates 'endpoints.csv' and 'findings.csv'.

        Raises:
            ReportError: if files exist and overwrite is False, or on write failure.
        """
        p = Path(output_path)

        if p.suffix.lower() == ".csv":
            out_dir = p.parent
            endpoints_file = out_dir / f"{p.stem}_endpoints.csv"
            findings_file = out_dir / f"{p.stem}_findings.csv"
        else:
            out_dir = p
            endpoints_file = out_dir / "endpoints.csv"
            findings_file = out_dir / "findings.csv"

        if (endpoints_file.exists() or findings_file.exists()) and not overwrite:
            existing = [str(f) for f in [endpoints_file, findings_file] if f.exists()]
            raise ReportError(
                f"Tệp đã tồn tại: {', '.join(existing)}. Sử dụng cờ '--overwrite' để cho phép ghi đè."
            )

        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            self._write_endpoints_csv(result, endpoints_file)
            self._write_findings_csv(result, findings_file)
            return endpoints_file, findings_file
        except Exception as exc:
            raise ReportError(f"Không thể ghi báo cáo CSV: {exc}") from exc

    @staticmethod
    def _write_endpoints_csv(result: ScanResult, path: Path) -> None:
        headers = [
            "Protocol",
            "LocalAddress",
            "LocalPort",
            "RemoteAddress",
            "RemotePort",
            "State",
            "PID",
            "ProcessName",
            "ExecutablePath",
            "ProcessUsername",
            "ProcessCreateTime",
            "WindowsServices",
            "CollectionStatus",
            "CollectionErrors",
        ]

        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(headers)

            for ep in result.endpoints:
                writer.writerow([
                    ep.protocol.value,
                    ep.local_address,
                    ep.local_port,
                    ep.remote_address or "",
                    ep.remote_port or "",
                    ep.state or "",
                    ep.pid or "",
                    ep.process_name or "",
                    ep.executable_path or "",
                    ep.process_username or "",
                    ep.process_create_time or "",
                    "; ".join(ep.service_names) if ep.service_names else "",
                    ep.collection_status.value,
                    "; ".join(ep.collection_errors) if ep.collection_errors else "",
                ])

    @staticmethod
    def _write_findings_csv(result: ScanResult, path: Path) -> None:
        headers = [
            "FindingID",
            "RuleID",
            "Severity",
            "Confidence",
            "Title",
            "Description",
            "Evidence",
            "AffectedEndpoints",
            "Limitations",
            "Recommendation",
        ]

        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(headers)

            for finding in result.findings:
                writer.writerow([
                    finding.finding_id,
                    finding.rule_id,
                    finding.severity.value,
                    finding.confidence.value,
                    finding.title,
                    finding.description,
                    "; ".join(finding.evidence) if finding.evidence else "",
                    "; ".join(finding.affected_endpoints) if finding.affected_endpoints else "",
                    "; ".join(finding.limitations) if finding.limitations else "",
                    finding.recommendation,
                ])
