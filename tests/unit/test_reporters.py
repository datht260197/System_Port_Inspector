"""Unit tests for reporters (JSON, CSV, HTML, Terminal)."""

import csv
import json
from pathlib import Path
import pytest

from spi.config import CollectionStatus, Protocol, Severity
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding
from spi.models.scan_result import ScanResult
from spi.reporters.csv_reporter import CSVReporter
from spi.reporters.html_reporter import HTMLReporter
from spi.reporters.json_reporter import JSONReporter
from spi.reporters.terminal_reporter import TerminalReporter
from spi.utils.errors import ReportError


def test_json_reporter_export_and_roundtrip(sample_scan_result, tmp_path):
    reporter = JSONReporter()
    target_file = tmp_path / "scan.json"

    p = reporter.export(sample_scan_result, target_file)
    assert p.exists()

    with open(p, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data["scan_id"] == sample_scan_result.scan_id
    assert len(data["endpoints"]) == len(sample_scan_result.endpoints)

    # Test overwrite protection
    with pytest.raises(ReportError, match="đã tồn tại"):
        reporter.export(sample_scan_result, target_file, overwrite=False)

    # Test overwrite allowed
    reporter.export(sample_scan_result, target_file, overwrite=True)


def test_csv_reporter_export_and_bom(sample_scan_result, tmp_path):
    reporter = CSVReporter()
    out_dir = tmp_path / "reports_csv"
    out_file = out_dir / "audit.csv"

    ep_csv, find_csv = reporter.export(sample_scan_result, out_file)
    assert ep_csv.exists()
    assert find_csv.exists()
    assert ep_csv.name == "audit_endpoints.csv"
    assert find_csv.name == "audit_findings.csv"

    # Check UTF-8 BOM presence
    raw_bytes = ep_csv.read_bytes()
    assert raw_bytes.startswith(b"\xef\xbb\xbf")

    # Read CSV rows
    with open(ep_csv, "r", encoding="utf-8-sig") as f:
        reader = list(csv.reader(f))
        assert reader[0][0] == "Protocol"
        assert len(reader) >= 4  # Header + 3 endpoints


def test_html_reporter_xss_escaping_and_offline(tmp_path):
    # Endpoint with malicious payload in process name and path
    malicious_ep = Endpoint(
        protocol=Protocol.TCP,
        local_address="127.0.0.1",
        local_port=8080,
        state="LISTEN",
        pid=999,
        process_name="<script>alert('xss')</script>",
        executable_path='C:\\test\\"onmouseover="alert(1).exe',
    )
    sr = ScanResult(
        schema_version="1.0.0",
        scan_id="xss-test",
        scan_started_at="2026-10-12T10:00:00Z",
        endpoints=[malicious_ep],
    )
    sr.finalize()

    reporter = HTMLReporter()
    out_html = tmp_path / "report.html"
    reporter.export(sr, out_html)

    content = out_html.read_text(encoding="utf-8")

    # Verify no raw unescaped script tag exists
    assert "<script>alert('xss')</script>" not in content
    # Verify escaped version exists
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in content or "&lt;script&gt;" in content

    # Verify offline requirement: No external URLs for assets (http://, https://)
    lines_with_http = [
        line for line in content.splitlines()
        if "http://" in line or "https://" in line
    ]
    # No script src or stylesheet href should point outside
    assert not any("href=\"http" in l for l in lines_with_http)
    assert not any("src=\"http" in l for l in lines_with_http)


def test_terminal_reporter_renders_without_error(sample_scan_result):
    reporter = TerminalReporter()
    reporter.render_scan_summary(sample_scan_result)
    reporter.render_endpoints_table(sample_scan_result.endpoints)
    reporter.render_findings(sample_scan_result.findings)
