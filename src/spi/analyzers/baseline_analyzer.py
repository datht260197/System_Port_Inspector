"""Baseline analyzer and difference calculation.

Implements rule:
- SPI-BASELINE-001: New endpoint detected compared to baseline
"""

from __future__ import annotations

from dataclasses import dataclass, field

from spi.config import Confidence, Severity
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding
from spi.models.scan_result import ScanResult


@dataclass
class EndpointChange:
    """Represents a change in a persisting endpoint."""

    endpoint_id: str
    attribute: str
    old_value: str | None
    new_value: str | None


@dataclass
class BaselineDiffResult:
    """Structured difference between baseline and current scan."""

    baseline_scan_id: str
    current_scan_id: str
    new_endpoints: list[Endpoint] = field(default_factory=list)
    removed_endpoints: list[Endpoint] = field(default_factory=list)
    modified_endpoints: list[EndpointChange] = field(default_factory=list)
    new_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "baseline_scan_id": self.baseline_scan_id,
            "current_scan_id": self.current_scan_id,
            "new_endpoints_count": len(self.new_endpoints),
            "removed_endpoints_count": len(self.removed_endpoints),
            "modified_endpoints_count": len(self.modified_endpoints),
            "new_endpoints": [ep.to_dict() for ep in self.new_endpoints],
            "removed_endpoints": [ep.to_dict() for ep in self.removed_endpoints],
            "modified_endpoints": [
                {
                    "endpoint_id": c.endpoint_id,
                    "attribute": c.attribute,
                    "old_value": c.old_value,
                    "new_value": c.new_value,
                }
                for c in self.modified_endpoints
            ],
            "new_findings": [f.to_dict() for f in self.new_findings],
            "resolved_findings": [f.to_dict() for f in self.resolved_findings],
            "findings": [f.to_dict() for f in self.findings],
        }


class BaselineAnalyzer:
    """Analyzes differences between two scan results."""

    def compare(self, baseline: ScanResult, current: ScanResult) -> BaselineDiffResult:
        """Compare baseline scan against current scan."""
        # Key endpoints by protocol + local address + local port
        # For connected TCP, include remote info
        base_map: dict[str, Endpoint] = {ep.endpoint_id: ep for ep in baseline.endpoints}
        curr_map: dict[str, Endpoint] = {ep.endpoint_id: ep for ep in current.endpoints}

        base_keys = set(base_map.keys())
        curr_keys = set(curr_map.keys())

        new_keys = curr_keys - base_keys
        removed_keys = base_keys - curr_keys
        common_keys = curr_keys & base_keys

        new_endpoints = [curr_map[k] for k in sorted(new_keys)]
        removed_endpoints = [base_map[k] for k in sorted(removed_keys)]
        changes: list[EndpointChange] = []

        for k in sorted(common_keys):
            b_ep = base_map[k]
            c_ep = curr_map[k]

            if b_ep.pid != c_ep.pid:
                changes.append(
                    EndpointChange(
                        endpoint_id=k,
                        attribute="pid",
                        old_value=str(b_ep.pid) if b_ep.pid is not None else None,
                        new_value=str(c_ep.pid) if c_ep.pid is not None else None,
                    )
                )

            if b_ep.process_name != c_ep.process_name:
                changes.append(
                    EndpointChange(
                        endpoint_id=k,
                        attribute="process_name",
                        old_value=b_ep.process_name,
                        new_value=c_ep.process_name,
                    )
                )

            if b_ep.state != c_ep.state:
                changes.append(
                    EndpointChange(
                        endpoint_id=k,
                        attribute="state",
                        old_value=b_ep.state,
                        new_value=c_ep.state,
                    )
                )

        # Compare findings
        base_find_keys = {f.finding_id: f for f in baseline.findings}
        curr_find_keys = {f.finding_id: f for f in current.findings}

        new_find_ids = set(curr_find_keys.keys()) - set(base_find_keys.keys())
        resolved_find_ids = set(base_find_keys.keys()) - set(curr_find_keys.keys())

        new_findings = [curr_find_keys[fid] for fid in sorted(new_find_ids)]
        resolved_findings = [base_find_keys[fid] for fid in sorted(resolved_find_ids)]

        # Generate SPI-BASELINE-001 findings for newly observed endpoints
        generated_findings: list[Finding] = []
        for ep in new_endpoints:
            # We assign LOW or MEDIUM based on whether it is a listener on non-loopback
            sev = Severity.MEDIUM if (ep.is_listening() and not ep.is_loopback()) else Severity.LOW
            generated_findings.append(
                Finding(
                    finding_id=f"FIND-BASELINE-001-{ep.endpoint_id}",
                    rule_id="SPI-BASELINE-001",
                    severity=sev,
                    title=f"Phát hiện endpoint mới xuất hiện so với baseline: {ep.endpoint_id}",
                    description=(
                        f"Endpoint {ep.protocol.value} {ep.local_address}:{ep.local_port} "
                        f"(PID {ep.pid or 'N/A'}, tiến trình: '{ep.process_name or 'N/A'}') "
                        "không có trong bản quét baseline trước đó. "
                        "Đây có thể là dịch vụ mới được cài đặt, ứng dụng vừa khởi chạy hoặc cổng mạng phát sinh."
                    ),
                    evidence=[
                        f"Endpoint ID: {ep.endpoint_id}",
                        f"Protocol: {ep.protocol.value}",
                        f"Local Address: {ep.local_address}:{ep.local_port}",
                        f"State: {ep.state or 'N/A'}",
                        f"PID: {ep.pid or 'N/A'}",
                        f"Process Name: {ep.process_name or 'N/A'}",
                        f"Baseline Scan ID: {baseline.scan_id}",
                        f"Current Scan ID: {current.scan_id}",
                    ],
                    affected_endpoints=[ep.endpoint_id],
                    confidence=Confidence.HIGH,
                    limitations=[
                        "Endpoint mới xuất hiện không đồng nghĩa với phần mềm độc hại hay lỗ hổng bảo mật.",
                        "Quản trị viên cần xác minh tiến trình có thuộc phạm vi phần mềm được phê duyệt hay không.",
                    ],
                    recommendation=(
                        "Kiểm tra xem ứng dụng này có được cài đặt/khởi chạy hợp lệ hay không. "
                        "Nếu hợp lệ, cập nhật lại baseline để phản ánh trạng thái chuẩn mới."
                    ),
                )
            )

        return BaselineDiffResult(
            baseline_scan_id=baseline.scan_id,
            current_scan_id=current.scan_id,
            new_endpoints=new_endpoints,
            removed_endpoints=removed_endpoints,
            modified_endpoints=changes,
            new_findings=new_findings,
            resolved_findings=resolved_findings,
            findings=generated_findings,
        )
