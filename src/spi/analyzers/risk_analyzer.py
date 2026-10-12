"""Main RiskAnalyzer coordinator.

Combines BindAnalyzer, ProcessAnalyzer, and additional rules:
- SPI-SVC-001: Listener associated with Windows Service
- SPI-COLLECT-001: Collection incomplete or permissions restricted
"""

from __future__ import annotations

import logging

from spi.analyzers.bind_analyzer import BindAnalyzer
from spi.analyzers.process_analyzer import ProcessAnalyzer
from spi.config import Confidence, Severity, SPIConfig
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding

logger = logging.getLogger(__name__)


class RiskAnalyzer:
    """Orchestrates security and configuration risk analysis on scanned endpoints."""

    def __init__(self, config: SPIConfig | None = None) -> None:
        self.config = config or SPIConfig()
        self.bind_analyzer = BindAnalyzer(self.config)
        self.process_analyzer = ProcessAnalyzer(self.config)

    def analyze(
        self,
        endpoints: list[Endpoint],
        collector_errors: list[str] | None = None,
        is_admin: bool = False,
    ) -> list[Finding]:
        """Analyze all endpoints and return a list of findings."""
        findings: list[Finding] = []

        # 1. Bind rules
        findings.extend(self.bind_analyzer.analyze(endpoints))

        # 2. Process rules
        findings.extend(self.process_analyzer.analyze(endpoints))

        # 3. SPI-SVC-001: Windows Services associated with listeners
        findings.extend(self._analyze_services(endpoints))

        # 4. SPI-COLLECT-001: Collection limitations / errors
        if collector_errors or not is_admin:
            findings.extend(self._analyze_collection_integrity(collector_errors or [], is_admin, endpoints))

        logger.info("Risk analysis complete: %d findings identified", len(findings))
        return findings

    def _analyze_services(self, endpoints: list[Endpoint]) -> list[Finding]:
        findings: list[Finding] = []
        seen_pid_services: set[int] = set()

        for ep in endpoints:
            if not ep.is_listening() and ep.protocol.value != "UDP":
                continue
            if not ep.service_names or ep.pid is None:
                continue

            if ep.pid in seen_pid_services:
                continue
            seen_pid_services.add(ep.pid)

            is_shared_host = len(ep.service_names) > 1
            if is_shared_host:
                desc = (
                    f"Tiến trình PID {ep.pid} ({ep.process_name or 'N/A'}) đang host đồng thời "
                    f"{len(ep.service_names)} Windows Services: {', '.join(ep.service_names)}. "
                    "Do tiến trình dùng chung (như svchost.exe), không thể gán socket riêng biệt "
                    "cho một service duy nhất mà không có dữ liệu truy vết nội bộ."
                )
            else:
                svc_name = ep.service_names[0]
                desc = (
                    f"Endpoint đang lắng nghe được quản lý bởi Windows Service: '{svc_name}' "
                    f"(PID {ep.pid}, tiến trình: {ep.process_name or 'N/A'})."
                )

            findings.append(
                Finding(
                    finding_id=f"FIND-SVC-001-PID-{ep.pid}",
                    rule_id="SPI-SVC-001",
                    severity=Severity.INFO,
                    title=f"Endpoint gắn liền với Windows Service (PID {ep.pid}: {', '.join(ep.service_names[:3])})",
                    description=desc,
                    evidence=[
                        f"PID: {ep.pid}",
                        f"Process Name: {ep.process_name or 'N/A'}",
                        f"Services: {', '.join(ep.service_names)}",
                        f"Endpoint: {ep.endpoint_id}",
                    ],
                    affected_endpoints=[ep.endpoint_id],
                    confidence=Confidence.HIGH,
                    limitations=[
                        "Khi nhiều service cùng chia sẻ một process host (ví dụ svchost), "
                        "danh sách dịch vụ chỉ mang tính chất liên kết tiến trình, chưa phân tách được từng socket con.",
                    ],
                    recommendation=(
                        "Tra cứu trạng thái và cấu hình của các service bằng lệnh 'Get-Service' hoặc services.msc."
                    ),
                )
            )

        return findings

    def _analyze_collection_integrity(
        self,
        errors: list[str],
        is_admin: bool,
        endpoints: list[Endpoint],
    ) -> list[Finding]:
        findings: list[Finding] = []

        unidentified_count = sum(1 for ep in endpoints if ep.pid is None or ep.process_name is None)

        if errors or not is_admin:
            evidence_items = []
            if not is_admin:
                evidence_items.append("Quyền hiện tại: Người dùng tiêu chuẩn (Non-Administrator).")
            if errors:
                evidence_items.extend([f"Lỗi collector: {err}" for err in errors[:5]])
            if unidentified_count > 0:
                evidence_items.append(f"Số endpoint chưa xác định được tiến trình: {unidentified_count}")

            findings.append(
                Finding(
                    finding_id="FIND-COLLECT-001-INTEGRITY",
                    rule_id="SPI-COLLECT-001",
                    severity=Severity.LOW,
                    title="Kết quả thu thập dữ liệu chưa hoàn chỉnh hoặc bị giới hạn quyền",
                    description=(
                        "Công cụ ghi nhận một số giới hạn trong quá trình thu thập thông tin mạng và tiến trình. "
                        + ("Khi chạy với quyền người dùng thông thường, hệ thống Windows không cho phép đọc "
                           "đầy đủ PID và metadata của các tiến trình thuộc tài khoản người dùng khác hoặc System. "
                           if not is_admin else "")
                        + (f"Có {len(errors)} lỗi được ghi nhận trong quá trình truy vấn." if errors else "")
                    ),
                    evidence=evidence_items,
                    affected_endpoints=[ep.endpoint_id for ep in endpoints if ep.pid is None][:10],
                    confidence=Confidence.HIGH,
                    limitations=[
                        "Báo cáo này không phản ánh toàn diện 100% chi tiết tiến trình nếu chạy thiếu quyền Administrator.",
                    ],
                    recommendation=(
                        "Để có kết quả kiểm kê đầy đủ nhất, hãy chạy lại lệnh trong Command Prompt hoặc PowerShell "
                        "với quyền quản trị viên ('Run as administrator')."
                    ),
                )
            )

        return findings
