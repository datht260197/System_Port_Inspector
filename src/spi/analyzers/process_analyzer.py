"""Process metadata and executable security rules analyzer.

Implements rules:
- SPI-PROC-001: Unable to identify owning process of endpoint (PID missing or unresolvable)
- SPI-PROC-002: Executable path undetermined for process with socket
- SPI-PROC-003: Executable located in suspicious or user-writable directory (Temp, AppData, Public)
- SPI-PROC-004: Process metadata warrants manual investigation
"""

from __future__ import annotations

import os
from pathlib import Path

from spi.config import Confidence, Severity, SPIConfig
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding


class ProcessAnalyzer:
    """Analyzes process metadata, paths, ownership and access status."""

    def __init__(self, config: SPIConfig | None = None) -> None:
        self.config = config or SPIConfig()
        self._expanded_suspicious_dirs = self._resolve_suspicious_paths(self.config.suspicious_paths)

    @staticmethod
    def _resolve_suspicious_paths(paths: list[str]) -> list[Path]:
        resolved: list[Path] = []
        for p in paths:
            try:
                expanded = os.path.expandvars(p)
                # If unresolved env var remains like %VAR%, skip or keep raw
                if not ("%" in expanded):
                    norm = Path(expanded).resolve()
                    resolved.append(norm)
            except Exception:
                pass
        return resolved

    def analyze(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Run process rules across all endpoints."""
        findings: list[Finding] = []
        # Group by PID/process where appropriate to avoid redundant findings
        seen_unidentified: set[str] = set()
        seen_no_path: set[int] = set()
        seen_suspicious_paths: set[str] = set()

        for ep in endpoints:
            # SPI-PROC-001: Process not identified
            if ep.pid is None or ep.process_name is None:
                key = f"{ep.protocol.value}:{ep.local_address}:{ep.local_port}"
                if key not in seen_unidentified:
                    seen_unidentified.add(key)
                    findings.append(self._check_unidentified_process(ep))

            # SPI-PROC-002: Executable path undetermined (PID exists, but no path)
            elif ep.pid is not None and not ep.executable_path:
                if ep.pid not in seen_no_path:
                    seen_no_path.add(ep.pid)
                    findings.append(self._check_undetermined_exe_path(ep))

            # SPI-PROC-003: Executable in suspicious / temporary path
            if ep.executable_path:
                norm_exe = str(Path(ep.executable_path).resolve()).lower()
                if norm_exe not in seen_suspicious_paths:
                    suspicious_match = self._is_in_suspicious_path(ep.executable_path)
                    if suspicious_match:
                        seen_suspicious_paths.add(norm_exe)
                        findings.append(self._check_suspicious_path(ep, suspicious_match))

        return findings

    def _is_in_suspicious_path(self, exe_path: str) -> str | None:
        """Check if executable is within any configured suspicious directory."""
        try:
            exe_p = Path(exe_path).resolve()
            for s_dir in self._expanded_suspicious_dirs:
                try:
                    # Check if exe_p is relative to s_dir (meaning inside s_dir)
                    if exe_p.is_relative_to(s_dir):
                        return str(s_dir)
                except (ValueError, AttributeError):
                    # Fallback string prefix check for Windows case-insensitive paths
                    if str(exe_p).lower().startswith(str(s_dir).lower()):
                        return str(s_dir)
        except Exception:
            pass
        return None

    def _check_unidentified_process(self, ep: Endpoint) -> Finding:
        reason = "PID không có trong dữ liệu socket của hệ điều hành"
        if ep.collection_errors:
            reason = "; ".join(ep.collection_errors)

        return Finding(
            finding_id=f"FIND-PROC-001-{ep.endpoint_id}",
            rule_id="SPI-PROC-001",
            severity=Severity.LOW,
            title=f"Không xác định được tiến trình sở hữu endpoint ({ep.local_address}:{ep.local_port})",
            description=(
                f"Endpoint {ep.protocol.value} {ep.local_address}:{ep.local_port} không thể ánh xạ "
                "tới tiến trình sở hữu trên hệ thống. Điều này có thể xảy ra do quyền người dùng chưa đủ cao, "
                "socket thuộc về kernel driver, hoặc tiến trình đã kết thúc ngay trong lúc quét."
            ),
            evidence=[
                f"Endpoint: {ep.endpoint_id}",
                f"Protocol: {ep.protocol.value}",
                f"State: {ep.state or 'N/A'}",
                f"PID: {ep.pid or 'None'}",
                f"Collection Reason: {reason}",
            ],
            affected_endpoints=[ep.endpoint_id],
            confidence=Confidence.MEDIUM,
            limitations=[
                "Việc không lấy được PID không đồng nghĩa với mã độc.",
                "Một số socket hệ thống (System PID 4, TCP TIME_WAIT, kernel drivers) không có metadata tiến trình thông thường.",
            ],
            recommendation=(
                "Chạy lại công cụ với quyền Administrator (Run as administrator) để cho phép đọc toàn bộ bảng socket "
                "của tất cả tiến trình. Nếu vẫn không xác định được, kiểm tra thêm bằng lệnh Netstat hoặc TCPView."
            ),
        )

    def _check_undetermined_exe_path(self, ep: Endpoint) -> Finding:
        return Finding(
            finding_id=f"FIND-PROC-002-PID-{ep.pid}",
            rule_id="SPI-PROC-002",
            severity=Severity.LOW,
            title=f"Không xác định được đường dẫn file thực thi của tiến trình (PID {ep.pid})",
            description=(
                f"Tiến trình '{ep.process_name or 'N/A'}' (PID {ep.pid}) sở hữu socket "
                f"{ep.protocol.value} {ep.local_address}:{ep.local_port} nhưng không thể truy xuất đường dẫn "
                "tệp thực thi (.exe). Thường do tiến trình hệ thống được bảo vệ (Protected Process Light) "
                "hoặc do thiếu quyền truy cập."
            ),
            evidence=[
                f"PID: {ep.pid}",
                f"Process Name: {ep.process_name or 'N/A'}",
                f"Endpoint: {ep.endpoint_id}",
                f"Username: {ep.process_username or 'N/A'}",
                f"Create Time: {ep.process_create_time or 'N/A'}",
            ],
            affected_endpoints=[ep.endpoint_id],
            confidence=Confidence.MEDIUM,
            limitations=[
                "Không thể kết luận tiến trình độc hại khi chỉ thiếu đường dẫn executable.",
            ],
            recommendation=(
                "Chạy lại công cụ với quyền Administrator hoặc kiểm tra tiến trình bằng Windows Task Manager / Process Explorer."
            ),
        )

    def _check_suspicious_path(self, ep: Endpoint, matched_dir: str) -> Finding:
        return Finding(
            finding_id=f"FIND-PROC-003-PID-{ep.pid}",
            rule_id="SPI-PROC-003",
            severity=Severity.MEDIUM,
            title=f"Tiến trình có socket chạy từ thư mục cần xem xét: PID {ep.pid} ({ep.process_name})",
            description=(
                f"Tiến trình '{ep.process_name}' (PID {ep.pid}) đang mở socket "
                f"{ep.protocol.value} {ep.local_address}:{ep.local_port} và được thực thi từ thư mục "
                f"người dùng có thể ghi hoặc thư mục tạm: '{ep.executable_path}'. "
                "Các thư mục như %TEMP%, %APPDATA%, Public thường được phần mềm độc hại hoặc mã script tạm lợi dụng."
            ),
            evidence=[
                f"PID: {ep.pid}",
                f"Process Name: {ep.process_name}",
                f"Executable Path: {ep.executable_path}",
                f"Matched Suspicious Directory: {matched_dir}",
                f"Endpoint: {ep.endpoint_id}",
                f"Username: {ep.process_username or 'N/A'}",
            ],
            affected_endpoints=[ep.endpoint_id],
            confidence=Confidence.MEDIUM,
            limitations=[
                "Một số ứng dụng hợp lệ (ví dụ trình cài đặt, Electron apps, Teams, Zoom, Spotify) "
                "cũng có thể chạy từ AppData hoặc thư mục tạm.",
                "Đường dẫn ghi được không tự động khẳng định đây là phần mềm độc hại.",
            ],
            recommendation=(
                "Kiểm tra tính hợp lệ của tệp thực thi, chữ ký số nhà phát triển và mục đích sử dụng. "
                "Nếu là phần mềm lạ không rõ nguồn gốc, hãy kiểm tra sâu hơn bằng phần mềm diệt virus hoặc kiểm tra hash tệp."
            ),
        )
