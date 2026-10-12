"""Bind and network security rules analyzer.

Implements rules:
- SPI-NET-001: TCP LISTEN on wildcard address (0.0.0.0 or [::])
- SPI-NET-002: TCP service bound to non-loopback address
- SPI-NET-003: Port in sensitive service group
"""

from __future__ import annotations

from spi.config import Confidence, Severity, SPIConfig
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding


class BindAnalyzer:
    """Analyzes endpoint bind addresses, ports, and protocols."""

    def __init__(self, config: SPIConfig | None = None) -> None:
        self.config = config or SPIConfig()

    def analyze(self, endpoints: list[Endpoint]) -> list[Finding]:
        """Run network bind rules across all endpoints."""
        findings: list[Finding] = []

        for ep in endpoints:
            # SPI-NET-001: TCP LISTEN on wildcard
            if ep.is_listening() and ep.is_wildcard_bind():
                findings.append(self._check_wildcard_listen(ep))

            # SPI-NET-002: TCP LISTEN on specific non-loopback IP (not wildcard)
            elif ep.is_listening() and not ep.is_loopback() and not ep.is_wildcard_bind():
                findings.append(self._check_non_loopback_listen(ep))

            # SPI-NET-003: Sensitive port check (applies to LISTEN TCP and open UDP)
            if ep.local_port in self.config.sensitive_ports:
                # Typically report when listening or bound
                if ep.is_listening() or ep.protocol.value == "UDP":
                    findings.append(self._check_sensitive_port(ep))

        return findings

    def _check_wildcard_listen(self, ep: Endpoint) -> Finding:
        port_desc = self.config.sensitive_ports.get(ep.local_port, "Unknown/Custom Service")
        proc_desc = f" ({ep.process_name}, PID {ep.pid})" if ep.process_name else ""
        return Finding(
            finding_id=f"FIND-NET-001-{ep.endpoint_id}",
            rule_id="SPI-NET-001",
            severity=Severity.MEDIUM,
            title=f"TCP LISTEN trên wildcard address ({ep.local_address}:{ep.local_port})",
            description=(
                f"Socket TCP đang lắng nghe trên địa chỉ wildcard {ep.local_address}:{ep.local_port}"
                f"{proc_desc}. Socket này có thể tiếp nhận kết nối đến từ bất kỳ giao diện mạng nào "
                "đang hoạt động trên hệ thống (Ethernet, Wi-Fi, VPN, v.v.)."
            ),
            evidence=[
                f"Protocol: {ep.protocol.value}",
                f"Local Address: {ep.local_address}:{ep.local_port}",
                f"State: {ep.state}",
                f"PID: {ep.pid or 'N/A'}",
                f"Process: {ep.process_name or 'N/A'}",
                f"Known Service: {port_desc}",
            ],
            affected_endpoints=[ep.endpoint_id],
            confidence=Confidence.HIGH,
            limitations=[
                "Không thể kết luận socket có phơi nhiễm Internet công cộng hay không chỉ dựa vào địa chỉ bind.",
                "Tường lửa (Windows Firewall), NAT và thiết bị định tuyến có thể ngăn chặn kết nối từ bên ngoài.",
            ],
            recommendation=(
                "Kiểm tra xem dịch vụ có thực sự cần mở cho toàn bộ mạng hay không. Nếu chỉ dùng cục bộ, "
                "hãy cấu hình ứng dụng bind vào 127.0.0.1 (loopback). Đồng thời kiểm tra Windows Firewall rules."
            ),
        )

    def _check_non_loopback_listen(self, ep: Endpoint) -> Finding:
        proc_desc = f" ({ep.process_name}, PID {ep.pid})" if ep.process_name else ""
        return Finding(
            finding_id=f"FIND-NET-002-{ep.endpoint_id}",
            rule_id="SPI-NET-002",
            severity=Severity.LOW,
            title=f"Dịch vụ bind vào địa chỉ mạng cụ thể không phải loopback ({ep.local_address}:{ep.local_port})",
            description=(
                f"Socket TCP đang lắng nghe trên địa chỉ mạng cụ thể {ep.local_address}:{ep.local_port}"
                f"{proc_desc}. Dịch vụ này có thể truy cập được từ các thiết bị khác trong cùng phân vùng mạng."
            ),
            evidence=[
                f"Protocol: {ep.protocol.value}",
                f"Local Address: {ep.local_address}:{ep.local_port}",
                f"State: {ep.state}",
                f"PID: {ep.pid or 'N/A'}",
                f"Process: {ep.process_name or 'N/A'}",
            ],
            affected_endpoints=[ep.endpoint_id],
            confidence=Confidence.HIGH,
            limitations=[
                "Địa chỉ LAN không đồng nghĩa với việc phơi nhiễm Internet.",
                "Cần kiểm tra ngữ cảnh vận hành và mục đích sử dụng của dịch vụ.",
            ],
            recommendation=(
                "Xác minh nhu cầu sử dụng dịch vụ trên phân vùng mạng đó. Đảm bảo cấu hình xác thực an toàn "
                "và quy tắc tường lửa được giới hạn đúng dải IP được phép truy cập."
            ),
        )

    def _check_sensitive_port(self, ep: Endpoint) -> Finding:
        service_name = self.config.sensitive_ports.get(ep.local_port, "Sensitive")
        proc_str = f" do tiến trình {ep.process_name} (PID {ep.pid})" if ep.process_name else ""
        return Finding(
            finding_id=f"FIND-NET-003-{ep.endpoint_id}",
            rule_id="SPI-NET-003",
            severity=Severity.MEDIUM,
            title=f"Cổng dịch vụ nhạy cảm đang mở: Port {ep.local_port} ({service_name})",
            description=(
                f"Endpoint {ep.protocol.value} {ep.local_address}:{ep.local_port}{proc_str} thuộc danh mục "
                f"cổng dịch vụ nhạy cảm ({service_name}). Các cổng này thường liên quan đến quản trị từ xa, "
                "chia sẻ tệp hoặc hệ quản trị cơ sở dữ liệu."
            ),
            evidence=[
                f"Protocol: {ep.protocol.value}",
                f"Local Address: {ep.local_address}:{ep.local_port}",
                f"Sensitive Service Category: {service_name}",
                f"State: {ep.state or 'N/A'}",
                f"PID: {ep.pid or 'N/A'}",
                f"Process Name: {ep.process_name or 'N/A'}",
                f"Executable Path: {ep.executable_path or 'N/A'}",
                f"Windows Services: {', '.join(ep.service_names) if ep.service_names else 'None'}",
            ],
            affected_endpoints=[ep.endpoint_id],
            confidence=Confidence.HIGH,
            limitations=[
                "Số cổng chỉ là dấu hiệu nhận diện sơ bộ, không phải bằng chứng khẳng định loại ứng dụng hay có lỗ hổng.",
                "Một số ứng dụng nội bộ có thể vô tình sử dụng trùng cổng tiêu chuẩn.",
            ],
            recommendation=(
                f"Kiểm tra xem dịch vụ {service_name} trên cổng {ep.local_port} có thực sự cần thiết "
                "cho máy chủ/máy trạm này không. Nếu không dùng, hãy tắt dịch vụ hoặc chặn cổng tại Windows Firewall."
            ),
        )
