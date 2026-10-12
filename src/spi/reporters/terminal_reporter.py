"""Terminal reporter using Rich for human-friendly interactive output."""

from __future__ import annotations

from rich.box import ROUNDED
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from spi.analyzers.baseline_analyzer import BaselineDiffResult
from spi.config import Severity
from spi.models.endpoint import Endpoint
from spi.models.finding import Finding
from spi.models.scan_result import ScanResult


class TerminalReporter:
    """Renders scan results, tables, and diagnostics to the terminal."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    # ----------------------------------------------------------------------
    # Scan overview & summary
    # ----------------------------------------------------------------------

    def render_scan_summary(self, result: ScanResult) -> None:
        """Display top-level scan metadata and summary statistics."""
        admin_badge = "[bold green]YES[/bold green]" if result.is_administrator else "[bold yellow]NO (Standard User)[/bold yellow]"
        status_color = "green" if result.overall_collection_status.value == "complete" else "yellow"

        # Findings breakdown by severity
        sev_parts = []
        for sev in [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            count = result.summary.findings_by_severity.get(sev.value, 0)
            if count > 0:
                color = self._severity_color(sev)
                sev_parts.append(f"[{color}]{sev.value}: {count}[/{color}]")

        findings_summary = " | ".join(sev_parts) if sev_parts else "[green]Không có cảnh báo[/green]"

        summary_lines = [
            f"[bold]Scan ID:[/bold] {result.scan_id}  |  [bold]Host:[/bold] {result.hostname}  |  [bold]OS:[/bold] {result.os_version}",
            f"[bold]Bắt đầu:[/bold] {result.scan_started_at}  |  [bold]Hoàn tất:[/bold] {result.scan_completed_at or 'In progress'}",
            f"[bold]Quyền Quản trị viên (Admin):[/bold] {admin_badge}  |  [bold]Trạng thái thu thập:[/bold] [{status_color}]{result.overall_collection_status.value.upper()}[/{status_color}]",
            "----------------------------------------------------------------------",
            f"• Tổng số Endpoint: [bold cyan]{result.summary.total_endpoints}[/bold cyan]   • TCP LISTEN: [bold green]{result.summary.tcp_listen}[/bold green]   • TCP ESTABLISHED: [bold]{result.summary.tcp_established}[/bold]   • UDP: [bold blue]{result.summary.udp_endpoints}[/bold blue]",
            f"• Số Process xác định: [bold]{result.summary.unique_pids}[/bold]   • Endpoint chưa rõ Process: [bold yellow]{result.summary.unidentified_endpoints}[/bold yellow]   • Lỗi thu thập: [bold red]{result.summary.collection_errors}[/bold red]",
            f"• Phát hiện rủi ro (Findings): {findings_summary}",
        ]

        self.console.print(
            Panel(
                "\n".join(summary_lines),
                title="[bold blue]SYSTEM PORT INSPECTOR — KẾT QUẢ QUÉT[/bold blue]",
                box=ROUNDED,
                expand=False,
            )
        )

    # ----------------------------------------------------------------------
    # Endpoints Table
    # ----------------------------------------------------------------------

    def render_endpoints_table(
        self,
        endpoints: list[Endpoint],
        findings: list[Finding] | None = None,
        title: str = "Danh sách Socket & Cổng Mạng",
        max_rows: int | None = None,
    ) -> None:
        """Render endpoints table with Protocol, Local Address, Port, State, PID, Process, Service, Risk."""
        # Precompute highest risk per endpoint
        risk_map: dict[str, Severity] = {}
        if findings:
            for f in findings:
                for ep_id in f.affected_endpoints:
                    current_sev = risk_map.get(ep_id)
                    if current_sev is None or f.severity > current_sev:
                        risk_map[ep_id] = f.severity

        table = Table(title=title, box=ROUNDED, show_header=True, header_style="bold magenta")
        table.add_column("Proto", style="cyan", width=6)
        table.add_column("Local Address", style="white", min_width=15)
        table.add_column("Port", justify="right", style="bold yellow", width=7)
        table.add_column("State", style="green", width=12)
        table.add_column("PID", justify="right", style="white", width=7)
        table.add_column("Process", style="bold white", min_width=16)
        table.add_column("Windows Service", style="dim", min_width=16)
        table.add_column("Risk", justify="center", width=8)

        displayed = endpoints[:max_rows] if max_rows else endpoints
        for ep in displayed:
            proto_text = ep.protocol.value
            state_text = ep.state or "-"
            if state_text == "LISTEN":
                state_styled = f"[bold green]{state_text}[/bold green]"
            elif state_text == "ESTABLISHED":
                state_styled = f"[cyan]{state_text}[/cyan]"
            else:
                state_styled = state_text

            pid_str = str(ep.pid) if ep.pid is not None else "[dim]?[/dim]"
            proc_str = ep.process_name or "[dim]N/A[/dim]"
            svc_str = ", ".join(ep.service_names) if ep.service_names else "-"
            if len(svc_str) > 22:
                svc_str = svc_str[:19] + "..."

            risk_sev = risk_map.get(ep.endpoint_id)
            if risk_sev:
                risk_styled = f"[{self._severity_color(risk_sev)}]{risk_sev.value}[/{self._severity_color(risk_sev)}]"
            else:
                risk_styled = "[dim]-[/dim]"

            table.add_row(
                proto_text,
                ep.local_address,
                str(ep.local_port),
                state_styled,
                pid_str,
                proc_str,
                svc_str,
                risk_styled,
            )

        self.console.print(table)
        if max_rows and len(endpoints) > max_rows:
            self.console.print(f"[dim](Đã hiển thị {max_rows}/{len(endpoints)} endpoints...)[/dim]")

    # ----------------------------------------------------------------------
    # Findings Details
    # ----------------------------------------------------------------------

    def render_findings(self, findings: list[Finding]) -> None:
        """Render detailed finding explanations."""
        if not findings:
            self.console.print("\n[bold green]✓ Không phát hiện rủi ro bảo mật đáng chú ý.[/bold green]\n")
            return

        self.console.print(f"\n[bold yellow]CÁC ĐIỂM CẦN KIỂM TRA BẢO MẬT ({len(findings)} findings):[/bold yellow]\n")

        for f in findings:
            sev_color = self._severity_color(f.severity)
            header = f"[{sev_color} bold][{f.severity.value}][/] [bold]{f.rule_id}[/bold]: {f.title}"
            
            body = Text()
            body.append(f"{f.description}\n\n", style="white")
            
            if f.evidence:
                body.append("Bằng chứng thu thập được:\n", style="bold underline")
                for ev in f.evidence:
                    body.append(f"  • {ev}\n", style="cyan")
                body.append("\n")

            if f.limitations:
                body.append("Giới hạn phân tích:\n", style="bold dim")
                for lim in f.limitations:
                    body.append(f"  • {lim}\n", style="dim")
                body.append("\n")

            if f.recommendation:
                body.append(f"Khuyến nghị xử lý: {f.recommendation}\n", style="bold green")

            self.console.print(
                Panel(
                    body,
                    title=header,
                    border_style=sev_color,
                    box=ROUNDED,
                    expand=False,
                )
            )

    # ----------------------------------------------------------------------
    # Baseline Diff
    # ----------------------------------------------------------------------

    def render_diff(self, diff: BaselineDiffResult) -> None:
        """Display baseline differences."""
        self.console.print(
            Panel(
                f"[bold]Baseline Scan ID:[/bold] {diff.baseline_scan_id}\n"
                f"[bold]Current Scan ID:[/bold] {diff.current_scan_id}\n"
                f"• Endpoint mới: [bold green]+{len(diff.new_endpoints)}[/bold green]   "
                f"• Endpoint đã đóng: [bold red]-{len(diff.removed_endpoints)}[/bold red]   "
                f"• Endpoint thay đổi thuộc tính: [bold yellow]{len(diff.modified_endpoints)}[/bold yellow]",
                title="[bold magenta]BASELINE COMPARISON RESULT[/bold magenta]",
                box=ROUNDED,
            )
        )

        if diff.new_endpoints:
            self.render_endpoints_table(
                diff.new_endpoints,
                title="[bold green]+ Endpoint Mới Xuất Hiện So Với Baseline[/bold green]",
            )

        if diff.removed_endpoints:
            self.render_endpoints_table(
                diff.removed_endpoints,
                title="[bold red]- Endpoint Đã Biến Mất So Với Baseline[/bold red]",
            )

        if diff.modified_endpoints:
            t = Table(title="[bold yellow]Thay Đổi Thuộc Tính Endpoint[/bold yellow]", box=ROUNDED)
            t.add_column("Endpoint ID", style="cyan")
            t.add_column("Thuộc tính", style="yellow")
            t.add_column("Giá trị Cũ (Baseline)", style="red")
            t.add_column("Giá trị Mới (Current)", style="green")
            for c in diff.modified_endpoints:
                t.add_row(c.endpoint_id, c.attribute, c.old_value or "-", c.new_value or "-")
            self.console.print(t)

        if diff.findings:
            self.render_findings(diff.findings)

    # ----------------------------------------------------------------------
    # Doctor table
    # ----------------------------------------------------------------------

    def render_doctor(self, diagnostics: list[dict[str, str | bool]]) -> None:
        """Display system and environment diagnostics table."""
        table = Table(title="System Port Inspector — Kiểm Tra Môi Trường (Doctor)", box=ROUNDED)
        table.add_column("Thành phần kiểm tra", style="bold white", min_width=25)
        table.add_column("Trạng thái", justify="center", width=12)
        table.add_column("Chi tiết", style="dim", min_width=35)

        for d in diagnostics:
            ok = d.get("ok", False)
            status_text = "[bold green]OK[/bold green]" if ok else "[bold yellow]CẢNH BÁO[/bold yellow]"
            table.add_row(str(d.get("item", "")), status_text, str(d.get("detail", "")))

        self.console.print(table)

    @staticmethod
    def _severity_color(severity: Severity) -> str:
        match severity:
            case Severity.HIGH:
                return "red"
            case Severity.MEDIUM:
                return "yellow"
            case Severity.LOW:
                return "blue"
            case Severity.INFO:
                return "green"
