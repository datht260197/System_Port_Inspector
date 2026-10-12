"""Command Line Interface for System Port Inspector (SPI) using Typer."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from spi import __app_name__, __version__
from spi.config import ExitCode, ReportFormat, Severity, SPIConfig
from spi.models.endpoint import Endpoint
from spi.reporters.csv_reporter import CSVReporter
from spi.reporters.html_reporter import HTMLReporter
from spi.reporters.json_reporter import JSONReporter
from spi.reporters.terminal_reporter import TerminalReporter
from spi.services.baseline_service import BaselineService
from spi.services.scan_service import ScanService
from spi.utils.errors import BaselineError, ReportError
from spi.utils.logging_config import setup_logging
from spi.utils.permissions import check_write_permission, is_administrator

# Reconfigure std streams for Unicode on Windows console
if sys.platform == "win32":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

app = typer.Typer(
    name="spi",
    help=(
        "System Port Inspector (SPI) — Công cụ kiểm kê port, xác định tiến trình/dịch vụ "
        "và phân tích rủi ro cấu hình mạng trên Windows 10/11."
    ),
    add_completion=False,
    no_args_is_help=True,
)

console = Console()
reporter = TerminalReporter(console)


def version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold cyan]{__app_name__}[/bold cyan] phiên bản [bold green]{__version__}[/bold green]")
        raise typer.Exit(code=ExitCode.SUCCESS.value)


@app.callback()
def main_callback(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            "-v",
            help="Hiển thị phiên bản ứng dụng và thoát.",
            callback=version_callback,
            is_eager=True,
        ),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", help="Bật ghi nhật ký chi tiết (DEBUG mode)."),
    ] = False,
) -> None:
    """System Port Inspector — CLI quản trị mạng & socket an toàn."""
    setup_logging(verbose=verbose)


# ---------------------------------------------------------------------------
# Command: scan
# ---------------------------------------------------------------------------

@app.command(
    name="scan",
    help=(
        "Quét toàn bộ TCP/UDP endpoints, nhận diện tiến trình/dịch vụ và phân tích rủi ro.\n\n"
        "Ví dụ:\n"
        "  spi scan\n"
        "  spi scan --format json --output reports/scan.json\n"
        "  spi scan --format html --output reports/scan.html --overwrite\n"
    ),
)
def scan_cmd(
    format: Annotated[
        Optional[list[ReportFormat]],
        typer.Option("--format", "-f", help="Định dạng xuất báo cáo (json, csv, html, terminal)."),
    ] = None,
    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Đường dẫn tệp hoặc thư mục lưu báo cáo."),
    ] = None,
    overwrite: Annotated[
        bool,
        typer.Option("--overwrite", help="Ghi đè tệp báo cáo nếu đã tồn tại."),
    ] = False,
    severity_threshold: Annotated[
        Severity,
        typer.Option(
            "--severity-threshold",
            help="Ngưỡng mức độ rủi ro tối thiểu để trả mã thoát 4 (mặc định: MEDIUM).",
        ),
    ] = Severity.MEDIUM,
) -> None:
    try:
        service = ScanService()
        if console.is_terminal:
            with console.status("[bold cyan]Đang kiểm kê socket, tiến trình và Windows Services...[/bold cyan]"):
                result = service.run_scan()
        else:
            result = service.run_scan()

        # Display terminal report
        reporter.render_scan_summary(result)
        reporter.render_endpoints_table(result.endpoints, findings=result.findings, max_rows=30)
        reporter.render_findings(result.findings)

        # Handle file exports
        formats = format or []
        if output and not formats:
            # Auto-infer format from file extension if provided
            ext = output.suffix.lower()
            if ext == ".json":
                formats = [ReportFormat.JSON]
            elif ext == ".csv":
                formats = [ReportFormat.CSV]
            elif ext in (".html", ".htm"):
                formats = [ReportFormat.HTML]
            else:
                formats = [ReportFormat.JSON]

        saved_files: list[str] = []
        for fmt in formats:
            match fmt:
                case ReportFormat.JSON:
                    if output and output.suffix.lower() == ".json":
                        out_path = output
                    elif output and not output.suffix:
                        out_path = output / f"scan_{result.scan_id}.json"
                    elif output:
                        out_path = output.with_suffix(".json")
                    else:
                        out_path = Path("reports") / f"scan_{result.scan_id}.json"

                    j_rep = JSONReporter()
                    p = j_rep.export(result, out_path, overwrite=overwrite)
                    saved_files.append(f"JSON: {p}")

                case ReportFormat.CSV:
                    if output and output.suffix.lower() == ".csv":
                        out_path = output
                    elif output and not output.suffix:
                        out_path = output / f"scan_{result.scan_id}.csv"
                    elif output:
                        out_path = output.with_suffix(".csv")
                    else:
                        out_path = Path("reports") / f"scan_{result.scan_id}.csv"

                    c_rep = CSVReporter()
                    ep_f, find_f = c_rep.export(result, out_path, overwrite=overwrite)
                    saved_files.append(f"CSV Endpoints: {ep_f}")
                    saved_files.append(f"CSV Findings: {find_f}")

                case ReportFormat.HTML:
                    if output and output.suffix.lower() in (".html", ".htm"):
                        out_path = output
                    elif output and not output.suffix:
                        out_path = output / f"scan_{result.scan_id}.html"
                    elif output:
                        out_path = output.with_suffix(".html")
                    else:
                        out_path = Path("reports") / f"scan_{result.scan_id}.html"

                    h_rep = HTMLReporter()
                    p = h_rep.export(result, out_path, overwrite=overwrite)
                    saved_files.append(f"HTML: {p}")

                case ReportFormat.TERMINAL:
                    pass

        if saved_files:
            console.print("\n[bold green]Đã xuất báo cáo thành công:[/bold green]")
            for f in saved_files:
                console.print(f"  • {f}")

        # Determine Exit Code
        if result.overall_collection_status.value == "unavailable":
            raise typer.Exit(code=ExitCode.COLLECTION_FAILED.value)

        # Check findings above threshold
        has_above_thresh = any(f.severity >= severity_threshold for f in result.findings)
        if has_above_thresh:
            raise typer.Exit(code=ExitCode.FINDINGS_ABOVE_THRESHOLD.value)

        raise typer.Exit(code=ExitCode.SUCCESS.value)

    except ReportError as exc:
        console.print(f"[bold red]Lỗi xuất báo cáo:[/bold red] {exc}")
        raise typer.Exit(code=ExitCode.RUNTIME_ERROR.value)
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[bold red]Lỗi thực thi quét:[/bold red] {exc}")
        logging.getLogger(__name__).exception("Scan failed")
        raise typer.Exit(code=ExitCode.RUNTIME_ERROR.value)


# ---------------------------------------------------------------------------
# Command: ports
# ---------------------------------------------------------------------------

@app.command(
    name="ports",
    help=(
        "Liệt kê và lọc các cổng mạng theo trạng thái, số port, giao thức hoặc tên tiến trình.\n\n"
        "Ví dụ:\n"
        "  spi ports --state LISTEN\n"
        "  spi ports --port 8080 --port 3306\n"
        "  spi ports --protocol TCP --port 443\n"
        "  spi ports --process-name chrome\n"
    ),
)
def ports_cmd(
    state: Annotated[
        Optional[str],
        typer.Option("--state", "-s", help="Lọc theo trạng thái TCP (ví dụ: LISTEN, ESTABLISHED)."),
    ] = None,
    port: Annotated[
        Optional[list[int]],
        typer.Option("--port", "-p", help="Lọc theo một hoặc nhiều cổng cụ thể."),
    ] = None,
    protocol: Annotated[
        Optional[str],
        typer.Option("--protocol", help="Lọc theo giao thức (TCP hoặc UDP)."),
    ] = None,
    process_name: Annotated[
        Optional[str],
        typer.Option("--process-name", help="Lọc theo tên tiến trình (không phân biệt chữ hoa/thường)."),
    ] = None,
) -> None:
    try:
        service = ScanService()
        if console.is_terminal:
            with console.status("[bold cyan]Đang thu thập danh sách port...[/bold cyan]"):
                result = service.run_scan()
        else:
            result = service.run_scan()

        filtered = result.endpoints

        if state:
            state_upper = state.upper()
            filtered = [ep for ep in filtered if ep.state and ep.state.upper() == state_upper]

        if port:
            port_set = set(port)
            filtered = [ep for ep in filtered if ep.local_port in port_set]

        if protocol:
            proto_upper = protocol.upper()
            filtered = [ep for ep in filtered if ep.protocol.value == proto_upper]

        if process_name:
            pn_lower = process_name.lower()
            filtered = [
                ep for ep in filtered
                if ep.process_name and pn_lower in ep.process_name.lower()
            ]

        title = f"Danh sách Socket đã lọc (Tổng: {len(filtered)})"
        reporter.render_endpoints_table(filtered, findings=result.findings, title=title)
        raise typer.Exit(code=ExitCode.SUCCESS.value)

    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[bold red]Lỗi khi lọc ports:[/bold red] {exc}")
        raise typer.Exit(code=ExitCode.RUNTIME_ERROR.value)


# ---------------------------------------------------------------------------
# Command: processes
# ---------------------------------------------------------------------------

@app.command(
    name="processes",
    help=(
        "Hiển thị danh sách tiến trình đang mở socket mạng.\n\n"
        "Ví dụ:\n"
        "  spi processes\n"
        "  spi processes --pid 1234\n"
    ),
)
def processes_cmd(
    pid: Annotated[
        Optional[int],
        typer.Option("--pid", help="Lọc theo PID cụ thể."),
    ] = None,
    name: Annotated[
        Optional[str],
        typer.Option("--name", help="Lọc theo tên tiến trình."),
    ] = None,
) -> None:
    try:
        service = ScanService()
        if console.is_terminal:
            with console.status("[bold cyan]Đang thu thập thông tin tiến trình...[/bold cyan]"):
                result = service.run_scan()
        else:
            result = service.run_scan()

        filtered = result.endpoints
        if pid is not None:
            filtered = [ep for ep in filtered if ep.pid == pid]
        if name:
            name_lower = name.lower()
            filtered = [
                ep for ep in filtered
                if ep.process_name and name_lower in ep.process_name.lower()
            ]

        title = f"Danh sách Tiến trình sở hữu Socket (Khớp: {len(filtered)})"
        reporter.render_endpoints_table(filtered, findings=result.findings, title=title)
        raise typer.Exit(code=ExitCode.SUCCESS.value)

    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[bold red]Lỗi khi tra cứu processes:[/bold red] {exc}")
        raise typer.Exit(code=ExitCode.RUNTIME_ERROR.value)


# ---------------------------------------------------------------------------
# Command: analyze
# ---------------------------------------------------------------------------

@app.command(
    name="analyze",
    help=(
        "Chạy phân tích rủi ro bảo mật trên các socket hiện thời.\n\n"
        "Ví dụ:\n"
        "  spi analyze\n"
        "  spi analyze --severity MEDIUM\n"
    ),
)
def analyze_cmd(
    severity: Annotated[
        Severity,
        typer.Option("--severity", help="Ngưỡng mức độ rủi ro tối thiểu cần hiển thị."),
    ] = Severity.INFO,
) -> None:
    try:
        service = ScanService()
        if console.is_terminal:
            with console.status("[bold cyan]Đang phân tích rủi ro cấu hình mạng...[/bold cyan]"):
                result = service.run_scan()
        else:
            result = service.run_scan()

        filtered_findings = [f for f in result.findings if f.severity >= severity]
        reporter.render_scan_summary(result)
        reporter.render_findings(filtered_findings)

        has_above_thresh = any(f.severity >= Severity.MEDIUM for f in filtered_findings)
        if has_above_thresh:
            raise typer.Exit(code=ExitCode.FINDINGS_ABOVE_THRESHOLD.value)

        raise typer.Exit(code=ExitCode.SUCCESS.value)

    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[bold red]Lỗi phân tích:[/bold red] {exc}")
        raise typer.Exit(code=ExitCode.RUNTIME_ERROR.value)


# ---------------------------------------------------------------------------
# Command: diff
# ---------------------------------------------------------------------------

@app.command(
    name="diff",
    help=(
        "So sánh báo cáo hiện tại với một baseline JSON trước đó để tìm thay đổi.\n\n"
        "Ví dụ:\n"
        "  spi diff --baseline reports/before.json --current reports/after.json\n"
    ),
)
def diff_cmd(
    baseline: Annotated[
        Path,
        typer.Option("--baseline", "-b", help="Đường dẫn tệp báo cáo JSON baseline."),
    ],
    current: Annotated[
        Path,
        typer.Option("--current", "-c", help="Đường dẫn tệp báo cáo JSON hiện tại."),
    ],
) -> None:
    try:
        b_service = BaselineService()
        diff_res = b_service.diff_files(baseline, current)
        reporter.render_diff(diff_res)
        raise typer.Exit(code=ExitCode.SUCCESS.value)

    except BaselineError as exc:
        console.print(f"[bold red]Lỗi so sánh baseline:[/bold red] {exc}")
        raise typer.Exit(code=ExitCode.CLI_ERROR.value)
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[bold red]Lỗi thực thi diff:[/bold red] {exc}")
        raise typer.Exit(code=ExitCode.RUNTIME_ERROR.value)


# ---------------------------------------------------------------------------
# Command: doctor
# ---------------------------------------------------------------------------

@app.command(
    name="doctor",
    help="Kiểm tra môi trường hệ thống, quyền hạn và tính sẵn sàng của công cụ.",
)
def doctor_cmd() -> None:
    import platform
    import psutil

    diagnostics: list[dict[str, str | bool]] = []

    # 1. Python version
    py_ver = sys.version.split()[0]
    py_ok = sys.version_info >= (3, 12)
    diagnostics.append({
        "item": "Phiên bản Python",
        "ok": py_ok,
        "detail": f"{py_ver} (Yêu cầu >= 3.12)",
    })

    # 2. Operating System
    os_name = platform.system()
    is_win = sys.platform == "win32"
    diagnostics.append({
        "item": "Hệ điều hành Windows",
        "ok": is_win,
        "detail": f"{os_name} {platform.release()} ({platform.version()})",
    })

    # 3. Privileges
    admin = is_administrator()
    diagnostics.append({
        "item": "Quyền Quản trị viên (Admin)",
        "ok": admin,
        "detail": "Elevated (Admin)" if admin else "Standard User (Một số PID sẽ bị giới hạn)",
    })

    # 4. Network Connections Query
    net_ok = False
    net_detail = ""
    try:
        conns = psutil.net_connections(kind="all")
        net_ok = True
        net_detail = f"Khả dụng (Đọc được {len(conns)} kết nối)"
    except Exception as exc:
        net_detail = f"Lỗi: {exc}"
    diagnostics.append({
        "item": "Truy vấn Socket/Netstat (psutil)",
        "ok": net_ok,
        "detail": net_detail,
    })

    # 5. Process Query
    proc_ok = False
    proc_detail = ""
    try:
        count = sum(1 for _ in psutil.process_iter(['pid', 'name']))
        proc_ok = True
        proc_detail = f"Khả dụng (Nhận diện {count} tiến trình)"
    except Exception as exc:
        proc_detail = f"Lỗi: {exc}"
    diagnostics.append({
        "item": "Truy vấn Tiến trình (psutil)",
        "ok": proc_ok,
        "detail": proc_detail,
    })

    # 6. Service Query
    from spi.collectors.service_collector import ServiceCollector
    sc = ServiceCollector()
    svc_ok = sc.available
    diagnostics.append({
        "item": "Truy vấn Windows Services",
        "ok": svc_ok,
        "detail": "Khả dụng qua PowerShell CIM/WMI" if svc_ok else "Không hỗ trợ trên nền tảng này",
    })

    # 7. Write Permission on reports dir
    rep_dir = Path("reports")
    write_ok = check_write_permission(str(rep_dir.resolve()))
    diagnostics.append({
        "item": "Quyền ghi thư mục Báo cáo (reports/)",
        "ok": write_ok,
        "detail": f"Khả dụng ({rep_dir.resolve()})" if write_ok else f"Không có quyền ghi tại {rep_dir.resolve()}",
    })

    reporter.render_doctor(diagnostics)
    raise typer.Exit(code=ExitCode.SUCCESS.value)
