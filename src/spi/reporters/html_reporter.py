"""Self-contained HTML report generator with strict offline compatibility and XSS escaping."""

from __future__ import annotations

import html
from pathlib import Path

from spi.config import Severity
from spi.models.finding import Finding
from spi.models.scan_result import ScanResult
from spi.utils.errors import ReportError


class HTMLReporter:
    """Generates standalone, self-contained HTML reports with zero external dependencies."""

    def export(self, result: ScanResult, output_path: Path | str, overwrite: bool = False) -> Path:
        """Render and save HTML report.

        Raises:
            ReportError: if file exists and overwrite is False, or on write failure.
        """
        path = Path(output_path)
        if path.exists() and not overwrite:
            raise ReportError(f"Tệp đã tồn tại: '{path}'. Hãy sử dụng cờ '--overwrite' để cho phép ghi đè.")

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            content = self._render_html(result)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            return path
        except Exception as exc:
            raise ReportError(f"Không thể ghi báo cáo HTML ra '{path}': {exc}") from exc

    def _render_html(self, r: ScanResult) -> str:
        # Precompute highest risk per endpoint
        risk_map: dict[str, Severity] = {}
        for f in r.findings:
            for ep_id in f.affected_endpoints:
                cur = risk_map.get(ep_id)
                if cur is None or f.severity > cur:
                    risk_map[ep_id] = f.severity

        # Build table rows
        endpoint_rows = []
        for ep in r.endpoints:
            proto = html.escape(ep.protocol.value)
            laddr = html.escape(ep.local_address)
            lport = ep.local_port
            raddr = html.escape(f"{ep.remote_address}:{ep.remote_port}") if ep.remote_address else "-"
            state = html.escape(ep.state or "-")
            pid = ep.pid if ep.pid is not None else "-"
            pname = html.escape(ep.process_name or "-")
            path = html.escape(ep.executable_path or "-")
            user = html.escape(ep.process_username or "-")
            services = html.escape(", ".join(ep.service_names)) if ep.service_names else "-"
            
            risk_sev = risk_map.get(ep.endpoint_id)
            if risk_sev:
                risk_badge = f'<span class="badge badge-{risk_sev.value.lower()}">{html.escape(risk_sev.value)}</span>'
            else:
                risk_badge = '<span class="badge badge-none">-</span>'

            state_class = "state-listen" if ep.is_listening() else "state-other"

            endpoint_rows.append(f"""
            <tr>
                <td><span class="badge badge-proto">{proto}</span></td>
                <td><code>{laddr}</code></td>
                <td><strong>{lport}</strong></td>
                <td><code>{raddr}</code></td>
                <td><span class="{state_class}">{state}</span></td>
                <td>{pid}</td>
                <td title="{path}"><strong>{pname}</strong></td>
                <td><small>{services}</small></td>
                <td><small>{user}</small></td>
                <td>{risk_badge}</td>
            </tr>
            """)

        # Build findings cards
        finding_cards = []
        for f in r.findings:
            sev_class = f.severity.value.lower()
            ev_items = "".join(f"<li>{html.escape(e)}</li>" for e in f.evidence)
            lim_items = "".join(f"<li>{html.escape(lim)}</li>" for lim in f.limitations)
            aff_eps = ", ".join(f"<code>{html.escape(e)}</code>" for e in f.affected_endpoints[:10])
            if len(f.affected_endpoints) > 10:
                aff_eps += f" <em>(+ {len(f.affected_endpoints) - 10} endpoints khác)</em>"

            finding_cards.append(f"""
            <div class="card finding-card border-{sev_class}">
                <div class="card-header header-{sev_class}">
                    <span class="badge badge-{sev_class}">{html.escape(f.severity.value)}</span>
                    <span class="rule-id">{html.escape(f.rule_id)}</span>
                    <h3 class="finding-title">{html.escape(f.title)}</h3>
                </div>
                <div class="card-body">
                    <p class="description">{html.escape(f.description)}</p>
                    {f'<div class="section-block"><strong>Endpoint liên quan:</strong> {aff_eps}</div>' if aff_eps else ''}
                    {f'<div class="section-block"><strong>Bằng chứng:</strong><ul>{ev_items}</ul></div>' if ev_items else ''}
                    {f'<div class="section-block limits"><strong>Giới hạn:</strong><ul>{lim_items}</ul></div>' if lim_items else ''}
                    <div class="recommendation-box">
                        <strong>Khuyến nghị khắc phục:</strong> {html.escape(f.recommendation)}
                    </div>
                </div>
            </div>
            """)

        findings_html = "\n".join(finding_cards) if finding_cards else """
        <div class="clean-box">
            <h4>✓ Không phát hiện cảnh báo rủi ro đáng kể nào</h4>
            <p>Hệ thống không ghi nhận cấu hình bất thường dựa trên các quy tắc kiểm tra hiện tại.</p>
        </div>
        """

        admin_badge = (
            '<span class="badge badge-admin-yes">Administrator</span>'
            if r.is_administrator
            else '<span class="badge badge-admin-no">Standard User</span>'
        )

        return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Báo cáo System Port Inspector — {html.escape(r.hostname)}</title>
<style>
:root {{
    --bg: #0f172a;
    --card-bg: #1e293b;
    --border: #334155;
    --text: #f8fafc;
    --text-muted: #94a3b8;
    --accent: #38bdf8;
    --high: #ef4444;
    --med: #f59e0b;
    --low: #3b82f6;
    --info: #10b981;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    padding: 24px;
}}
.container {{ max-width: 1400px; margin: 0 auto; }}
header {{
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 24px;
    margin-bottom: 24px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 16px;
}}
.header-info h1 {{ font-size: 24px; font-weight: 700; color: #fff; margin-bottom: 4px; }}
.header-info p {{ color: var(--text-muted); font-size: 14px; }}
.badges {{ display: flex; gap: 8px; align-items: center; }}
.grid-stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
}}
.stat-card {{
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    text-align: center;
}}
.stat-num {{ font-size: 28px; font-weight: 700; color: var(--accent); }}
.stat-label {{ font-size: 13px; color: var(--text-muted); margin-top: 4px; }}
.section-title {{ font-size: 20px; font-weight: 600; margin: 24px 0 12px 0; color: #fff; }}
.table-wrap {{
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow-x: auto;
    margin-bottom: 32px;
}}
table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    text-align: left;
}}
th {{
    background: #1e293b;
    border-bottom: 2px solid var(--border);
    padding: 12px 14px;
    color: var(--text-muted);
    font-weight: 600;
    text-transform: uppercase;
    font-size: 11px;
    letter-spacing: 0.5px;
}}
td {{
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    color: var(--text);
}}
tr:hover td {{ background: rgba(255, 255, 255, 0.02); }}
code {{ font-family: ui-monospace, Menlo, Monaco, Consolas, monospace; color: #cbd5e1; }}
.badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 11px;
    font-weight: 600;
}}
.badge-proto {{ background: #334155; color: #cbd5e1; }}
.badge-high {{ background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid var(--high); }}
.badge-medium {{ background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid var(--med); }}
.badge-low {{ background: rgba(59, 130, 246, 0.2); color: #60a5fa; border: 1px solid var(--low); }}
.badge-info {{ background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid var(--info); }}
.badge-none {{ color: #64748b; }}
.badge-admin-yes {{ background: #166534; color: #86efac; }}
.badge-admin-no {{ background: #854d0e; color: #fde047; }}
.state-listen {{ color: #4ade80; font-weight: 600; }}
.state-other {{ color: #94a3b8; }}
.card {{
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 16px;
    overflow: hidden;
}}
.border-high {{ border-left: 4px solid var(--high); }}
.border-medium {{ border-left: 4px solid var(--med); }}
.border-low {{ border-left: 4px solid var(--low); }}
.border-info {{ border-left: 4px solid var(--info); }}
.card-header {{
    padding: 14px 18px;
    background: rgba(255, 255, 255, 0.02);
    display: flex;
    align-items: center;
    gap: 12px;
}}
.rule-id {{ font-family: monospace; font-size: 12px; color: var(--text-muted); }}
.finding-title {{ font-size: 15px; font-weight: 600; }}
.card-body {{ padding: 16px 18px; font-size: 14px; }}
.description {{ margin-bottom: 12px; color: #e2e8f0; }}
.section-block {{ margin-bottom: 10px; font-size: 13px; color: var(--text-muted); }}
.section-block ul {{ margin-left: 20px; margin-top: 4px; }}
.recommendation-box {{
    background: rgba(56, 189, 248, 0.08);
    border: 1px solid rgba(56, 189, 248, 0.3);
    border-radius: 6px;
    padding: 12px;
    margin-top: 12px;
    color: #bae6fd;
    font-size: 13px;
}}
.clean-box {{
    background: rgba(16, 185, 129, 0.1);
    border: 1px solid var(--info);
    border-radius: 8px;
    padding: 24px;
    text-align: center;
    color: #a7f3d0;
}}
footer {{
    margin-top: 40px;
    padding-top: 20px;
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--text-muted);
    text-align: center;
}}
</style>
</head>
<body>
<div class="container">
    <header>
        <div class="header-info">
            <h1>System Port Inspector</h1>
            <p>Báo cáo kiểm kê socket & phân tích rủi ro cấu hình mạng cục bộ</p>
            <p style="margin-top:6px;">
                <strong>Host:</strong> {html.escape(r.hostname)} | 
                <strong>OS:</strong> {html.escape(r.os_version)} | 
                <strong>Scan ID:</strong> {html.escape(r.scan_id)} | 
                <strong>Thời gian:</strong> {html.escape(r.scan_started_at)}
            </p>
        </div>
        <div class="badges">
            {admin_badge}
            <span class="badge badge-proto">v{html.escape(r.application_version)}</span>
        </div>
    </header>

    <div class="grid-stats">
        <div class="stat-card">
            <div class="stat-num">{r.summary.total_endpoints}</div>
            <div class="stat-label">Tổng Endpoint</div>
        </div>
        <div class="stat-card">
            <div class="stat-num" style="color:#4ade80;">{r.summary.tcp_listen}</div>
            <div class="stat-label">TCP LISTEN</div>
        </div>
        <div class="stat-card">
            <div class="stat-num" style="color:#38bdf8;">{r.summary.udp_endpoints}</div>
            <div class="stat-label">UDP Endpoints</div>
        </div>
        <div class="stat-card">
            <div class="stat-num">{r.summary.unique_pids}</div>
            <div class="stat-label">Tiến trình (PIDs)</div>
        </div>
        <div class="stat-card">
            <div class="stat-num" style="color:#f59e0b;">{len(r.findings)}</div>
            <div class="stat-label">Điểm cần kiểm tra</div>
        </div>
    </div>

    <h2 class="section-title">Điểm Cần Kiểm Tra Bảo Mật ({len(r.findings)})</h2>
    <div class="findings-container">
        {findings_html}
    </div>

    <h2 class="section-title">Danh Sách Endpoint ({len(r.endpoints)})</h2>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Proto</th>
                    <th>Local Address</th>
                    <th>Port</th>
                    <th>Remote Endpoint</th>
                    <th>State</th>
                    <th>PID</th>
                    <th>Process Name</th>
                    <th>Windows Service</th>
                    <th>User</th>
                    <th>Risk</th>
                </tr>
            </thead>
            <tbody>
                {''.join(endpoint_rows)}
            </tbody>
        </table>
    </div>

    <footer>
        <p>Báo cáo tự sinh bởi System Port Inspector v{html.escape(r.application_version)} (Chế độ Read-Only). Hoạt động hoàn toàn ngoại tuyến (Offline).</p>
        <p>Lưu ý: Báo cáo không cam kết phát hiện mọi rủi ro bảo mật hay mã độc. Không có finding không đồng nghĩa với việc hệ thống hoàn toàn an toàn.</p>
    </footer>
</div>
</body>
</html>
"""
