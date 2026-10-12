# System Port Inspector (SPI) — Tài Liệu Kiến Trúc (Architecture)

## 1. Giới thiệu tổng quan

**System Port Inspector (SPI)** là công cụ dòng lệnh (CLI) độc lập dành cho Windows 10 và Windows 11, được thiết kế nhằm hỗ trợ IT Support, System Administrator và Security Engineer kiểm kê socket mạng, ánh xạ tiến trình/dịch vụ Windows sở hữu cổng và phân tích rủi ro cấu hình mạng.

---

## 2. Nguyên tắc thiết kế cốt lõi

1. **Read-Only & An toàn tuyệt đối (System Safety):**
   - Không kill process.
   - Không dừng (stop) hay khởi động lại (restart) Windows Service.
   - Không sửa Windows Firewall hay Registry.
   - Không thay đổi cấu hình mạng.
   - Không tự động nâng quyền (UAC prompt lén lút).
2. **Hoạt động ngoại tuyến (Offline-First):**
   - 100% chức năng kiểm tra và báo cáo hoạt động không cần Internet.
   - Báo cáo HTML tự chứa (Zero external CDN/JS/CSS).
   - Không gửi dữ liệu telemetry ra ngoài.
3. **Phân tích dựa trên bằng chứng (Evidence-Based):**
   - Không suy đoán phần mềm độc hại (malware) chỉ dựa vào số cổng hoặc địa chỉ bind.
   - Tách biệt rõ ràng giữa Mức độ nghiêm trọng (`Severity`) và Độ tin cậy (`Confidence`).
   - Mọi cảnh báo rủi ro đều đi kèm giới hạn phân tích (`limitations`) và khuyến nghị kiểm tra (`recommendation`).
4. **Xử lý quyền hạn linh hoạt:**
   - Hoạt động bình thường ở chế độ người dùng tiêu chuẩn (Standard User).
   - Báo cáo minh bạch các giới hạn dữ liệu khi thiếu quyền Administrator.

---

## 3. Kiến trúc phân tầng (Layered Architecture)

Dự án được tổ chức thành 6 tầng rõ rệt:

```
┌────────────────────────────────────────────────────────┐
│                        CLI Layer                       │
│                     (cli.py / main.py)                 │
└───────────────────────────┬────────────────────────────┘
                            │
┌───────────────────────────▼────────────────────────────┐
│                      Service Layer                     │
│        (scan_service.py / baseline_service.py)         │
└─────────────┬────────────────────────────┬─────────────┘
              │                            │
┌─────────────▼─────────────┐ ┌────────────▼─────────────┐
│      Collector Layer      │ │      Analyzer Layer      │
│  - network_collector.py   │ │  - risk_analyzer.py      │
│  - process_collector.py   │ │  - bind_analyzer.py      │
│  - service_collector.py   │ │  - process_analyzer.py   │
│  - system_collector.py    │ │  - baseline_analyzer.py  │
└─────────────┬─────────────┘ └────────────┬─────────────┘
              │                            │
┌─────────────▼────────────────────────────▼─────────────┐
│                       Model Layer                      │
│ (endpoint.py, process_info.py, service_info.py,        │
│  finding.py, scan_result.py)                           │
└───────────────────────────┬────────────────────────────┘
                            │
┌───────────────────────────▼────────────────────────────┐
│                      Reporter Layer                    │
│ (terminal_reporter.py, json_reporter.py,               │
│  csv_reporter.py, html_reporter.py)                    │
└────────────────────────────────────────────────────────┘
```

### 3.1. Model Layer (`spi.models`)
- **`Endpoint`:** Đại diện cho một socket TCP hoặc UDP. Lưu giữ `protocol`, `local_address`, `local_port`, `remote_address`, `remote_port`, `state`, `pid`, metadata tiến trình, danh sách `service_names`, và danh sách lỗi thu thập `collection_errors`.
- **`ProcessInfo`:** Chứa thông tin tiến trình (`pid`, `name`, `executable_path`, `username`, `create_time`) và cờ ghi nhận lỗi (`access_denied`, `no_such_process`).
- **`ServiceInfo`:** Chứa thông tin dịch vụ Windows (`name`, `display_name`, `status`, `start_type`, `pid`).
- **`Finding`:** Đại diện cho một điểm cần kiểm tra bảo mật, bao gồm `rule_id`, `severity`, `confidence`, `title`, `description`, `evidence`, `limitations`, `recommendation`.
- **`ScanResult`:** Container toàn diện chứa metadata máy chủ, danh sách `Endpoint`, danh sách `Finding`, lỗi thu thập, thống kê `ScanSummary` và cờ quyền quản trị `is_administrator`.

### 3.2. Collector Layer (`spi.collectors`)
- **`NetworkCollector`:** Thu thập các socket mạng bằng `psutil.net_connections(kind="all")`. Chuẩn hóa trạng thái TCP (LISTEN, ESTABLISHED, v.v.) và giữ trạng thái UDP là `None`.
- **`ProcessCollector`:** Truy vấn metadata tiến trình dựa trên PID bằng `psutil.Process`. Có cơ chế cache và xử lý độc lập `NoSuchProcess`, `AccessDenied`.
- **`ServiceCollector`:** Truy vấn bảng ánh xạ Windows Service → PID bằng lệnh PowerShell read-only (`Get-CimInstance Win32_Service`) với định dạng UTF-8, không làm phụ thuộc cứng vào pywin32.
- **`SystemCollector`:** Thu thập hostname, phiên bản OS Windows và trạng thái quyền Administrator.

### 3.3. Analyzer Layer (`spi.analyzers`)
- **`BindAnalyzer`:** Phân tích địa chỉ bind và cổng mạng (Quy tắc SPI-NET-001, SPI-NET-002, SPI-NET-003).
- **`ProcessAnalyzer`:** Phân tích tiến trình và đường dẫn tệp thực thi (Quy tắc SPI-PROC-001, SPI-PROC-002, SPI-PROC-003).
- **`RiskAnalyzer`:** Điều phối phân tích toàn diện, kết hợp phân tích Windows Service (SPI-SVC-001) và tính toàn vẹn của dữ liệu thu thập (SPI-COLLECT-001).
- **`BaselineAnalyzer`:** So sánh 2 phiên bản `ScanResult` để phát hiện endpoint mới (SPI-BASELINE-001), endpoint bị đóng, thuộc tính thay đổi (PID, process name, state) và finding mới/đã giải quyết.

### 3.4. Reporter Layer (`spi.reporters`)
- **`TerminalReporter`:** Trình bày bảng giao diện terminal bằng thư viện Rich (màu sắc, panel tóm tắt, badges mức độ rủi ro).
- **`JSONReporter`:** Xuất file JSON chuẩn UTF-8, tuân thủ `schema_version`, có cơ chế bảo vệ chống ghi đè vô ý (`--overwrite`).
- **`CSVReporter`:** Xuất 2 tệp `endpoints.csv` và `findings.csv` với mã hóa `utf-8-sig` (có BOM) để mở trực tiếp trong Microsoft Excel trên Windows không bị lỗi font Tiếng Việt.
- **`HTMLReporter`:** Xuất báo cáo web tĩnh độc lập, mã hóa HTML escape 100% dữ liệu để ngăn chặn tấn công XSS, giao diện dark mode hiện đại.

### 3.5. Service Layer (`spi.services`)
- **`ScanService`:** Điều phối quy trình quét từ thu thập, làm giàu dữ liệu, phân tích rủi ro đến tạo `ScanResult`.
- **`BaselineService`:** Đọc, kiểm tra tính hợp lệ của tệp JSON và gọi `BaselineAnalyzer`.

### 3.6. CLI Layer (`spi.cli`, `spi.main`)
- Sử dụng **Typer** để quản lý tham số, hỗ trợ tự động `--help` và `--version`.
- Định nghĩa mã thoát rõ ràng theo hợp đồng tích hợp tự động hóa.

---

## 4. Hợp đồng mã thoát (CLI Exit Codes)

| Mã thoát | Ý nghĩa | Điều kiện áp dụng |
|:---:|:---|:---|
| **0** | Thành công | Quét thành công, không phát hiện rủi ro đạt hoặc vượt ngưỡng cấu hình (`--severity-threshold`). |
| **1** | Lỗi tham số | Tham số dòng lệnh không hợp lệ, tệp baseline không tồn tại, hoặc cú pháp sai. |
| **2** | Lỗi thực thi nội bộ | Lỗi ghi tệp, tệp đích đã tồn tại (thiếu `--overwrite`), hoặc ngoại lệ không mong muốn. |
| **3** | Không hoàn tất thu thập | Collector thất bại hoàn toàn (không đọc được socket nào từ hệ thống). |
| **4** | Có rủi ro đạt ngưỡng | Phát hiện ít nhất 1 finding có mức độ rủi ro `>= severity_threshold` (mặc định là `MEDIUM`). |
