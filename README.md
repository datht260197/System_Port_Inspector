# System Port Inspector (SPI)

**System Port Inspector (SPI)** là công cụ dòng lệnh (CLI) độc lập dành cho Windows 10 và Windows 11. Công cụ hỗ trợ nhân viên IT Support, Quản trị viên hệ thống (System Administrator) và Kỹ sư an ninh mạng kiểm kê các socket mạng (TCP/UDP), xác định tiến trình (Process) và dịch vụ Windows (Windows Service) đang sở hữu cổng, đồng thời phân tích các rủi ro cấu hình mạng cục bộ.

---

## 1. Mục tiêu và Đối tượng sử dụng

- **Mục tiêu:**
  1. Quét toàn diện các endpoint TCP và UDP đang mở trên máy Windows cục bộ.
  2. Xác định PID và ánh xạ endpoint tới tiến trình sở hữu (`name`, `executable_path`, `username`, `create_time`).
  3. Ánh xạ các socket tới dịch vụ Windows Service tương ứng (hỗ trợ trường hợp nhiều service cùng chia sẻ tiến trình như `svchost.exe`).
  4. Phân biệt rõ ràng socket TCP đang lắng nghe (`LISTEN`), kết nối TCP đang hoạt động (`ESTABLISHED`) và UDP endpoint (không giả lập trạng thái cho UDP).
  5. Phân tích rủi ro cấu hình mạng dựa trên bằng chứng minh bạch (Rule Engine có thể giải thích).
  6. Xuất báo cáo đa định dạng: Terminal, JSON, CSV và HTML tự chứa.
  7. So sánh kết quả quét với một baseline trước đó để phát hiện các cổng mạng mới xuất hiện, cổng đã đóng hoặc tiến trình thay đổi.
  8. Hoạt động hoàn toàn ngoại tuyến (Offline-First), không yêu cầu kết nối Internet.

- **Đối tượng sử dụng:** Nhân viên IT Support, Quản trị viên Windows, Kỹ sư vận hành hệ thống và chuyên gia an toàn thông tin.

---

## 2. Nguyên tắc An toàn & Bảo mật (Safety Principles)

Công cụ hoạt động theo chế độ **Read-Only** đối với hệ thống đang kiểm tra. Tuyệt đối **KHÔNG**:
- Không tự động kill hoặc kết thúc bất kỳ tiến trình nào.
- Không dừng (stop) hoặc khởi động lại (restart) bất kỳ Windows Service nào.
- Không thay đổi hoặc chỉnh sửa Windows Firewall rules.
- Không sửa đổi Windows Registry hay cấu hình mạng.
- Không tự ý nâng quyền Administrator bằng các biện pháp can thiệp lén lút.
- Không gửi bất kỳ dữ liệu thu thập hay telemetry nào ra ngoài Internet.
- Mọi cảnh báo và đề xuất khắc phục chỉ mang tính chất hướng dẫn cho quản trị viên, không tự ý can thiệp.

---

## 3. Yêu cầu Hệ thống

- **Hệ điều hành:** Windows 10 hoặc Windows 11 (khuyến nghị kiến trúc x64).
- **Môi trường Python:** Python 3.12 trở lên (nếu chạy từ mã nguồn).
- **Quyền hạn:** Có thể chạy với quyền người dùng tiêu chuẩn (Standard User). Chạy với quyền Quản trị viên (**Administrator**) để thu thập đầy đủ metadata của tất cả các tiến trình hệ thống và dịch vụ nền.

---

## 4. Hướng dẫn Cài đặt

### Cài đặt từ mã nguồn trong Virtual Environment

```powershell
# 1. Di chuyển vào thư mục dự án
cd System_Port_Inspector

# 2. Tạo virtual environment (nếu chưa có)
python -m venv .venv

# 3. Kích hoạt môi trường ảo
.\.venv\Scripts\Activate.ps1

# 4. Cài đặt các gói phụ thuộc
pip install -r requirements.txt

# 5. Cài đặt gói spi ở chế độ editable
pip install -e . --no-deps
```

---

## 5. Hướng dẫn Sử dụng CLI

Công cụ sử dụng tên lệnh `spi`.

### 5.1. Hiển thị trợ giúp và phiên bản

```powershell
# Xem phiên bản ứng dụng
spi --version

# Xem hướng dẫn tổng thể
spi --help

# Xem hướng dẫn cho từng lệnh cụ thể
spi scan --help
spi ports --help
spi analyze --help
```

### 5.2. Quét toàn bộ hệ thống (`spi scan`)

Thực hiện thu thập socket TCP, UDP, ánh xạ tiến trình, Windows Service và phân tích rủi ro:

```powershell
# Quét và hiển thị kết quả trên terminal
spi scan

# Xuất báo cáo JSON
spi scan --format json --output reports/scan.json

# Xuất báo cáo CSV (tự động tạo endpoints.csv và findings.csv)
spi scan --format csv --output reports/scan.csv

# Xuất báo cáo HTML độc lập
spi scan --format html --output reports/scan.html

# Xuất đồng thời cả 3 định dạng và cho phép ghi đè file cũ
spi scan --format json --format csv --format html --output reports/audit --overwrite
```

### 5.3. Lọc cổng mạng (`spi ports`)

```powershell
# Chỉ hiển thị các cổng TCP đang ở trạng thái LISTEN
spi ports --state LISTEN

# Lọc theo một hoặc nhiều cổng cụ thể
spi ports --port 8080 --port 3306

# Lọc theo cổng và giao thức TCP
spi ports --port 443 --protocol TCP

# Lọc theo tên tiến trình (không phân biệt chữ hoa/thường)
spi ports --process-name nginx
```

### 5.4. Tra cứu tiến trình sở hữu socket (`spi processes`)

```powershell
# Liệt kê tất cả các tiến trình đang mở socket
spi processes

# Lọc theo PID cụ thể
spi processes --pid 1234

# Lọc theo tên tiến trình
spi processes --name svchost
```

### 5.5. Phân tích rủi ro cấu hình mạng (`spi analyze`)

```powershell
# Phân tích và hiển thị tất cả các điểm cần lưu ý
spi analyze

# Chỉ hiển thị các cảnh báo từ mức độ MEDIUM trở lên
spi analyze --severity MEDIUM
```

### 5.6. So sánh Baseline (`spi diff`)

So sánh kết quả quét hiện tại với một bản quét chuẩn (baseline) đã lưu trước đó để phát hiện socket mới mở, socket đã đóng hoặc tiến trình thay đổi:

```powershell
spi diff --baseline reports/baseline.json --current reports/current.json
```

### 5.7. Kiểm tra môi trường hệ thống (`spi doctor`)

Kiểm tra tính sẵn sàng của môi trường, phiên bản Python, quyền Administrator, khả năng đọc socket, tiến trình, service và quyền ghi tệp báo cáo:

```powershell
spi doctor
```

---

## 6. Hướng dẫn Chạy với Quyền Administrator Đúng Cách

Để đảm bảo kết quả kiểm kê đầy đủ 100% (không bị giới hạn bởi quyền hạn đối với các tiến trình hệ thống như `System`, `svchost.exe`, `csrss.exe`):

1. Nhấp phím **Windows**, gõ `PowerShell` hoặc `Terminal`.
2. Nhấp chuột phải vào ứng dụng và chọn **Run as administrator** (Chạy dưới quyền quản trị viên).
3. Di chuyển đến thư mục dự án và thực thi lệnh:
   ```powershell
   spi scan
   ```
4. Kiểm tra dòng thông tin: `Quyền Quản trị viên (Admin): YES` trên bảng tóm tắt của SPI.

---

## 7. Bảng Mã Thoát CLI (Exit Codes)

Hỗ trợ tích hợp tự động hóa trong các kịch bản kiểm toán hoặc CI/CD pipeline:

| Mã thoát | Tên mã | Ý nghĩa |
|:---:|:---|:---|
| **0** | `SUCCESS` | Lệnh thực thi thành công, không có finding nào đạt hoặc vượt ngưỡng cảnh báo cấu hình. |
| **1** | `CLI_ERROR` | Lỗi tham số dòng lệnh hoặc tham số không hợp lệ. |
| **2** | `RUNTIME_ERROR` | Lỗi thực thi nội bộ (lỗi ghi tệp, tệp đích đã tồn tại khi thiếu `--overwrite`, v.v.). |
| **3** | `COLLECTION_FAILED` | Không thể hoàn tất mức thu thập dữ liệu tối thiểu (collector thất bại hoàn toàn). |
| **4** | `FINDINGS_ABOVE_THRESHOLD` | Có ít nhất một finding đạt hoặc vượt ngưỡng rủi ro cấu hình (`--severity-threshold`, mặc định là `MEDIUM`). |

---

## 8. Danh mục Quy Tắc Phân Tích Rủi Ro

Mọi quy tắc đều tuân thủ nguyên tắc minh bạch, có mã định danh duy nhất và tài liệu chi tiết:

| Mã Quy Tắc | Tên Quy Tắc | Mức Độ | Ý Nghĩa Sơ Bộ |
|:---|:---|:---:|:---|
| **SPI-NET-001** | TCP LISTEN trên wildcard address | `MEDIUM` | Socket TCP bind vào `0.0.0.0` hoặc `::`, có thể nhận kết nối từ mọi giao diện mạng. |
| **SPI-NET-002** | Dịch vụ bind vào địa chỉ không phải loopback | `LOW` | Socket bind vào địa chỉ IP LAN cụ thể thay vì `127.0.0.1`. |
| **SPI-NET-003** | Cổng thuộc nhóm dịch vụ nhạy cảm | `MEDIUM` | Cổng liên quan đến quản trị từ xa (RDP, SSH, Telnet), chia sẻ tệp (SMB) hoặc CSDL (MSSQL, MySQL). |
| **SPI-PROC-001** | Không xác định được tiến trình sở hữu endpoint | `LOW` | Socket thiếu PID hoặc gặp lỗi Access Denied do quyền hạn. |
| **SPI-PROC-002** | Đường dẫn file thực thi không xác định | `LOW` | Tiến trình có socket nhưng không truy xuất được đường dẫn `.exe`. |
| **SPI-PROC-003** | Executable nằm trong vị trí cần xem xét | `MEDIUM` | Tiến trình có socket chạy từ thư mục người dùng có quyền ghi hoặc thư mục tạm (`%TEMP%`, `%APPDATA%`, `Public`). |
| **SPI-PROC-004** | Process metadata cần điều tra | `INFO` | Dữ liệu tài khoản hoặc thời gian chạy tiến trình cần xem xét. |
| **SPI-SVC-001** | Endpoint gắn liền với Windows Service | `INFO` | Socket được quản lý bởi dịch vụ nền của Windows (ghi nhận cả các tiến trình host chung). |
| **SPI-BASELINE-001** | Endpoint mới xuất hiện so với baseline | `LOW`/`MED` | Socket mới xuất hiện chưa từng có trong bản ghi baseline. |
| **SPI-COLLECT-001** | Kết quả thu thập không đầy đủ | `LOW` | Thông báo minh bạch phạm vi chưa được xác minh khi chạy thiếu quyền Administrator. |

*Xem chi tiết tại tài liệu [docs/risk_rules.md](file:///d:/github/System_Port_Inspector/docs/risk_rules.md).*

---

## 9. Hướng dẫn Đóng Gói File Thực Thi Độc Lập (PyInstaller EXE)

Để tạo tệp thực thi `.exe` độc lập có thể sao chép sang bất kỳ máy Windows nào mà không cần cài đặt Python:

```powershell
# 1. Cài đặt PyInstaller
pip install pyinstaller

# 2. Đóng gói ứng dụng thành một file duy nhất
pyinstaller --name spi `
            --onefile `
            --clean `
            --add-data "src/spi;spi" `
            src/spi/main.py

# 3. Tệp thực thi sẽ được tạo tại: dist/spi.exe
# Kiểm tra file exe vừa đóng gói:
.\dist\spi.exe doctor
.\dist\spi.exe scan
```

---

## 10. Kết Quả Kiểm Thử (Verification & Testing)

Dự án bao gồm bộ kiểm thử toàn diện với 45 ca kiểm thử tự động (Unit test và Integration test):

- **Unit Tests:**
  - `test_models.py`: Kiểm tra tính toàn vẹn mô hình, quy tắc UDP không có state, sắp xếp severity và chuyển đổi dữ liệu hai chiều (serialization round-trip).
  - `test_network_collector.py`: Kiểm tra các kịch bản TCP LISTEN loopback, wildcard, IPv4/IPv6, ESTABLISHED, UDP và xử lý AccessDenied.
  - `test_process_collector.py`: Kiểm tra tra cứu PID, NoSuchProcess, AccessDenied và bộ nhớ đệm (caching).
  - `test_service_collector.py`: Kiểm tra ánh xạ service, trường hợp một PID host nhiều service và xử lý lỗi lệnh hệ thống.
  - `test_bind_analyzer.py`, `test_process_analyzer.py`, `test_risk_analyzer.py`: Kiểm thử trường hợp dương tính và âm tính cho từng quy tắc bảo mật.
  - `test_baseline_analyzer.py`: Kiểm tra phát hiện endpoint mới, endpoint bị đóng, thuộc tính thay đổi và phát hiện rủi ro baseline.
  - `test_reporters.py`: Kiểm tra xuất JSON, CSV với UTF-8 BOM, kiểm tra chống tấn công XSS trong báo cáo HTML và khả năng hoạt động ngoại tuyến.
  - `test_cli.py`: Kiểm tra toàn bộ lệnh CLI và các mã thoát (0, 1, 2, 4).
- **Integration Tests:**
  - `test_loopback_socket_integration.py`: Tạo socket TCP và UDP tạm thời trên cổng động (port 0) để kiểm tra việc thu thập và dọn dẹp an toàn trên hệ thống thật mà không làm ảnh hưởng máy chủ.
  - `test_scan_service_integration.py`: Chạy quy trình quét hoàn chỉnh trên hệ thống thật và kiểm tra tính toàn vẹn của báo cáo.

Chạy kiểm thử:
```powershell
pytest -v
# Kết quả: 45 passed
```
