# Hướng Dẫn Xử Lý Sự Cố — System Port Inspector (Troubleshooting)

Tài liệu này cung cấp các hướng dẫn khắc phục các vấn đề thường gặp khi vận hành System Port Inspector (SPI) trên Windows 10 và 11.

---

## 1. Kiểm tra môi trường với lệnh `spi doctor`

Trước khi bắt đầu điều tra chi tiết, hãy chạy lệnh:

```powershell
spi doctor
```

Lệnh này sẽ tự động kiểm tra:
- Phiên bản Python (yêu cầu >= 3.12).
- Khả năng tương thích hệ điều hành Windows.
- Quyền hạn thực thi hiện tại (Administrator hay Standard User).
- Khả năng đọc socket mạng qua `psutil`.
- Khả năng truy vấn tiến trình qua `psutil`.
- Khả năng truy vấn Windows Services qua PowerShell CIM/WMI.
- Quyền ghi vào thư mục `reports/`.

---

## 2. Các vấn đề thường gặp và cách xử lý

### Vấn đề 1: Một số endpoint hiển thị PID là `?` (None) hoặc Process là `N/A`

**Nguyên nhân:**
1. **Thiếu quyền Administrator:** Khi chạy với quyền tài khoản thông thường (Standard User), Windows từ chối cấp quyền đọc PID và metadata của các tiến trình thuộc tài khoản người dùng khác hoặc thuộc quyền `SYSTEM`.
2. **Socket ở trạng thái `TIME_WAIT`:** Đây là socket TCP đang trong giai đoạn chờ giải phóng sau khi kết nối đã đóng. Tại thời điểm này, tiến trình ban đầu có thể đã ngắt kết nối hoặc kết thúc.
3. **Socket thuộc Kernel Drivers:** Một số socket được quản lý trực tiếp bởi kernel network drivers (ví dụ `afd.sys`, `http.sys`) không có PID tiến trình người dùng thông thường.

**Cách khắc phục:**
- Nhấp chuột phải vào PowerShell hoặc Command Prompt và chọn **Run as administrator**.
- Chạy lại lệnh:
  ```powershell
  spi scan
  ```

---

### Vấn đề 2: Lỗi hiển thị font chữ Tiếng Việt trong Command Prompt (cmd.exe) cũ

**Hiện tượng:** Các ký tự có dấu hiển thị bị lỗi font hoặc xảy ra lỗi mã hóa.

**Nguyên nhân:** Bảng mã mặc định của Windows console cũ thường là CP1252 hoặc CP437 thay vì UTF-8.

**Cách khắc phục:**
1. Đổi bảng mã console sang UTF-8 trước khi chạy:
   ```cmd
   chcp 65001
   set PYTHONIOENCODING=utf-8
   spi scan
   ```
2. Khuyến nghị sử dụng **Windows Terminal** (mặc định trên Windows 11 và có sẵn trên Windows 10 qua Microsoft Store), công cụ này hỗ trợ UTF-8 và giao diện màu Rich hoàn hảo.

---

### Vấn đề 3: Lỗi `Tệp đã tồn tại` khi xuất báo cáo

**Hiện tượng:** CLI thông báo lỗi `ReportError: Tệp đã tồn tại: 'reports/scan.json'`.

**Nguyên nhân:** SPI tuân thủ quy tắc an toàn dữ liệu, không tự ý ghi đè lên các bản ghi báo cáo đã tồn tại trước đó để tránh làm mất dữ liệu kiểm toán.

**Cách khắc phục:**
- Thêm cờ `--overwrite` vào lệnh:
  ```powershell
  spi scan --format json --output reports/scan.json --overwrite
  ```
- Hoặc để SPI tự động đặt tên tệp duy nhất theo mã Scan ID:
  ```powershell
  spi scan --format json
  # Tệp sẽ được lưu dạng: reports/scan_<scan_id>.json
  ```

---

### Vấn đề 4: Mở tệp CSV trong Microsoft Excel bị lỗi ký tự Tiếng Việt

**Nguyên nhân:** Excel trên một số phiên bản Windows mặc định mở file CSV với mã hóa ANSI nếu file không có ký tự đánh dấu UTF-8 BOM (Byte Order Mark).

**Giải pháp của SPI:**
- `CSVReporter` của SPI luôn tự động ghi tệp với mã hóa `utf-8-sig` (chứa UTF-8 BOM).
- Bạn có thể nhấp đúp trực tiếp vào tệp `endpoints.csv` hoặc `findings.csv` để mở trong Excel mà không cần chỉnh sửa định dạng hay import thủ công.

---

### Vấn đề 5: Lỗi khi so sánh baseline (`spi diff`)

**Hiện tượng:** `BaselineError: Tệp không tồn tại` hoặc `không phải là báo cáo JSON hợp lệ`.

**Nguyên nhân:**
- Đường dẫn tới tệp baseline hoặc current bị sai.
- Tệp JSON bị hỏng hoặc bị chỉnh sửa cấu trúc không còn trường `schema_version` và `endpoints`.

**Cách khắc phục:**
- Kiểm tra đường dẫn chính xác tới 2 tệp báo cáo JSON đã tạo từ lệnh `spi scan --format json`.
- Đảm bảo cả hai tệp đều được tạo bởi cùng phiên bản SPI.
