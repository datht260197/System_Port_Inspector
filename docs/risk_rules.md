# Quy Tắc Phân Tích Rủi Ro — System Port Inspector (Risk Rules)

Tài liệu này định nghĩa chi tiết tất cả các quy tắc phân tích rủi ro cấu hình mạng, socket và tiến trình được triển khai trong System Port Inspector (SPI).

---

## 1. Nguyên tắc phân tích và đánh giá rủi ro

- **Không võ đoán:** Số cổng, tên tiến trình hay địa chỉ bind đơn lẻ không bao giờ là bằng chứng khẳng định mã độc (malware) hoặc lỗ hổng bảo mật.
- **Tách biệt Mức độ (Severity) và Độ tin cậy (Confidence):**
  - **Severity:** Mức độ ảnh hưởng tiềm tàng nếu phát hiện là rủi ro thực sự (`INFO`, `LOW`, `MEDIUM`, `HIGH`).
  - **Confidence:** Mức độ chắc chắn của công cụ dựa trên dữ liệu thu thập được (`LOW`, `MEDIUM`, `HIGH`).
- **Khả năng giải thích (Explainability):** Mỗi finding đều phải nêu rõ nguyên nhân, bằng chứng, các giới hạn kỹ thuật và khuyến nghị các bước điều tra bổ sung cho quản trị viên.

---

## 2. Danh mục quy tắc chi tiết

### SPI-NET-001: TCP LISTEN trên địa chỉ Wildcard (0.0.0.0 hoặc [::])
- **Mức độ (Severity):** `MEDIUM`
- **Độ tin cậy (Confidence):** `HIGH`
- **Mục tiêu:** Phát hiện socket TCP đang ở trạng thái `LISTEN` trên địa chỉ wildcard IPv4 (`0.0.0.0`, `*`) hoặc IPv6 (`::`).
- **Ý nghĩa bảo mật:** Khi một dịch vụ bind vào wildcard, nó chấp nhận các kết nối TCP đến từ bất kỳ giao diện mạng nào đang hoạt động trên máy (Ethernet, Wi-Fi, VPN, v.v.). Nếu máy tính kết nối trực tiếp vào mạng công cộng hoặc chia sẻ chung phân vùng mạng, dịch vụ này có thể bị dò quét và khai thác.
- **Giới hạn phân tích:** Không thể kết luận dịch vụ có bị phơi nhiễm ra Internet hay không chỉ dựa vào địa chỉ bind. Tường lửa (Windows Firewall), NAT trên router và chính sách mạng có thể chặn truy cập từ xa.
- **Khuyến nghị:**
  1. Kiểm tra xem dịch vụ có thực sự cần phục vụ ra mạng bên ngoài không.
  2. Nếu chỉ sử dụng cục bộ trên máy, hãy cấu hình ứng dụng bind vào `127.0.0.1` (loopback).
  3. Kiểm tra các quy tắc Inbound Rule của Windows Firewall để đảm bảo chỉ các nguồn IP tin cậy mới được phép kết nối.

---

### SPI-NET-002: Dịch vụ bind vào địa chỉ không phải Loopback
- **Mức độ (Severity):** `LOW`
- **Độ tin cậy (Confidence):** `HIGH`
- **Mục tiêu:** Phát hiện TCP listener bind vào một địa chỉ IP mạng cụ thể (ví dụ IP mạng LAN `192.168.x.x` hoặc `10.x.x.x`), không phải `127.0.0.1` hay wildcard.
- **Ý nghĩa bảo mật:** Dịch vụ mở kết nối cho phân vùng mạng đó. Cần đảm bảo rằng các thiết bị trong mạng nội bộ truy cập vào dịch vụ đều được xác thực và phân quyền đúng đắn.
- **Giới hạn phân tích:** Việc sử dụng địa chỉ IP LAN là hoàn toàn bình thường đối với các máy chủ nội bộ hoặc phần mềm cộng tác.
- **Khuyến nghị:** Xác minh mục đích sử dụng và phân vùng mạng được phép giao tiếp với cổng này.

---

### SPI-NET-003: Cổng dịch vụ thuộc nhóm nhạy cảm
- **Mức độ (Severity):** `MEDIUM`
- **Độ tin cậy (Confidence):** `HIGH`
- **Mục tiêu:** Phát hiện cổng mạng thuộc danh mục dịch vụ nhạy cảm hoặc quản trị hệ thống (như FTP 21, SSH 22, Telnet 23, SMB 445, MSSQL 1433, MySQL 3306, RDP 3389, PostgreSQL 5432, VNC 5900, WinRM 5985/5986, Redis 6379, v.v.).
- **Ý nghĩa bảo mật:** Các giao thức quản trị từ xa, chia sẻ tệp và cơ sở dữ liệu thường là mục tiêu hàng đầu của các cuộc tấn công brute-force mật khẩu hoặc leo thang đặc quyền qua mạng.
- **Giới hạn phân tích:** Số cổng chỉ là dấu hiệu định danh ban đầu. Một phần mềm nội bộ có thể vô tình sử dụng số cổng này mà không triển khai giao thức tiêu chuẩn tương ứng.
- **Khuyến nghị:** Nếu máy tính là máy trạm người dùng (Workstation) không có nhu cầu làm server, hãy tắt dịch vụ hoặc đóng các cổng quản trị này tại Windows Firewall.

---

### SPI-PROC-001: Không xác định được tiến trình sở hữu endpoint
- **Mức độ (Severity):** `LOW`
- **Độ tin cậy (Confidence):** `MEDIUM`
- **Mục tiêu:** Nhận diện các endpoint mạng có PID là `None`, hoặc xảy ra lỗi `AccessDenied` / `NoSuchProcess` trong quá trình truy vấn.
- **Ý nghĩa bảo mật:** Có thể xảy ra khi công cụ chạy với quyền người dùng tiêu chuẩn (không thể đọc socket của tiến trình thuộc tài khoản người dùng khác hoặc tài khoản `SYSTEM`), hoặc socket thuộc về kernel network drivers, hoặc socket vừa kết thúc (trạng thái `TIME_WAIT`).
- **Giới hạn phân tích:** Không được tự kết luận đây là phần mềm độc hại.
- **Khuyến nghị:** Chạy lại công cụ bằng quyền Administrator (`Run as administrator`) để thu thập đầy đủ thông tin socket của tất cả tiến trình.

---

### SPI-PROC-002: Đường dẫn file thực thi không xác định
- **Mức độ (Severity):** `LOW`
- **Độ tin cậy (Confidence):** `MEDIUM`
- **Mục tiêu:** Nhận diện tiến trình có PID và socket mở, nhưng không lấy được đường dẫn tệp `.exe`.
- **Ý nghĩa bảo mật:** Thường xảy ra với các tiến trình hệ thống được bảo vệ (Protected Process Light - PPL, ví dụ `System` PID 4, `csrss.exe`) hoặc do thiếu quyền truy cập.
- **Giới hạn phân tích:** Không đồng nghĩa với tiến trình độc hại hay tệp bị ẩn.
- **Khuyến nghị:** Kiểm tra tiến trình bằng Windows Task Manager hoặc Process Explorer của Microsoft Sysinternals với quyền Administrator.

---

### SPI-PROC-003: Executable nằm trong vị trí cần xem xét
- **Mức độ (Severity):** `MEDIUM`
- **Độ tin cậy (Confidence):** `MEDIUM`
- **Mục tiêu:** Phát hiện tệp thực thi của tiến trình đang mở socket nằm trong các thư mục tạm hoặc thư mục người dùng có quyền ghi (ví dụ `%TEMP%`, `%APPDATA%`, `C:\Users\Public`).
- **Ý nghĩa bảo mật:** Phần mềm độc hại và script đào tiền ảo/backdoor thường lẩn trốn và khởi chạy từ thư mục Temp hoặc AppData để tránh yêu cầu quyền quản trị khi ghi file.
- **Giới hạn phân tích:** Một số ứng dụng hợp lệ (như trình cài đặt installer, ứng dụng nền Electron như Teams, Zoom, Spotify, Discord) cũng thường cài đặt và chạy từ `%LOCALAPPDATA%`.
- **Khuyến nghị:** Kiểm tra tên phần mềm, nhà phát triển, chữ ký số Authenticode và mã băm SHA-256 của tệp để xác nhận tính chính danh.

---

### SPI-PROC-004: Metadata tiến trình cần điều tra thêm
- **Mức độ (Severity):** `INFO` hoặc `LOW`
- **Độ tin cậy (Confidence):** `MEDIUM`
- **Mục tiêu:** Ghi nhận các đặc tính bất thường về tài khoản chạy tiến trình hoặc thời gian khởi chạy.
- **Khuyến nghị:** Đối chiếu tiến trình với quy chuẩn phần mềm được phê duyệt của tổ chức.

---

### SPI-SVC-001: Listener gắn liền với Windows Service
- **Mức độ (Severity):** `INFO`
- **Độ tin cậy (Confidence):** `HIGH`
- **Mục tiêu:** Hiển thị tên dịch vụ Windows Service, tên hiển thị (DisplayName), trạng thái và PID quản lý socket.
- **Ý nghĩa bảo mật:** Giúp quản trị viên nhanh chóng phân biệt socket do dịch vụ nền của Windows quản lý hay do ứng dụng bên thứ ba mở.
- **Giới hạn phân tích:** Với các tiến trình dùng chung như `svchost.exe`, một PID có thể host đồng thời nhiều Windows Services. SPI ghi nhận đầy đủ danh sách service gắn với PID đó và lưu ý tính chất dùng chung.
- **Khuyến nghị:** Kiểm tra trạng thái và cấu hình dịch vụ bằng lệnh PowerShell `Get-Service` hoặc tiện ích `services.msc`.

---

### SPI-BASELINE-001: Endpoint mới xuất hiện so với Baseline
- **Mức độ (Severity):** `LOW` (hoặc `MEDIUM` nếu là listener wildcard trên cổng nhạy cảm)
- **Độ tin cậy (Confidence):** `HIGH`
- **Mục tiêu:** Nhận diện các socket TCP/UDP mới xuất hiện trong lần quét hiện tại mà không có trong bản ghi baseline đã lưu trước đó.
- **Ý nghĩa bảo mật:** Giúp phát hiện kịp thời các dịch vụ mạng mới được cài đặt, ứng dụng vừa khởi chạy hoặc cổng mạng bất thường phát sinh sau sự cố.
- **Giới hạn phân tích:** Endpoint mới xuất hiện không đồng nghĩa với mã độc. Đây có thể là phần mềm hợp lệ vừa được người dùng kích hoạt hoặc dịch vụ cập nhật.
- **Khuyến nghị:** Đối chiếu với nhật ký thay đổi phần mềm của hệ thống. Nếu là dịch vụ hợp lệ, tạo lại baseline mới để cập nhật trạng thái chuẩn.

---

### SPI-COLLECT-001: Dữ liệu thu thập chưa đầy đủ hoặc bị hạn chế quyền
- **Mức độ (Severity):** `LOW`
- **Độ tin cậy (Confidence):** `HIGH`
- **Mục tiêu:** Báo cáo minh bạch phạm vi chưa được xác minh khi công cụ chạy dưới quyền người dùng tiêu chuẩn hoặc gặp lỗi thu thập từ hệ điều hành.
- **Ý nghĩa bảo mật:** Đảm bảo báo cáo không bao giờ gây hiểu lầm rằng hệ thống hoàn toàn sạch hay an toàn tuyệt đối khi một phần dữ liệu bị bỏ sót do thiếu quyền.
- **Khuyến nghị:** Chạy lại công cụ trong Command Prompt hoặc PowerShell với quyền Administrator (`Run as administrator`).
