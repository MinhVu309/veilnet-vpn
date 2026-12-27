# Hướng dẫn quản trị hệ thống VeilNet VPN (Web Admin)

Tài liệu này hướng dẫn quản trị viên triển khai máy chủ `veilnet-server`, khởi tạo tài khoản quản trị và vận hành các chức năng trên giao diện **VeilNet Web Admin**.

---

## 1. Kiến trúc & Phạm vi truy cập quản trị

- **Cổng dữ liệu VPN (Data Plane):** Lắng nghe giao thức UDP tại cổng mặc định `51900` (`0.0.0.0:51900`).
- **Cổng quản trị Web Admin & REST API (`/api/v1`):** Chỉ lắng nghe tại `127.0.0.1:8080` (nội bộ máy chủ) và `10.8.0.1:8080` (bên trong đường hầm VPN), không mở trực tiếp ra mạng công cộng để đảm bảo an toàn.
- **Cơ sở dữ liệu:** Lưu trữ tập trung bằng SQLite (WAL mode), quản lý người dùng, thiết bị, lịch sử phiên, thống kê lưu lượng và nhật ký kiểm toán.

---

## 2. Khởi tạo tài khoản quản trị & Đăng nhập

### 2.1. Tạo tài khoản Admin lần đầu qua CLI
Trên máy chủ chạy `veilnet-server`, sử dụng công cụ quản trị để khởi tạo tài khoản đăng nhập Web Admin:

    ./bin/veilnet-server admin create --db /duong/dan/toi/veilnet.db --username admin

*(Mật khẩu được nhập trực tiếp khi terminal hỏi, hoặc truyền qua biến môi trường `VEILNET_ADMIN_PASSWORD`)*

### 2.2. Đăng nhập Web Admin
1. Mở trình duyệt và truy cập `http://127.0.0.1:8080` (hoặc `http://10.8.0.1:8080` khi đã kết nối VPN).
2. Nhập tên đăng nhập và mật khẩu quản trị viên, sau đó bấm **Đăng nhập**.

![Màn hình đăng nhập Web Admin](images/admin-login.png)

> **Cơ chế bảo vệ đăng nhập:** Phiên làm việc sử dụng cookie `HttpOnly`, `SameSite=Strict` có hiệu lực trong **8 giờ**. Nếu nhập sai mật khẩu **5 lần liên tiếp**, hệ thống tự động khóa đăng nhập từ địa chỉ IP đó trong **5 phút (300 giây)**.

---

## 3. Các chức năng quản trị trên Web Admin

### 3.1. Tổng quan hệ thống (`#overview`)
Sau khi đăng nhập thành công, màn hình **Tổng quan** hiển thị nhanh 5 chỉ số vận hành theo thời gian thực và **Bản đồ đường hầm**:
- **Phiên online:** Số lượng thiết bị đang duy trì kết nối VPN.
- **Thiết bị:** Tổng số thiết bị đã cấp phát cấu hình.
- **Người dùng:** Tổng số tài khoản và số tài khoản đang hoạt động.
- **Tổng gửi:** Tổng dung lượng dữ liệu đã gửi lên từ các thiết bị.
- **Tổng nhận:** Tổng dung lượng dữ liệu đã nhận về từ các thiết bị.
- **Bản đồ đường hầm:** Sơ đồ trực quan các đường hầm đang mở giữa máy chủ và thiết bị (kèm IP ảo và tốc độ gửi/nhận tức thời).

![Trang Tổng quan Web Admin](images/admin-overview.png)

---

### 3.2. Quản lý Người dùng (`#users`)
1. Chọn mục **Người dùng** trên thanh điều hướng bên trái.
2. Nhập **Họ tên**, **Email** và **Ghi chú**, sau đó bấm **Thêm người dùng** (tài khoản mới mặc định ở trạng thái **Hoạt động**).
3. Ở từng dòng trong bảng danh sách, bấm **Sửa** để cập nhật thông tin, hoặc bấm **Khóa** để tạm dừng toàn bộ quyền truy cập của người dùng đó (mọi thiết bị thuộc người dùng này sẽ bị ngắt kết nối ngay lập tức).

![Trang quản lý Người dùng](images/admin-users.png)

---

### 3.3. Quản lý Thiết bị & Cấp phát cấu hình (`#devices`)
1. Chọn mục **Thiết bị** -> bấm **Tạo thiết bị**.
2. Chọn **Người dùng** sở hữu, nhập **Tên thiết bị** (ví dụ `laptop-ubuntu`), để trống **IP tĩnh** nếu muốn cấp phát động trong dải `10.8.0.0/24` và để trống **Khóa công khai** để máy chủ tự động sinh cặp khóa.
3. Ngay sau khi tạo thành công, hệ thống hiển thị hộp thoại cấu hình **1 lần duy nhất** — bấm **Tải veilnet.yaml** để tải tệp cấu hình gửi cho người dùng.

![Tạo thiết bị và tải tệp cấu hình veilnet.yaml](images/admin-devices.png)

> **Lưu ý:** Máy chủ không lưu khóa riêng (`privateKey`) của thiết bị sau bước tạo. Nếu người dùng làm mất tệp `veilnet.yaml`, quản trị viên cần khóa thiết bị cũ và tạo thiết bị mới.

---

### 3.4. Giám sát Phiên online & Ngắt kết nối (`#sessions`)
Màn hình **Phiên online** liệt kê danh sách các thiết bị đang kết nối kèm **Thiết bị**, **IP ảo (`10.8.0.x`)**, **Endpoint**, **Kết nối lúc**, **Bắt tay gần nhất**, **Gửi / Nhận** và **Thao tác**.

- **Ngắt phiên (Kick):** Bấm nút **Ngắt phiên** để chấm dứt ngay phiên kết nối hiện tại (`reason=kick`). Theo hành vi hiện tại trên nhánh `main`, client sẽ dừng hẳn khi nhận lệnh ngắt phiên (không tự động kết nối lại); nếu cần kết nối lại, người dùng thao tác bật lại trên client và để chặn vĩnh viễn cần kết hợp **Khóa** tại mục **Thiết bị**.

![Giám sát Phiên online](images/admin-sessions.png)

---

### 3.5. Thống kê lưu lượng (`#statistics`)
Chọn mục **Thống kê** để theo dõi biểu đồ lưu lượng Gửi/Nhận theo các khung thời gian (`1 giờ`, `24 giờ`, `7 ngày`) hoặc chuyển sang chế độ **Xem số liệu dạng bảng** để đối soát chi tiết.

![Biểu đồ thống kê lưu lượng](images/admin-statistics.png)

---

### 3.6. Nhật ký kiểm toán (`#logs`)
Mọi thao tác thay đổi cấu hình hệ thống (`user.create`, `device.create`, `device.update`, `session.kick`,...) đều được ghi lại không thể sửa xóa kèm mã quản trị viên thực hiện (`adminId`), đối tượng tác động và thời gian chính xác.

![Nhật ký kiểm toán hệ thống](images/admin-logs.png)

---

## 4. Kiểm tra sức khỏe & Xử lý sự cố vận hành

- **Kiểm tra trạng thái server (Healthcheck):** Chạy lệnh `curl -s http://127.0.0.1:8080/api/v1/health` — kết quả trả về `{"status":"ok",...}` xác nhận tiến trình quản trị đang hoạt động bình thường.
- **Không truy cập được Web Admin từ máy ngoài:** Kiểm tra lại đường hầm VPN; theo thiết kế bảo mật, cổng `8080` chỉ lắng nghe trên `127.0.0.1` và `10.8.0.1`, không mở trực tiếp ra IP công cộng.