# Hướng dẫn sử dụng VeilNet VPN (Người dùng cuối)

Tài liệu này hướng dẫn người dùng cài đặt, nạp tệp cấu hình và kết nối vào mạng riêng ảo **VeilNet VPN** trên máy tính cá nhân.

---

## 1. Yêu cầu hệ thống & Chuẩn bị

1. **Tệp cấu hình thiết bị (`veilnet.yaml`):** Do quản trị viên cấp phát khi tạo thiết bị mới trên hệ thống Web Admin (chứa khóa riêng `interface.privateKey`, địa chỉ máy chủ `server.endpoint` và khóa công khai máy chủ `server.publicKey`).
2. **Quyền quản trị hệ thống:** Cần quyền **Administrator** (trên Windows) hoặc **`sudo` / `root`** (trên Linux) để ứng dụng tạo giao diện mạng ảo TUN (`veilnet0`) và cập nhật bảng định tuyến.
3. **Kết nối mạng:** Máy trạm mở truy cập ra Internet và không bị tường lửa nội bộ chặn cổng **UDP `51900`**.

> **Lưu ý bảo mật:** Tệp `veilnet.yaml` chứa khóa riêng (`privateKey`) định danh duy nhất cho thiết bị của bạn. Không chia sẻ tệp này cho người khác và thiết lập quyền chỉ đọc cho chủ sở hữu (`chmod 600 veilnet.yaml` trên Linux).

---

## 2. Cấu trúc tệp cấu hình `veilnet.yaml`

Một tệp cấu hình chuẩn xuất từ Web Admin có các trường thông tin sau:

    interface:
      privateKey: "<khóa-riêng-base64-của-thiết-bị>"
      mtu: 1400
    server:
      endpoint: "<ip-hoặc-tên-miền-server>:51900"
      publicKey: "<khóa-công-khai-base64-của-server>"
    routing:
      mode: full

- `interface.mtu`: Mặc định `1400` byte để tránh phân mảnh gói tin UDP qua Internet.
- `routing.mode`: Chế độ `full` chuyển toàn bộ lưu lượng truy cập Internet và truy vấn DNS của thiết bị qua đường hầm mã hóa VeilNet.
- **Lưu ý khi test cục bộ:** Không dùng trực tiếp placeholder `<ip-hoặc-tên-miền-server>:51900`; nếu chạy client chung máy với server, đổi `endpoint` sang địa chỉ server phù hợp và tránh trùng tên giao diện TUN (`veilnet0`).

---

## 3. Hướng dẫn kết nối qua ứng dụng CLI (`veilnet`)

### 3.1. Kết nối VPN (`veilnet up`)
Mở terminal với quyền quản trị và chạy lệnh:

    sudo ./bin/veilnet up -c /duong/dan/toi/veilnet.yaml

**Dấu hiệu kết nối thành công:**
- Hệ thống tạo giao diện mạng ảo `veilnet0` và được cấp địa chỉ IP nội bộ trong dải `10.8.0.0/24` (ví dụ `10.8.0.2`).
- Kiểm tra thông suốt tới máy chủ VPN bằng lệnh `ping -c 3 10.8.0.1` — kết quả trả về `0% packet loss` là đường hầm mã hóa đã hoạt động ổn định.

### 3.2. Ngắt kết nối VPN (`veilnet down`)
Khi không còn nhu cầu sử dụng, ngắt kết nối và khôi phục bảng định tuyến gốc bằng lệnh:

    sudo ./bin/veilnet down

---

## 4. Hướng dẫn kết nối qua ứng dụng giao diện (App Client)

1. **Mở ứng dụng VeilNet Client** bằng quyền quản trị viên (Run as Administrator trên Windows hoặc `sudo` trên Linux).
2. **Nạp tệp cấu hình:** Bấm nút **Chọn file** và trỏ tới tệp `veilnet.yaml` đã nhận từ quản trị viên.
3. **Bật kết nối:** Bấm nút **Bật**. Chờ trạng thái chuyển sang **Đã kết nối**, màn hình sẽ hiển thị **IP ảo (`10.8.0.x`)** và **tốc độ tải lên/xuống (Rx/Tx)** theo thời gian thực.
4. **Ngắt kết nối:** Bấm nút **Tắt** trên màn hình chính để đóng đường hầm và trả mạng về trạng thái ban đầu.
5. **Xử lý khi lỗi:** Nếu giao diện chuyển sang **Thử lại**, đọc thông báo lỗi trên thẻ trạng thái trước khi thao tác lại.

---

## 5. Xử lý sự cố thường gặp

| Triệu chứng / Thông báo lỗi | Nguyên nhân | Cách khắc phục |
| :--- | :--- | :--- |
| `server chưa trả lời xác thực sau 10 lần bắt tay: i/o timeout` | Máy chủ không phản hồi do sai `endpoint`, tường lửa chặn UDP `51900`, hoặc thiết bị đã bị quản trị viên **Khóa** trên Web Admin. | Kiểm tra lại kết nối mạng, xác nhận cổng UDP `51900` thông suốt, hoặc liên hệ quản trị viên kiểm tra trạng thái thiết bị. |
| Lỗi `permission denied` / không tạo được `veilnet0` | Chạy ứng dụng thiếu quyền quản trị mạng. | Chạy lại bằng `sudo` (Linux) hoặc mở ứng dụng bằng **Run as Administrator** (Windows). |
| Mất kết nối tạm thời khi đổi Wi-Fi sang 4G | Địa chỉ IP nguồn của máy trạm thay đổi. | Đợi vài giây để client tự động bắt tay lại (roaming) hoặc bấm **Tắt** rồi **Bật** lại. |