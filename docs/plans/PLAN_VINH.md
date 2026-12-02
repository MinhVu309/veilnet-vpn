# PLAN_VINH.md — Ứng dụng client và frontend (repo `veilnet-vpn`)

> Cho **Vĩnh** và AI hỗ trợ. Đọc kèm `CONVENTIONS.md`.
> **Phạm vi:** `internal/tun` (dùng chung cho cả server), `internal/client`, `cmd/veilnet` (trừ `genkey` của Việt), `cmd/veilnet-gui`, `web/admin`.
> **Không sửa:** `internal/crypto`, `internal/server`, `internal/netcfg`, `internal/admin` (API của Trí; cần đổi thì báo Trí).

## 0. Hợp đồng bạn sở hữu

### 0.1 Client VPN
- **`tun.Device`** (CONVENTIONS mục 4), dựa trên `golang.zx2c4.com/wireguard/tun` (D06): Linux `/dev/net/tun`, Windows Wintun (cần `wintun.dll` + quyền Administrator). `Read/Write` đúng một gói IP.
- **Cấu hình** `veilnet.yaml` (CONVENTIONS mục 5). Khóa riêng trong file quyền 0600 hoặc đọc từ đường dẫn.
- **CLI:** `veilnet up -c veilnet.yaml` · `veilnet down` · `veilnet status`. `up` chạy nền, mở socket điều khiển cục bộ (Unix socket / named pipe) để `status` và GUI đọc trạng thái.
- **Engine** (`internal/client`): `Disconnected → Handshaking → Connected → Reconnecting`, phát sự kiện qua channel.
- **Route:** full-tunnel thêm `0.0.0.0/1` + `128.0.0.0/1` qua TUN và **giữ route /32 tới IP server qua gateway cũ**; split-tunnel chỉ route `splitRoutes`. Đặt DNS nhận từ server khi full-tunnel, khôi phục khi `down`.
- Không làm kill-switch (đã bỏ để giảm khối lượng).

### 0.2 Web admin (`web/admin`)
- **Bộ công nghệ (D14):** React + Vite + TypeScript strict, React Router, TanStack Query, Tailwind CSS + shadcn/ui, Recharts, qrcode.react, React Hook Form + Zod. ESLint + Prettier.
- **Thiết kế:** theo ảnh Figma của Cường trong `docs/design/`.
- **API:** theo `docs/admin-api.md` của Trí. Gọi `fetch` với `credentials: "include"` (cookie HttpOnly), không lưu token ở localStorage.
- **Trang:** Đăng nhập · Tổng quan · Người dùng · Thiết bị (tạo, tải `veilnet.yaml`, mã QR, khóa, IP tĩnh) · Phiên online (ngắt kết nối) · Thống kê (biểu đồ lưu lượng) · Nhật ký.
- Dev: `npm run dev` với proxy `/api` tới `127.0.0.1:8080`. Build ra `web/admin/dist`, Trí nhúng vào binary server.
- Cấm `dangerouslySetInnerHTML`. Hiển thị `clientConfig` một lần rồi xóa khỏi state.

### 0.3 GUI app (Wails, tối giản)
Một màn hình: chọn file cấu hình, nút Bật/Tắt, trạng thái, IP ảo, tốc độ rx/tx. Giao tiếp với engine qua socket điều khiển. Dùng lại component Tailwind/shadcn từ web admin.

## 1. Quyết định liên quan
D05 client Linux trước, Windows sau · D06 thư viện TUN · D12 Wails, CLI là bắt buộc · D14 thư viện frontend.

## 2. Việc theo tuần

**Tuần 0 (03–06/12)**
- **VH-01** Thử `wireguard-go/tun` trên VM Linux: tạo TUN, đọc gói, in header IPv4. Khởi tạo `web/admin` bằng Vite + React + TS + Tailwind + shadcn/ui (chỉ khung, chưa có trang). *Xong khi:* ping vào dải TUN thì in được gói ICMP; `npm run build` chạy được.

**Tuần 1 (07–13/12) — M1**
- **VH-02** `internal/tun` Linux: `Open`, gán IP/MTU, `Read/Write`, `Close` dọn interface. Test trong netns, `t.Skip` khi thiếu quyền. *Xong khi:* Vũ dùng được (10/12).
- **VH-03** Client thô: đọc `veilnet.yaml`, TUN ↔ UDP chưa mã hóa (`--insecure-plain`). *Xong khi:* cùng VU-05 ping được 10.8.0.1.

**Tuần 2 (14–20/12) — M2**
- **VH-04** Client tích hợp `Initiator` + `Cipher` (Việt), nhận TunnelConfig, tự gán IP/MTU, thử lại handshake. *Xong khi:* ping qua tunnel mã hóa.
- **VH-05** Route full-tunnel + DNS trên Linux; CLI `up/down/status` với socket điều khiển; `down` khôi phục route/DNS kể cả khi Ctrl+C. *Xong khi:* `curl ifconfig.me` ra IP server; sau `down` mạng trở lại bình thường.
- **VH-06** Web admin: layout, đăng nhập/đăng xuất, trang Người dùng (danh sách, tạo, sửa, khóa) theo API của Trí. *Xong khi:* đăng nhập và quản lý user được trên `npm run dev` nối với server lab.

**Tuần 3 (21–27/12) — M3**
- **VH-07** Keepalive phía client, phát hiện mất kết nối, tự handshake lại, roaming; gọi rekey theo lịch của Việt. *Xong khi:* rút Wi-Fi rồi cắm lại, tunnel tự phục hồi.
- **VH-08** Web admin: trang Thiết bị (tạo, tải cấu hình, mã QR, khóa, IP tĩnh), Phiên online (ngắt kết nối), Tổng quan + Thống kê (Recharts), Nhật ký. *Xong khi:* làm trọn luồng tạo user → tạo thiết bị → client kết nối → thấy online → ngắt → khóa qua `http://10.8.0.1:8080`. Giao bản cho Cường kiểm thử trước 24/12.
- **VH-09** Client Windows: Wintun, route `netsh`/IP Helper, đóng gói `veilnet.exe` + `wintun.dll`. Nếu đến 24/12 chưa xong, chuyển cho Vũ và tập trung VH-08. *Xong khi:* máy Windows kết nối server lab và ra Internet.

**Tuần 4 (28/12–03/01) — M4**
- **VH-10** GUI Wails tối giản theo mục 0.3, xong trước khi đóng băng 30/12. *Xong khi:* demo bật/tắt từ GUI trên một hệ điều hành.
- **VH-11** Sửa lỗi theo Issue của Cường (ưu tiên P1, P2), hoàn thiện giao diện. *Xong khi:* không còn Issue P1 ở package của bạn.
- **VH-12** Chương báo cáo "Ứng dụng client và giao diện quản trị" + slide phần mình.

## 3. Phối hợp

| Bạn cần | Từ ai | Hạn |
|---|---|---|
| Thiết kế Figma | Cường (CU-01) | 06/12 |
| `protocol` | Vũ | 10/12 |
| `docs/admin-api.md` | Trí | 13/12 |
| Auth + users API | Trí | 16/12 |
| `Initiator`, `Cipher` | Việt | 17/12 · 18/12 |
| API thiết bị | Trí | 19/12 |
| API phiên, thống kê | Trí (TR-08) | 23/12 |

| Người khác cần từ bạn | Hạn |
|---|---|
| `tun.Device` Linux (Vũ, Trí) | 10/12 |
| CLI chạy ổn để E2E và kiểm thử (Vũ, Cường) | 20/12 |
| Web admin bản đủ trang để kiểm thử (Cường) | 24/12 |
| `web/admin/dist` để nhúng (Trí) | 26/12 |

## 4. Rủi ro và dự phòng
- **Khối lượng lớn nhất nhóm:** thứ tự ưu tiên khi thiếu thời gian: client Linux (VH-04, VH-05, VH-07) → web admin (VH-06, VH-08) → Windows (VH-09, có thể chuyển Vũ) → GUI (VH-10, demo bằng CLI cũng được).
- **API của Trí chưa xong:** dựng trang với dữ liệu giả theo `docs/admin-api.md` (mock trong TanStack Query), nối API thật sau.
- **Route vòng (UDP chui vào tunnel):** luôn thêm route /32 tới server trước khi đổi default route.

## 5. Quy tắc cho AI (khi Vĩnh dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên. Chỉ sửa trong phạm vi ở đầu file.
- Mọi thay đổi route/DNS phải có hàm khôi phục, gọi trong `defer`/xử lý tín hiệu.
- Frontend: chỉ dùng thư viện trong D14; TypeScript strict, không `any` khi tránh được.
- Không lưu khóa riêng ra log hay file tạm. Đổi `tun.Device` → báo Vũ và Trí trước.

## 6. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_VINH.md. Làm **VH-02**: `internal/tun` cho Linux theo interface `tun.Device`, dựa trên `golang.zx2c4.com/wireguard/tun`. Test trong network namespace, `t.Skip` khi không có quyền. Xong thì dừng, tóm tắt và chờ duyệt.
