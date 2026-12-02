# PLAN_VINH.md — TUN và ứng dụng client (repo `veilnet-vpn`)

> Cho **Vĩnh** và AI hỗ trợ. Đọc kèm `CONVENTIONS.md`.
> **Phạm vi:** `internal/tun` (dùng chung cho cả server), `internal/client`, `cmd/veilnet` (trừ `genkey` của Việt), `cmd/veilnet-gui`, `docs/user-guide.md`.
> **Không sửa:** `internal/crypto`, `internal/server`, `internal/netcfg` (route/NAT phía server là của Trí), `web/admin`.

## 0. Hợp đồng bạn sở hữu
- **`tun.Device`** (CONVENTIONS mục 4). Dựa trên `golang.zx2c4.com/wireguard/tun` (D06): Linux dùng `/dev/net/tun`, Windows dùng Wintun (cần `wintun.dll` cạnh file chạy + quyền Administrator). Bọc lại để `Read/Write` đọc/ghi **đúng một gói IP**, ẩn offset/batch của thư viện.
- **File cấu hình client** `veilnet.yaml` (CONVENTIONS mục 5). Khóa riêng có thể nằm trong file (quyền 0600) hoặc đọc từ đường dẫn.
- **CLI:**
  - `veilnet up -c veilnet.yaml` · `veilnet down` · `veilnet status` (IP ảo, server, thời gian kết nối, rx/tx, lần handshake cuối).
  - Chạy nền: `up` ghi pid + socket điều khiển cục bộ (Unix socket / named pipe) để `status` và GUI đọc trạng thái.
- **Client engine** (`internal/client`): trạng thái `Disconnected → Handshaking → Connected → Reconnecting`. Phát sự kiện trạng thái qua channel để CLI/GUI hiển thị.
- **Route:**
  - Full-tunnel: thêm `0.0.0.0/1` và `128.0.0.0/1` qua TUN, **giữ route /32 tới IP server qua gateway cũ** (không thì gói UDP tự chui vào tunnel → treo).
  - Split-tunnel: chỉ route `splitRoutes`.
  - DNS: đặt DNS nhận trong TunnelConfig khi full-tunnel (Linux `resolvectl`, Windows `netsh`). Khôi phục khi `down`.

## 1. Quyết định liên quan
D05 client Linux trước, Windows tuần 3 · D06 thư viện TUN · D12 Wails cho GUI, CLI là bắt buộc.

## 2. Việc theo tuần

**Tuần 0 (03–06/12)**
- **VH-01** Thử `wireguard-go/tun` trên VM Linux: tạo TUN, gán IP, đọc gói, in header IPv4 (src, dst, protocol). Ghi lại các lệnh cần quyền root/`CAP_NET_ADMIN`. *Xong khi:* `ping` tới IP trong dải TUN thì chương trình in ra được gói ICMP.

**Tuần 1 (07–13/12) — M1**
- **VH-02** `internal/tun` Linux: `Open(name, mtu)`, gán IP/MTU, `Read/Write` một gói, `Close` dọn interface. Test chạy trong network namespace (bỏ qua nếu không có quyền: `t.Skip`). *Xong khi:* Vũ dùng được cho server (hạn 10/12).
- **VH-03** Client thô: đọc `veilnet.yaml`, TUN ↔ UDP **không mã hóa** (cờ `--insecure-plain`, xóa ở VH-04). *Xong khi:* cùng VU-05, client-a ping 10.8.0.1 trên lab.

**Tuần 2 (14–20/12) — M2**
- **VH-04** Tích hợp `crypto.Initiator` + `Cipher`: handshake, nhận TunnelConfig, tự gán IP ảo/MTU cho TUN, mã hóa DATA. Thử lại handshake theo HANDSHAKE_RETRY. *Xong khi:* ping qua tunnel mã hóa.
- **VH-05** Route full-tunnel + DNS trên Linux; CLI `up/down/status` với socket điều khiển. `down` khôi phục route/DNS cũ kể cả khi tiến trình bị Ctrl+C. *Xong khi:* `curl ifconfig.me` ra IP server; sau `down` mạng trở lại bình thường.

**Tuần 3 (21–27/12) — M3**
- **VH-06** Keepalive phía client, phát hiện mất kết nối (không nhận gói nào quá 2×KEEPALIVE), handshake lại tự động, roaming khi đổi mạng. Kill-switch tùy chọn: khi `Reconnecting` thì chặn traffic ra ngoài trừ UDP tới server (nftables trên Linux). Rekey do Việt cung cấp, bạn gọi theo lịch. *Xong khi:* rút Wi-Fi rồi cắm lại, tunnel tự phục hồi không cần chạy lại lệnh.
- **VH-07** Windows: TUN qua Wintun, route bằng `netsh`/IP Helper, chạy quyền Administrator, đóng gói `veilnet.exe` + `wintun.dll`. *Xong khi:* máy Windows kết nối được server lab và ra Internet.
- **VH-08** GUI Wails (`veilnet-gui`): nhập/chọn file cấu hình, nút Bật/Tắt, trạng thái, IP ảo, tốc độ rx/tx, chọn full/split. GUI nói chuyện với engine qua socket điều khiển, không tự giữ khóa. *Xong khi:* demo bật/tắt từ GUI trên một hệ điều hành (Windows ưu tiên).

**Tuần 4 (28/12–03/01) — M4**
- **VH-09** Kiểm thử client trên Linux + Windows theo checklist (kết nối, đổi mạng, kill-switch, down sạch); viết `docs/user-guide.md` có ảnh; quay video demo dự phòng.
- **VH-10** Chương báo cáo "Ứng dụng client và tầng TUN" + slide phần mình.

## 3. Phối hợp

| Bạn cần | Từ ai | Hạn |
|---|---|---|
| `protocol` | Vũ | 10/12 |
| `Initiator`, `Cipher` | Việt | 17/12 · 18/12 |
| Server chạy được trên lab | Vũ + Trí | 13/12 |
| File cấu hình client do web admin sinh | Cường (CU-04) | 19/12 |

| Người khác cần từ bạn | Hạn |
|---|---|
| `tun.Device` Linux (Vũ, Trí dùng cho server) | 10/12 |
| CLI chạy ổn để E2E (Vũ, Trí) | 20/12 |

## 4. Rủi ro và dự phòng
- **Wintun/quyền Windows rắc rối:** làm Linux trước đủ tính năng; Windows là mục tiêu tuần 3, nếu không kịp thì demo client trên Linux VM.
- **Route vòng (UDP chui vào tunnel):** luôn thêm route /32 tới server trước khi đổi default route; viết test kiểm tra thứ tự.
- **GUI tốn thời gian:** GUI chỉ là vỏ; nếu trễ, demo bằng CLI `status` liên tục.

## 5. Quy tắc cho AI (khi Vĩnh dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên. Chỉ sửa trong phạm vi ở đầu file.
- Mọi thay đổi route/DNS/firewall phải có hàm khôi phục tương ứng và được gọi trong `defer`/xử lý tín hiệu.
- Không lưu khóa riêng ra log hay file tạm. Không thêm thư viện ngoài danh sách (Wails đã được duyệt).
- Đổi `tun.Device` → báo Vũ và Trí trước.
- Cuối mỗi việc tóm tắt: đã làm, chạy thế nào trên Linux/Windows, còn tồn đọng.

## 6. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_VINH.md. Làm **VH-02**: `internal/tun` cho Linux theo interface `tun.Device`, dựa trên `golang.zx2c4.com/wireguard/tun`. Test trong network namespace, `t.Skip` khi không có quyền. Xong thì dừng, tóm tắt và chờ duyệt.
