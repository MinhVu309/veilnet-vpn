# Kiến trúc VeilNet

Tài liệu cho VU-02. Định dạng gói và handshake xem `docs/protocol.md`; quy ước và interface giữa các package xem `CONVENTIONS.md` mục 2, 4.

## 1. Tổng quan

```
 ┌──────────── Client (Linux/Windows) ─────────────┐             ┌──────────────── Server (Linux) ──────────────────┐
 │ Ứng dụng → TUN veilnet0 (10.8.0.x)              │             │ TUN veilnet0 (10.8.0.1) → NAT nftables → Internet │
 │              ↕                                  │  UDP 51900  │              ↕                                   │
 │ client engine: handshake, mã hóa/giải mã ───────┼─────────────┼── server core: phiên, định tuyến theo IP ảo      │
 │ CLI `veilnet` · GUI `veilnet-gui` (Wails)       │  (mã hóa)   │ ipam · store (SQLite) · admin API + web admin    │
 └─────────────────────────────────────────────────┘             └──────────────────────────────────────────────────┘
```

- **Data plane:** gói IP từ TUN → mã hóa ChaCha20-Poly1305 → bọc vào gói DATA trên UDP → bên kia giải mã → ghi vào TUN. Ở server, gói đi Internet được NAT, gói tới IP ảo khác được chuyển sang phiên của client đó.
- **Control plane:** handshake Noise IK rút gọn (X25519 + HKDF-SHA256) xác thực client bằng khóa công khai, sinh khóa phiên, server trả TunnelConfig (IP ảo, prefix, MTU, DNS, keepalive).
- **Quản trị:** admin API (chi, JWT trong cookie) và web admin React chạy chung tiến trình server, chỉ nghe `10.8.0.1:8080` và `127.0.0.1:8080` (D09). Server chỉ bật admin khi dùng SQLite (không bật với `--peers`) và có `VEILNET_JWT_SECRET`; admin bật sau khi TUN có địa chỉ, thu thập lưu lượng mỗi 10 s, và dừng trước khi đóng store. Web admin đã build đặt ở `admin.webDir` (gói release: `web-admin/`); không đặt thì binary trả trang tạm nhúng sẵn.

## 2. Thành phần và chủ package

| Package / thư mục | Vai trò | Chủ |
|---|---|---|
| `cmd/veilnet-server` | đọc cấu hình, mở TUN + UDP, chạy server | Vũ |
| `internal/protocol` | encode/decode gói, TunnelConfig | Vũ |
| `internal/server` | listener UDP, bảng phiên, định tuyến, `server.Core` | Vũ |
| `internal/config` | đọc `server.yaml` + env, kiểm tra | Vũ |
| `internal/crypto` | khóa, handshake, AEAD, replay, rekey | Việt |
| `internal/tun` | thiết bị TUN Linux/Windows | Vĩnh |
| `internal/client`, `cmd/veilnet`, `cmd/veilnet-gui` | engine client, CLI, GUI | Vĩnh |
| `web/admin` | web admin React | Vĩnh (thiết kế: Cường) |
| `internal/ipam` | cấp/thu hồi IP ảo | Trí |
| `internal/netcfg`, `deploy/` | ip_forward, NAT, route, MTU, đóng gói | Trí |
| `internal/store`, `internal/admin` | SQLite, admin API | Trí |
| `lab/`, `test/e2e` | lab netns, E2E | Trí, Vũ |
| `test/manual`, `docs/` (hướng dẫn) | kiểm thử thủ công, tài liệu | Cường |

Phụ thuộc giữa package (mũi tên = "dùng"):

```
cmd/veilnet-server → config, server, tun
server → protocol, crypto, ipam, store (qua interface DeviceStore), tun (qua interface Device)
admin  → store, server.Core
client → protocol, crypto, tun
crypto → protocol (chỉ kiểu gói)
```

`protocol` không phụ thuộc package nội bộ nào khác. Các phần được nối qua interface ở CONVENTIONS mục 4, nên mỗi người có thể dùng bản giả (`FakeStore`, `FakeAllocator`, `PlainCipher`) trong lúc chờ bản thật.

## 3. Luồng gói ở server

**UDP → TUN**
1. Đọc datagram, `protocol.Decode`. Sai định dạng: bỏ.
2. INIT: `crypto.Responder.ConsumeInit` → `DeviceStore.GetDeviceByPublicKey` (thiết bị phải `enabled`) → `ipam.Allocate` → `CreateResponse` kèm TunnelConfig → gửi RESP, tạo phiên, `RecordSessionStart`.
3. DATA: tra phiên theo `receiver_idx` (`byIndex`) → `Cipher.Open` (kiểm replay) → cập nhật endpoint nếu client đổi địa chỉ (roaming) → kiểm IP nguồn bên trong = IP ảo của phiên → nếu đích là IP ảo khác thì chuyển sang phiên đó, còn lại ghi vào TUN để kernel NAT ra Internet.

**TUN → UDP**
1. Đọc gói IP, lấy IP đích.
2. Tra phiên theo IP ảo (`byIP`), không có thì bỏ.
3. `Cipher.Seal` → bọc DATA → gửi tới endpoint của phiên.

Bảng phiên dùng hai map `byIndex` và `byIP`, bảo vệ bằng `sync.RWMutex`. Mỗi vòng đọc là một goroutine, dừng bằng `context`. Không log nội dung gói hay khóa.

**Tuần 1 (M1):** `internal/server` từng có `PlainServer` cho một client IP tĩnh, gói DATA không mã hóa, bật bằng `--insecure-plain`. Chế độ thô này đã bỏ ở VU-07; server chỉ còn luồng mã hóa ở trên.

## 4. Vòng đời phiên

```
INIT hợp lệ ──► phiên mới (cấp IP, ghi session start)
   │
   ├─ DATA hợp lệ: làm mới last_seen, có thể đổi endpoint (roaming)
   ├─ rekey (120 s hoặc 2^20 gói): giữ khóa hiện tại + khóa cũ tới khi khóa mới dùng được
   ├─ quá SESSION_TIMEOUT 60 s không có gói hợp lệ ──► hủy phiên, ipam.Release, ghi session end
   └─ Kick / DisableDevice từ admin ──► gửi DISCONNECT, hủy phiên ngay (Disable: từ chối handshake sau đó)
```

## 5. Triển khai

- Server: Ubuntu 24.04, một binary `veilnet-server` (đã nhúng web admin), cấu hình `/etc/veilnet/server.yaml`, khóa riêng ở file hoặc env, DB SQLite `/var/lib/veilnet/veilnet.db`, chạy bằng systemd (TR-09).
- Mạng: UDP 51900 mở ra ngoài, dải ảo `10.8.0.0/24`, NAT nftables với MSS clamp, cổng 8080 không mở ra ngoài.
- Client: Linux (CLI), Windows (Wintun, tuần 3), GUI Wails tối giản.
- Lab: 3 network namespace `server`, `client-a`, `client-b` (`lab/netns-up.sh`, TR-01).

## 6. Bảo mật tóm tắt

- Thuật toán chuẩn qua `golang.org/x/crypto`, không tự cài (D03).
- Server không lưu khóa riêng của client; cấu hình có khóa chỉ trả một lần (D11).
- Gói lỗi bị bỏ im lặng; INIT giới hạn theo IP nguồn (VI-08).
- Admin chỉ vào được từ trong VPN hoặc máy server (D09); bcrypt + JWT cookie HttpOnly (D10).
