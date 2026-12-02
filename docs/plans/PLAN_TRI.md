# PLAN_TRI.md — Hạ tầng mạng và backend quản trị (repo `veilnet-vpn`)

> Cho **Trí** và AI hỗ trợ. Đọc kèm `CONVENTIONS.md`.
> **Phạm vi:** `internal/ipam`, `internal/netcfg`, `internal/store`, `internal/admin`, `deploy/`, `lab/`, `docs/admin-api.md`, cùng Vũ ở `test/e2e`.
> **Không sửa:** `internal/server` (gọi qua `server.Core`), `internal/tun`, `internal/crypto` (chỉ gọi `GenerateKeyPair`), `web/admin` (Vĩnh làm; bạn cung cấp API).

## 0. Hợp đồng bạn sở hữu

### 0.1 `ipam.Allocator` (CONVENTIONS mục 4)
- Dải lấy từ `network` (mặc định `10.8.0.0/24`). Không cấp .0, .255, .1 (server).
- `Allocate(deviceID, static)`: IP tĩnh hợp lệ, còn trống → cấp đúng IP đó; đang bị thiết bị khác giữ → `ErrAddressInUse`. Không có IP tĩnh → cấp lại IP cũ của thiết bị nếu còn trống, nếu không thì IP trống nhỏ nhất. Hết → `ErrPoolExhausted`. Gọi lại cùng deviceID trả cùng IP. An toàn đa luồng.

### 0.2 `netcfg` (Linux, server)
- `Setup(cfg) (Teardown, error)`: bật `net.ipv4.ip_forward`, MASQUERADE cho `10.8.0.0/24` ra interface mặc định, MSS clamp, cho phép forward veilnet0 ↔ WAN. Dùng **nftables** (bảng riêng `veilnet`), fallback iptables. **Idempotent**, gỡ sạch được.

### 0.3 Database (D08)
SQLite qua `modernc.org/sqlite`, migration SQL đánh số trong `internal/store/migrations/`, chạy tự động khi khởi động.
```
admins(id, username UNIQUE, password_hash, created_at)
users(id, full_name, email UNIQUE, note, enabled, created_at)
devices(id, user_id → users ON DELETE CASCADE, name, public_key UNIQUE, static_ip NULL,
        enabled, last_handshake_ts BLOB NULL, created_at, last_seen_at NULL)
sessions(id, device_id, endpoint, virtual_ip, started_at, ended_at NULL, rx_bytes, tx_bytes, end_reason NULL)
traffic_samples(device_id, at, rx, tx)        -- giữ 7 ngày
audit_log(id, admin_id, action, target_type, target_id, at, detail_json)
```
- `DeviceStore` (CONVENTIONS mục 4) cho server: `GetDeviceByPublicKey` có index trên `public_key`; thiết bị **hoặc** user bị khóa → `Enabled=false`.
- **Không lưu khóa riêng của client (D11).** Tạo thiết bị mà không nhập public key: gọi `crypto.GenerateKeyPair`, lưu public key, trả `veilnet.yaml` **đúng một lần**.

### 0.4 Admin API (D09, D10)
Base `/api/v1`, JSON camelCase, lỗi `{"error":{"code","message"}}`. Chỉ nghe `10.8.0.1:8080` và `127.0.0.1:8080`. Router `chi`.

| Method | Đường dẫn | Ghi chú |
|---|---|---|
| POST | `/auth/login` · `/auth/logout` · GET `/auth/me` | bcrypt, JWT trong cookie HttpOnly SameSite=Strict, 8 giờ; khóa 5 phút sau 5 lần sai |
| GET/POST | `/users` | tìm kiếm, phân trang |
| GET/PATCH/DELETE | `/users/{id}` | khóa user → `Core.DisableDevice` cho mọi thiết bị |
| GET/POST | `/users/{id}/devices` | POST trả `clientConfig` một lần nếu server sinh khóa |
| PATCH/DELETE | `/devices/{id}` | đổi tên, `enabled`, `staticIp`; khóa/xóa → `Core.DisableDevice` |
| GET | `/sessions` | từ `Core.ListSessions` |
| POST | `/sessions/{deviceId}/kick` | `Core.Kick` |
| GET | `/sessions/history?from&to&deviceId` | bảng `sessions` |
| GET | `/stats/summary` · `/stats/traffic?deviceId&range` | lấy mẫu mỗi 10 giây từ `Core.ListSessions` |
| GET | `/audit` | nhật ký thao tác admin |
| GET | `/health` | không cần đăng nhập |

- Mọi thao tác thay đổi dữ liệu ghi `audit_log`. Không log mật khẩu, token, cookie, `clientConfig`.
- Phục vụ web admin đã build (`web/admin/dist`) ở `/` bằng `embed`; mọi đường dẫn không phải `/api` trả `index.html`.
- **`docs/admin-api.md`** là hợp đồng với Vĩnh (frontend) và Cường (test case): có ví dụ request/response cho từng endpoint. Đổi API phải cập nhật file này và báo Vĩnh.

### 0.5 Lab và đóng gói
- `lab/`: 3 namespace `server`, `client-a`, `client-b` có NAT giả lập; kèm hướng dẫn VM cho demo thật. Hướng dẫn viết đủ chi tiết để Cường tự chạy.
- `deploy/`: systemd unit, Dockerfile server (`--cap-add NET_ADMIN --device /dev/net/tun`), `install.sh`.

## 1. Quyết định liên quan
D05 server Linux · D07 dải 10.8.0.0/24, nftables · D08 SQLite · D09 admin chung tiến trình · D10 auth admin · D11 không lưu khóa riêng client.

## 2. Việc theo tuần

**Tuần 0 (03–06/12)**
- **TR-01** Lab: `lab/netns-up.sh`, `lab/netns-down.sh`, `lab/README.md` (hướng dẫn từng bước cho người mới). *Xong khi:* cả nhóm, kể cả Cường, tự chạy được; 3 máy ping nhau.

**Tuần 1 (07–13/12)**
- **TR-02** `deploy/nat.sh up|down|status` bằng nftables, idempotent. *Xong khi:* `up` hai lần rồi `down`, ruleset sạch như ban đầu.
- **TR-03** `internal/ipam` đúng mục 0.1, test table-driven + `-race` 100 goroutine. *Xong khi:* coverage ≥ 80%, Vũ dùng được (12/12).
- **TR-04** `internal/store`: SQLite, migration, repository, `DeviceStore`, `FakeStore` trong bộ nhớ (Vũ dùng trước), lệnh `veilnet-server admin create`. Viết `docs/admin-api.md` bản đầu. *Xong khi:* test repository xanh, coverage ≥ 60%, `FakeStore` có từ 10/12.

**Tuần 2 (14–20/12)**
- **TR-05** `internal/netcfg`: TUN server 10.8.0.1/24 qua `tun.Open` (Vĩnh), NAT khi khởi động, dọn khi tắt (kể cả SIGTERM), kiểm MTU bằng `ping -M do -s 1372`. *Xong khi:* khởi động/tắt nhiều lần không để rule rác.
- **TR-06** Admin API: router, middleware (request id, recover, auth JWT, giới hạn body 64 KB), `/health`, `/auth/*`, CRUD `/users`, API thiết bị (sinh khóa, trả `clientConfig` một lần). Test bằng `httptest`. *Xong khi:* tạo thiết bị qua API, dùng file cấu hình đó client kết nối được; Vĩnh gọi được từ web admin.
- **TR-07** `DeviceStore` thật cho server, `RecordSessionStart/End`, `last_handshake_ts` (phối hợp Việt). *Xong khi:* Vũ thay `FakeStore` bằng store thật, E2E vẫn xanh.

**Tuần 3 (21–27/12)**
- **TR-08** API phiên, thống kê, kick, audit (gọi `server.Core`), lấy mẫu lưu lượng mỗi 10 giây; nhúng `web/admin/dist` vào binary. *Xong khi:* kick qua API làm client rớt ≤ 2 giây (cùng VU-11); mở `http://10.8.0.1:8080` từ client thấy web admin.
- **TR-09** Đóng gói: systemd unit, Dockerfile multi-stage (build cả web admin), `deploy/install.sh`. *Xong khi:* cài trên VM sạch bằng một lệnh, chạy lại sau reboot.

**Tuần 4 (28/12–03/01)**
- **TR-10** `lab/bench.sh`: đo `iperf3` + `ping` cho (1) không VPN, (2) VeilNet, (3) WireGuard chuẩn; `tc netem` mất gói 1/5/10%, trễ 100 ms; xuất CSV. Viết hướng dẫn để Cường chạy (CU-08), sau đó phân tích kết quả và vẽ biểu đồ trong `docs/reports/benchmark.md`. *Xong khi:* script có trước 29/12, báo cáo có bảng + biểu đồ.
- **TR-11** Chương báo cáo "Hạ tầng mạng, NAT, cấp phát IP và backend quản trị" + slide phần mình; chuẩn bị máy demo và mạng dự phòng (4G).

## 3. Phối hợp

| Người khác cần từ bạn | Hạn |
|---|---|
| Lab + hướng dẫn (cả nhóm, Cường) | 06/12 |
| `FakeStore` + `DeviceStore` interface (Vũ) | 10/12 |
| `ipam.Allocator` (Vũ) | 12/12 |
| `docs/admin-api.md` (Vĩnh, Cường) | 13/12 |
| Auth + users API (Vĩnh làm trang đăng nhập/người dùng) | 16/12 |
| NAT + netcfg chạy được (Vũ, Vĩnh) | 17/12 |
| `DeviceStore` thật (Vũ) | 18/12 |
| API thiết bị (Vĩnh, CU-04) | 19/12 |
| `lab/bench.sh` (Cường) | 29/12 |

Bạn cần: `tun.Device` (Vĩnh, 10/12), `crypto.GenerateKeyPair` (Việt, 10/12), `server.Core` (Vũ, 18/12), web admin build (Vĩnh, tuần 3).

## 4. Rủi ro và dự phòng
- **Khối lượng tuần 2 lớn (netcfg + API + store):** viết API theo thứ tự auth → users → devices; để Vĩnh không bị chặn, công bố `docs/admin-api.md` sớm và trả dữ liệu giả cho endpoint chưa xong.
- **`server.Core` trễ:** dùng `FakeCore` để làm API phiên/thống kê trước.
- **Không có VPS:** demo bằng 2–3 VM trên một laptop.
- **Máy cũ không có nftables:** giữ đường iptables trong `nat.sh`.
- **Lộ trang quản trị ra Internet:** chỉ nghe 10.8.0.1 và 127.0.0.1; kiểm bằng `ss -ltnp`.

## 5. Quy tắc cho AI (khi Trí dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên. Chỉ sửa trong phạm vi ở đầu file.
- Script shell: `set -euo pipefail`, kiểm quyền root, idempotent, có lệnh gỡ. Không đụng rule firewall ngoài bảng `veilnet`.
- SQL dùng tham số, không ghép chuỗi. Mật khẩu chỉ lưu hash bcrypt. Đổi schema → thêm migration mới, không sửa migration đã merge.
- Đổi API → cập nhật `docs/admin-api.md` trong cùng PR và báo Vĩnh.
- Số liệu benchmark do chương trình đo ra, không tự điền.

## 6. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_TRI.md. Làm **TR-01**: `lab/netns-up.sh`, `lab/netns-down.sh` dựng 3 network namespace (server, client-a, client-b) có NAT giả lập, kèm `lab/README.md` viết cho người mới. Script idempotent, gỡ sạch được. Xong thì dừng, tóm tắt và chờ duyệt.
