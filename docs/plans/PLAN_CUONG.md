# PLAN_CUONG.md — Hệ thống quản trị người dùng: DB, admin API, web admin (repo `veilnet-vpn`)

> Cho **Cường** và AI hỗ trợ. Đọc kèm `CONVENTIONS.md`.
> **Phạm vi:** `internal/store`, `internal/admin`, `web/admin`, `docs/admin-api.md`, hướng dẫn quản trị.
> **Không sửa:** `internal/server` (chỉ gọi `server.Core`), `internal/crypto` (chỉ gọi `GenerateKeyPair`), các package khác.

## 0. Hợp đồng bạn sở hữu

**Database (D08):** SQLite qua `modernc.org/sqlite` (không cần CGO), migration SQL đánh số trong `internal/store/migrations/` chạy tự động khi khởi động.
```
admins(id, username UNIQUE, password_hash, created_at)
users(id, full_name, email UNIQUE, note, enabled, created_at)
devices(id, user_id → users ON DELETE CASCADE, name, public_key UNIQUE, static_ip NULL,
        enabled, rate_limit_kbps NULL, last_handshake_ts BLOB NULL, created_at, last_seen_at NULL)
sessions(id, device_id, endpoint, virtual_ip, started_at, ended_at NULL, rx_bytes, tx_bytes, end_reason NULL)
audit_log(id, admin_id, action, target_type, target_id, at, detail_json)
```
- `DeviceStore` (CONVENTIONS mục 4) dành cho server: `GetDeviceByPublicKey` phải nhanh (index trên `public_key`); thiết bị **hoặc** user bị khóa → `Enabled=false`.
- **Không lưu khóa riêng của client (D11).** Khi admin bấm "Tạo thiết bị" mà không nhập public key: server gọi `crypto.GenerateKeyPair`, lưu public key, trả file `veilnet.yaml` (và mã QR) **đúng một lần** trong response; sau đó không lấy lại được.

**Admin API (D09, D10):** base `/api/v1`, JSON camelCase, lỗi `{"error":{"code","message"}}`. Chỉ nghe `10.8.0.1:8080` và `127.0.0.1:8080`.

| Method | Đường dẫn | Ghi chú |
|---|---|---|
| POST | `/auth/login` · `/auth/logout` · GET `/auth/me` | bcrypt, JWT trong cookie HttpOnly SameSite=Strict, hết hạn 8 giờ; khóa 5 phút sau 5 lần sai |
| GET/POST | `/users` | tìm kiếm, phân trang |
| GET/PATCH/DELETE | `/users/{id}` | khóa user → `Core.DisableDevice` cho mọi thiết bị |
| GET/POST | `/users/{id}/devices` | POST trả `clientConfig` một lần nếu server sinh khóa |
| PATCH/DELETE | `/devices/{id}` | đổi tên, `enabled`, `staticIp`, `rateLimitKbps`; khóa/xóa → `Core.DisableDevice` |
| GET | `/sessions` | phiên đang online từ `Core.ListSessions` |
| POST | `/sessions/{deviceId}/kick` | `Core.Kick` |
| GET | `/sessions/history?from&to&deviceId` | từ bảng `sessions` |
| GET | `/stats/summary` · `/stats/traffic?deviceId&range` | tổng user/thiết bị/online, lưu lượng theo thời gian |
| GET | `/audit` | nhật ký thao tác admin |
| GET | `/health` | không cần đăng nhập |

- Mọi thao tác thay đổi dữ liệu ghi `audit_log`. Không log mật khẩu, token, cookie, nội dung `clientConfig`.
- Lấy mẫu thống kê: mỗi 10 s đọc `Core.ListSessions`, lưu điểm lưu lượng vào bảng `traffic_samples(device_id, at, rx, tx)` (thêm migration), giữ 7 ngày.

**Web admin:** React + Vite + TypeScript, build tĩnh, nhúng vào binary server bằng `embed` và phục vụ ở `/`. Trang: Đăng nhập · Tổng quan · Người dùng · Thiết bị (tạo, tải cấu hình/QR, khóa, IP tĩnh) · Phiên online (kick) · Thống kê (biểu đồ) · Nhật ký.

## 1. Quyết định liên quan
D08 SQLite · D09 admin chạy chung tiến trình, chỉ nghe trong VPN · D10 auth admin · D11 không lưu khóa riêng client.

## 2. Việc theo tuần

**Tuần 0 (03–06/12)**
- **CU-01** Viết `docs/admin-api.md` bản nháp (bảng trên + ví dụ request/response) và vẽ phác màn hình web admin (giấy hoặc Figma). *Xong khi:* nhóm duyệt trong họp 06/12.

**Tuần 1 (07–13/12) — M1**
- **CU-02** `internal/store`: kết nối SQLite, migration, repository cho users/devices/sessions/admins/audit; `DeviceStore`; `FakeStore` trong bộ nhớ để Vũ dùng trước. Lệnh tạo admin đầu tiên `veilnet-server admin create`. *Xong khi:* test repository xanh, coverage ≥ 60%.
- **CU-03** `internal/admin` khung: router chi, middleware (request id, recover, auth JWT, giới hạn body 64 KB), `/health`, `/auth/*`, CRUD `/users`. *Xong khi:* test HTTP bằng `httptest` cho đăng nhập đúng/sai/khóa tạm, CRUD users.

**Tuần 2 (14–20/12) — M2**
- **CU-04** API thiết bị: tạo (nhập public key hoặc server sinh khóa → trả `clientConfig` một lần), sửa, khóa, IP tĩnh, xóa. File cấu hình đúng định dạng `veilnet.yaml` của Vĩnh. *Xong khi:* tạo thiết bị trên API → dùng file cấu hình đó, client kết nối được.
- **CU-05** Hoàn thiện `DeviceStore` cho server, `RecordSessionStart/End`, lưu `last_handshake_ts` cho chống phát lại handshake (phối hợp Việt). *Xong khi:* Vũ thay `FakeStore` bằng store thật, E2E vẫn xanh.

**Tuần 3 (21–27/12) — M3**
- **CU-06** API phiên + thống kê + kick + audit, gọi `server.Core`. *Xong khi:* kick qua API làm client rớt trong ≤ 2 s (cùng VU-11).
- **CU-07** Web admin React đủ các trang ở mục 0; tải cấu hình và hiện QR khi tạo thiết bị; biểu đồ lưu lượng; thông báo lỗi rõ ràng. Nhúng vào binary. *Xong khi:* đăng nhập từ trình duyệt của máy client qua `http://10.8.0.1:8080`, làm được toàn bộ luồng: tạo user → tạo thiết bị → client kết nối → thấy online → kick → khóa.

**Tuần 4 (28/12–03/01) — M4**
- **CU-08** Hoàn thiện giao diện, dữ liệu demo (`seed`), hướng dẫn quản trị có ảnh; kiểm bảo mật API (truy cập khi chưa đăng nhập → 401, sai id → 404, không lộ public key người khác ngoài trang quản trị).
- **CU-09** Chương báo cáo "Hệ thống quản trị người dùng" + slide phần mình.

## 3. Phối hợp

| Bạn cần | Từ ai | Hạn |
|---|---|---|
| `crypto.GenerateKeyPair` | Việt | 10/12 |
| Định dạng `veilnet.yaml` | Vĩnh | 13/12 |
| `server.Core` | Vũ (VU-09) | 18/12 |

| Người khác cần từ bạn | Hạn |
|---|---|
| `FakeStore` + `DeviceStore` interface (Vũ) | 10/12 |
| `DeviceStore` thật (Vũ) | 17/12 |
| Cột `rate_limit_kbps` (Trí, nếu làm TR-06) | 22/12 |

## 4. Rủi ro và dự phòng
- **`server.Core` trễ:** dùng `FakeCore` trả dữ liệu giả để làm web admin trước.
- **Web admin tốn thời gian:** ưu tiên thứ tự trang: Thiết bị → Phiên online → Người dùng → Thống kê → Nhật ký. Thiếu thời gian thì bỏ biểu đồ, giữ bảng số.
- **Lộ trang quản trị ra Internet:** chỉ nghe 10.8.0.1 và 127.0.0.1; kiểm bằng `ss -ltnp` trong báo cáo.

## 5. Quy tắc cho AI (khi Cường dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên. Chỉ sửa trong phạm vi ở đầu file.
- SQL dùng tham số (`?`), không ghép chuỗi. Mật khẩu chỉ lưu hash bcrypt. Không log mật khẩu, token, cookie, `clientConfig`.
- Frontend escape mọi dữ liệu người dùng nhập (React mặc định escape; cấm `dangerouslySetInnerHTML`).
- Đổi schema → thêm migration mới, không sửa migration đã merge.
- Không thêm thư viện ngoài danh sách khi chưa hỏi (frontend: React, Vite, TypeScript, một thư viện biểu đồ và một thư viện QR được duyệt ở họp 06/12).
- Cuối mỗi việc tóm tắt: đã làm, endpoint/trang nào, cách chạy, còn tồn đọng.

## 6. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_CUONG.md. Làm **CU-02**: `internal/store` với SQLite (`modernc.org/sqlite`), migration, repository, `DeviceStore` và `FakeStore`. Không lưu khóa riêng client. Xong thì dừng, tóm tắt và chờ duyệt.
