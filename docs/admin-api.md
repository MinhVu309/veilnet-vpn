# VeilNet Admin HTTP API Contract

Đặc tả REST JSON giữa Admin Web UI (`web/admin`) và Management API (`internal/admin`), bám sát `PLAN_TRI.md` mục `0.4` và quyết định `D09`, `D10`, `D11`.

## 1. Quy ước chung
- **Base URL:** `/api/v1`
- **Địa chỉ lắng nghe (D09):** `10.8.0.1:8080` (mạng VPN) và `127.0.0.1:8080` (localhost), không mở ra mạng công cộng.
- **Web Admin:** Nhúng `web/admin/dist` qua `embed` tại `/`, chuyển hướng route ngoài `/api/*` về `index.html`.
- **JSON & Mã lỗi:** `application/json; charset=utf-8`, toàn bộ trường dùng **`camelCase`**. Lỗi chuẩn: `{"error":{"code":"not_found","message":"device not found"}}` (`400 invalid_input`, `401 unauthorized`, `404 not_found`, `409 conflict`, `429 too_many_requests`, `500 internal_error`).
- **Xác thực (D10):** Mật khẩu băm `bcrypt`; JWT hạn 8 giờ (`28800s`) trong cookie `veilnet_session` (`HttpOnly; SameSite=Strict; Path=/api/v1`); sai 5 lần liên tiếp khóa 5 phút (`429`).

## 2. Kiểm tra hệ thống (`/health`)
### `GET /api/v1/health` (không cần đăng nhập)
- **Response `200 OK`:** `{"status":"ok","version":"v0.1.0","time":"2026-12-09T14:00:00Z"}`

## 3. Xác thực quản trị viên (`/auth`)
### `POST /api/v1/auth/login`
- **Request:** `{"username":"admin","password":"StrongPassword123"}`
- **Response `200 OK`** (set cookie `veilnet_session=<jwt>; Path=/api/v1; Max-Age=28800; HttpOnly; SameSite=Strict`): `{"admin":{"id":"adm_a81605123bab1e0a5463f0d5","username":"admin"},"expiresAt":"2026-12-09T22:00:00Z"}`
- **Response `429 Too Many Requests`:** `{"error":{"code":"too_many_requests","message":"too many failed login attempts, retry after 300 seconds"}}`

### `POST /api/v1/auth/logout` -> **Response `204 No Content`** (xóa cookie `Max-Age=0`).
### `GET /api/v1/auth/me` -> **Response `200 OK`:** `{"id":"adm_a81605123bab1e0a5463f0d5","username":"admin","createdAt":"2026-12-09T13:30:00Z"}`

## 4. Quản lý người dùng (`/users`) — ghi `audit_log` khi `POST`, `PATCH`, `DELETE`
### `GET /api/v1/users?search=&limit=50&offset=0`
- **Response `200 OK`:** `{"items":[{"id":"usr_019a7c21b4f08e12","fullName":"Nguyễn Văn An","email":"an.nguyen@example.com","note":"Phòng kỹ thuật","enabled":true,"createdAt":"2026-12-09T14:05:00Z"}],"total":1,"limit":50,"offset":0}`

### `POST /api/v1/users`
- **Request:** `{"fullName":"Nguyễn Văn An","email":"an.nguyen@example.com","note":"Phòng kỹ thuật","enabled":true}`
- **Response `201 Created`:** `{"id":"usr_019a7c21b4f08e12","fullName":"Nguyễn Văn An","email":"an.nguyen@example.com","note":"Phòng kỹ thuật","enabled":true,"createdAt":"2026-12-09T14:05:00Z"}`

### `GET /api/v1/users/{id}`
- **Response `200 OK`:** `{"id":"usr_019a7c21b4f08e12","fullName":"Nguyễn Văn An","email":"an.nguyen@example.com","note":"Phòng kỹ thuật","enabled":true,"createdAt":"2026-12-09T14:05:00Z"}`

### `PATCH /api/v1/users/{id}` (khi `enabled` chuyển `false`, gọi `Core.DisableDevice` cho mọi thiết bị của user; khi chuyển `true`, gọi `Core.EnableDevice` cho các thiết bị đang `enabled: true` của user)
- **Request:** `{"fullName":"Nguyễn Văn An","email":"an.nguyen@example.com","note":"Tạm khóa","enabled":false}`
- **Response `200 OK`:** `{"id":"usr_019a7c21b4f08e12","fullName":"Nguyễn Văn An","email":"an.nguyen@example.com","note":"Tạm khóa","enabled":false,"createdAt":"2026-12-09T14:05:00Z"}`

### `DELETE /api/v1/users/{id}` -> Gọi `Core.DisableDevice` và xóa cascade thiết bị -> **Response `204 No Content`**.

## 5. Quản lý thiết bị (`/devices`) — không lưu khóa riêng client (D11)
### `GET /api/v1/users/{id}/devices`
- **Response `200 OK`:** `{"items":[{"id":"dev_7f82c10e9a4b3d11","userId":"usr_019a7c21b4f08e12","name":"Laptop Ubuntu","publicKey":"m8n4x2V0pQ9rS1tU3vW5xY7zA9bC1dE3fG5hI7jK9lM=","staticIp":"10.8.0.10","enabled":true,"createdAt":"2026-12-09T14:10:00Z","lastSeenAt":"2026-12-09T14:25:12Z"}]}`

### `POST /api/v1/users/{id}/devices` (bỏ trống `publicKey` thì server sinh cặp khóa và trả `clientConfig` 1 lần duy nhất; bỏ qua `staticIp` hoặc truyền `null` để cấp động, truyền `""` trả `400`)
- **Request:** `{"name":"Laptop Ubuntu","publicKey":"","staticIp":"10.8.0.10"}`
- **Response `201 Created`:** `{"device":{"id":"dev_7f82c10e9a4b3d11","userId":"usr_019a7c21b4f08e12","name":"Laptop Ubuntu","publicKey":"m8n4x2V0pQ9rS1tU3vW5xY7zA9bC1dE3fG5hI7jK9lM=","staticIp":"10.8.0.10","enabled":true,"createdAt":"2026-12-09T14:10:00Z","lastSeenAt":null},"clientConfig":"interface:\n  name: veilnet0\n  privateKey: <base64-private-key>\nserver:\n  endpoint: 203.0.113.10:51900\n  publicKey: <base64-server-public-key>\n"}`

### `PATCH /api/v1/devices/{id}` (khi `enabled` chuyển `false`, gọi `Core.DisableDevice`; khi chuyển `true`, gọi `Core.EnableDevice`; `staticIp: null` chuyển về IP động, `staticIp: ""` trả `400`)
- **Request:** `{"name":"Laptop Cá Nhân","enabled":false,"staticIp":"10.8.0.12"}`
- **Response `200 OK`:** `{"id":"dev_7f82c10e9a4b3d11","userId":"usr_019a7c21b4f08e12","name":"Laptop Cá Nhân","publicKey":"m8n4x2V0pQ9rS1tU3vW5xY7zA9bC1dE3fG5hI7jK9lM=","staticIp":"10.8.0.12","enabled":false,"createdAt":"2026-12-09T14:10:00Z","lastSeenAt":"2026-12-09T14:25:12Z"}`

### `DELETE /api/v1/devices/{id}` -> Gọi `Core.DisableDevice` và xóa thiết bị (giữ lịch sử `sessions`) -> **Response `204 No Content`**.

## 6. Phiên kết nối, Thống kê & Nhật ký kiểm toán
### `GET /api/v1/sessions` (từ `Core.ListSessions`, ghép `userId` và `deviceName` từ SQLite)
- **Response `200 OK`:** `{"items":[{"deviceId":"dev_7f82c10e9a4b3d11","userId":"usr_019a7c21b4f08e12","deviceName":"Laptop Ubuntu","endpoint":"113.161.72.14:49152","virtualIp":"10.8.0.10","connectedAt":"2026-12-09T14:00:00Z","lastHandshakeAt":"2026-12-09T14:29:45Z","rxBytes":1048576,"txBytes":5242880}]}`

### `POST /api/v1/sessions/{deviceId}/kick`
- Ngắt phiên trực tuyến qua `Core.Kick(deviceId, "kick")` và ghi `audit_log` (`action: "session.kick"`).
- **Response `204 No Content`** nếu ngắt thành công; **`404 Not Found`** nếu thiết bị không có phiên trực tuyến.

### `GET /api/v1/sessions/history?from=&to=&deviceId=&limit=50&offset=0`
- Lọc lịch sử phiên theo `deviceId` và khoảng thời gian `from`/`to` (`RFC3339`); `endReason`: `kick` | `disabled` | `timeout` | `disconnect` | `shutdown`.
- **Response `200 OK`:** `{"items":[{"id":42,"deviceId":"dev_7f82c10e9a4b3d11","endpoint":"113.161.72.14:49152","virtualIp":"10.8.0.10","startedAt":"2026-12-09T13:00:00Z","endedAt":"2026-12-09T14:15:00Z","rxBytes":8388608,"txBytes":16777216,"endReason":"disconnect"}],"total":1,"limit":50,"offset":0}`

### `GET /api/v1/stats/summary`
- **Response `200 OK`:** `{"totalUsers":12,"enabledUsers":11,"totalDevices":18,"activeSessions":5,"totalRxBytes":1073741824,"totalTxBytes":2147483648}`

### `GET /api/v1/stats/traffic?deviceId=&range=24h`
- Thu thập mỗi 10s (lưu 7 ngày). Gộp theo `range`: `1h` giữ 10s, `24h` gộp khung **5 phút**, `7d` gộp khung **1 giờ**.
- **Lưu ý dữ liệu:** `rxBytes` và `txBytes` là **giá trị cộng dồn theo phiên** (bắt đầu từ `0` mỗi khi thiết bị thiết lập phiên mới).
- **Response `200 OK`:** `{"deviceId":"dev_7f82c10e9a4b3d11","range":"24h","points":[{"at":"2026-12-09T14:20:00Z","rxBytes":512000,"txBytes":2048000}]}`

### `GET /api/v1/audit?limit=100&offset=0`
- **Response `200 OK`:** `{"items":[{"id":15,"adminId":"adm_a81605123bab1e0a5463f0d5","action":"session.kick","targetType":"device","targetId":"dev_7f82c10e9a4b3d11","at":"2026-12-09T14:10:00Z","detailJson":"{}"}],"total":1,"limit":100,"offset":0}`
