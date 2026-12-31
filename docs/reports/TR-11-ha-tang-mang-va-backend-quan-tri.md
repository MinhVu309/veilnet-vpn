# Hạ tầng mạng, NAT, cấp phát IP và backend quản trị (TR-11)

## 1. Tổng quan vai trò
Phần này trình bày hạ tầng triển khai, cấu hình mạng Linux (`internal/netcfg`), cấp phát IP (`internal/ipam`), cơ sở dữ liệu SQLite (`internal/store`), Admin REST API (`internal/admin`) và kết quả benchmark của VeilNet VPN.

## 2. Sơ đồ mạng, NAT và kẹp MSS (`internal/netcfg`)
Luồng gói: `client-a` (`192.168.101.2`) và `client-b` (`192.168.102.2`) đi qua NAT về `server` (`203.0.113.10`, UDP `51900`), vào `veilnet0` (`10.8.0.1`, MTU `1400`, TCPMSS clamp), qua bảng `table ip veilnet` (`nftables`, fallback `iptables`) để `MASQUERADE` ra Internet.

- **Bật chuyển tiếp gói (`ip_forward`):** Đọc `/proc/sys/net/ipv4/ip_forward` trước khi ghi. Nếu là `0` thì lưu `stateDir/ip_forward.prev`, ghi `1`, và khôi phục khi dừng. Nếu đã là `1` (Docker read-only `/proc/sys`) thì bỏ qua cả lúc `Setup` và `Teardown` (fix Issue #91).
- **NAT & `FORWARD`:** Tự dò `wanInterface` từ default route nếu trống. Ưu tiên `nftables` (`table ip veilnet`), fallback `iptables` (`VEILNET_NAT`, `VEILNET_FWD`).
- **Kẹp MSS (`TCPMSS`):** Kẹp theo PMTU trên hai chiều `veilnet0` để tránh phân mảnh gói qua MTU `1400`.
- **Dọn dẹp idempotent:** `Teardown` chạy một lần qua `sync.Once`, xóa rule và chỉ khôi phục `ip_forward` nếu chính server đã sửa.

## 3. Cơ chế cấp phát IP ảo (`internal/ipam`)
- **`NewPool`:** Nhận `netip.Prefix` (`10.8.0.0/24`) và các IP `reserved` (như `10.8.0.1`).
- **`Allocate`:** Ưu tiên gán `static` IP nếu hợp lệ và chưa trùng; nếu không sẽ cấp IP trống kế tiếp và giữ sticky IP theo `deviceID`.
- **`Release` / `Lookup`:** Thu hồi ánh xạ khi ngắt phiên và tra cứu ngược `IP -> deviceID` an toàn đa luồng (`TestPool_StickyIPSlash16AndRace`).

## 4. Thiết kế cơ sở dữ liệu SQLite (`internal/store`)
Dữ liệu lưu tại `/var/lib/veilnet/veilnet.db` gồm 6 bảng:

| Bảng | Khóa chính | Cột & ràng buộc chính | Mục đích |
|---|---|---|---|
| `admins` | `id` | `username` (UNIQUE), `password_hash`, `created_at` | Tài khoản quản trị web/API |
| `users` | `id` | `full_name`, `email` (UNIQUE), `note`, `enabled`, `created_at` | Người dùng VPN |
| `devices` | `id` | `user_id` (FK -> `users`, CASCADE), `name`, `public_key` (BLOB UNIQUE), `static_ip` (UNIQUE khi NOT NULL), `enabled`, `last_handshake_ts`, `last_seen_at` | Thiết bị, khóa công khai, IP tĩnh |
| `sessions` | `id` (auto) | `device_id`, `endpoint`, `virtual_ip`, `started_at`, `ended_at`, `rx_bytes`, `tx_bytes`, `end_reason` | Lịch sử phiên kết nối và lưu lượng |
| `traffic_samples` | — | `device_id` (FK -> `devices`, CASCADE), `at`, `rx`, `tx` | Mẫu lưu lượng theo thời gian |
| `audit_log` | `id` (auto) | `admin_id`, `action`, `target_type`, `target_id`, `at`, `detail_json` | Nhật ký thao tác quản trị |

Index chính: `idx_devices_user_id`, `idx_devices_static_ip` (partial unique), `idx_sessions_device_id`, `idx_sessions_started_at`, `idx_traffic_samples_device_at`, `idx_audit_log_at`.

## 5. Admin REST API (`/api/v1`) và bảo mật
Khóa riêng `/etc/veilnet/server.key` bắt buộc quyền `0600`. API chỉ lắng nghe trên `10.8.0.1:8080` và `127.0.0.1:8080`, yêu cầu `VEILNET_JWT_SECRET` (>= 32 ký tự).

| Phương thức | Endpoint | Mô tả |
|---|---|---|
| `GET` | `/api/v1/health` | Kiểm tra trạng thái server |
| `POST` | `/api/v1/auth/login` | Đăng nhập quản trị (khóa tạm khi sai nhiều lần) |
| `POST` | `/api/v1/auth/logout` | Đăng xuất (thu hồi phiên, trả `204`) |
| `GET` | `/api/v1/auth/me` | Lấy thông tin admin đang đăng nhập |
| `GET` / `POST` | `/api/v1/users` | Tìm kiếm/liệt kê và tạo người dùng |
| `PATCH` / `DELETE` | `/api/v1/users/{id}` | Bật/tắt hoặc xóa người dùng |
| `GET` / `POST` | `/api/v1/users/{id}/devices` | Liệt kê và thêm thiết bị |
| `PATCH` / `DELETE` | `/api/v1/devices/{id}` | Bật/tắt hoặc xóa thiết bị |
| `GET` | `/api/v1/sessions` | Danh sách phiên kết nối VPN |

## 6. Triển khai (`deploy/`)
- **VM Linux (`deploy/install.sh`):** Cài idempotent binary, sinh khóa `0600`, cấu hình `server.yaml`, sinh `VEILNET_JWT_SECRET`, khởi tạo SQLite và bật `veilnet-server.service`.
- **Docker (`Dockerfile`):** Multi-stage (`node:22-bookworm-slim` -> `golang:1.26-bookworm` -> runtime Debian), dùng web admin nhúng trong binary. Chỉ cấp thêm `--cap-add=NET_ADMIN`, `--device /dev/net/tun:/dev/net/tun` và `--sysctl net.ipv4.ip_forward=1`, **không cần `--privileged`**.

## 7. Kết quả kiểm thử & Benchmark (`lab/bench.sh`)
Đo trên lab 3 node `netns` (`iperf3` TCP + `ping` qua `tc netem`, đủ 15/15 tổ hợp, không `SKIP`):

| Kịch bản | Direct (Mbps / RTT / Loss) | VeilNet `10.8.0.1` (Mbps / RTT / Loss) | WireGuard `10.9.0.1` (Mbps / RTT / Loss) |
|---|---:|---:|---:|
| `baseline` | 40791 / 0.056 ms / 0% | 1097 / 0.379 ms / 0% | 989 / 0.316 ms / 0% |
| `loss1` | 13243 / 0.059 ms / 0% | 914 / 0.402 ms / 0% | 613 / 0.497 ms / 0% |
| `loss5` | 556 / 0.065 ms / 5% | 202 / 0.360 ms / 5% | 129 / 0.369 ms / 0% |
| `loss10` | 41.6 / 0.066 ms / 5% | 12.3 / 0.465 ms / 5% | 8.18 / 0.400 ms / 0% |
| `delay100` | 266 / 102.059 ms / 0% | 8.30 / 101.943 ms / 0% | 82.2 / 101.999 ms / 0% |

Nhận xét: Ở `baseline` và mất gói `1%–10%`, VeilNet đạt thông lượng nhỉnh hơn WireGuard trong cùng lab `netns` với RTT chỉ tăng ~0.32 ms. Riêng `delay100`, VeilNet giảm mạnh (`8.30` so với `82.2 Mbps`) dù RTT ngang nhau (`~102 ms`), cần tối ưu thêm buffer/window ở giai đoạn sau.
