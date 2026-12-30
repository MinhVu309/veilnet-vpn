# Hạ tầng mạng, NAT, cấp phát IP và backend quản trị (TR-11)

## 1. Tổng quan vai trò
Phần này trình bày hạ tầng triển khai, cấu hình mạng phía Linux server (`internal/netcfg`), quản lý lưu trữ thiết bị/cấp phát IP trong SQLite, backend Admin API và môi trường lab/benchmark 3 node của VeilNet VPN.

## 2. Cấu hình mạng, NAT và kẹp MSS (`internal/netcfg`)
- **Bật chuyển tiếp gói (`ip_forward`):** Đọc `/proc/sys/net/ipv4/ip_forward` trước khi ghi. Nếu giá trị ban đầu là `0`, server lưu trạng thái cũ vào `stateDir/ip_forward.prev`, ghi `1`, và khôi phục về `0` khi dừng. Nếu giá trị đã là `1` (ví dụ khi chạy Docker với `--sysctl net.ipv4.ip_forward=1` và `/proc/sys` chỉ đọc), server bỏ qua bước ghi ở cả `Setup` lẫn `Teardown` để tránh lỗi `read-only file system` (Issue #91).
- **NAT (`MASQUERADE`) và `FORWARD`:** Tự động dò interface ra Internet (`wanInterface`) từ `ip -4 route show default` nếu không chỉ định. Ưu tiên nạp bảng riêng `table ip veilnet` bằng `nftables` (tự động fallback sang `iptables` với chain `VEILNET_NAT` và `VEILNET_FWD`).
- **Kẹp MSS (`TCPMSS`):** Áp quy tắc kẹp MSS theo PMTU (`tcp option maxseg size set rt mtu`) trên hai chiều `veilnet0` để tránh lỗi phân mảnh gói TCP qua đường hầm MTU `1400`.
- **Dọn dẹp & Idempotent:** Hàm `Teardown` chạy một lần (`sync.Once`), xóa sạch bảng `table ip veilnet` / chain `iptables` và khôi phục `ip_forward` nếu trước đó server đã thay đổi.

## 3. Lưu trữ, cấp phát IP và Admin API
- **Cơ sở dữ liệu SQLite (`/var/lib/veilnet/veilnet.db`):** Lưu thông tin thiết bị, khóa công khai, IP VPN được cấp trong dải `10.8.0.0/24` và tài khoản quản trị.
- **Bảo mật khóa & JWT:**
  - Khóa riêng server đặt tại `/etc/veilnet/server.key`, bắt buộc quyền `0600` (server từ chối khởi động nếu sai quyền).
  - Admin API chỉ lắng nghe trên IP server trong VPN và loopback (`10.8.0.1:8080`, `127.0.0.1:8080`).
  - JWT secret cấu hình qua biến môi trường `VEILNET_JWT_SECRET` (tối thiểu 32 ký tự); nếu thiếu, server không bật Admin API.
- **Giao diện quản trị:** Bản binary `veilnet-server` đã nhúng sẵn web admin; trường `admin.webDir` có thể để trống hoặc chỉ định thư mục build rời.

## 4. Triển khai (`deploy/`)
- **Cài đặt nhanh trên VM Linux (`deploy/install.sh`):** Chạy idempotent, tự cài binary vào `/usr/local/bin/`, sinh khóa `/etc/veilnet/server.key` (`0600`), tạo `/etc/veilnet/server.yaml`, sinh `VEILNET_JWT_SECRET` (64 hex), khởi tạo SQLite và kích hoạt `veilnet-server.service` qua `systemd`.
- **Đóng gói Docker (`Dockerfile`):**
  - Build nhiều tầng (`node:22-bookworm-slim` -> `golang:1.26-bookworm` -> runtime Debian).
  - Bản `server.example.yaml` trong image tự loại bỏ dòng `webDir:` để dùng giao diện nhúng trong binary.
  - Chạy container với `--cap-add=NET_ADMIN`, `--device /dev/net/tun:/dev/net/tun` và `--sysctl net.ipv4.ip_forward=1`.

## 5. Hạ tầng Lab 3 node và kịch bản Benchmark (`lab/`)
- **Mô hình mạng `netns` (`lab/netns-up.sh` / `lab/netns-down.sh`):**
  - `server`: `203.0.113.10/24` (gw `203.0.113.1`), UDP `51900`, VPN `10.8.0.0/24`.
  - `client-a`: `192.168.101.2/24` (gw `192.168.101.1`, sau NAT).
  - `client-b`: `192.168.102.2/24` (gw `192.168.102.1`, sau NAT).
- **Script đo hiệu năng (`lab/bench.sh` — TR-10):**
  - Đo `ping` (RTT trung bình, % mất gói) và `iperf3` (thông lượng TCP Mbps) trên 3 chế độ (`direct`, `veilnet`, `wireguard`) và 5 kịch bản `tc netem` (`baseline`, `loss1`, `loss5`, `loss10`, `delay100`).
  - Xuất kết quả CSV (`lab/bench-results.csv`) để tổng hợp vào `docs/reports/benchmark.md`.
