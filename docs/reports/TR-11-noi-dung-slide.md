# Nội dung Slide — Hạ tầng mạng, triển khai & Benchmark (TR-11)

## Slide 1: Cấu hình mạng & NAT tự động (`internal/netcfg`)
- Tự động bật `ip_forward`, lưu trạng thái cũ và khôi phục khi dừng server.
- Tương thích Docker read-only `/proc/sys` (bỏ qua ghi nếu `ip_forward` đã là `1` — fix Issue #91).
- Thiết lập NAT (`MASQUERADE`) và `FORWARD` bằng `nftables` (bảng riêng `table ip veilnet`), fallback `iptables`.
- Kẹp MSS theo PMTU cho đường hầm MTU `1400`, dọn sạch idempotent khi tắt.

## Slide 2: Lưu trữ SQLite & Backend quản trị
- Dữ liệu thiết bị và IP cấp phát (`10.8.0.0/24`) lưu tại `/var/lib/veilnet/veilnet.db`.
- Admin API giới hạn nghe trên `10.8.0.1:8080` và `127.0.0.1:8080`.
- Bắt buộc quyền `0600` cho `server.key` và `VEILNET_JWT_SECRET` (>= 32 ký tự).
- Giao diện web admin nhúng sẵn trong binary `veilnet-server`.

## Slide 3: Triển khai (VM Linux & Docker)
- **VM Linux:** `sudo ./deploy/install.sh` — cài idempotent binary, config, khóa, SQLite và `systemd` service.
- **Docker:** Multi-stage build (`node:22-bookworm-slim` + `golang:1.26-bookworm`).
- Chỉ cấp thêm `NET_ADMIN` và `/dev/net/tun`, không cần `--privileged`: `--cap-add=NET_ADMIN`, `--device /dev/net/tun`, `--sysctl net.ipv4.ip_forward=1`.

## Slide 4: Lab 3 node & Script Benchmark (`TR-10`)
- Mô phỏng 3 node (`server`, `client-a`, `client-b`) sau NAT bằng Linux `netns` (`lab/netns-up.sh`).
- `lab/bench.sh` tự động đo `ping` & `iperf3` với `tc netem` (mất gói 1%/5%/10%, trễ 100 ms).
- So sánh 3 chế độ: `direct` (không VPN), `veilnet` (`10.8.0.1`), `wireguard` (`10.9.0.1`).
- Xuất CSV (`lab/bench-results.csv`) để tổng hợp bảng và biểu đồ trong `docs/reports/benchmark.md`.
