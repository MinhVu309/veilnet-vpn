# Hướng dẫn cấu hình NAT (`deploy/nat.sh`)

Script `deploy/nat.sh` bật `net.ipv4.ip_forward`, kẹp MSS TCP theo PMTU và nạp rule `MASQUERADE` bằng `nftables` (bảng riêng `ip veilnet`, dự phòng `iptables`).

## Cách sử dụng
- `sudo ./deploy/nat.sh up`: nạp rule NAT và bật `ip_forward` (idempotent, chạy nhiều lần không trùng rule).
- `sudo ./deploy/nat.sh status`: xem trạng thái `ip_forward`, ruleset và cảnh báo nếu `-P FORWARD DROP`.
- `sudo ./deploy/nat.sh down`: gỡ bảng `veilnet` và khôi phục giá trị `ip_forward` ban đầu.

## Biến môi trường
- `VPN_IFACE` (mặc định `veilnet0`): tên card TUN VPN (`^[A-Za-z0-9_.-]{1,15}$`).
- `VPN_SUBNET` (mặc định `10.8.0.0/24`): dải IPv4 CIDR của VPN.
- `WAN_IFACE` (mặc định tự dò sau `dev` trong `ip -4 route show default`, hỗ trợ cả `ppp0`).

Lưu ý: Nếu máy có Docker, `ufw` hoặc `firewalld` đặt `-P FORWARD DROP`, cần mở chuyển tiếp cho `veilnet0` ở firewall hệ thống.
