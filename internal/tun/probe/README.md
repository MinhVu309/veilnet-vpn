# Thử đọc gói IPv4 ICMP qua TUN

Chạy trong VM Linux hoặc network namespace cô lập có `/dev/net/tun`.
Cần Go từ 1.23.1 và quyền quản trị trong môi trường lab.

```sh
# Từ thư mục gốc của repo, dùng go.mod chung của VeilNet.
go build -o /tmp/tunprobe ./internal/tun/probe
sudo /tmp/tunprobe -name vh01tun
```

Khi probe đang chạy, dùng terminal thứ hai trong cùng môi trường:

```sh
sudo ip addr add 192.0.2.1/24 dev vh01tun
sudo ip link set vh01tun up
ping -c 1 -W 1 192.0.2.2
```

Probe in địa chỉ nguồn, đích, TTL và độ dài gói rồi đóng TUN.
Lệnh ping không có hồi đáp vì probe chỉ đọc gói để xác nhận nó đi qua TUN.
