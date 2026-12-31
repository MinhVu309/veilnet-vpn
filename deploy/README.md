# Triển khai VeilNet Server (`deploy/`)

## 1. Cài đặt nhanh lên VM Linux (`deploy/install.sh`)

Sau khi build binary (`make web && make build`) hoặc tải gói release về thư mục hiện tại:

```bash
sudo ./deploy/install.sh
```

Script thực hiện tự động và idempotent (chạy lại không ghi đè khóa/cấu hình/database cũ):
1. Cài `veilnet-server` và `veilnet` vào `/usr/local/bin/`.
2. Sinh cặp khóa server tại `/etc/veilnet/server.key` (`0600`) nếu chưa có.
3. Tạo `/etc/veilnet/server.yaml` từ `server.example.yaml` (mặc định bật `nat.enabled: true`).
4. Sinh `VEILNET_JWT_SECRET` (64 ký tự hex) trong `/etc/veilnet/veilnet-server.env` (`0600`).
5. Khởi tạo `/var/lib/veilnet/veilnet.db` và tài khoản quản trị `admin` (hoặc truyền sẵn qua `VEILNET_ADMIN_PASSWORD=...`).
6. Cài và kích hoạt `veilnet-server.service` qua `systemd` (`systemctl enable --now veilnet-server`) để tự chạy lại sau reboot.

## 2. Quản lý dịch vụ `systemd` (`deploy/veilnet-server.service`)

```bash
sudo systemctl status veilnet-server
sudo systemctl restart veilnet-server
sudo journalctl -u veilnet-server -f
```

## 3. Đóng gói và chạy bằng Docker (`Dockerfile`)

```bash
docker build --build-arg VERSION=v1.0.0 -t veilnet-server:latest .

docker run -d --name veilnet-server \
  --restart unless-stopped \
  --cap-add=NET_ADMIN \
  --device /dev/net/tun:/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -p 51900:51900/udp \
  -e VEILNET_JWT_SECRET="$(openssl rand -hex 32)" \
  -v /etc/veilnet:/etc/veilnet \
  -v /var/lib/veilnet:/var/lib/veilnet \
  veilnet-server:latest
```


> Lưu ý khi chạy Docker: `server.example.yaml` trong image đã bỏ dòng `webDir:` để dùng giao diện web admin nhúng sẵn trong binary. Nếu bạn tự tạo `/etc/veilnet/server.yaml` từ repo, hãy xóa dòng `webDir:` (hoặc đặt `webDir: ""`) và bật `nat.enabled: true`.

## 4. Cấu hình NAT thủ công (`deploy/nat.sh`)

Dùng khi không bật `nat.enabled: true` trong `server.yaml`:
- `sudo ./deploy/nat.sh up` | `status` | `down`
- Biến môi trường: `VPN_IFACE` (mặc định `veilnet0`), `VPN_SUBNET` (mặc định `10.8.0.0/24`), `WAN_IFACE` (tự dò).
