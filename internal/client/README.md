# Chạy VeilNet client trên Linux

Dùng Go 1.26+, quyền quản trị, `/dev/net/tun` và `ip` từ iproute2. Client cần server hỗ trợ bắt tay v1.0 và thiết bị đã được đăng ký. Đặt quyền 0600 cho tệp chứa khóa riêng. Có thể dùng `interface.privateKeyFile` với đường dẫn tương đối theo YAML. Các trường IP, prefix, MTU và DNS của phiên mã hóa lấy từ TunnelConfig.

```sh
go build -o veilnet ./cmd/veilnet
sudo ./veilnet up -c veilnet.yaml
sudo ./veilnet status
sudo ./veilnet down
```

Dùng `up --foreground` để chạy trong terminal và nhấn Ctrl+C khi cần ngắt. Socket điều khiển nằm trong `/run/veilnet-client/`. `up --insecure-plain` vẫn chạy foreground cho lab M1, với địa chỉ và MTU mặc định là `10.8.0.2/24` và `1400`. Hai giá trị này có thể đổi bằng `interface.address` và `interface.mtu`.

- `routing.mode: full` yêu cầu server cấp full-tunnel cho IPv4. Client giữ tuyến IPv4 tới endpoint UDP qua đường cũ rồi thêm hai tuyến /1 qua TUN. IPv6 tiếp tục dùng đường mạng hiện có. DNS từ server được áp dụng qua systemd-resolved nếu đang hoạt động, hoặc qua `/etc/resolv.conf` khi đây là tệp thường.
- `routing.mode: split` thêm các prefix IPv4 trong `routing.splitRoutes` và giữ DNS hiện tại.
- `down` và Ctrl+C thử gửi thông báo DISCONNECT đã mã hóa trước khi khôi phục DNS và xóa các tuyến đã thêm. Nếu có lỗi giữa lúc thiết lập mạng, client hoàn tác những thay đổi đã thực hiện. `status` hiển thị lỗi phiên gần nhất nếu daemon dừng sau khi đã kết nối.

## Phục hồi sau khi tiến trình bị dừng đột ngột

Khi sửa `/etc/resolv.conf`, client lưu bản sao quyền 0600 tại `/run/veilnet-client/resolv.conf.bak`. Nếu tiến trình bị SIGKILL, chạy `sudo ./veilnet down` để khôi phục. Lần `up` kế tiếp cũng tự xử lý bản sao còn sót. Cả hai chỉ khôi phục khi đã giữ được khóa của client. Tệp sao lưu được giữ nếu thao tác khôi phục gặp lỗi.

Nếu `up` báo xung đột route sau khi đổi gateway, dùng `ip -4 route show exact <IP-server>/32` để kiểm tra. Khi xác định đó là tuyến cũ do VeilNet thêm và không còn client đang chạy, xóa đúng tuyến đó bằng `sudo ip -4 route del <IP-server>/32 via <gateway-cũ> dev <interface-cũ>`. Bỏ phần `via <gateway-cũ>` nếu tuyến cũ không có gateway. Nếu cần phục hồi DNS bằng tay, xác nhận `/etc/resolv.conf` là tệp thường rồi sao chép nội dung từ bản sao VeilNet trở lại. Giữ bản sao cho tới khi kiểm tra DNS đã hoạt động.

### Khôi phục DNS sau khi máy khởi động lại

Máy khởi động lại sẽ làm mất bản sao trong /run. Nếu /etc/resolv.conf vẫn chỉ tới DNS của VPN, chạy lại trình quản lý mạng để nhận DNS từ DHCP. Với resolv.conf được quản lý thủ công, khôi phục nameserver cũ từ cấu hình mạng hoặc từ bản sao của quản trị viên. Lệnh veilnet down chỉ tự khôi phục nội dung khi bản sao còn tồn tại.
