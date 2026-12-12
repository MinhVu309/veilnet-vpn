# Chạy VeilNet client trên Linux

Dùng Go 1.26+, quyền quản trị, `/dev/net/tun` và `ip` từ iproute2. Client cần server hỗ trợ bắt tay v1.0 và thiết bị đã được đăng ký. Đặt quyền 0600 cho tệp chứa khóa riêng. Có thể dùng `interface.privateKeyFile` với đường dẫn tương đối theo YAML. Các trường IP, prefix, MTU và DNS của phiên mã hóa lấy từ TunnelConfig.

```sh
go build -o veilnet ./cmd/veilnet
sudo ./veilnet up -c veilnet.yaml
sudo ./veilnet status
sudo ./veilnet down
```

Dùng `up --foreground` để chạy trong terminal và nhấn Ctrl+C khi cần ngắt. Socket điều khiển nằm trong `/run/veilnet-client/`.

- `routing.mode: full` yêu cầu server cấp full-tunnel cho IPv4. Client giữ tuyến IPv4 tới endpoint UDP qua đường cũ rồi thêm hai tuyến /1 qua TUN. IPv6 tiếp tục dùng đường mạng hiện có. DNS từ server được áp dụng qua systemd-resolved nếu đang hoạt động, hoặc qua `/etc/resolv.conf` khi đây là tệp thường.
- `routing.mode: split` thêm các prefix IPv4 trong `routing.splitRoutes` và giữ DNS hiện tại.
- `down` và Ctrl+C thử gửi thông báo DISCONNECT đã mã hóa trước khi khôi phục DNS và xóa các tuyến đã thêm. Nếu có lỗi giữa lúc thiết lập mạng, client hoàn tác những thay đổi đã thực hiện. `status` hiển thị lỗi phiên gần nhất nếu daemon dừng sau khi đã kết nối.

## Phục hồi sau khi tiến trình bị dừng đột ngột

Khi sửa `/etc/resolv.conf`, client lưu bản sao quyền 0600 tại `/run/veilnet-client/resolv.conf.bak`. Nếu tiến trình bị SIGKILL, chạy `sudo ./veilnet down` để khôi phục. Lần `up` kế tiếp cũng tự xử lý bản sao còn sót. Cả hai chỉ khôi phục khi đã giữ được khóa của client. Tệp sao lưu được giữ nếu thao tác khôi phục gặp lỗi.

Nếu `up` báo xung đột route sau khi đổi gateway, dùng `ip -4 route show exact <IP-server>/32` để kiểm tra. Khi xác định đó là tuyến cũ do VeilNet thêm và không còn client đang chạy, xóa đúng tuyến đó bằng `sudo ip -4 route del <IP-server>/32 via <gateway-cũ> dev <interface-cũ>`. Bỏ phần `via <gateway-cũ>` nếu tuyến cũ không có gateway. Nếu cần phục hồi DNS bằng tay, xác nhận `/etc/resolv.conf` là tệp thường rồi sao chép nội dung từ bản sao VeilNet trở lại. Giữ bản sao cho tới khi kiểm tra DNS đã hoạt động.

### Khôi phục DNS sau khi máy khởi động lại

Máy khởi động lại sẽ làm mất bản sao trong /run. Nếu /etc/resolv.conf vẫn chỉ tới DNS của VPN, chạy lại trình quản lý mạng để nhận DNS từ DHCP. Với resolv.conf được quản lý thủ công, khôi phục nameserver cũ từ cấu hình mạng hoặc từ bản sao của quản trị viên. Lệnh veilnet down chỉ tự khôi phục nội dung khi bản sao còn tồn tại.


## Bản thử Windows x64 (VH-09)

Từ thư mục gốc, chạy PowerShell với Go 1.26 để đóng gói. Script kiểm tra SHA-256 của Wintun 0.14.1 trước khi giải nén. Có thể thêm tham số `-WintunZip` kèm đường dẫn đến bản ZIP gốc từ https://www.wintun.net/ nếu đã tải về.

```powershell
.\cmd\veilnet\package-windows.ps1
Expand-Archive .\dist\veilnet-windows-amd64.zip -DestinationPath .\dist\windows
```

Đặt `veilnet.exe` và `wintun.dll` cùng thư mục. Dùng file YAML của thiết bị đã đăng ký, giới hạn quyền đọc tệp khóa riêng trên Windows. Gói ZIP không chứa khóa hoặc cấu hình lab. Mở PowerShell **Run as administrator** tại thư mục gốc và chạy lệnh sau.

```powershell
.\dist\windows\veilnet.exe up -c .\veilnet.yaml
```

Client chạy trực tiếp trong terminal. Dùng Ctrl+C để ngắt và chờ hoàn tác trước khi đóng cửa sổ. Bản Windows chưa hỗ trợ chạy nền hoặc lệnh `status` và `down`. Khi dùng full-tunnel, chỉ IPv4 đi qua VPN. Client đặt DNS trên adapter Wintun, không thay đổi DNS của adapter mạng khác. Chế độ split giữ nguyên DNS.

### Nghiệm thu trên lab

1. Ghi lại tuyến IPv4 và DNS ban đầu với `route print -4` và `Get-DnsClientServerAddress -AddressFamily IPv4`.
2. Kết nối với thiết bị được cấp full-tunnel, thử `ping 10.8.0.1`, phân giải tên miền và kiểm tra IP ra Internet bằng `curl.exe -4 https://ifconfig.me`. Đối chiếu với IP ra ngoài của server lab.
3. Nhấn Ctrl+C, kiểm tra lại bảng tuyến, DNS và kết nối Internet. Các tuyến đã tồn tại trước phiên phải được giữ lại. Không đóng cưỡng bức tiến trình vì có thể để lại tuyến /32 tới server.
