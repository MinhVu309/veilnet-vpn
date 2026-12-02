# Thiết bị TUN Linux

`Open(name, mtu)` tạo một interface TUN tạm thời và đặt MTU.
Dùng `OpenIPv4(name, mtu, prefix)` khi đã có IPv4 để gán địa chỉ và
đưa interface lên. `prefix` giữ cả địa chỉ host, ví dụ `10.8.0.1/24`.
Hai hàm trả về cùng interface `Device`. Linux cần `/dev/net/tun`
và quyền `CAP_NET_ADMIN` trong network namespace đang chạy.

`Read` và `Write` trao đổi từng gói IP. Hãy cấp buffer đọc ít nhất bằng
MTU. Buffer quá ngắn làm gói bị bỏ và trả `io.ErrShortBuffer`.
`Close` đóng descriptor, đánh thức goroutine đang chờ đọc và gỡ interface.

Chạy test tích hợp với Go 1.23.1 trở lên, bên trong một network namespace
riêng. Ví dụ trên máy Linux có `unshare`:

```sh
sudo unshare --net -- env PATH="$PATH" VEILNET_TUN_TEST_NETNS=1 \
  go test -race -run TestLinuxTUNPacketRoundTrip -v ./internal/tun
```

Test gửi UDP trong namespace để kiểm tra từng gói đọc được, ghi một gói
phản hồi vào TUN, xác minh IPv4 và MTU, rồi kiểm tra interface được dọn.
Test tích hợp tự bỏ qua khi thiếu quyền hoặc khi chưa bật chế độ netns.
