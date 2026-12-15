# veilnet-gui

App client VeilNet tối giản (Wails v2, VH-10): một màn hình gồm chọn file `veilnet.yaml`,
nút Bật/Tắt, trạng thái, IP ảo, tốc độ tải xuống/tải lên. Giao diện theo
`docs/design/13-…15`, `19`, `20`.

- **Linux:** Bật gọi `veilnet up -c <file>` (client chạy nền như CLI), Tắt và trạng thái đi qua
  socket điều khiển của client (`internal/client.Control`). Tốc độ lấy từ `/proc/net/dev` của
  interface trong cấu hình. Đóng cửa sổ không ngắt VPN.
- **Windows:** chạy client ngay trong tiến trình GUI (cần quyền Administrator, `wintun.dll` cạnh
  file exe); đóng GUI là ngắt. Chưa có tốc độ. Chưa thử trên máy thật.
- Thư mục này là **module Go riêng** để CI và `make build` của repo không phải cài WebKit/Node.

## Build trên Ubuntu 24.04

```bash
sudo apt-get install -y libwebkit2gtk-4.1-dev pkg-config build-essential
make build                      # ở gốc repo, có bin/veilnet
make gui                        # build frontend + bin/veilnet-gui
```

`make gui` tương đương:

```bash
cd cmd/veilnet-gui/frontend && npm ci && npm run build && cd ..
go build -tags desktop,production,webkit2_41 -ldflags "-s -w" -o ../../bin/veilnet-gui .
```

Xem giao diện không cần Wails: `cd frontend && npm run dev` (dùng dữ liệu giả).

## Chạy

GUI cần root để mở TUN và đọc socket `/run/veilnet-client`. Binary `veilnet` được tìm theo
`VEILNET_BIN`, rồi cùng thư mục với GUI, rồi `PATH`.

```bash
sudo -E bin/veilnet-gui                        # máy thật
# Lab netns (client-a), màn hình Wayland của Ubuntu:
sudo ip netns exec client-a env XDG_RUNTIME_DIR=/run/user/$(id -u) WAYLAND_DISPLAY=wayland-0 \
  bin/veilnet-gui /root/a.yaml
```

Tham số đầu tiên (nếu là file `.yaml`) được chọn sẵn làm cấu hình.

## Test

```bash
go test -race ./...
```
