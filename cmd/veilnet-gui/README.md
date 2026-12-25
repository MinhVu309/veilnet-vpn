# veilnet-gui

App client VeilNet tối giản (Wails v2, VH-10): một màn hình gồm chọn file `veilnet.yaml`,
nút Bật/Tắt, trạng thái, IP ảo, tốc độ tải xuống/tải lên. Bố cục theo `docs/design/13-…15`,
`19`, `20`; màu, phông và hình đường hầm dùng chung với web admin (`web/admin/src/index.css`).

- **Linux:** Bật gọi `veilnet up -c <file>` (client chạy nền như CLI), Tắt và trạng thái đi qua
  socket điều khiển của client (`internal/client.Control`). Tốc độ lấy từ `/proc/net/dev` của
  interface trong cấu hình. Đóng cửa sổ không ngắt VPN.
- **Windows:** chạy client ngay trong tiến trình GUI (cần quyền Administrator, `wintun.dll` cạnh
  file exe). Tốc độ lấy từ bộ đếm của adapter (`GetIfEntry2Ex`). Đóng cửa sổ là ngắt: GUI chờ
  client trả lại route và DNS rồi mới thoát. Đã thử trên Windows 11: mở cửa sổ, chọn file, báo lỗi
  thiếu quyền, kết nối split-tunnel tới server Docker cục bộ, xem tốc độ, tắt rồi bật lại; đóng ứng
  dụng xong thì route IPv4 và DNS trở lại như cũ. Ngày 25/12/2026 thử
  full-tunnel IPv4 với server trong máy ảo Ubuntu (Hyper-V, nối cầu ra Wi-Fi) trên cùng máy: DNS và
  Internet đi qua VPN, tắt hoặc đóng cửa sổ thì route và DNS trở lại như cũ. **Chưa thử với server
  trên một máy vật lý khác.**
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

## Build trên Windows

Cần Go và Node, không cần Wails CLI. Chạy trong PowerShell ở gốc repo:

```powershell
cd cmd/veilnet-gui/frontend; npm ci; npm run build; cd ..
go build -tags "desktop,production" -ldflags "-s -w -H windowsgui" -o ../../bin/veilnet-gui.exe .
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

Trên Windows: đặt `wintun.dll` (bản amd64, tải từ <https://www.wintun.net>) cạnh
`veilnet-gui.exe`, bấm chuột phải vào exe, chọn **Run as administrator**, bấm **Chọn file** rồi **Bật**.

Tham số đầu tiên (nếu là file `.yaml`) được chọn sẵn làm cấu hình.

## Test

```bash
go test -race ./...
```
