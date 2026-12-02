# PLAN_TRI.md — Mạng và hệ thống: IPAM, NAT, lab, đóng gói, benchmark (repo `veilnet-vpn`)

> Cho **Trí** và AI hỗ trợ. Đọc kèm `CONVENTIONS.md`.
> **Phạm vi:** `internal/ipam`, `internal/netcfg`, `internal/shaper` (tùy chọn), `deploy/`, `lab/`, `docs/reports/benchmark*.md`, cùng Vũ ở `test/e2e`.
> **Không sửa:** `internal/server` (gọi qua interface), `internal/tun`, `internal/crypto`, `internal/store`, `web/`.

## 0. Hợp đồng bạn sở hữu
- **`ipam.Allocator`** (CONVENTIONS mục 4):
  - Dải lấy từ `network` (mặc định `10.8.0.0/24`). Không cấp địa chỉ mạng (.0), broadcast (.255), server (.1).
  - `Allocate(deviceID, static)`: có IP tĩnh hợp lệ trong dải và chưa ai dùng → cấp đúng IP đó; IP tĩnh đang bị thiết bị khác giữ → `ErrAddressInUse`. Không có IP tĩnh → cấp lại IP cũ của thiết bị nếu còn trống (để IP ổn định giữa các lần kết nối), nếu không thì IP trống nhỏ nhất. Hết IP → `ErrPoolExhausted`.
  - Gọi `Allocate` hai lần cùng deviceID trả cùng IP (idempotent). An toàn đa luồng.
- **`netcfg`** (Linux, server): `Setup(cfg) (Teardown, error)` gồm bật `net.ipv4.ip_forward`, rule NAT MASQUERADE cho `10.8.0.0/24` ra interface mặc định, MSS clamp, cho phép forward veilnet0 ↔ WAN. Dùng **nftables** (bảng riêng `veilnet`, xóa sạch được); fallback iptables nếu máy không có nft. **Idempotent**: chạy hai lần không nhân đôi rule.
- **Lab** (`lab/`): 3 máy `server`, `client-a`, `client-b`. Ưu tiên network namespace trên một máy Linux (chạy nhanh, dùng cho E2E); kèm hướng dẫn VM (Multipass/VirtualBox) cho demo thật. Có NAT giả lập để client đứng sau NAT.
- **Đóng gói:** systemd unit `veilnet-server.service`, `Dockerfile` server (cần `--cap-add NET_ADMIN --device /dev/net/tun`), script cài `deploy/install.sh`.

## 1. Quyết định liên quan
D05 server Linux · D07 dải 10.8.0.0/24, NAT bằng nftables · D04 MTU 1400.

## 2. Việc theo tuần

**Tuần 0 (03–06/12)**
- **TR-01** Dựng lab: `lab/netns-up.sh` / `lab/netns-down.sh` tạo 3 namespace + bridge + NAT giả lập; `lab/README.md` hướng dẫn VM. *Xong khi:* cả nhóm chạy được, 3 "máy" ping nhau (hạn 06/12).

**Tuần 1 (07–13/12) — M1**
- **TR-02** `deploy/nat.sh up|down|status` bằng nftables: ip_forward, MASQUERADE, MSS clamp; idempotent. *Xong khi:* chạy `up` hai lần rồi `down`, `nft list ruleset` sạch như ban đầu.
- **TR-03** `internal/ipam` đúng hợp đồng mục 0, test table-driven + test đồng thời (`-race`, 100 goroutine). *Xong khi:* coverage ≥ 80%, Vũ dùng được (hạn 12/12).

**Tuần 2 (14–20/12) — M2**
- **TR-04** `internal/netcfg` bằng Go: tạo TUN server qua `tun.Open` (Vĩnh), gán 10.8.0.1/24, gọi NAT setup lúc khởi động và teardown khi tắt (kể cả SIGTERM). Kiểm MTU bằng `ping -M do -s 1372`. *Xong khi:* server khởi động/tắt nhiều lần, không để lại rule rác.
- **TR-05** Kiểm thử ra Internet: `curl ifconfig.me` trước/sau, DNS qua tunnel, tải file lớn (kiểm MSS clamp). Ghi `docs/reports/tuan2-mang.md` có ảnh/log. *Xong khi:* báo cáo có kết quả 3 phép thử.

**Tuần 3 (21–27/12) — M3**
- **TR-06** (tùy chọn) `internal/shaper`: giới hạn băng thông theo thiết bị bằng token bucket trên server (giá trị đọc từ DB, Cường thêm cột `rate_limit_kbps`). Server push danh sách route cho split-tunnel trong TunnelConfig mở rộng nếu Vũ + Việt đồng ý đổi protocol. Không kịp thì bỏ, ghi vào báo cáo.
- **TR-07** Đóng gói: systemd unit, Dockerfile server multi-stage, `deploy/install.sh` (tạo user, thư mục, khóa server, unit). *Xong khi:* cài từ đầu trên VM sạch bằng một lệnh, server chạy sau reboot.

**Tuần 4 (28/12–03/01) — M4**
- **TR-08** Benchmark bằng `iperf3` + `ping`: (1) không VPN, (2) VeilNet, (3) WireGuard chuẩn trên cùng lab. Giả lập mạng xấu bằng `tc netem` (mất gói 1/5/10%, trễ 100 ms). Đo throughput, độ trễ, CPU server. Bảng + biểu đồ trong `docs/reports/benchmark.md`. *Xong khi:* có số liệu cả 3 cấu hình, chạy lại được bằng `lab/bench.sh`.
- **TR-09** Chương báo cáo "Hạ tầng mạng, NAT, cấp phát IP và đánh giá hiệu năng" + slide phần mình; chuẩn bị máy demo (VM/VPS) và mạng dự phòng (phát 4G từ điện thoại).

## 3. Phối hợp

| Người khác cần từ bạn | Hạn |
|---|---|
| Lab 3 máy (cả nhóm) | 06/12 |
| `ipam.Allocator` (Vũ) | 12/12 |
| NAT + netcfg chạy được để test ra Internet (Vũ, Vĩnh) | 17/12 |
| Lab netns cho E2E (Vũ) | 28/12 |

Bạn cần: `tun.Device` (Vĩnh, 10/12), server chạy được (Vũ, 13/12) để test NAT thật.

## 4. Rủi ro và dự phòng
- **Không có VPS:** demo bằng 2–3 VM trên một laptop; IP public "giả" là IP của VM server.
- **Máy cũ không có nftables:** giữ đường iptables trong `nat.sh`.
- **Benchmark WireGuard không cài được trên lab:** đo hai cấu hình còn lại, ghi rõ hạn chế.
- **Docker trên Windows không có `/dev/net/tun`:** chạy server trên VM Linux, Docker chỉ là phương án đóng gói thêm.

## 5. Quy tắc cho AI (khi Trí dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên. Chỉ sửa trong phạm vi ở đầu file.
- Script shell: `set -euo pipefail`, kiểm quyền root, idempotent, có lệnh gỡ tương ứng. Không chạy lệnh đổi firewall trên máy thật của người dùng khi chưa hỏi.
- Không xóa rule firewall ngoài bảng `veilnet`.
- Số liệu benchmark phải do chương trình đo ra và ghi kèm lệnh đã chạy; không tự điền số.
- Cuối mỗi việc tóm tắt: đã làm, cách chạy, kết quả đo, còn tồn đọng.

## 6. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_TRI.md. Làm **TR-01**: script `lab/netns-up.sh` và `lab/netns-down.sh` dựng 3 network namespace (server, client-a, client-b) có NAT giả lập, kèm `lab/README.md`. Script idempotent, gỡ sạch được. Xong thì dừng, tóm tắt và chờ duyệt.
