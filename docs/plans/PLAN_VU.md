# PLAN_VU.md — Nhóm trưởng · Kiến trúc · Server core (repo `veilnet-vpn`)

> Cho **Vũ** và AI hỗ trợ (Claude Code). Đọc kèm `CONVENTIONS.md` (nguồn sự thật về quy ước, định dạng gói, interface).
> **Phạm vi:** `internal/protocol`, `internal/server`, `internal/config`, `cmd/veilnet-server`, `test/e2e`, tài liệu kiến trúc, quản lý repo/CI, báo cáo tổng.
> **Không sửa:** `internal/crypto` (Việt), `internal/tun` + `internal/client` + `web/` (Vĩnh), `internal/ipam` + `internal/netcfg` + `internal/store` + `internal/admin` + `deploy/` (Trí). Cường phụ trách kiểm thử, tài liệu, thiết kế UI. Cần đổi gì ở đó thì mở issue hoặc nhắn chủ package.

## 0. Hợp đồng bạn sở hữu
- **`docs/protocol.md`** (cùng Việt): định dạng 4 loại gói, TunnelConfig, hằng số thời gian (CONVENTIONS mục 3). Chốt **v1.0 trước Chủ nhật 13/12**, gắn tag `protocol-v1.0`.
- **`server.Core`** (CONVENTIONS mục 4): `ListSessions`, `Kick`, `DisableDevice`. Trí gọi từ admin API.
- **Bảng phiên:** hai map, bảo vệ bằng `sync.RWMutex` (hoặc shard nếu benchmark thấy nghẽn):
  - `byIndex map[uint32]*Session` (receiver_idx → phiên) cho gói từ UDP vào.
  - `byIP map[netip.Addr]*Session` (IP ảo → phiên) cho gói từ TUN ra.
- `Session` giữ: deviceID, endpoint `netip.AddrPort` (cập nhật khi roaming), `crypto.Cipher` hiện tại + cũ (rekey), virtualIP, thời điểm, bộ đếm `atomic.Uint64` rx/tx.
- **Luồng gói:**
  - UDP → `protocol.Decode` → INIT: `crypto.Responder` → `ipam.Allocate` → gửi RESP; DATA: tra `byIndex` → `Cipher.Open` → **kiểm src IP gói bên trong = virtualIP của phiên** (chống giả mạo) → nếu dst là IP ảo khác thì chuyển sang phiên đó, còn lại ghi vào TUN server.
  - TUN → đọc gói → dst IP → `byIP` → `Cipher.Seal` → gửi UDP tới endpoint.
- Mỗi vòng đọc chạy một goroutine, dùng `sync.Pool` cho buffer. Không log nội dung gói.

## 1. Quyết định bạn chịu trách nhiệm chốt (họp 06/12)
D01 tên/repo · D02 Go một module · D04 UDP/51900/little-endian/MTU 1400 · D05 server Linux · D09 admin chạy chung tiến trình, nghe 10.8.0.1:8080 · D13 cách dùng AI. Ghi vào sheet **Quyết định** + `docs/decisions.md`.

## 2. Việc theo tuần

**Tuần 0 (03–06/12)**
- **VU-01** Repo đã tạo: https://github.com/MinhVu309/veilnet-vpn (`go mod init github.com/MinhVu309/veilnet-vpn`). Dựng cấu trúc thư mục như CONVENTIONS mục 2, `go.mod`, `Makefile` (build, test, lint, run-server), `.golangci.yml`, GitHub Actions (build + vet + lint + `go test -race`), ruleset bảo vệ `main`, `CODEOWNERS`, mẫu PR có mục "AI hỗ trợ". *Xong khi:* PR đầu tiên chạy CI xanh, cả 5 người clone và `make build` được.
- **VU-02** Họp khởi động: chốt D01–D13, gửi link sheet, mỗi người nhận file plan. Viết `docs/architecture.md` (sơ đồ, luồng gói, chủ package). *Xong khi:* sheet Quyết định có trạng thái "Đã chốt".
- **VU-03** Cùng Việt viết `docs/protocol.md` v0.1 từ CONVENTIONS mục 3.

**Tuần 1 (07–13/12) — M1 Tunnel thô**
- **VU-04** `internal/protocol`: struct + `Encode/Decode` cho INIT, RESP, COOKIE, DATA; kiểm độ dài, type lạ, reserved ≠ 0 → lỗi. Test round-trip + `go test -fuzz` cho `Decode`. *Xong khi:* coverage ≥ 80%, fuzz 5 phút không panic.
- **VU-05** `internal/server` bản thô: listener UDP, vòng TUN↔UDP **không mã hóa** sau cờ `--insecure-plain` (chỉ dùng tuần 1, xóa ở VU-07), một client IP tĩnh. Dùng `tun.Device` của Vĩnh. *Xong khi:* trên lab, client-a `ping 10.8.0.1` thành công (cùng VH-03).
- **VU-06** `internal/config`: đọc `server.yaml` + env, validate. Chốt protocol v1.0 với Việt, tag `protocol-v1.0`.

**Tuần 2 (14–20/12) — M2 Tunnel mã hóa**
- **VU-07** Tích hợp handshake: INIT → `Responder.ConsumeInit` → `DeviceStore.GetDeviceByPublicKey` (Trí) → `ipam.Allocate` (Trí) → `CreateResponse` kèm TunnelConfig → tạo phiên. DATA đi qua `Cipher`. Xóa `--insecure-plain`. *Xong khi:* ping qua tunnel mã hóa, Wireshark không đọc được payload.
- **VU-08** Định tuyến nhiều client: client-a ↔ client-b qua server; gói ra ngoài 10.8.0.0/24 ghi vào TUN server để NAT; chặn gói có src IP sai. *Xong khi:* 2 client ping nhau, `curl ifconfig.me` trên client ra IP server; test chống giả mạo.
- **VU-09** Cài `server.Core` + bộ đếm thống kê; ghi `RecordSessionStart/End`. *Xong khi:* Trí gọi `ListSessions` thấy đúng phiên, có test.

**Tuần 3 (21–27/12) — M3 Đủ tính năng**
- **VU-10** Keepalive/timeout: phiên không có gói hợp lệ quá SESSION_TIMEOUT thì hủy, `ipam.Release`, ghi session end. Roaming: gói DATA hợp lệ từ địa chỉ mới → cập nhật endpoint. Giữ khóa cũ trong lúc rekey (phối hợp VI-07). *Xong khi:* đổi Wi-Fi → 4G, tunnel tự chạy lại dưới 20 s.
- **VU-11** Kick/Disable realtime: hủy phiên ngay, gửi DISCONNECT, `DisableDevice` khiến handshake sau bị từ chối. *Xong khi:* bấm khóa trên web admin, client mất kết nối trong ≤ 2 s.

**Tuần 4 (28/12–03/01) — M4 Bảo vệ**
- **VU-12** E2E tự động trong `test/e2e` (dùng lab netns của Trí): kết nối 2 client, ping chéo, ra Internet, kick, rekey, roaming. Chạy được bằng `make e2e`.
- **VU-13** Đóng băng tính năng **30/12**, chỉ sửa lỗi; tag `v1.0.0`, build binary Linux/Windows trong GitHub Release.
- **VU-14** Ghép báo cáo (mỗi người nộp chương của mình trước 31/12), duyệt slide do Cường làm, chốt kịch bản demo cùng Cường; tổng duyệt **02/01**; nộp **03/01**. Nếu Vĩnh chậm Windows client (VH-09) đến 24/12 thì nhận lại phần đó.

## 3. Phối hợp

| Bạn cần | Từ ai | Hạn |
|---|---|---|
| `tun.Device` Linux | Vĩnh (VH-02) | 10/12 |
| `crypto` primitives + Responder | Việt (VI-02, VI-05) | 10/12 · 17/12 |
| `ipam.Allocator` | Trí (TR-03) | 12/12 |
| `FakeStore` · `DeviceStore` thật | Trí (TR-04, TR-07) | 10/12 · 18/12 |
| Lab 3 máy + netns | Trí (TR-01) | 06/12 |

| Người khác cần từ bạn | Hạn |
|---|---|
| `protocol` encode/decode (Việt, Vĩnh) | 10/12 |
| `server.Core` (Trí) | 18/12 |
| Bản chạy được mỗi thứ Bảy để Cường kiểm thử | hằng tuần |

Việc của nhóm trưởng mỗi tuần: là người duy nhất duyệt và merge PR (trong 24 giờ, squash merge, xóa nhánh), PR của chính mình merge bằng quyền admin bypass, kiểm sheet tối thứ Bảy, điều phối họp Chủ nhật, phát hiện người bị chặn và chuyển việc.

## 4. Rủi ro và dự phòng
- **Tích hợp dồn cuối tuần:** mỗi package có fake/stub từ tuần 1 (`FakeStore`, `FakeAllocator`, `PlainCipher`) để server chạy được trước khi phần thật xong.
- **Handshake trễ:** đến 18/12 chưa ổn thì bật phương án D03 (`flynn/noise`), giữ định dạng gói.
- **Một thành viên chậm:** các việc tùy chọn đã bỏ (cookie, giới hạn băng thông, kill-switch); tiếp theo có thể bỏ GUI và demo bằng CLI; giữ MVP: tunnel mã hóa + nhiều client + NAT + admin cơ bản.

## 5. Quy tắc cho AI (khi Vũ dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên. Chỉ sửa package trong phạm vi ở đầu file.
- Mỗi việc một nhánh `feature/VU-xx-...`, commit nhỏ, chạy `make lint test` trước khi báo xong.
- Không sửa `docs/protocol.md` khi chưa có Việt đồng ý; nếu cần đổi, dừng lại và viết đề xuất.
- Không log nội dung gói, khóa. Không thêm thư viện ngoài danh sách.
- Cuối mỗi việc tóm tắt: đã làm gì, cách chạy, test nào, còn tồn đọng gì, cần ai làm gì tiếp.

## 6. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_VU.md. Làm việc **VU-04** (`internal/protocol`). Chỉ sửa trong `internal/protocol`. Viết test round-trip và fuzz. Xong thì dừng, tóm tắt và chờ duyệt trước khi sang VU-05.
