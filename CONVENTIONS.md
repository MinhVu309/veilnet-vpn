# CONVENTIONS.md — Quy ước chung và hợp đồng kỹ thuật (repo `veilnet-vpn`)

> **Đề tài:** Xây dựng ứng dụng mạng riêng ảo (VPN) tự phát triển với đường hầm mã hóa qua UDP, tích hợp ứng dụng client và hệ thống quản trị người dùng.
> **Sản phẩm:** VeilNet. **Repo:** https://github.com/MinhVu309/veilnet-vpn (Go module `github.com/MinhVu309/veilnet-vpn`). **Nhóm:** Vũ (nhóm trưởng), Việt, Vĩnh, Trí, Cường. **Thời gian:** 4 tuần (07/12/2026 – 03/01/2027) + tuần 0 chuẩn bị (03–06/12).
> File này là nguồn sự thật cho **quy ước làm việc** và **hợp đồng giữa các phần** (định dạng gói, interface Go, cấu hình). Mỗi người có thêm một file `PLAN_<TÊN>.md` riêng. Khi `PLAN_*` lệch với file này thì **file này thắng**; khi file này lệch với `docs/protocol.md` đã chốt thì **`docs/protocol.md` thắng**.

---

## 1. Kiến trúc tổng quan

```
 ┌──────────── Client (Linux/Windows) ────────────┐            ┌──────────────── Server (Linux) ─────────────────┐
 │ App → TUN veilnet0 (10.8.0.x)                  │            │ TUN veilnet0 (10.8.0.1) → NAT (nftables) → Internet│
 │        ↕                                       │  UDP/51900 │        ↕                                         │
 │ client engine: handshake + mã hóa/giải mã ─────┼────────────┼── server core: phiên, định tuyến theo IP ảo      │
 │ CLI `veilnet` / GUI `veilnet-gui`              │  (mã hóa)  │ ipam · store (SQLite) · admin API + web admin    │
 └────────────────────────────────────────────────┘            └──────────────────────────────────────────────────┘
```

- **Data plane:** gói IP từ TUN → mã hóa (ChaCha20-Poly1305) → đóng vào UDP → server giải mã → ghi vào TUN server → NAT ra Internet, hoặc chuyển tiếp sang client khác theo IP ảo.
- **Control plane:** handshake kiểu Noise IK rút gọn (X25519 + HKDF-SHA256) để xác thực client bằng khóa công khai và sinh khóa phiên; server trả cấu hình (IP ảo, DNS, MTU) trong gói phản hồi.
- **Quản trị:** admin API + web admin chạy chung tiến trình server, chỉ nghe ở `10.8.0.1:8080` (bên trong VPN) và `127.0.0.1:8080`.

## 2. Cấu trúc repo và chủ sở hữu

```
veilnet-vpn/
  cmd/
    veilnet-server/     main server                          (Vũ)
    veilnet/            client CLI: up/down/status/genkey    (Vĩnh; genkey: Việt)
    veilnet-gui/        client GUI (Wails)                   (Vĩnh)
  internal/
    protocol/           encode/decode gói tin                (Vũ)
    crypto/             khóa, handshake, AEAD, replay, rekey (Việt)
    server/             listener UDP, bảng phiên, định tuyến, Core API (Vũ)
    client/             engine client, reconnect, keepalive  (Vĩnh)
    tun/                TUN Linux/Windows (dùng chung)       (Vĩnh)
    ipam/               cấp phát IP ảo                       (Trí)
    netcfg/             ip_forward, NAT, route, MTU (Linux)  (Trí)
    store/              SQLite, migration, repository        (Trí)
    admin/              HTTP API quản trị, auth              (Trí)
    config/             đọc YAML + env                       (Vũ)
  web/admin/            React + Vite + TypeScript            (Vĩnh; thiết kế UI: Cường)
  deploy/               nat.sh, systemd, Dockerfile          (Trí)
  lab/                  dựng VM/netns, netem                 (Trí)
  test/e2e/             kịch bản E2E                         (Vũ, Trí)
  test/manual/          test case thủ công, biên bản kiểm thử (Cường)
  docs/
    protocol.md         đặc tả giao thức (Vũ + Việt)
    architecture.md  decisions.md  admin-api.md (Trí)
    user-guide.md  admin-guide.md  (Cường)
    design/             ảnh thiết kế Figma (Cường)
    meetings/           biên bản họp (Cường)
    reports/            báo cáo tuần, kiểm thử, benchmark, security review
  CONVENTIONS.md  README.md  Makefile  .golangci.yml  .github/
```

Bảng trên ghi người viết code cho từng phần. **Người duyệt và merge mọi PR là Vũ** (`CODEOWNERS` để `@MinhVu309` cho toàn repo). Chủ package liên quan được nhờ đọc và góp ý trong PR, nhưng không merge.

## 3. Hợp đồng giao thức v0.1 (bản nháp — Vũ + Việt chốt thành v1.0 trước 13/12)

Chung: UDP, cổng mặc định **51900**. Số nguyên **little-endian**. Mỗi gói bắt đầu bằng `type (1 byte) | reserved (3 byte, = 0)`. Khóa công khai/riêng mã base64 trong file cấu hình.

| Type | Tên | Chiều | Bố cục (byte) | Tổng |
|---|---|---|---|---|
| `0x01` | HANDSHAKE_INIT | client→server | type 1 · rsv 3 · sender_idx 4 · ephemeral 32 · enc_static 48 (32+tag 16) · enc_timestamp 28 (12+16) · mac1 16 · mac2 16 | 148 |
| `0x02` | HANDSHAKE_RESP | server→client | type 1 · rsv 3 · sender_idx 4 · receiver_idx 4 · ephemeral 32 · enc_config 32 (TunnelConfig 16+16) · mac1 16 · mac2 16 | 108 |
| `0x03` | COOKIE_REPLY | server→client | type 1 · rsv 3 · receiver_idx 4 · nonce 24 · enc_cookie 32 | 64 (để dành, chưa làm) |
| `0x04` | DATA | hai chiều | type 1 · rsv 3 · receiver_idx 4 · counter 8 · ciphertext (gói IP + tag 16) | 32 + gói IP |

- **TunnelConfig (16 byte):** virtual_ip 4 · prefix_len 1 · flags 1 (bit0 = full-tunnel) · mtu 2 · dns 4 · keepalive_s 2 · reserved 2.
- **DATA rỗng** (plaintext 0 byte) = keepalive. **DATA có plaintext bắt đầu bằng `0x00`** = thông điệp điều khiển (`0x00 0x01` = DISCONNECT). Gói IP thật luôn bắt đầu bằng nibble 4 hoặc 6 nên không lẫn.
- **Nonce AEAD** của DATA = 4 byte 0 ‖ counter 8 byte. Counter tăng đơn điệu theo phiên, **không bao giờ dùng lại**.
- **Handshake (Noise IK rút gọn):** client biết trước khóa công khai server `S`.
  1. Client sinh ephemeral `e`. `k1 = HKDF(ck, DH(e, S))`; `enc_static = AEAD(k1, c_pub)`; `k2 = HKDF(ck, DH(c, S))`; `enc_timestamp = AEAD(k2, TAI64N(now))`; `mac1 = MAC(HASH("mac1"‖S_pub), gói[:mac1])`.
  2. Server: kiểm `mac1` trước (rẻ) → giải `c_pub` → tra thiết bị, phải `enabled` → giải timestamp, phải **lớn hơn** timestamp lần trước của thiết bị (chống phát lại handshake).
  3. Server sinh `e'`; trộn `DH(e', e)`, `DH(e', c)` vào `ck` → `k3`; `enc_config = AEAD(k3, TunnelConfig)`. Khóa phiên `(send, recv) = HKDF2(ck)`, client đảo chiều.
  - `mac2` = 0 khi bình thường; để dành cho cookie chống DoS (chưa làm; VI-08 chỉ giới hạn theo IP).
  - Phương án dự phòng (D03): nếu đến hết tuần 2 handshake tự ghép chưa ổn, dùng `github.com/flynn/noise` pattern IK, giữ nguyên định dạng gói.

**Hằng số thời gian (cấu hình được):**

| Tên | Giá trị | Ý nghĩa |
|---|---|---|
| KEEPALIVE | 15 s | client gửi DATA rỗng nếu 15 s không gửi gì |
| SESSION_TIMEOUT | 60 s | server hủy phiên không nhận gói hợp lệ nào |
| REKEY_AFTER_TIME | 120 s | client khởi tạo handshake mới |
| REKEY_AFTER_MESSAGES | 2^20 gói | như trên, theo số gói (để demo được) |
| REJECT_AFTER_TIME | 180 s | khóa quá hạn, không dùng nữa |
| HANDSHAKE_RETRY | 5 s, tối đa 10 lần | client thử lại handshake |
| REPLAY_WINDOW | 2048 | cửa sổ trượt chống phát lại gói DATA |

**MTU:** TUN mặc định **1400** (1500 − 20 IP − 8 UDP − 32 overhead − dư cho PPPoE). Server bật MSS clamp.

## 4. Interface Go giữa các package (đề xuất — chốt cùng protocol v1.0)

```go
// internal/tun (Vĩnh)
type Device interface {
    Read(buf []byte) (int, error)  // đọc đúng một gói IP
    Write(pkt []byte) (int, error) // ghi một gói IP
    Name() string
    MTU() int
    Close() error
}
func Open(name string, mtu int) (Device, error)

// internal/crypto (Việt)
type KeyPair struct{ Private, Public [32]byte }
func GenerateKeyPair() (KeyPair, error)
type SessionKeys struct{ Send, Recv [32]byte; CreatedAt time.Time }
// Initiator (client) / Responder (server) — xem PLAN_VIET.md mục 0
type Cipher interface {
    Seal(dst, plaintext []byte) (counter uint64, out []byte, err error)
    Open(dst []byte, counter uint64, ciphertext []byte) ([]byte, error) // kiểm replay
}

// internal/ipam (Trí)
type Allocator interface {
    Allocate(deviceID string, static netip.Addr) (netip.Addr, error) // static = zero → cấp động
    Release(deviceID string)
    Lookup(addr netip.Addr) (deviceID string, ok bool)
}

// internal/store (Trí)
type Device struct {
    ID, UserID, Name string
    PublicKey        [32]byte
    StaticIP         netip.Addr // có thể rỗng
    Enabled          bool
}
type DeviceStore interface {
    GetDeviceByPublicKey(ctx context.Context, pub [32]byte) (Device, error) // ErrNotFound
    RecordSessionStart(ctx context.Context, deviceID, endpoint string, ip netip.Addr) (int64, error)
    RecordSessionEnd(ctx context.Context, sessionID int64, rx, tx uint64, reason string) error
}

// internal/server (Vũ) — admin gọi vào core
type SessionInfo struct {
    DeviceID      string
    VirtualIP     netip.Addr
    Endpoint      string
    ConnectedAt   time.Time
    LastHandshake time.Time
    RxBytes, TxBytes uint64
}
type Core interface {
    ListSessions() []SessionInfo
    Kick(deviceID, reason string) error   // hủy phiên, client có thể kết nối lại
    DisableDevice(deviceID string) error  // hủy phiên + từ chối handshake sau đó
    EnableDevice(deviceID string) error   // gỡ chặn của DisableDevice khi admin bật lại
}
```

## 5. Cấu hình

`server.yaml` (khóa riêng đọc từ file hoặc env, không để trong YAML commit lên git):
```yaml
listen: 0.0.0.0:51900
privateKeyFile: /etc/veilnet/server.key
tun: { name: veilnet0, mtu: 1400 }
network: 10.8.0.0/24          # server = .1
dns: 1.1.1.1
db: /var/lib/veilnet/veilnet.db
admin: { listen: [10.8.0.1:8080, 127.0.0.1:8080] }   # JWT secret: env VEILNET_JWT_SECRET
```
`veilnet.yaml` (client):
```yaml
interface: { name: veilnet0, privateKey: <base64> }
server: { endpoint: 203.0.113.10:51900, publicKey: <base64> }
routing: { mode: full, splitRoutes: [10.8.0.0/24] }   # full | split
keepaliveSeconds: 15
killSwitch: false
```

## 6. Quy ước làm việc

### 6.1 Git
- `main` được bảo vệ. Không push thẳng `main`. Mọi thay đổi qua PR, **CI xanh**, **chỉ Vũ duyệt và merge**, merge kiểu **squash**, xóa nhánh sau khi merge.
- Thành viên tạo nhánh, push và mở PR; không ai khác ngoài Vũ bấm merge (ruleset của repo chặn sẵn).
- Tên nhánh: `feature/<mã-việc>-<mo-ta-ngan>`, `fix/...`, `docs/...`, `test/...`. Ví dụ `feature/VI-05-handshake`.
- Commit theo Conventional Commits: `<type>(<scope>): <mô tả>`; `type` ∈ feat, fix, docs, test, refactor, perf, chore; `scope` = tên package. Ví dụ `feat(ipam): cấp IP tĩnh theo thiết bị`. Mỗi commit một ý.
- PR: tiêu đề có mã việc `[VI-05] Handshake INIT/RESP`; mô tả gồm *Làm gì*, *Cách test*, *Log/ảnh*, *AI hỗ trợ phần nào*. Mỗi PR nên ≤ 400 dòng thay đổi.
- Vũ duyệt PR trong 24 giờ. PR đổi `docs/protocol.md`, `internal/crypto` hoặc interface ở mục 4: Vũ nhờ Việt đọc và góp ý trước khi merge.

### 6.2 Code Go
- `gofmt`, `go vet`, `golangci-lint` sạch trước khi push (`make lint`). Go 1.26+.
- Package chữ thường, không gạch dưới; exported phải có comment; file `snake_case.go`.
- Lỗi: trả `error`, bọc bằng `fmt.Errorf("...: %w", err)`; lỗi dùng lại khai báo `var ErrX = errors.New(...)`. Không `panic` ngoài `main`.
- Goroutine nào cũng dừng được bằng `context`; không rò goroutine. Test chạy với `-race`.
- Không hard-code IP, cổng, khóa: đọc từ YAML/env.
- Test table-driven. Coverage: `protocol`, `crypto`, `ipam` ≥ 80%; package khác ≥ 60%. `make test` = `go test -race ./...`.
- Web admin: TypeScript strict, ESLint + Prettier, component PascalCase.

### 6.3 Hợp đồng
- `docs/protocol.md` là nguồn sự thật về gói tin và handshake. Muốn đổi: mở PR sửa tài liệu **trước**, Việt góp ý, Vũ duyệt và merge, tăng version, báo nhóm, rồi mới sửa code.
- Interface ở mục 4 chỉ đổi qua PR có chủ package liên quan đồng ý trong phần bình luận; Vũ merge.
- Quyết định kỹ thuật ghi vào sheet **Quyết định** và `docs/decisions.md` theo mã `D-xx`.

### 6.4 Bảo mật
- Không commit khóa riêng, `.env`, file `.db`, file cấu hình thật. Commit `.env.example`, `*.example.yaml`.
- Không log khóa, plaintext gói, mật khẩu, token, cookie. Được log: device id, IP ảo, endpoint, số byte, mã lỗi.
- Chỉ dùng `crypto/*` và `golang.org/x/crypto`. Cấm tự cài thuật toán mật mã. Không dùng lại nonce.
- README ghi rõ: đồ án học tập, không thay thế VPN thương mại.

### 6.5 Quản lý công việc
- Sheet **Công việc** là nguồn sự thật về tiến độ. Mỗi người tự cập nhật cột *Trạng thái* trước 22:00 những ngày có làm.
- Trạng thái: `Chưa làm` · `Đang làm` · `Review` · `Xong` · `Bị chặn`.
- **Định nghĩa Xong:** code + test xanh + PR đã merge + tài liệu liên quan đã cập nhật + sheet đã cập nhật.
- `Bị chặn` quá 1 ngày: báo nhóm trưởng ngay, ghi lý do ở cột *Ghi chú*.
- Mã việc: `VU-xx` (Vũ), `VI-xx` (Việt), `VH-xx` (Vĩnh), `TR-xx` (Trí), `CU-xx` (Cường).
- Lỗi tìm được khi kiểm thử: Cường mở GitHub Issue (nhãn `bug`, tên package, mức `P1/P2/P3`), gán chủ package; chủ package sửa qua PR có `Fixes #<số>`.

### 6.6 Giao tiếp
- Daily async trong nhóm chat trước 22:00: *Hôm qua · Hôm nay · Vướng gì*.
- Họp tuần Chủ nhật 20:00 (30–45 phút): demo mốc tuần, cập nhật sheet, chốt việc tuần sau.
- Báo cáo tuần không ghi chữ "Phase"; mô tả theo tên hạng mục.

### 6.7 Dùng AI
- Mỗi người mở phiên AI bằng `CONVENTIONS.md` + `PLAN_<TÊN>.md` của mình, dùng prompt mẫu ở cuối file plan.
- Người được giao việc chịu trách nhiệm cuối cùng: đọc hiểu, chạy test, giải thích được từng dòng khi thầy hỏi.
- Không dán khóa riêng, mật khẩu, token, dữ liệu cá nhân vào AI.
- AI chỉ sửa trong package của người dùng nó. Không để AI sửa `docs/protocol.md`, interface mục 4 hay package người khác; AI đề xuất thì ghi lại cho chủ package quyết.
- Code mật mã AI gợi ý phải có test vector chuẩn (RFC 7748, RFC 8439, RFC 5869) và được Việt đọc, góp ý trước khi Vũ merge.
- Hỏi trước khi thêm thư viện ngoài danh sách: `golang.zx2c4.com/wireguard/tun`, `golang.org/x/crypto`, `modernc.org/sqlite`, `github.com/go-chi/chi/v5`, `github.com/golang-jwt/jwt/v5`, `gopkg.in/yaml.v3`, `github.com/wailsapp/wails/v2`, `github.com/flynn/noise` (chỉ khi dùng phương án dự phòng). Frontend (`web/admin`, GUI): React, Vite, TypeScript, React Router, TanStack Query, Tailwind CSS, shadcn/ui, Recharts, qrcode.react, React Hook Form, Zod.
- Không commit Co-Authored-By: Claude Opus  <noreply@anthropic.com> Claude-Session: 
- không thêm AI vào Contributors trên git 
## 7. Mốc chung

| Tuần | Ngày | Mốc (demo Chủ nhật) |
|---|---|---|
| 0 | 03–06/12 | Repo + CI, lab 3 máy, chốt quyết định D01–D13, protocol v0.1 |
| 1 | 07–13/12 | **M1 Tunnel thô:** ping qua TUN↔UDP chưa mã hóa; protocol v1.0 chốt; crypto có test vector; DB + admin API khung |
| 2 | 14–20/12 | **M2 Tunnel mã hóa:** handshake + DATA mã hóa, nhiều client, IP động, ra Internet qua NAT, CRUD thiết bị |
| 3 | 21–27/12 | **M3 Đủ tính năng:** rekey, keepalive, reconnect, kick realtime, thống kê, web admin, Windows client; Cường kiểm thử theo checklist |
| 4 | 28/12–03/01 | **M4 Bảo vệ:** GUI tối giản, E2E, benchmark, security review; **đóng băng tính năng 30/12**; tổng duyệt 02/01; nộp 03/01 |
