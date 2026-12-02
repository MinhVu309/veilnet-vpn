# PLAN_VIET.md — Mật mã và giao thức handshake (repo `veilnet-vpn`)

> Cho **Việt** và AI hỗ trợ. Đọc kèm `CONVENTIONS.md`.
> **Phạm vi:** `internal/crypto`, lệnh `veilnet genkey` / `veilnet pubkey`, đồng sở hữu `docs/protocol.md` với Vũ, `docs/reports/security-review.md`.
> **Không sửa:** package khác. Server/client gọi vào API của bạn; nếu họ cần API mới, họ mở issue.

## 0. Hợp đồng bạn sở hữu

**Thuật toán (D03):** X25519 (`golang.org/x/crypto/curve25519`), HKDF-SHA256 (`x/crypto/hkdf`), ChaCha20-Poly1305 (`x/crypto/chacha20poly1305`), so sánh hằng thời gian (`crypto/subtle`), ngẫu nhiên `crypto/rand`. **Không tự cài thuật toán.**

**API đề xuất (chốt cùng protocol v1.0, 13/12):**
```go
type KeyPair struct{ Private, Public [32]byte }
func GenerateKeyPair() (KeyPair, error)
func ParseKey(b64 string) ([32]byte, error)

// Client
type Initiator struct{ /* local static, server pub, ephemeral, ck */ }
func NewInitiator(local KeyPair, serverPub [32]byte) *Initiator
func (i *Initiator) CreateInit(senderIdx uint32, now time.Time) (*protocol.HandshakeInit, error)
func (i *Initiator) ConsumeResponse(r *protocol.HandshakeResponse) (SessionKeys, protocol.TunnelConfig, error)

// Server
type PeerLookup func(pub [32]byte) (deviceID string, enabled bool, lastTS [12]byte, err error)
type Responder struct{ /* server static */ }
func NewResponder(local KeyPair, lookup PeerLookup) *Responder
func (r *Responder) ConsumeInit(m *protocol.HandshakeInit) (*Pending, error) // Pending chứa deviceID, client pub, timestamp
func (r *Responder) CreateResponse(p *Pending, senderIdx uint32, cfg protocol.TunnelConfig) (*protocol.HandshakeResponse, SessionKeys, error)

type SessionKeys struct{ Send, Recv [32]byte; CreatedAt time.Time }
func NewCipher(k SessionKeys) Cipher   // Cipher: Seal/Open như CONVENTIONS mục 4
```
- **Lỗi phân biệt được** (để server quyết định có trả lời hay im lặng): `ErrBadMAC`, `ErrUnknownPeer`, `ErrPeerDisabled`, `ErrReplayedHandshake`, `ErrDecrypt`, `ErrReplay`, `ErrKeyExpired`. Server **im lặng** với mọi lỗi handshake (không lộ thông tin cho kẻ dò).
- **Nonce DATA** = 4 byte 0 ‖ counter LE 8 byte. Counter bắt đầu 0, hết `REJECT_AFTER_MESSAGES` thì `Seal` trả `ErrKeyExpired`.
- **Replay window** 2048 bit, kiểu RFC 6479: chấp nhận counter mới hơn, từ chối counter đã thấy hoặc cũ hơn cửa sổ. Chỉ cập nhật cửa sổ **sau khi** giải mã thành công.
- **Không log** khóa, plaintext, nonce. Xóa khóa ephemeral khỏi bộ nhớ sau handshake (ghi đè 0).

## 1. Quyết định liên quan
D03 thuật toán + phương án dự phòng `flynn/noise` · D11 server không giữ khóa riêng của client.

## 2. Việc theo tuần

**Tuần 0 (03–06/12)**
- **VI-01** Đọc WireGuard whitepaper (mục 5), Noise Protocol pattern IK, RFC 7748 / 8439 / 5869. Viết 1 trang `docs/notes/crypto-design.md` giải thích handshake bằng lời mình. Cùng Vũ viết `docs/protocol.md` v0.1. *Xong khi:* nhóm đọc và hiểu được luồng handshake trong buổi họp 06/12.

**Tuần 1 (07–13/12)**
- **VI-02** Primitives: `GenerateKeyPair`, `ParseKey`, wrapper HKDF, AEAD seal/open. Test vector chính thức RFC 7748 (X25519), RFC 8439 (ChaCha20-Poly1305), RFC 5869 (HKDF). Lệnh `veilnet genkey` / `veilnet pubkey` (in base64). *Xong khi:* test vector pass, coverage ≥ 80%.
- **VI-03** Replay window 2048 + test biên: counter 0, trùng, vượt cửa sổ, nhảy xa, thứ tự đảo.
- **VI-04** Đặc tả handshake đầy đủ trong `docs/protocol.md` (từng bước, khóa nào trộn vào `ck`, `ad` của từng AEAD). Chốt v1.0 với Vũ.

**Tuần 2 (14–20/12)**
- **VI-05** `Initiator` / `Responder`: INIT/RESP, kiểm mac1, timestamp tăng dần chống phát lại handshake, trả TunnelConfig mã hóa. Test: bắt tay trong bộ nhớ thành công; khóa server sai, client lạ, client bị khóa, gói INIT phát lại, sửa 1 byte bất kỳ → đều thất bại đúng lỗi. *Xong khi:* hai bên sinh cùng cặp khóa phiên (đảo chiều), Vũ và Vĩnh tích hợp được.
- **VI-06** `Cipher` cho DATA: Seal/Open, counter, replay, gói sai tag bị bỏ. Benchmark `go test -bench` (MB/s với gói 1400 byte). *Xong khi:* không cấp phát bộ nhớ trong vòng nóng (`-benchmem` = 0 alloc/op nếu được), số liệu ghi vào PR.

**Tuần 3 (21–27/12)**
- **VI-07** Rekey: client tự handshake lại sau REKEY_AFTER_TIME hoặc REKEY_AFTER_MESSAGES; phiên giữ `current` + `previous` để gói đang bay không rớt; khóa quá REJECT_AFTER_TIME bị từ chối. Phối hợp VU-10 và VH-07. *Xong khi:* chạy `ping -i 0.2` 10 phút qua 4 lần rekey, mất gói 0.
- **VI-08** Chống DoS handshake: giới hạn số gói INIT theo IP nguồn (token bucket), vượt ngưỡng thì bỏ gói. Cookie (COOKIE_REPLY + mac2) đã bỏ khỏi phạm vi để giảm khối lượng; ghi là hướng phát triển trong báo cáo. *Xong khi:* gửi 10.000 INIT/giây, server vẫn phục vụ client thật.

**Tuần 4 (28/12–03/01)**
- **VI-09** Security review: checklist (nonce không lặp, replay, xác thực client, server im lặng với lỗi, không log bí mật, khóa ephemeral được xóa), fuzz `ConsumeInit` và `Open` mỗi hàm 10 phút, ảnh Wireshark chứng minh payload đã mã hóa. Kiểm thử bảo mật API quản trị của Trí: gọi khi chưa đăng nhập → 401, id của người khác/không tồn tại → 404, thử SQL injection ở ô tìm kiếm, cookie có HttpOnly + SameSite, API chỉ nghe 10.8.0.1/127.0.0.1. Viết `docs/reports/security-review.md` kèm rủi ro còn lại; lỗi tìm được mở Issue cho Trí.
- **VI-10** Chương báo cáo "Thiết kế giao thức và mật mã" + slide phần mình; chuẩn bị trả lời câu hỏi của thầy về handshake.

## 3. Phối hợp

| Người khác cần từ bạn | Hạn |
|---|---|
| Primitives + `genkey` (Vũ, Vĩnh, Trí dùng để sinh khóa) | 10/12 |
| `Initiator` (Vĩnh), `Responder` (Vũ) | 17/12 |
| `Cipher` | 18/12 |
| Đọc và góp ý mọi PR đụng mật mã hoặc `docs/protocol.md` (Vũ merge) | trong 24 giờ |

Bạn cần: `protocol` encode/decode của Vũ (10/12). Trong lúc chờ, tự định nghĩa struct tạm trong test.

## 4. Rủi ro và dự phòng
- **Ghép Noise sai thứ tự khóa** → hai bên ra khóa khác nhau. Viết test so khóa từng bước (in ra `ck` ở chế độ test, không bao giờ ở bản chạy thật).
- **Đến 18/12 chưa ổn:** chuyển sang `github.com/flynn/noise` pattern IK, phần còn lại (Cipher, replay, rekey) giữ nguyên. Báo Vũ ngay khi quyết định.
- **AI sinh code mật mã có vẻ đúng nhưng sai:** chỉ tin khi test vector chuẩn pass và test phủ trường hợp hỏng.

## 5. Quy tắc cho AI (khi Việt dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên. Chỉ sửa `internal/crypto`, `cmd/veilnet/genkey*`, `docs/notes/`, `docs/reports/security-review.md`.
- **Không tự cài thuật toán**, chỉ ghép thư viện chuẩn. Mọi hàm mật mã phải có test vector từ RFC (ghi nguồn trong comment).
- Không in khóa/plaintext ra log kể cả khi debug; nếu cần, dùng build tag `cryptodebug` và không commit bật nó.
- Đổi định dạng gói hoặc API công khai → dừng lại, viết đề xuất cho Vũ.
- Cuối mỗi việc tóm tắt: đã làm, test vector nào, benchmark, còn tồn đọng.

## 6. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_VIET.md. Làm **VI-02**: primitives trong `internal/crypto` với test vector RFC 7748, 8439, 5869 và lệnh `veilnet genkey/pubkey`. Không tự cài thuật toán. Xong thì dừng, tóm tắt và chờ duyệt.
