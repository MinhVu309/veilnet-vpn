# Đặc tả giao thức VeilNet

Phiên bản: **v1.0.4** (chốt 10/12/2026, VI-04 + VU-06), tag `protocol-v1.0`.
File này là nguồn sự thật về gói tin và handshake. Muốn đổi: mở PR sửa file này trước, Việt góp ý, Vũ merge, tăng phiên bản, rồi mới sửa code (CONVENTIONS mục 6.3).

## 1. Chung

- Vận chuyển: **UDP**, cổng mặc định **51900** (D04). Một datagram UDP chứa đúng một gói VeilNet.
- Số nguyên: **little-endian**. Địa chỉ IPv4 (trong TunnelConfig): 4 byte theo thứ tự mạng, ví dụ `10.8.0.2` = `0a 08 00 02`.
- Ngoại lệ duy nhất: TAI64N trong INIT (mục 4.2) là **big-endian** để so sánh được bằng so sánh chuỗi byte.
- Mọi gói bắt đầu bằng 4 byte: `type (1) | reserved (3, phải = 0)`.
- Khóa: X25519 32 byte, ghi trong file cấu hình dạng base64 theo RFC 4648.
- Đầu vào khóa chấp nhận base64 có padding hoặc không padding; đầu ra dùng base64 có padding (`=`/`==`).
- Mã nguồn tương ứng: `internal/protocol` (bố cục byte), `internal/crypto` (mã hóa, mac, replay).

| Type | Tên | Chiều | Độ dài |
|---|---|---|---|
| `0x01` | HANDSHAKE_INIT | client → server | 148 |
| `0x02` | HANDSHAKE_RESP | server → client | 108 |
| `0x03` | COOKIE_REPLY | server → client | 64 (để dành, chưa dùng) |
| `0x04` | DATA | hai chiều | 32 + độ dài gói IP |

**Xử lý gói lỗi:** sai độ dài, type lạ, reserved ≠ 0, mac/giải mã/replay sai → **bỏ im lặng**, không trả lời (không lộ thông tin cho kẻ dò). Chỉ tăng bộ đếm `dropped` và log ở mức debug, không log nội dung gói.

## 2. Bố cục gói

### 2.1 HANDSHAKE_INIT (`0x01`, 148 byte)

| Offset | Độ dài | Trường | Ghi chú |
|---|---|---|---|
| 0 | 1 | type | `0x01` |
| 1 | 3 | reserved | `00 00 00` |
| 4 | 4 | sender_idx | chỉ số phiên phía client chọn ngẫu nhiên |
| 8 | 32 | ephemeral | khóa công khai tạm `e` của client |
| 40 | 48 | enc_static | AEAD(k1, khóa công khai tĩnh client) = 32 + tag 16 |
| 88 | 28 | enc_timestamp | AEAD(k2, TAI64N) = 12 + tag 16 |
| 116 | 16 | mac1 | MAC trên byte `[0:116]` |
| 132 | 16 | mac2 | `0` (để dành cho cookie) |

### 2.2 HANDSHAKE_RESP (`0x02`, 108 byte)

| Offset | Độ dài | Trường | Ghi chú |
|---|---|---|---|
| 0 | 1 | type | `0x02` |
| 1 | 3 | reserved | `00 00 00` |
| 4 | 4 | sender_idx | chỉ số phiên phía server |
| 8 | 4 | receiver_idx | = sender_idx của INIT |
| 12 | 32 | ephemeral | khóa công khai tạm `e'` của server |
| 44 | 32 | enc_config | AEAD(k3, TunnelConfig 16 byte) = 16 + tag 16 |
| 76 | 16 | mac1 | MAC trên byte `[0:76]` |
| 92 | 16 | mac2 | `0` |

### 2.3 COOKIE_REPLY (`0x03`, 64 byte) — để dành

| Offset | Độ dài | Trường |
|---|---|---|
| 0 | 1 | type `0x03` |
| 1 | 3 | reserved |
| 4 | 4 | receiver_idx |
| 8 | 24 | nonce |
| 32 | 32 | enc_cookie (16 + tag 16) |

Định nghĩa sẵn để không phải đổi định dạng sau này. VeilNet chưa gửi gói này (VI-08 chỉ giới hạn INIT theo IP nguồn).

### 2.4 DATA (`0x04`, 32 + n byte)

| Offset | Độ dài | Trường | Ghi chú |
|---|---|---|---|
| 0 | 1 | type | `0x04` |
| 1 | 3 | reserved | `00 00 00` |
| 4 | 4 | receiver_idx | chỉ số phiên của **bên nhận** |
| 8 | 8 | counter | tăng đơn điệu theo phiên, bắt đầu 0, **không bao giờ dùng lại** |
| 16 | n + 16 | ciphertext | ChaCha20-Poly1305(gói IP n byte) kèm tag 16 |

- **Nonce AEAD** (12 byte) = `00 00 00 00` ‖ counter (8 byte little-endian).
- **Keepalive:** plaintext rỗng (gói dài đúng 32 byte).
- **Thông điệp điều khiển:** plaintext bắt đầu bằng `0x00`. Hiện có `0x00 0x01` = DISCONNECT (server báo client bị ngắt/khóa). Gói IP thật luôn bắt đầu bằng nibble 4 hoặc 6 nên không lẫn.
- **Chống phát lại:** cửa sổ trượt 2048 counter (RFC 6479). Chỉ cập nhật cửa sổ **sau khi** giải mã thành công.
- **Chống giả mạo (server):** sau khi giải mã, IP nguồn của gói bên trong phải bằng IP ảo của phiên, sai thì bỏ.

## 3. TunnelConfig (16 byte, nằm trong enc_config)

| Offset | Độ dài | Trường | Ghi chú |
|---|---|---|---|
| 0 | 4 | virtual_ip | IPv4 cấp cho client |
| 4 | 1 | prefix_len | thường 24 |
| 5 | 1 | flags | bit0 = full-tunnel; bit khác phải = 0 |
| 6 | 2 | mtu | thường 1400 |
| 8 | 4 | dns | IPv4, `0.0.0.0` = không đặt DNS |
| 12 | 2 | keepalive_s | thường 15 |
| 14 | 2 | reserved | phải = 0 |

Ví dụ `10.8.0.2/24`, full-tunnel, MTU 1400, DNS 1.1.1.1, keepalive 15 s:
`0a 08 00 02 18 01 78 05 01 01 01 01 0f 00 00 00`.

## 4. Handshake (Noise IK rút gọn, D03)

Mẫu Noise IK: client (initiator) biết trước khóa công khai tĩnh `S` của server (responder) và gửi khóa tĩnh của mình đã mã hóa trong INIT. Mọi phép toán dùng `internal/crypto`: `X25519SharedSecret`, `DeriveKey` (HKDF-SHA256), `Seal`/`Open` (ChaCha20-Poly1305), cộng `crypto/sha256`, `crypto/hmac`. Không có thuật toán tự cài (D03). Phần mã handshake (`Initiator`/`Responder`) là VI-05; mục này là đặc tả để VI-05 bám theo.

### 4.1 Ký hiệu và hàm dựng sẵn

| Ký hiệu | Ý nghĩa |
|---|---|
| `c`, `S` | khóa tĩnh client, server (X25519; `c_pub`, `S_pub` là khóa công khai) |
| `e`, `e'` | khóa tạm client, server, sinh mới cho **mỗi** lần handshake |
| `DH(a, B)` | `X25519SharedSecret(a, B)`; khóa bậc thấp → `ErrInvalidKey`, hủy handshake |
| `H(x…)` | SHA-256 của các đoạn nối nhau |
| `MixHash(h, x)` | `h = H(h ‖ x)` |
| `MixKey(ck, in)` | `out = DeriveKey(input=in, salt=ck, info=rỗng, 64 byte)`; `ck = out[0:32]`, `k = out[32:64]` |
| `AEAD(k, ad, pt)` | ChaCha20-Poly1305, **nonce 12 byte 0**, dữ liệu liên kết `ad`. An toàn vì mỗi `k` chỉ dùng một lần |
| `le32(x)` | `x` dạng 4 byte little-endian |

**Hằng số khởi tạo** (ASCII, không có byte kết thúc):

```
ck0 = H("VeilNet-Noise-IK-25519-ChaChaPoly-SHA256-v1")
h0  = H(ck0 ‖ "VeilNet v1 UDP VPN")
h   = MixHash(h0, S_pub)        // pre-message: client biết S trước khi gửi INIT
```

`h` là hash của toàn bộ bản ghi handshake. Nó là `ad` của mọi AEAD nên sửa bất kỳ trường nào cũng làm giải mã thất bại.

### 4.2 Thứ tự trộn khóa

**INIT (client):**

1. Sinh `e`; chọn `sender_idx` ngẫu nhiên khác 0 (0 dành cho chế độ thô, mục 7).
2. `h = MixHash(h, le32(sender_idx))`; `h = MixHash(h, e_pub)`.
3. `(ck, k1) = MixKey(ck0, DH(e, S))`; `enc_static = AEAD(k1, h, c_pub)`; `h = MixHash(h, enc_static)`.
4. `(ck, k2) = MixKey(ck, DH(c, S))`; `enc_timestamp = AEAD(k2, h, TAI64N(now))`; `h = MixHash(h, enc_timestamp)`.
5. `mac1` theo 4.3, `mac2 = 0`.

**INIT (server nhận):** làm lại bước 2–4 với `DH(S, e)` rồi `DH(S, c_pub)` (`c_pub` lấy từ `enc_static` đã giải) để ra cùng `ck`, `h`. Thứ tự kiểm tra ở 4.5.

**RESP (server):**

1. Sinh `e'`; chọn `sender_idx'` ngẫu nhiên khác 0, không trùng phiên đang sống.
2. `h = MixHash(h, le32(sender_idx') ‖ le32(receiver_idx))` với `receiver_idx` = `sender_idx` của INIT; `h = MixHash(h, e'_pub)`.
3. `(ck, _) = MixKey(ck, DH(e', e))`; `(ck, k3) = MixKey(ck, DH(e', c_pub))`.
4. `enc_config = AEAD(k3, h, TunnelConfig 16 byte)`; `h = MixHash(h, enc_config)`.
5. `mac1` theo 4.3, `mac2 = 0`.

**RESP (client nhận):** làm lại bước 2–4 với `DH(e, e'_pub)` và `DH(c, e'_pub)`, giải `enc_config`, kiểm `TunnelConfig.Validate`.

TAI64N (12 byte) = `uint64 BE (2^62 + giây Unix)` ‖ `uint32 BE (nano giây)`. Dạng big-endian nên so sánh bằng so sánh chuỗi byte. Nhãn dùng `2^62` chứ không cộng thêm 10 như `wireguard-go`: nhất quán nội bộ VeilNet nhưng không phải TAI64N chuẩn.

Ghi chú: `ad` của mỗi AEAD là `h` **trước** khi `MixHash` ciphertext của chính AEAD đó. Chỉ số phiên được trộn vào `h` ngay đầu (trước `e`), khác Noise chuẩn nhưng vô hại vì `h` nằm trong `ad`. Ở RESP, hai chỉ số được trộn bằng **một** `MixHash` trên 8 byte `le32(sender_idx') ‖ le32(receiver_idx)`.

### 4.3 MAC

```
mac_key = H("mac1" ‖ pub)
mac1    = HMAC-SHA256(mac_key, gói[0:mac1_offset])[0:16]
```

- INIT: `pub = S_pub`, tính trên `gói[0:116]`. RESP: `pub = c_pub`, tính trên `gói[0:76]`.
- `mac1` chỉ là bộ lọc rẻ để bỏ gói rác trước khi tốn phép DH; **không** thay cho xác thực (ai biết khóa công khai đều tính được). Xác thực nằm ở AEAD và DH tĩnh.
- So sánh bằng `crypto/subtle`. `mac2` luôn ghi 0, bên nhận bỏ qua giá trị này ở v1.0.

### 4.4 Sinh khóa phiên

Sau khi RESP hoàn tất:

```
okm   = DeriveKey(input=rỗng, salt=ck, info=rỗng, 64 byte)
k_i2r = okm[0:32]    // client → server
k_r2i = okm[32:64]   // server → client
```

| Bên | `SessionKeys.Send` | `SessionKeys.Recv` |
|---|---|---|
| Client | `k_i2r` | `k_r2i` |
| Server | `k_r2i` | `k_i2r` |

Sau đó `NewCipher(SessionKeys)` cho DATA (mục 2.4): counter bắt đầu 0 ở **mỗi** phiên và mỗi chiều. Khóa tạm `e`, `e'`, mọi `k1..k3`, `ck`: ghi đè 0 ngay sau khi dùng xong.

HKDF ở bước này dùng `salt = ck`, IKM rỗng (0 byte), `info` rỗng.

**Xác nhận khóa (kiểu WireGuard).** RESP chứng minh server giữ `S` (cần `S` để vào được `k1`); client chứng minh đã nhận RESP bằng gói DATA đầu tiên. Vì vậy:

- Mỗi thiết bị có tối đa **một** phiên `current`, **một** `previous`, **một** `next`. Phiên mới tạo từ INIT là `next`.
- Server **không** `Seal` bằng khóa `next`, **không** đổi `byIP` và endpoint của thiết bị cho tới khi nhận DATA hợp lệ đầu tiên giải được bằng khóa `next`. Khi đó `next` → `current`, `current` cũ → `previous` (`previous` cũ bị hủy).
- Endpoint của thiết bị chỉ cập nhật từ gói DATA đã xác thực, **không bao giờ** lấy từ IP nguồn của INIT.
- Client gửi keepalive (DATA rỗng) ngay sau khi nhận RESP để xác nhận khóa.
- `next` không nhận được DATA hợp lệ trong SESSION_TIMEOUT thì bị hủy (IP chỉ thu hồi nếu thiết bị không còn `current`). INIT hợp lệ mới thay `next` đang chờ.
- Lý do: nếu rekey mà RESP bị mất, server `Seal` bằng khóa client chưa có thì rơi gói, trái tiêu chí "mất 0 gói" của VI-07. Ở lần kết nối đầu (chưa có `current`) server cũng chưa gửi gì cho client trước khi nhận DATA đầu.

### 4.5 Xử lý ở server (thứ tự cố định, rẻ trước đắt sau)

1. Độ dài/type/reserved sai → bỏ (`protocol.Decode`).
2. `mac1` sai → bỏ.
3. Giới hạn INIT theo IP nguồn (token bucket, VI-08): vượt ngưỡng → bỏ.
4. DH `(S, e)`, giải `enc_static`; sai → bỏ.
5. Tra thiết bị theo `c_pub`: không có hoặc `enabled = false` → bỏ.
6. DH `(S, c_pub)`, giải `enc_timestamp`; sai → bỏ.
7. Kiểm `timestamp` rồi ghi `lastTS` bằng **một thao tác nguyên tử theo từng thiết bị** (so sánh rồi ghi, giữ khóa của thiết bị; hai INIT song song không thể cùng qua):
   - luôn bỏ nếu `timestamp > now + 120 s` (đồng hồ server);
   - nếu thiết bị đã có `lastTS`: bỏ nếu `timestamp ≤ lastTS`;
   - nếu chưa có `lastTS` (sau khi server khởi động): bỏ nếu `timestamp < now − 120 s`;
   - qua hết thì ghi `lastTS = timestamp`.
8. Cấp IP, tạo RESP, tạo phiên `next` (4.4).

**Ai giữ `lastTS`:** server giữ `lastTS` theo **device ID**, độc lập với phiên: `Kick`, hết SESSION_TIMEOUT hay `DisableDevice` **không** xóa nó. `PeerLookup` chỉ trả `(deviceID, enabled, err)`. `Responder` thực hiện bước 7 qua `TimestampGuard.Advance(deviceID, ts, now)`, một thao tác so sánh-rồi-ghi nguyên tử theo thiết bị. Có hai bản cài:

- **Mặc định (store SQLite):** `store.TimestampGuard` (TR-07, #73). Lần đầu gặp một thiết bị thì nạp `last_handshake_ts` từ DB; khi qua bước 7 thì ghi DB trước rồi mới cập nhật bản trong RAM, tất cả dưới một khóa. Vì vậy `lastTS` **còn nguyên sau khi server khởi động lại**: INIT cũ bị phát lại sau restart vẫn bị chặn ở `timestamp ≤ lastTS`.
- **Chế độ lab `--peers` (không có store):** `crypto.MemoryTimestamps`, chỉ trong RAM, mất khi server khởi động lại.

**Rủi ro còn lại (chỉ ở chế độ `--peers`).** Mất `lastTS` khi khởi động lại (cùng cách WireGuard) thì INIT cũ bị phát lại vẫn được nhận. Kẻ phát lại không có `e` nên không giải được RESP hay DATA, nhưng vẫn có thể: (1) tạo `next` rồi chờ; tuy `next` chưa đổi endpoint nhờ quy tắc 4.4, nó vẫn chiếm IP; (2) nếu INIT bắt được mang timestamp tương lai thì đẩy `lastTS` lên cao khiến client thật bị khóa ngoài; (3) phát lại hàng loạt gây tốn DH. Ở chế độ SQLite, thiết bị chưa từng handshake (chưa có `last_handshake_ts`) cũng đi theo nhánh "chưa có `lastTS`" của bước 7.

**Giảm thiểu:** cửa sổ ±120 s ở bước 7 (chặn timestamp tương lai xa luôn; chặn timestamp quá cũ khi chưa có `lastTS`) và quy tắc `next` ở 4.4 (endpoint chỉ đổi theo DATA đã xác thực). Hệ quả: server và client **cần đồng bộ giờ (NTP)**; client lệch quá 120 s bị từ chối. Xem R1 trong `docs/reports/security-review.md`.

Mọi lỗi trên đều **im lặng**: không phản hồi, chỉ tăng bộ đếm `dropped`. Tên lỗi dự kiến để log ở mức debug (khai báo trong VI-05): `ErrBadMAC`, `ErrUnknownPeer`, `ErrPeerDisabled`, `ErrReplayedHandshake`, `ErrDecrypt`, `ErrInvalidKey`. Ngoài ra đã có `ErrReplay` và `ErrKeyExpired` cho DATA.

### 4.6 Xử lý ở client

- Nhận RESP: kiểm `receiver_idx` trùng một INIT đang chờ, `mac1`, giải `enc_config`, `TunnelConfig.Validate`. Sai bất kỳ điều gì → bỏ, **không** gửi gì lại. Khi thành công, hủy mọi INIT đang chờ khác và gửi keepalive ngay để server xác nhận khóa (4.4).
- **Retry:** không có RESP sau 5 s → gửi INIT **mới** (ephemeral mới, `sender_idx` mới, timestamp mới), tối đa 10 lần rồi báo lỗi kết nối. Không gửi lại nguyên INIT cũ, vì nếu server đã xử lý còn RESP bị mất thì INIT trùng timestamp sẽ bị từ chối ở bước 7.
- Đồng hồ client phải chạy tiến và lệch tối đa ±120 s so với server (NTP); nếu bị chỉnh lùi, INIT bị từ chối cho tới khi vượt `lastTS`.
- **Rekey:** cùng luồng, `sender_idx` mới; client vẫn dùng khóa `current` để gửi cho tới khi nhận RESP, rồi chuyển sang khóa mới và gửi keepalive; server theo quy tắc `next`/`current`/`previous` ở 4.4. Các ngưỡng rekey và reject ở mục 5 là giá trị mặc định ràng buộc; **cơ chế kích hoạt rekey và xử lý khi hết hạn thuộc VI-07**, muốn đổi giá trị thì sửa mục 5 qua PR như mọi thay đổi giao thức.

### 4.7 COOKIE_REPLY và chống DoS

COOKIE_REPLY (mục 2.3) và `mac2` **chưa dùng** ở v1.0: không ai gửi gói type `0x03`, bên nhận bỏ im lặng gói này. Chống DoS handshake chỉ bằng thứ tự kiểm tra rẻ→đắt ở 4.5 và token bucket theo IP nguồn (VI-08). Hạn chế đã biết: IP nguồn UDP giả mạo được nên token bucket không chặn tuyệt đối. Cookie là hướng phát triển; định dạng gói giữ sẵn nên thêm sau không đổi layout.

### 4.8 Sơ đồ

```
Client                                                    Server
  │ sinh e, sender_idx=a                                     │
  │ ── INIT{a, e, enc(c_pub), enc(TAI64N), mac1} ──────────► │ mac1 → rate limit → giải c_pub
  │                                                          │ tra thiết bị (enabled) → timestamp hợp lệ (lastTS, ±120 s)
  │                                                          │ sinh e', sender_idx'=b, cấp IP
  │ ◄── RESP{b, a, e', enc(TunnelConfig), mac1} ──────────── │
  │ giải config, dựng khóa phiên                             │ phiên `next` (chưa Seal, chưa đổi byIP/endpoint)
  │ ── DATA keepalive{recv_idx=b, ctr=0} ──────────────────► │ DATA hợp lệ đầu tiên: next → current, cập nhật endpoint
  │ ◄───────────────────── DATA{recv_idx=a, …} ───────────── │
  │ (không có RESP sau 5 s: INIT mới, tối đa 10 lần)         │
```

### 4.9 Test vector

Để kiểm VI-05. Khóa riêng chỉ dùng cho vector này (hex, **chưa clamp**; `X25519` tự clamp khi tính): `sender_idx = 0x11223344`, `sender_idx' = 0x55667788`, thời điểm `2026-12-13T00:00:00Z`, TunnelConfig mẫu ở mục 3. Số liệu (hex):

```
c        = 101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
S        = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
e        = 303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f
e'       = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
c_pub    = d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66
S_pub    = 358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254
e_pub    = 34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847
e'_pub   = 79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a
ck0      = b0066f96d7d7a68624c7abadacd7fbba3c669cd2a7e808113d5e5de842c7fcda
h0       = c0275e61aecd10dc38dea9620dab2434c472cd077c259f060e691d8bfde997ff
h(sau S) = b54310b150dbf0c14fde5bc9b63d110855dd124f86a1084257b670a08efff9b0
TAI64N   = 400000006b1de00000000000
k1       = e25a2faa790e318e43c203972a05fd757636a6e863b1de0f55f535681cce3f79
enc_static    = 622ec83babc6cf3f39b4a9c15cbf17703ff98b14fc6d9af44c3ac976f12bc402cf3738d16f28db97cffcfdb88a647c79
k2       = 038942da227d3eb12d356ed028a420947c239948c20cfd6be378e08c2117b64a
enc_timestamp = 4a6e9d76b5c64d7221e7278984ef78f297724e99879bc7d03eb00537
mac1(INIT)    = 711752ee6e5b2fcfc40eba3856abb690
k3       = e057346b2b9688028a2829f04d0a47abead43ddb6637323be0f0b3926526b643
enc_config    = 2fd252296611487e7fed9a868b2b3e793642a49e4cd5db229eda7497e5f7cb51
mac1(RESP)    = 33500d99e301d239d24a0ce58dcc265b
ck(sau INIT)  = 4db2696de748e5b88259a97c28058bfbd8241d9e014e5da5dcd401047a301960
h(sau INIT)   = 3cb5e7b7b36fc5fdaf7b7a17f47e1e155875534bd8ff57682399d497206a23f4
ck(cuối RESP) = 02ea3f2a786ec49694a8c3591c31b6fcff96c73a9c4599fd131d33436f357ba8
h(cuối RESP)  = 99a2fcfc86f6bdd45bab4ea5d86ca617f89ebdf3e462d6b67e4544a7550ffe42
k_i2r    = 179220b06d30f6a9702894a4eaaf5a0d8344ea070d05f4f956390d71b8bcfd03
k_r2i    = 4686c2626f46ef73b7afd53fe8f9f1eb7ed13a7f0f11c7ba9aad6d54c44e0165
```

INIT đầy đủ (148 byte):
```
010000004433221134e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847622ec83babc6cf3f39b4a9c15cbf17703ff98b14fc6d9af44c3ac976f12bc402cf3738d16f28db97cffcfdb88a647c794a6e9d76b5c64d7221e7278984ef78f297724e99879bc7d03eb00537711752ee6e5b2fcfc40eba3856abb69000000000000000000000000000000000
```
RESP đầy đủ (108 byte):
```
02000000887766554433221179a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a2fd252296611487e7fed9a868b2b3e793642a49e4cd5db229eda7497e5f7cb5133500d99e301d239d24a0ce58dcc265b00000000000000000000000000000000
```
`ck`/`h` "cuối RESP" là giá trị ngay trước bước sinh khóa phiên (4.4). Hai vector DATA dưới đây là **hai trường hợp riêng**, mỗi trường hợp dùng một cipher mới nên cùng counter 0 (Send = `k_i2r`, `receiver_idx = 0x55667788`): header `04000000887766550000000000000000`; keepalive (plaintext rỗng) cho tag `1b413831e517875646c2f86d78ab576f`; plaintext `45 00 00 14` cho ciphertext+tag `2fb5b2e5dcd00d17eb895f239de2dcf2a7e61829`.

Vector sinh bằng mã tạm theo đúng các bước trên (hai phía cho cùng `ck`, `h`, khóa phiên). Khi VI-05 xong, đưa thành test trong `internal/crypto`.

## 5. Hằng số thời gian (cấu hình được)

| Tên | Giá trị | Ý nghĩa |
|---|---|---|
| KEEPALIVE | 15 s | client gửi DATA rỗng nếu 15 s không gửi gì |
| SESSION_TIMEOUT | 60 s | server hủy phiên không nhận gói hợp lệ nào |
| REKEY_AFTER_TIME | 120 s | client khởi tạo handshake mới |
| REKEY_AFTER_MESSAGES | 2^20 gói | như trên, theo số gói (để demo được) |
| REJECT_AFTER_TIME | 180 s | khóa quá hạn, không dùng nữa |
| REJECT_AFTER_MESSAGES | 2^64 − 2^13 − 1 gói | counter ≥ giá trị này thì `Seal` và `Open` trả `ErrKeyExpired` (`Cipher` chặn theo số gói; theo thời gian thì người giữ phiên tự bỏ khóa, xem `crypto.KeyExpired`) |
| HANDSHAKE_TIMESTAMP_SKEW | 120 s | cửa sổ timestamp INIT quanh đồng hồ server (mục 4.5) |
| HANDSHAKE_RETRY | 5 s, tối đa 10 lần | client thử lại handshake |
| REPLAY_WINDOW | 2048 | cửa sổ trượt chống phát lại gói DATA |

## 6. MTU

TUN mặc định **1400**: 1500 − 20 (IPv4) − 8 (UDP) − 32 (overhead DATA) − dư cho PPPoE/đường hầm khác. Server bật MSS clamp trong NAT (TR-02).

## 7. Chế độ thô `--insecure-plain` (đã bỏ ở VU-07)

Chế độ này chỉ dùng ở mốc M1 (gói DATA với tag giả 16 byte 0, chưa có handshake). Đã bỏ hẳn ở cả server (VU-07) và client: trên `main` không còn cờ `--insecure-plain` hay đường xử lý gói thô nào trong `cmd/` và `internal/`. Mọi gói DATA hợp lệ đều phải mã hóa theo mục 2.4 và mục 4.

## 8. Lịch sử phiên bản

| Phiên bản | Ngày | Thay đổi |
|---|---|---|
| v0.1 | 09/12/2026 | Bản nháp từ CONVENTIONS mục 3: offset từng trường, TunnelConfig, chế độ plaintext tuần 1 và biểu diễn khóa base64 |
| v1.0-rc | 10/12/2026 | VI-04: mục 4 viết đầy đủ (hằng số, thứ tự trộn khóa, MAC, khóa phiên, xử lý lỗi, retry, sơ đồ, test vector) |
| v1.0 | 10/12/2026 | VU-06: chốt nội dung v1.0-rc không đổi gì, gắn tag `protocol-v1.0` |
| v1.0.1 | 10/12/2026 | VI-05: làm rõ `lastTS` giữ qua `TimestampGuard`, `PeerLookup` chỉ trả `(deviceID, enabled, err)`. Không đổi định dạng gói, thuật toán hay test vector; không gắn tag mới |
| v1.0.2 | 10/12/2026 | VI-07: ghi đúng hiện trạng `REJECT_AFTER_MESSAGES` (`Cipher` đã chặn ở giá trị này). Không đổi định dạng gói, thuật toán hay test vector; không gắn tag mới |
| v1.0.3 | 12/12/2026 | VU-07: bỏ chế độ thô `--insecure-plain` ở server, mục 7 chỉ còn ghi chú. Không đổi định dạng gói, thuật toán hay test vector; không gắn tag mới |
| v1.0.4 | 30/12/2026 | VI-09: mục 4.5 ghi đúng hiện trạng `lastTS` lưu bền trong SQLite (#73), rủi ro mất `lastTS` chỉ còn ở chế độ `--peers`; mục 7 ghi client cũng đã bỏ `--insecure-plain`. Không đổi định dạng gói, thuật toán hay test vector; không gắn tag mới |
