# Đặc tả giao thức VeilNet

Phiên bản: **v0.1 (bản nháp, VU-03)**. Vũ + Việt chốt **v1.0 trước 13/12** (VI-04, VU-06), gắn tag `protocol-v1.0`.
File này là nguồn sự thật về gói tin và handshake. Muốn đổi: mở PR sửa file này trước, Việt góp ý, Vũ merge, tăng phiên bản, rồi mới sửa code (CONVENTIONS mục 6.3).

## 1. Chung

- Vận chuyển: **UDP**, cổng mặc định **51900** (D04). Một datagram UDP chứa đúng một gói VeilNet.
- Số nguyên: **little-endian**. Địa chỉ IPv4 (trong TunnelConfig): 4 byte theo thứ tự mạng, ví dụ `10.8.0.2` = `0a 08 00 02`.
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

Client biết trước khóa công khai tĩnh của server `S`. Ký hiệu: `c` = khóa tĩnh client, `e`/`e'` = khóa tạm client/server, `ck` = chaining key, `HKDF` = HKDF-SHA256, `AEAD` = ChaCha20-Poly1305 với nonce 0 (mỗi khóa chỉ dùng một lần).

1. **Client tạo INIT:** sinh `e`. `k1 = HKDF(ck, DH(e, S))`; `enc_static = AEAD(k1, c_pub)`; `k2 = HKDF(ck, DH(c, S))`; `enc_timestamp = AEAD(k2, TAI64N(now))`; `mac1 = MAC(HASH("mac1" ‖ S_pub), gói[:116])`.
2. **Server nhận INIT:** kiểm `mac1` trước (rẻ) → giải `c_pub` → tra thiết bị theo khóa công khai, phải tồn tại và `enabled` → giải timestamp, phải **lớn hơn** timestamp lần trước của thiết bị (chống phát lại handshake).
3. **Server tạo RESP:** sinh `e'`; trộn `DH(e', e)`, `DH(e', c)` vào `ck` → `k3`; `enc_config = AEAD(k3, TunnelConfig)`; `mac1` trên `gói[:76]`. Khóa phiên `(send, recv) = HKDF2(ck)`, client đảo chiều.
4. **Client nhận RESP:** kiểm `mac1`, giải `enc_config`, tạo phiên, gán IP/MTU/DNS cho TUN rồi bắt đầu gửi DATA.

Mọi lỗi handshake phía server: bỏ im lặng. Dự phòng: nếu tới 18/12 handshake tự ghép chưa ổn thì dùng `github.com/flynn/noise` pattern IK, giữ nguyên định dạng gói.

> **Việc của VI-04 (Việt):** viết chi tiết hằng số khởi tạo `ck`/hash, nhãn HKDF, cách tính MAC (BLAKE2s hay HMAC-SHA256, độ dài 16), dữ liệu liên kết (AD) của từng AEAD, thứ tự trộn khóa. Đây là các điểm phải chốt trước v1.0.

## 5. Hằng số thời gian (cấu hình được)

| Tên | Giá trị | Ý nghĩa |
|---|---|---|
| KEEPALIVE | 15 s | client gửi DATA rỗng nếu 15 s không gửi gì |
| SESSION_TIMEOUT | 60 s | server hủy phiên không nhận gói hợp lệ nào |
| REKEY_AFTER_TIME | 120 s | client khởi tạo handshake mới |
| REKEY_AFTER_MESSAGES | 2^20 gói | như trên, theo số gói (để demo được) |
| REJECT_AFTER_TIME | 180 s | khóa quá hạn, không dùng nữa |
| HANDSHAKE_RETRY | 5 s, tối đa 10 lần | client thử lại handshake |
| REPLAY_WINDOW | 2048 | cửa sổ trượt chống phát lại gói DATA |

## 6. MTU

TUN mặc định **1400**: 1500 − 20 (IPv4) − 8 (UDP) − 32 (overhead DATA) − dư cho PPPoE/đường hầm khác. Server bật MSS clamp trong NAT (TR-02).

## 7. Chế độ thô `--insecure-plain` (chỉ tuần 1, xóa ở VU-07)

Dùng cho mốc M1 (VU-05, VH-03) khi chưa có handshake:
- Không có INIT/RESP. Client có IP ảo tĩnh (mặc định `10.8.0.2`, server `--plain-client-ip` để đổi).
- Chỉ dùng gói **DATA** với bố cục ở mục 2.4, nhưng **ciphertext = gói IP ‖ 16 byte 0** (tag giả, không mã hóa). Bên nhận phải kiểm 16 byte cuối đều bằng 0.
- `receiver_idx = 0`; counter vẫn tăng dần như thường.
- Server học endpoint của client từ gói DATA hợp lệ gần nhất (kể cả keepalive) và chỉ chấp nhận gói có IP nguồn = IP client.

## 8. Lịch sử phiên bản

| Phiên bản | Ngày | Thay đổi |
|---|---|---|
| v0.1 | 09/12/2026 | Bản nháp từ CONVENTIONS mục 3: offset từng trường, TunnelConfig, chế độ plaintext tuần 1 và biểu diễn khóa base64 |
| v1.0 | dự kiến 13/12 | Việt bổ sung chi tiết handshake (VI-04), chốt và gắn tag `protocol-v1.0` |
