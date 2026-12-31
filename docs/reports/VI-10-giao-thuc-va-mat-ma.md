# Chương: Thiết kế giao thức và mật mã

> Bản nháp VI-10, người phụ trách: Việt. Đối chiếu với `docs/protocol.md` v1.0.4 và nhánh `main` tại commit `ba290a5` (30/12/2026). Số hiệu PR thuộc repo `MinhVu309/veilnet-vpn`. Số liệu kiểm thử lấy từ `docs/reports/security-review.md` và từ lần đo ghi ở mục 8.

## 1. Mục tiêu và mô hình đe dọa

VeilNet chuyển gói IP giữa client và server qua UDP. Mạng ở giữa (Wi-Fi công cộng, nhà mạng, router trung gian) được coi là không tin cậy. Giao thức phải đạt năm mục tiêu:

| Mục tiêu | Ý nghĩa trong VeilNet |
|---|---|
| Bí mật | Người nghe trên đường truyền không đọc được nội dung gói IP |
| Toàn vẹn | Gói bị sửa dù một bit đều bị phát hiện và bỏ |
| Xác thực hai chiều | Client chắc chắn đang nói chuyện với đúng server; server chỉ nhận thiết bị đã đăng ký và đang bật |
| Chống phát lại | Gói handshake hay gói dữ liệu bị bắt rồi gửi lại không có tác dụng |
| Chống từ chối dịch vụ ở mức hợp lý | Kẻ gửi dồn gói rác hoặc gói INIT không làm server hết CPU |

Kẻ tấn công được giả định có thể nghe toàn bộ gói UDP, chèn gói tùy ý, phát lại gói đã bắt, giả IP nguồn và gửi dồn dập. Kẻ tấn công **không** chiếm được máy server hay máy client, và không phá được các thuật toán chuẩn.

Ngoài phạm vi: che giấu kích thước và thời điểm gói (chống phân tích lưu lượng), che giấu việc đang dùng VPN, và bảo vệ khi một trong hai máy đã bị chiếm. Đây là đồ án học tập, không thay thế VPN thương mại.

## 2. Lựa chọn thuật toán

Nhóm quyết định (D03) không tự cài thuật toán mật mã nào. Mọi phép toán đi qua `internal/crypto`, gói lại thư viện chuẩn của Go (`crypto/*`) và `golang.org/x/crypto`.

| Việc | Thuật toán | Lý do |
|---|---|---|
| Trao đổi khóa | X25519 (RFC 7748) | Khóa 32 byte, nhanh, cài đặt chuẩn khó dùng sai; từ chối điểm bậc thấp |
| Dẫn xuất khóa | HKDF-SHA256 (RFC 5869) | Tách nhiều khóa độc lập từ một bí mật chung |
| Mã hóa và xác thực gói | ChaCha20-Poly1305 (RFC 8439) | AEAD: mã hóa và xác thực trong một bước; nhanh cả trên máy không có lệnh AES |
| Hash bản ghi handshake | SHA-256 | Dùng làm `h`, dữ liệu liên kết của mọi AEAD |
| Bộ lọc gói rác | HMAC-SHA256 cắt còn 16 byte (`mac1`) | Rẻ, bỏ gói rác trước bước DH tốn kém |

Mỗi thuật toán đều có test với vector chính thức của RFC: `TestX25519RFC7748`, `TestChaCha20Poly1305RFC8439`, `TestHKDFSHA256RFC5869` và `TestHKDFSHA256RFC5869TC2TC3`.

Handshake theo mẫu **Noise IK**, cùng họ với WireGuard. Chữ I nghĩa là client gửi khóa tĩnh của mình ngay trong gói đầu (đã mã hóa), chữ K nghĩa là client biết trước khóa công khai của server. Mẫu này hợp với VPN vì file cấu hình của client đã chứa khóa công khai server. Nhờ vậy chỉ cần **một vòng** (INIT rồi RESP) là cả hai bên xác thực nhau và có khóa phiên.

## 3. Khuôn dạng gói

Mỗi datagram UDP chứa đúng một gói VeilNet, cổng mặc định 51900. Mọi gói bắt đầu bằng 4 byte `type (1) | reserved (3, phải bằng 0)`. Số nguyên ghi theo little-endian, trừ timestamp TAI64N ghi big-endian để so sánh được bằng so sánh chuỗi byte.

| Type | Tên | Chiều | Độ dài |
|---|---|---|---|
| `0x01` | HANDSHAKE_INIT | client → server | 148 byte |
| `0x02` | HANDSHAKE_RESP | server → client | 108 byte |
| `0x03` | COOKIE_REPLY | server → client | 64 byte, để dành, chưa dùng |
| `0x04` | DATA | hai chiều | 32 byte đầu + độ dài gói IP |

Bố cục ba gói chính:

```
HANDSHAKE_INIT (148 byte)
 0      4          8                 40              88              116     132     148
 ├ type ┼ sender_idx┼ ephemeral e (32) ┼ enc_static (48)┼ enc_timestamp ┼ mac1  ┼ mac2  ┤
                                         c_pub + tag 16   TAI64N + tag 16   16      16

HANDSHAKE_RESP (108 byte)
 0      4          8            12                 44              76      92      108
 ├ type ┼ sender_idx┼ receiver_idx┼ ephemeral e' (32)┼ enc_config (32)┼ mac1  ┼ mac2  ┤
                                                     TunnelConfig + tag 16

DATA (32 + n byte)
 0      4            8            16
 ├ type ┼ receiver_idx┼ counter (8) ┼ ciphertext gói IP (n) + tag 16 ┤
```

`TunnelConfig` 16 byte nằm **bên trong** RESP đã mã hóa, gồm IP ảo, độ dài prefix, cờ full-tunnel, MTU, DNS và chu kỳ keepalive. Nhờ vậy server cấp cấu hình mạng cho client mà người nghe trên đường truyền không thấy.

Gói sai độ dài, type lạ, `reserved` khác 0, `mac1` sai, giải mã sai hay bị phát lại đều bị **bỏ im lặng**: server không trả lời gì, chỉ tăng bộ đếm `dropped`. Kẻ dò quét không phân biệt được "sai khóa" với "không có server".

## 4. Handshake

### 4.1 Ký hiệu

| Ký hiệu | Ý nghĩa |
|---|---|
| `c`, `S` | Khóa tĩnh của client và server (`c_pub`, `S_pub` là khóa công khai) |
| `e`, `e'` | Khóa tạm của client và server, sinh mới cho mỗi lần handshake |
| `DH(a, B)` | Bí mật chung X25519 giữa khóa riêng `a` và khóa công khai `B` |
| `ck` | Chain key: bí mật tích lũy, mỗi lần DH được trộn vào qua HKDF |
| `h` | Hash của toàn bộ bản ghi handshake tới thời điểm đang xét |

`ck` và `h` bắt đầu từ hằng số cố định (`ck0 = H("VeilNet-Noise-IK-25519-ChaChaPoly-SHA256-v1")`). Ngay từ đầu, `h` được trộn với `S_pub`, nghĩa là cả hai bên cùng "cam kết" đang dùng khóa server nào.

### 4.2 Trình tự

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    Note over C: sinh e, sender_idx = a
    C->>S: INIT {a, e, enc(c_pub), enc(TAI64N), mac1}
    Note over S: mac1 → giới hạn tốc độ → DH(S,e) giải c_pub<br/>tra thiết bị → DH(S,c) giải timestamp → kiểm lastTS
    Note over S: sinh e', sender_idx = b, cấp IP
    S->>C: RESP {b, a, e', enc(TunnelConfig), mac1}
    Note over C: DH(e,e'), DH(c,e') → giải config → khóa phiên
    Note over S: phiên "next": chưa gửi bằng khóa mới
    C->>S: DATA keepalive {receiver_idx = b, counter = 0}
    Note over S: DATA hợp lệ đầu tiên: next → current
    S->>C: DATA {receiver_idx = a, ...}
```

Từng bước, phía client tạo INIT:

1. Sinh khóa tạm `e`, chọn `sender_idx` ngẫu nhiên khác 0, trộn cả hai vào `h`.
2. Tính `DH(e, S)` và trộn vào `ck`, được khóa `k1`. Mã hóa `c_pub` bằng `k1`. Chỉ ai có khóa riêng `S` mới tính lại được `DH(S, e)`, nên chỉ đúng server mới biết client là ai.
3. Tính `DH(c, S)` và trộn vào `ck`, được khóa `k2`. Mã hóa timestamp TAI64N bằng `k2`. Bước này chứng minh client giữ khóa riêng `c`, vì không có `c` thì không tính được `DH(c, S)`.
4. Tính `mac1` trên các byte phía trước.

Phía server tạo RESP:

1. Sinh khóa tạm `e'` và `sender_idx'`, trộn vào `h` cùng `receiver_idx`.
2. Trộn `DH(e', e)` rồi `DH(e', c_pub)` vào `ck`, được khóa `k3`.
3. Mã hóa `TunnelConfig` bằng `k3`. Client giải được tức là server giữ khóa riêng `S`, vì `k3` nằm trên chuỗi khóa bắt đầu từ `DH(e, S)`.

Cuối cùng cả hai bên dẫn xuất từ `ck` hai khóa phiên: `k_i2r` cho chiều client → server và `k_r2i` cho chiều ngược lại. Mọi giá trị trung gian (`e`, `e'`, `k1`, `k2`, `k3`, `ck`, `h`) được ghi đè bằng 0 ngay sau khi dùng, ở cả nhánh thành công lẫn nhánh lỗi.

### 4.3 Các ý then chốt

**`h` là dữ liệu liên kết của mọi AEAD.** Mỗi lần mã hóa trong handshake đều đưa `h` hiện tại vào làm dữ liệu liên kết. Sửa bất kỳ byte nào trước đó (chỉ số phiên, khóa tạm, ciphertext) thì `h` hai bên khác nhau và bước giải mã kế tiếp thất bại. `TestInitTamperEveryByte` và `TestRespTamperEveryByte` sửa lần lượt từng byte của INIT (0 tới 131) và RESP (0 tới 91): mọi lần sửa đều bị từ chối.

**Nonce 0 trong handshake vẫn an toàn.** AEAD của handshake luôn dùng nonce toàn 0. Điều này đúng vì mỗi khóa `k1`, `k2`, `k3` chỉ dùng **một lần** và sinh mới ở mỗi lượt handshake. ChaCha20-Poly1305 chỉ nguy hiểm khi một cặp (khóa, nonce) bị dùng lại.

**Forward secrecy.** Khóa phiên phụ thuộc `DH(e, e')`, mà `e` và `e'` bị xóa ngay sau handshake. Nếu sau này khóa tĩnh của server hay client bị lộ, kẻ đã ghi lại lưu lượng vẫn không giải được dữ liệu các phiên cũ. Đánh đổi của Noise IK: lộ khóa riêng server thì kẻ có bản ghi đọc được khóa công khai của client trong các INIT cũ, tức biết thiết bị nào đã kết nối (rủi ro R4 trong security review). Nội dung dữ liệu vẫn không lộ.

**`mac1` không phải là xác thực.** `mac1` dùng khóa suy từ khóa *công khai* của bên nhận, ai biết khóa công khai cũng tính được. Vai trò của nó chỉ là bộ lọc rẻ: gói rác ngẫu nhiên bị bỏ bằng một phép HMAC thay vì phải làm phép DH. Xác thực thật nằm ở AEAD và các phép DH với khóa tĩnh.

### 4.4 Server kiểm INIT theo thứ tự rẻ trước, đắt sau

| Bước | Kiểm | Chi phí |
|---|---|---|
| 1 | Độ dài, type, `reserved` | Rất rẻ |
| 2 | `mac1` | Một HMAC |
| 3 | Giới hạn INIT theo IP nguồn | Tra bảng |
| 4 | `DH(S, e)`, giải `enc_static` | Một phép X25519 |
| 5 | Tra thiết bị theo `c_pub`, phải đang bật | Một truy vấn |
| 6 | `DH(S, c_pub)`, giải `enc_timestamp` | Một phép X25519 |
| 7 | Timestamp so với `lastTS` và đồng hồ server | So sánh và ghi |
| 8 | Cấp IP, tạo RESP và phiên `next` | |

Thứ tự này giúp gói rác bị loại trước khi server phải làm phép X25519 đầu tiên.

### 4.5 Chống phát lại handshake

Kẻ bắt được một INIT hợp lệ có thể gửi lại nguyên văn. Bước 7 chặn việc này bằng timestamp TAI64N mà client mã hóa trong INIT:

- Bỏ nếu timestamp lớn hơn đồng hồ server cộng 120 giây.
- Nếu thiết bị đã có `lastTS`: bỏ nếu timestamp không lớn hơn `lastTS`.
- Nếu chưa có `lastTS`: bỏ nếu timestamp cũ hơn đồng hồ server trừ 120 giây.
- Qua hết thì ghi `lastTS` mới.

Phép so sánh rồi ghi diễn ra **nguyên tử theo từng thiết bị**: `TestTimestampsConcurrentOnlyOnePasses` cho 32 goroutine cùng gửi một timestamp và đúng một lần được nhận. Từ TR-07 (#73), `lastTS` được lưu vào SQLite (ghi DB trước, cập nhật RAM sau), nên vẫn còn sau khi server khởi động lại. Chỉ chế độ lab `--peers` không có cơ sở dữ liệu mới giữ `lastTS` trong RAM.

Ngay cả khi một INIT phát lại lọt qua, kẻ tấn công không có khóa tạm `e` nên không giải được RESP và không có khóa phiên. Hệ quả của cơ chế này là server và client cần đồng bộ giờ (NTP): client lệch quá 120 giây sẽ bị từ chối.

### 4.6 Xác nhận khóa

Server không dùng khóa phiên mới ngay khi gửi RESP. Phiên mới được giữ ở trạng thái `next` và chỉ trở thành `current` khi server nhận được gói DATA đầu tiên giải mã được bằng khóa đó. Client gửi ngay một keepalive sau khi nhận RESP để xác nhận.

Có hai lý do:

- Nếu RESP bị mất mà server đã gửi dữ liệu bằng khóa mới, client chưa có khóa nên gói bị rơi.
- Endpoint của thiết bị (IP và cổng UDP để server gửi về) chỉ được cập nhật từ gói DATA đã xác thực, không bao giờ từ IP nguồn của INIT. Một INIT phát lại vì thế không chuyển hướng được lưu lượng của client thật.

## 5. Truyền dữ liệu

**Nonce.** Mỗi chiều có bộ đếm `counter` 64 bit bắt đầu từ 0 và tăng sau mỗi gói, dưới khóa mutex. Nonce 12 byte = `00 00 00 00` ‖ counter. Khóa phiên mới ở mỗi lần handshake nên cặp (khóa, nonce) không bao giờ lặp. Khi counter chạm `REJECT_AFTER_MESSAGES` (2^64 − 2^13 − 1), `Seal` và `Open` trả `ErrKeyExpired` thay vì quay vòng về 0 (`TestDataCipherCounterDoesNotWrap`). `TestDataNonceFormat` kiểm định dạng nonce bằng cách so với ChaCha20-Poly1305 chuẩn có nonce dựng tay.

**Chống phát lại DATA.** Bên nhận giữ cửa sổ trượt 2048 counter theo RFC 6479. Counter đã thấy hoặc cũ hơn mép cửa sổ thì bị bỏ. Cửa sổ chỉ được cập nhật **sau khi** giải mã thành công, nên kẻ gửi gói giả mang counter rất lớn không đẩy được cửa sổ đi để chặn gói thật.

**Keepalive và điều khiển.** Gói DATA có plaintext rỗng là keepalive, client gửi sau 15 giây không có dữ liệu. Plaintext bắt đầu bằng byte `0x00` là thông điệp điều khiển; hiện chỉ có DISCONNECT (`0x00 0x01`), server dùng khi quản trị viên ngắt hoặc khóa thiết bị. Gói IP thật luôn bắt đầu bằng 4 hoặc 6 (phiên bản IP) nên không thể nhầm.

**Chống giả mạo trong tunnel.** Sau khi giải mã, server kiểm IP nguồn của gói bên trong phải đúng IP ảo đã cấp cho phiên. Client A không thể gửi gói mang IP của client B.

**Độ dài.** Mỗi gói DATA thêm 32 byte (16 byte đầu, 16 byte tag). Vì vậy MTU mặc định của card ảo là 1400: 1500 trừ 20 (IPv4), 8 (UDP), 32 (DATA) và chừa thêm cho PPPoE hay đường hầm khác.

## 6. Vòng đời khóa và rekey

| Hằng số | Giá trị | Ý nghĩa |
|---|---|---|
| `REKEY_AFTER_TIME` | 120 s | Client bắt đầu handshake mới |
| `REKEY_AFTER_MESSAGES` | 2^20 gói | Như trên, tính theo số gói |
| `REJECT_AFTER_TIME` | 180 s | Khóa quá hạn, không dùng nữa |
| `SESSION_TIMEOUT` | 60 s | Server hủy phiên không có gói hợp lệ |
| `HANDSHAKE_RETRY` | 5 s, tối đa 10 lần | Client gửi INIT mới nếu chưa có RESP |

Mỗi thiết bị có tối đa ba bộ khóa ở server: `current` (đang dùng), `previous` (vừa thay, vẫn nhận gói đến trễ) và `next` (vừa handshake, chờ xác nhận).

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    Note over C,S: đang dùng khóa K1 (current)
    C->>S: INIT (sau 120 s)
    S->>C: RESP, khóa K2 ở trạng thái next
    C->>S: DATA vẫn mã hóa bằng K1 cho tới khi có RESP
    Note over C: nhận RESP: chuyển sang K2
    C->>S: keepalive bằng K2
    Note over S: K2 → current, K1 → previous
    S->>C: DATA bằng K2
```

Client gửi bằng khóa cũ cho tới khi nhận RESP, server chỉ đổi khóa khi đã thấy client dùng khóa mới, và khóa cũ vẫn nhận gói đến trễ. Nhờ vậy việc đổi khóa không làm mất gói (`TestRekeyNoPacketLoss`; kết quả chạy thật ở mục 8.3).

Khi INIT thử lại, client sinh INIT **mới** (khóa tạm mới, chỉ số mới, timestamp mới) chứ không gửi lại INIT cũ. Nếu server đã xử lý INIT cũ mà RESP bị mất, INIT trùng timestamp sẽ bị bước 7 từ chối.

## 7. Chống từ chối dịch vụ

Phép X25519 tốn hơn nhiều so với HMAC hay tra bảng, nên đối tượng chính là kẻ gửi dồn INIT để server làm DH liên tục. VeilNet có ba lớp:

1. **Thứ tự kiểm rẻ trước đắt sau** (mục 4.4): gói rác dừng ở `mac1`.
2. **Token bucket theo IP nguồn** (VI-08): mặc định 1 INIT/giây, cho dồn tối đa 5. Client thật chỉ thử lại mỗi 5 giây nên không bị ảnh hưởng. Bảng theo dõi tối đa 65.536 IP và quên IP không hoạt động sau 1 phút để không phình bộ nhớ.
3. **Giới hạn toàn cục**: mặc định 500 INIT/giây, dồn tối đa 1000, cho mọi IP cộng lại. Lớp này giữ CPU khi kẻ tấn công giả rất nhiều IP nguồn.

`TestInitLimiterFloodRealClientServed` mô phỏng một IP gửi 10.000 INIT/giây trong 3 giây: trong 30.000 gói, tối đa 9 gói lọt qua bộ giới hạn (5 gói dồn ban đầu cộng 1 gói mỗi giây). Client thật thử lại mỗi 5 giây vẫn được nhận đủ 3/3 lần.

RESP (108 byte) nhỏ hơn INIT (148 byte), nên kẻ giả IP nạn nhân không dùng được server để khuếch đại lưu lượng.

Hạn chế: IP nguồn UDP giả mạo được, nên token bucket theo IP không chặn tuyệt đối (rủi ro R2). Cách xử lý đầy đủ là cơ chế cookie như WireGuard. Định dạng `COOKIE_REPLY` và trường `mac2` đã giữ chỗ sẵn, thêm sau không phải đổi bố cục gói.

## 8. Kiểm thử và đánh giá

### 8.1 Tính đúng

| Loại kiểm thử | Nội dung | Kết quả |
|---|---|---|
| Vector RFC | X25519, ChaCha20-Poly1305, HKDF-SHA256 | Đạt |
| Vector handshake | `TestHandshakeVector` so từng byte INIT, RESP, `ck`, `h`, khóa phiên và gói DATA với mục 4.9 của đặc tả | Đạt |
| Sửa từng byte | Mọi byte của INIT (0–131) và RESP (0–91) | Đều bị từ chối |
| Phát lại | INIT lặp lại, DATA lặp lại, 32 INIT song song cùng timestamp | Bị chặn; song song chỉ 1 lần qua |
| Khóa bậc thấp | Khóa tạm là điểm bậc thấp | `ErrInvalidKey` |
| Fuzz | 3 target, mỗi target 10 phút (12/12/2026) | 118,7 / 20,5 / 100,0 triệu lượt, không lỗi |

Fuzz có một giới hạn: byte ngẫu nhiên gần như không vượt qua được tag Poly1305 của `enc_static`, nên không chạm tới bước tra thiết bị và kiểm timestamp. Hai bước này được phủ bằng test có cấu trúc (`TestInitFailures`, `TestInitReplayed`, `TestTimestampsAdvance`).

### 8.2 Payload không lộ trên đường truyền

Trên lab netns (WSL Ubuntu, 15/12/2026), nhóm bắt gói đồng thời ở card ngoài (UDP 51900) và ở card ảo trong lúc client ping với payload chứa chuỗi `VeilNetE2E-plain`. Chuỗi này xuất hiện **0 lần** trong bản bắt ở card ngoài và **10 lần** ở card ảo.

![Gói DATA trên dây](VI-09/wireshark-udp-ma-hoa.png)

Hình 1. Gói DATA 116 byte trên UDP 51900: byte đầu `04` là type DATA, phần sau là ciphertext.

![Gói ICMP trong tunnel](VI-09/wireshark-tun-ro.png)

Hình 2. Cùng lúc đó trên card ảo: gói ICMP đọc rõ.

### 8.3 Rekey khi chạy thật

Ping 10 phút liên tục (3000 gói, mỗi 0,2 giây) trên lab ngày 15/12/2026: mất 0 gói, RTT trung bình 0,786 ms. Server ghi 6 handshake: 1 lần đầu và 5 lần rekey, cách nhau đúng 120 giây.

### 8.4 Hiệu năng

Benchmark của `internal/crypto`, chạy trên laptop Windows 11 (AMD Ryzen 5 6600H) ngày 30/12/2026, `main` tại `ba290a5`. Mỗi bài chạy 5 lần, bảng ghi trung vị. Log gốc ở `docs/reports/VI-10/bench-crypto.txt`.

| Phép đo | Trung vị | Khoảng 5 lần | Cấp phát bộ nhớ |
|---|---|---|---|
| Mã hóa một gói DATA 1400 byte (`Seal`) | 804 ns, 1741 MB/s | 1694–1832 MB/s | 0 |
| Giải mã và kiểm replay một gói 1400 byte (`Open`) | 765 ns, 1829 MB/s | 1691–1843 MB/s | 0 |
| Một lượt handshake đầy đủ (tạo INIT, xử lý INIT, tạo RESP, xử lý RESP; tính cả hai phía) | 1,23 ms | 1,21–1,26 ms | 334 lần, 23 KB |
| Kiểm giới hạn INIT cho một gói (`InitLimiter.Allow`) | 70 ns | 68–75 ns | 0 |

Cách đọc các số này:

- Mã hóa và giải mã đều trên 1,6 GB/s trên một lõi, nên phần mật mã không phải nút cổ chai so với đường mạng thông thường. Thông lượng thật của cả tunnel còn phụ thuộc TUN, socket UDP và hệ điều hành; số đo đầu cuối nằm ở chương kiểm thử.
- Vòng gửi và nhận không cấp phát bộ nhớ (0 alloc mỗi gói), nên bộ dọn rác của Go không làm giật khi tải cao.
- Một lượt handshake chưa tới 1,3 ms cho cả hai phía. Với rekey mỗi 120 giây, chi phí này không đáng kể.
- Kiểm giới hạn INIT mất khoảng 70 ns, rẻ hơn rất nhiều so với phép X25519 mà nó chặn trước.

Số đo dao động vài phần trăm giữa các lần chạy vì laptop thay đổi xung nhịp theo nhiệt độ và nguồn điện.

### 8.5 Rủi ro còn lại

| Mã | Rủi ro | Mức |
|---|---|---|
| R1 | `lastTS` chỉ trong RAM ở chế độ lab `--peers`; chế độ SQLite đã lưu bền | Thấp, chỉ lab |
| R2 | IP nguồn UDP giả mạo được nên giới hạn theo IP không tuyệt đối | Trung bình |
| R3 | Phụ thuộc đồng hồ: client lệch quá 120 giây bị từ chối | Thấp |
| R4 | Lộ khóa riêng server làm lộ danh tính client trong INIT đã ghi; dữ liệu phiên không lộ | Thấp |
| R5 | Xóa khóa khỏi bộ nhớ là nỗ lực tốt nhất, Go có thể đã sao chép dữ liệu | Thấp |

Chi tiết và hướng xử lý ở `docs/reports/security-review.md` mục 4.

## 9. Kết luận

Giao thức VeilNet ghép các thuật toán chuẩn theo mẫu Noise IK: một vòng handshake cho xác thực hai chiều, forward secrecy và cấp cấu hình mạng đã mã hóa. Dữ liệu được bảo vệ bằng ChaCha20-Poly1305 với nonce theo bộ đếm không lặp và cửa sổ chống phát lại. Đổi khóa mỗi 120 giây không mất gói nhờ cơ chế xác nhận khóa `next`/`current`/`previous`.

Điểm yếu đáng kể nhất còn lại là khả năng giả IP nguồn khi bị dội INIT (R2), đã được giảm bằng giới hạn toàn cục. Hướng phát triển là cơ chế cookie, định dạng gói đã chừa sẵn chỗ.
