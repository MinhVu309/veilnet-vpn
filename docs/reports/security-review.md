# Báo cáo security review: mật mã và handshake (VI-09)

Người làm: Việt. Phiên bản code được xem: `main` tại `5d1bdd4` (12/12/2026), cập nhật mục admin API, R1 và mục 5 theo `d4a15f8` (13/12/2026); bổ sung ảnh Wireshark, ping 10 phút qua rekey và cổng nghe thật của admin API theo `ba290a5` (30/12/2026). Giao thức: `docs/protocol.md` v1.0.3.

Phạm vi: `internal/crypto`, đường xử lý INIT/DATA của `internal/server` (`router.go`, `handshaker.go`, `session.go`), cách client dùng API crypto (`internal/client`). Admin API (của Trí) được kiểm riêng ở mục 3a. Bằng chứng chạy thật trên lab Linux (ảnh Wireshark, ping 10 phút qua rekey, cổng nghe của admin API) ở mục 5.

Cách làm: đọc code theo checklist, đối chiếu với test đã có (gồm E2E của Vũ ở `test/e2e`, mình chỉ đọc chứ chưa chạy vì cần Linux netns và quyền root), bổ sung fuzz. Báo cáo này ghi rõ mục nào đã **chạy test**, mục nào chỉ **đọc code**.

## 1. Checklist

| # | Hạng mục | Kết luận | Bằng chứng | Cách kiểm |
|---|---|---|---|---|
| 1 | Nonce DATA không lặp | Đạt | `dataCipher.Seal` tăng `sendCounter` dưới mutex, bắt đầu từ 0, trả `ErrKeyExpired` tại `RejectAfterMessages` (không quấn vòng). Nonce = 4 byte 0 ‖ counter LE | Test: `TestDataNonceFormat` (so với AEAD chuẩn dựng nonce tay), `TestDataCipherCounterDoesNotWrap`, test Seal/Open đồng thời, `TestDataCipherZeroAlloc` |
| 2 | Nonce AEAD của handshake | Đạt | Nonce 0 chỉ dùng với khóa dùng một lần (`k1`, `k2`, `k3` sinh mới từ `MixKey` mỗi lượt); khóa bị xóa ngay sau khi dùng | Đọc `transcript.seal/open`; test vector 4.9 khớp từng byte; `TestMixKeyWipesCallerSecret` |
| 3 | Chống phát lại DATA | Đạt | `ReplayWindow` 2048 bit; `Check` trước, `Mark` chỉ sau khi `Open` thành công nên gói giả không làm sai cửa sổ | Test biên 63/64/65/2047, `FuzzDataOpen` (chỉ gói do `Seal` tạo mới mở được, đúng một lần) |
| 4 | Chống phát lại handshake | Đạt có điều kiện | `lastTS` theo thiết bị, so sánh-rồi-ghi nguyên tử, cửa sổ ±120 s | Test `MemoryTimestamps` (32 goroutine, đúng 1 qua), `TestInitReplayed`. `lastTS` được lưu xuống SQLite (`store.TimestampGuard`, #73) khi server chạy với store; chế độ `--peers` vẫn chỉ trong RAM, xem rủi ro R1 |
| 5 | Xác thực client | Đạt | Khóa tĩnh client phải tra được trong store và `enabled`; `mac1` chỉ là bộ lọc, không phải xác thực. Kẻ không có khóa riêng của client không qua được `enc_static`/`enc_timestamp` | Test: client lạ, client bị khóa, sửa từng byte INIT (0..131) đều bị từ chối |
| 6 | Xác thực server | Đạt | Client chỉ nhận RESP có `mac1` đúng, khớp `receiver_idx`, giải được `enc_config` bằng `k3` (cần khóa riêng server qua `DH(S, e)`) | Test: sửa từng byte RESP (0..91), khóa server sai, `receiver_idx` lạ |
| 7 | Server im lặng với gói lỗi | Đạt | `handleUDP` trả lỗi, `drop` chỉ tăng bộ đếm và log mức Debug; chỉ INIT hợp lệ mới được trả RESP | Đọc `router.go`; `TestInitFlood` (E2E) kiểm server vẫn phục vụ khi bị dội INIT, chưa tự chạy |
| 8 | Không log bí mật | Đạt | Mọi log ở server chỉ có `device`, `ip`, `endpoint`, `version`, bộ đếm và `err`. Lỗi crypto là sentinel chung (`ErrDecrypt`, `ErrBadMAC`...), không kèm byte gói hay khóa | Liệt kê toàn bộ lời gọi `.Info/.Warn/.Debug/.Error` không phải test ở `internal/`, `cmd/` (11 chỗ), đều chỉ ghi các trường trên. Chế độ plaintext của server đã bị xóa (#61) |
| 9 | Khóa tạm được xóa | Đạt một phần | `ck`, `h`, `k1..k3`, DH, `eph.Private` bị ghi đè 0 ở cả đường thành công lẫn lỗi; `SessionKeys.Zero()` được gọi sau `NewCipher` ở server (`handleInit`) và ở client (`encrypted.go`, kèm `clear` khóa riêng) | Test `Discard`, `MixKey` xóa bí mật của người gọi. Giới hạn: xem R5 |
| 10 | Giả mạo IP nguồn trong tunnel | Đạt | Server bỏ gói có IP nguồn khác IP ảo của phiên (`ErrSpoofedSrc`) sau khi giải mã | Đọc `handleData`; E2E của Vũ có kịch bản kick, rekey, roaming (chưa tự chạy) |
| 11 | Khóa quá hạn | Đạt | `RejectAfterMessages` do `Cipher` chặn; `REJECT_AFTER_TIME` do server kiểm trước `Open` (`kp.Expired`) và quét bỏ | Đọc `handleData`; `TestRekeyNoPacketLoss` kiểm tuổi khóa lúc rekey |
| 12 | Điểm X25519 bậc thấp | Đạt | `X25519SharedSecret` từ chối kết quả toàn 0 | `TestLowOrderEphemeralRejected`, vector RFC 7748 |
| 13 | DoS handshake | Đạt có điều kiện | Thứ tự rẻ→đắt: decode → mac1 → `InitLimiter` → DH. Token bucket theo IP, trần bộ nhớ, giới hạn toàn cục cấu hình được | Mô phỏng 10.000 INIT/s: lọt ≤ 9/30.000. Điều kiện: R2 |
| 14 | Chỉ dùng thư viện chuẩn | Đạt | Chỉ `crypto/*` và `golang.org/x/crypto`; không tự cài thuật toán | `go.mod`, đọc `primitives.go`, `handshake.go` |
| 15 | Phản xạ/khuếch đại | Đạt | RESP (108 byte) nhỏ hơn INIT (148 byte) nên không khuếch đại | So sánh độ dài |

## 2. Fuzz

Ba target, mỗi target chạy `go test -fuzz` 10 phút (12/12/2026) trên một máy cá nhân (Windows, amd64). Không sinh file corpus lỗi trong `testdata/`:

| Target | Đầu vào | Kết quả |
|---|---|---|
| `FuzzConsumeInit` | byte tùy ý qua `Decode` rồi `ConsumeInit` | PASS, 118,7 triệu lượt (~208 nghìn/s), không lỗi, 16 mẫu "interesting" |
| `FuzzConsumeInitPastMAC` | các trường sau mac1, mac1 tính lại đúng | PASS, 20,5 triệu lượt (~29 nghìn/s), không lỗi, 7 mẫu "interesting" |
| `FuzzDataOpen` | counter và ciphertext tùy ý qua `Open` | PASS, 100,0 triệu lượt (~168 nghìn/s), không lỗi, 13 mẫu "interesting" |

Điều kiện kiểm trong mỗi target: không panic; ngoài đầu vào hợp lệ ban đầu thì mọi thứ bị từ chối; gói hợp lệ chỉ mở được một lần.

Giới hạn đã biết: byte ngẫu nhiên gần như không qua nổi tag Poly1305 của `enc_static`, nên fuzz không tới được bước tra thiết bị và kiểm timestamp. Hai bước đó được phủ bằng test có cấu trúc (`TestInitFailures`, `TestInitReplayed`, `TestTimestampsAdvance`), không bằng fuzz.

## 3. Phát hiện trong lúc review

Không có lỗi mật mã nào dẫn tới lộ khóa hoặc giả mạo được phiên. Các điều sau đã được sửa trong lúc làm VI-05 đến VI-08, ghi lại để có dấu vết:

- `wipe` ban đầu chỉ xóa bản sao cục bộ vì khóa truyền theo giá trị; đã đổi sang con trỏ và có test (#35).
- Đường lỗi của `ConsumeInit`/`CreateResponse`/`ConsumeResponse` chưa xóa `ck`/`h` (#35).
- `FuzzConsumeInit` ban đầu chỉ chạm lớp vỏ (mac1), đã thêm target sau mac1 (#43).
- `Cipher` chặn ở `2^64 − 1` thay vì `RejectAfterMessages` (#45).

## 3a. Kiểm thử bảo mật admin API

Chạy test HTTP trên `internal/admin` tại `main` `d4a15f8` (test tạm, không đưa vào repo).

| Ca kiểm | Kết quả |
|---|---|
| Chưa đăng nhập → 401 (mọi route riêng tư, gồm `/sessions`, `/stats`, `/audit`) | Đạt |
| Token rác, ký sai secret, hết hạn, thiếu subject, HS512, `alg=none` → 401 | Đạt |
| Id không tồn tại → 404 (user và thiết bị) | Đạt. Chỉ có một vai quản trị nên không có ca "id của người khác" |
| SQL injection ở ô tìm kiếm, ký tự `%` `_` | Đạt (truy vấn tham số hóa, có escape `LIKE`) |
| Cookie `HttpOnly`, `SameSite=Strict`; logout | Đạt. `Secure` chỉ đặt khi có TLS (D09, HTTP nội bộ). Token cũ sau logout bị 401 |
| Khóa đăng nhập 5 lần sai, không né được bằng `X-Forwarded-For` | Đạt |
| Giới hạn body, không lộ mật khẩu hay khóa riêng trong phản hồi | Đạt |
| API chỉ nghe `10.8.0.1` và `127.0.0.1` | Đạt, đã chạy server thật (mục 5.3): chỉ mở `10.8.0.1:8080` và `127.0.0.1:8080`; cấu hình `0.0.0.0` hay IP WAN bị từ chối khi khởi động |

Phát hiện đã mở Issue cho Trí và đã sửa trong #65, mình kiểm lại đạt: #69 (suy ra tên đăng nhập qua thời gian phản hồi), #70 (bộ giới hạn đăng nhập phình bộ nhớ, nay có trần), #71 phần thu hồi token khi đăng xuất.

Còn lại (hạn chế đã biết, #71 đã đóng): khóa đăng nhập theo cặp (IP, tên), chưa theo tài khoản, nên nhiều client VPN phối hợp được thử nhiều hơn ngưỡng 5 lần. Xem R8.

## 4. Rủi ro còn lại

| Mã | Rủi ro | Mức | Giảm thiểu hiện có | Hướng xử lý |
|---|---|---|---|---|
| R1 | `lastTS` chỉ trong RAM ở chế độ `--peers` (lab): sau khi server khởi động lại, INIT cũ bị phát lại vẫn được nhận. Với store SQLite (mặc định) `lastTS` được lưu nên rủi ro này đã hết (#73) | Thấp (chỉ lab) | Cửa sổ ±120 s, khóa `next` không đổi endpoint cho tới DATA xác thực | Không cần thêm cho bản nộp |
| R2 | IP nguồn UDP giả mạo được nên token bucket theo IP không chặn tuyệt đối; khi bảng đầy, IP bị bỏ ngẫu nhiên có thể trúng chính kẻ đang dội | Trung bình | `GlobalRate` giới hạn tổng INIT, bật qua `server.yaml` | Cookie (`COOKIE_REPLY`, `mac2`), đã để dành trong định dạng gói |
| R3 | Phụ thuộc đồng hồ: client lệch quá 120 s so với server bị từ chối; đồng hồ client chỉnh lùi thì bị từ chối tới khi vượt `lastTS` | Thấp, ảnh hưởng khả dụng | Ghi trong tài liệu, cần NTP | Hướng dẫn người dùng (Cường) |
| R4 | Lộ khóa tĩnh của server về sau cho phép đọc khóa công khai tĩnh và timestamp của các INIT đã ghi lại (danh tính client không được che chống kẻ có khóa server). Khóa phiên thì không lộ vì có `DH(e, e')` | Thấp | Server từ chối khởi động nếu `privateKeyFile` có quyền rộng hơn 0600 (`errKeyPerm`) | Ghi nhận; Noise IK đã chấp nhận đánh đổi này |
| R5 | Xóa bộ nhớ là nỗ lực tốt nhất: Go có thể đã sao chép dữ liệu (ví dụ chuỗi base64 của khóa lúc `ParseKey`, slice cấp lại), nên không đảm bảo mọi bản sao bị xóa | Thấp | Xóa các mảng khóa do `internal/crypto` giữ | Ghi nhận; ngoài khả năng của Go |
| R6 | `mac2` bị bỏ qua và `COOKIE_REPLY` chưa dùng | Thông tin | Nằm trong đặc tả (mục 4.7) | Hướng phát triển |
| R7 | Kênh điều khiển DISCONNECT là gói DATA đã xác thực; không có xác nhận hai chiều, gói bị mất thì client không biết | Thông tin | Client hết keepalive sẽ thử handshake lại | Không cần xử lý |
| R8 | Admin API: khóa đăng nhập theo (IP, tên), không theo tài khoản | Thấp | API chỉ nghe trong VPN và loopback; mỗi (IP, tên) vẫn bị khóa sau 5 lần sai | Thêm bộ đếm theo tài khoản nếu còn thời gian |

## 5. Kiểm thử trên lab Linux

Lab netns trong WSL Ubuntu, server và client build từ `main`. Mục 5.1 và 5.2 chạy ngày 15/12/2026 (`ebc8167`), mục 5.3 chạy ngày 30/12/2026 (`ba290a5`).

### 5.1 Ảnh Wireshark: payload đã mã hóa trên dây

Bắt đồng thời trên card ngoài (`wire.pcap`, UDP cổng 51900) và trên TUN (`tun.pcap`) trong lúc client ping `10.8.0.1` với payload chứa chuỗi `VeilNetE2E-plain`.

![Gói DATA trên dây](VI-09/wireshark-udp-ma-hoa.png)

Hình 1. `wire.pcap`, gói 5: UDP `203.0.113.1:59487 → 203.0.113.10:51900`, 116 byte dữ liệu = 32 byte đầu DATA + 84 byte gói ICMP đã mã hóa. Byte đầu `04` là type DATA, theo sau là 3 byte reserved, `receiver_idx` và counter; phần còn lại là ciphertext, không đọc được chuỗi nào.

![Gói ICMP trong tunnel](VI-09/wireshark-tun-ro.png)

Hình 2. `tun.pcap`: 10 gói ICMP echo giữa `10.8.0.10` và `10.8.0.1`, đọc rõ chuỗi `VeilNetE2E-plain` trong payload.

Đếm bằng `grep` trên file bắt gói: chuỗi ping xuất hiện **0 lần** trong `wire.pcap` và **10 lần** trong `tun.pcap`. Trong `wire.pcap` thấy đúng thứ tự gói của mục 2 đặc tả: INIT 148 byte, RESP 108 byte, keepalive 32 byte, rồi DATA. Kết quả khớp với `TestEncryptedTwoClients/payload không lộ trên dây` (E2E của Vũ) và M2-04 của Cường.

### 5.2 Ping 10 phút qua các lần rekey

`ping -i 0.2 -c 3000 10.8.0.1` từ client, từ 03:07:54Z đến 03:18:03Z (15/12/2026):

- 3000/3000 gói, mất 0%; rtt min/tb/max = 0,441 / 0,786 / 3,280 ms.
- Server ghi 6 handshake: 1 lần đầu và 5 lần rekey, cách đều 120 s (03:07:52, 03:09:52, 03:11:52, 03:13:52, 03:15:52, 03:17:52), đúng `REKEY_AFTER_TIME` ở mục 5 đặc tả.
- Không mất gói nào khi đổi khóa, nên quy tắc `next`/`current`/`previous` (mục 4.4 đặc tả) hoạt động đúng khi chạy thật.

### 5.3 Cổng nghe thật của admin API

Chạy `veilnet-server` (build từ `ba290a5`) trong một netns riêng có thêm card giả `wan0` mang IP `192.0.2.10`, đặt `VEILNET_JWT_SECRET`, rồi xem `ss -ltn`/`ss -lun` và gọi `GET /api/v1/health`:

| Cấu hình `admin.listen` | Kết quả |
|---|---|
| Không ghi (mặc định) | TCP chỉ mở `10.8.0.1:8080` và `127.0.0.1:8080`, cả hai trả 200; `192.0.2.10:8080` (WAN) không kết nối được |
| `[0.0.0.0:8080]` | Server không khởi động: `admin.listen "0.0.0.0:8080": chỉ được nghe 10.8.0.1 hoặc loopback (D09)` |
| `[192.0.2.10:8080]` | Server không khởi động, cùng lỗi trên |

Cổng UDP duy nhất là `*:51900` (cổng VPN). Từ ngoài VPN không tới được admin API, đúng D09. Khi chạy Docker chỉ publish `51900/udp`, không publish `8080`.

### 5.4 Còn lại

- **Race detector:** máy làm báo cáo không có gcc nên không chạy `-race` cục bộ; kết quả `-race` lấy từ CI và từ lần chạy của Vũ (`-race -count=5`).

## 6. Kết luận

Với phần đã xem, thiết kế và cài đặt đáp ứng các mục tiêu: bí mật và toàn vẹn của DATA, chống phát lại, xác thực hai chiều bằng khóa công khai, và chống DoS ở mức đồ án. Điểm yếu đáng kể nhất còn lại là R2 (IP nguồn UDP giả mạo được), đã được giảm thiểu bằng giới hạn toàn cục; R1 chỉ còn ở chế độ lab. Admin API đạt các ca kiểm ở mục 3a.
