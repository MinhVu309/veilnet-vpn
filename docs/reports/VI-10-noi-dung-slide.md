# Nội dung slide: Thiết kế giao thức và mật mã

> Bản nháp VI-10, phần trình bày của Việt, gồm 8 slide và phần chuẩn bị câu hỏi. Cường ghép vào khung slide chung. Nội dung bám theo chương `VI-10-giao-thuc-va-mat-ma.md`, đối chiếu với `docs/protocol.md` v1.0.4 và `main` tại `ba290a5`.

## Slide 1. Mục tiêu: kẻ nghe trên đường truyền không đọc, không sửa, không giả được

**Nội dung**
- Bí mật và toàn vẹn cho từng gói IP
- Xác thực hai chiều bằng khóa công khai
- Chống phát lại gói handshake và gói dữ liệu
- Chống dội gói ở mức đồ án

**Hình:** bảng mục tiêu ở mục 1 của chương.

**Lời thuyết trình:** Nhóm giả định kẻ tấn công nghe được toàn bộ gói UDP, chèn được gói, phát lại gói đã bắt và giả được IP nguồn. Kẻ tấn công không chiếm được máy server hay máy client. Giao thức phải giữ bí mật và toàn vẹn dữ liệu, xác thực cả hai phía, chặn phát lại và không để server bị dội gói làm treo. Che giấu kích thước hay thời điểm gói nằm ngoài phạm vi đồ án.

## Slide 2. Không tự cài thuật toán, chỉ ghép thuật toán chuẩn

**Nội dung**
- X25519: trao đổi khóa
- HKDF-SHA256: dẫn xuất khóa
- ChaCha20-Poly1305: mã hóa kèm xác thực
- Mỗi thuật toán có test với vector RFC

**Hình:** bảng thuật toán ở mục 2 của chương.

**Lời thuyết trình:** Nhóm quyết định không tự viết thuật toán mật mã nào, vì tự cài là nguồn lỗi bảo mật phổ biến nhất. Mọi thứ đi qua thư viện chuẩn của Go. ChaCha20-Poly1305 là AEAD, tức mã hóa và xác thực trong cùng một bước, nên không phải tự ghép mã hóa với MAC. Mỗi thuật toán đều được kiểm bằng vector chính thức trong RFC.

## Slide 3. Bốn loại gói, gói lỗi bị bỏ im lặng

**Nội dung**
- INIT 148 byte, RESP 108 byte, DATA 32 byte + gói IP
- COOKIE_REPLY 64 byte: giữ chỗ, chưa dùng
- Cấu hình mạng nằm trong RESP đã mã hóa
- Gói sai: không trả lời gì

**Hình:** sơ đồ bố cục ba gói ở mục 3 của chương.

**Lời thuyết trình:** Mỗi datagram UDP chứa đúng một gói VeilNet, byte đầu là loại gói. IP ảo, MTU và DNS mà server cấp nằm trong phần đã mã hóa của RESP, nên người nghe không thấy. Gói sai ở bất kỳ bước nào đều bị bỏ mà không trả lời, nên kẻ dò quét không phân biệt được sai khóa với không có server.

## Slide 4. Handshake Noise IK: một vòng, hai bên xác thực nhau

**Nội dung**
- Client biết trước khóa công khai server
- INIT: khóa tĩnh client và timestamp, đã mã hóa
- RESP: cấu hình mạng, đã mã hóa
- Keepalive đầu tiên xác nhận khóa

**Hình:** sơ đồ tuần tự INIT, RESP, DATA ở mục 4.2 của chương.

**Lời thuyết trình:** Client sinh một khóa tạm, kết hợp với khóa server để mã hóa khóa tĩnh của mình, nên chỉ server thật mới biết client là ai. Sau đó client mã hóa timestamp bằng khóa có từ khóa tĩnh của mình, chứng minh client giữ khóa riêng. Server trả RESP chứa cấu hình mạng; client giải được nghĩa là server giữ khóa riêng của server. Chỉ sau một vòng, hai bên đã xác thực nhau và có khóa phiên.

## Slide 5. Sửa một byte là hỏng, lộ khóa sau này không đọc được phiên cũ

**Nội dung**
- Hash bản ghi `h` là dữ liệu liên kết của mọi AEAD
- Mỗi khóa handshake chỉ dùng một lần
- Khóa phiên phụ thuộc hai khóa tạm: forward secrecy
- `mac1` chỉ là bộ lọc rẻ, không phải xác thực

**Hình:** trích kết quả `TestInitTamperEveryByte` và `TestRespTamperEveryByte`.

**Lời thuyết trình:** Mọi trường của handshake được băm dần vào `h`, và `h` được đưa vào mọi lần mã hóa. Vì vậy sửa bất kỳ byte nào thì bước giải mã sau thất bại; test sửa lần lượt từng byte của INIT và RESP cho thấy lần nào cũng bị từ chối. Khóa phiên phụ thuộc hai khóa tạm đã bị xóa, nên dù khóa tĩnh bị lộ về sau, dữ liệu đã ghi lại vẫn không giải được.

## Slide 6. Gói dữ liệu: nonce không lặp, cửa sổ chống phát lại 2048

**Nội dung**
- Nonce = bộ đếm 64 bit, không quay vòng
- Cửa sổ trượt 2048, chỉ cập nhật sau khi giải mã đúng
- Server kiểm IP nguồn bên trong gói
- Mã hóa 1741 MB/s, giải mã 1829 MB/s, 0 cấp phát

**Hình:** bảng hiệu năng ở mục 8.4 của chương.

**Lời thuyết trình:** Mỗi gói dùng nonce là bộ đếm tăng dần, khóa mới ở mỗi phiên, nên cặp khóa và nonce không bao giờ lặp. Gói phát lại hoặc quá cũ bị cửa sổ trượt chặn; cửa sổ chỉ dịch sau khi gói giải mã đúng nên gói giả không phá được nó. Server cũng kiểm IP nguồn bên trong, client này không giả được IP của client khác. Đo trên laptop của nhóm, mã hóa và giải mã đều trên 1,6 GB/s một lõi.

**Nguồn số liệu:** `docs/reports/VI-10/bench-crypto.txt`, trung vị 5 lần chạy.

## Slide 7. Đổi khóa mỗi 120 giây, ping 10 phút không mất gói

**Nội dung**
- Ba bộ khóa: `next`, `current`, `previous`
- Server chỉ đổi khóa khi thấy client đã dùng khóa mới
- Khóa cũ vẫn nhận gói đến trễ
- Lab: 3000/3000 gói, 5 lần rekey

**Hình:** sơ đồ rekey ở mục 6 của chương.

**Lời thuyết trình:** Sau 120 giây client bắt tay lại. Trong lúc chờ RESP, client vẫn gửi bằng khóa cũ. Server giữ khóa mới ở trạng thái chờ và chỉ chuyển sang dùng khi nhận gói đầu tiên mã hóa bằng khóa đó. Khóa cũ vẫn mở được gói đến trễ. Trên lab, ping liên tục 10 phút qua 5 lần đổi khóa không mất gói nào.

**Nguồn số liệu:** `docs/reports/security-review.md` mục 5.2.

## Slide 8. Kiểm thử: vector, fuzz, bắt gói và rủi ro còn lại

**Nội dung**
- Vector RFC và vector handshake khớp từng byte
- Fuzz 3 hàm × 10 phút, không lỗi
- Wireshark: chuỗi bí mật 0 lần trên dây, 10 lần trong tunnel
- Còn lại: giả IP nguồn khi bị dội INIT, cần đồng bộ giờ

**Hình:** hai ảnh Wireshark ở mục 8.2 của chương, đặt cạnh nhau.

**Lời thuyết trình:** Ngoài vector chuẩn, nhóm có vector riêng cho toàn bộ handshake và chạy fuzz 10 phút cho ba hàm xử lý gói từ mạng, không có lỗi. Bắt gói trên lab cho thấy chuỗi đánh dấu trong ping không xuất hiện trên đường truyền nhưng đọc rõ trong tunnel. Rủi ro lớn nhất còn lại là kẻ tấn công giả nhiều IP nguồn để dội INIT; nhóm đã giới hạn tổng số INIT, hướng xử lý đầy đủ là cơ chế cookie, định dạng gói đã chừa sẵn chỗ.

**Nguồn số liệu:** `docs/reports/security-review.md` mục 2 và 5.1.

## Câu hỏi có thể gặp

1. **Vì sao chọn X25519 và ChaCha20-Poly1305 mà không dùng RSA và AES?** X25519 có khóa 32 byte, nhanh và khó dùng sai hơn RSA. ChaCha20-Poly1305 là AEAD, mã hóa và xác thực trong một bước, nhanh cả trên máy không có lệnh AES. WireGuard cũng chọn bộ này.

2. **Bắt INIT rồi gửi lại thì sao?** Timestamp trong INIT phải lớn hơn `lastTS` của thiết bị, nên INIT cũ bị bỏ. Phép so sánh rồi ghi là nguyên tử: 32 INIT cùng timestamp gửi song song thì chỉ 1 qua. Ngay cả khi lọt, kẻ phát lại không có khóa tạm `e` nên không giải được RESP và không có khóa phiên.

3. **Server khởi động lại có mất `lastTS` không?** Ở chế độ chạy thật có SQLite thì không: `lastTS` được ghi vào DB trước rồi mới cập nhật RAM (TR-07, #73). Chỉ chế độ lab `--peers` giữ `lastTS` trong RAM; khi đó còn cửa sổ ±120 giây chặn INIT quá cũ.

4. **Gói DATA bị gửi lại thì sao?** Cửa sổ trượt 2048 counter: counter đã thấy hoặc quá cũ bị bỏ. Cửa sổ chỉ cập nhật sau khi giải mã thành công, nên gói giả không đẩy được cửa sổ.

5. **Nonce có bị dùng lại không?** Không. Nonce là bộ đếm tăng dưới khóa mutex, bắt đầu từ 0 cho mỗi phiên và mỗi chiều, mỗi phiên có khóa mới. Bộ đếm chạm giới hạn thì báo hết hạn khóa chứ không quay vòng.

6. **Handshake dùng nonce 0 có an toàn không?** Có, vì mỗi khóa `k1`, `k2`, `k3` chỉ dùng đúng một lần rồi bị xóa. Nguy hiểm chỉ xảy ra khi một cặp khóa và nonce bị dùng lại.

7. **`mac1` để làm gì nếu ai cũng tính được?** Để bỏ gói rác bằng một phép HMAC rẻ, trước khi server phải làm phép X25519 tốn kém. `mac1` không phải xác thực; xác thực nằm ở AEAD và các phép DH với khóa tĩnh.

8. **Lộ khóa riêng server thì sao?** Kẻ đã ghi lại lưu lượng đọc được khóa công khai của client trong các INIT cũ, tức biết thiết bị nào đã kết nối. Nhưng dữ liệu các phiên cũ vẫn an toàn, vì khóa phiên phụ thuộc hai khóa tạm đã bị xóa (forward secrecy).

9. **RESP bị mất lúc đổi khóa thì có mất gói không?** Không. Server chưa dùng khóa mới cho tới khi nhận gói đầu tiên mã hóa bằng khóa đó; client vẫn gửi bằng khóa cũ trong lúc chờ và thử lại INIT mới sau 5 giây.

10. **Dội INIT từ nhiều IP giả thì sao?** Mỗi IP chỉ được 1 INIT/giây (dồn tối đa 5), và mọi IP cộng lại tối đa 500 INIT/giây, nên CPU server có trần. Đây là hạn chế đã biết (R2); cách xử lý đầy đủ là cookie như WireGuard, gói `COOKIE_REPLY` và trường `mac2` đã giữ chỗ sẵn.

11. **Vì sao client phải đồng bộ giờ?** Server bỏ INIT có timestamp lệch quá 120 giây so với đồng hồ server, để chặn INIT cũ khi chưa có `lastTS` và chặn timestamp tương lai. Vì vậy cả hai máy cần NTP (R3).
