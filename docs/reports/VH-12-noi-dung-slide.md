# Nội dung slide: Ứng dụng client và giao diện quản trị

> Bản nháp VH-12, phần trình bày của Vĩnh, gồm 7 slide. Cường ghép vào khung slide chung. Số liệu lấy từ các PR và báo cáo ghi ở từng slide, đối chiếu với `main` tại commit `df1b133`.

## Slide 1. Client biến một card mạng ảo thành đường hầm mã hóa

**Nội dung**
- TUN: card mạng ảo ở tầng IP
- Hai vòng chạy song song: gửi và nhận
- IP, MTU, DNS do server cấp khi bắt tay
- Một engine dùng chung cho Linux và Windows

**Hình:** sơ đồ luồng gói tin ở mục 2.4 của chương.

**Lời thuyết trình:** Client tạo một card mạng ảo gọi là TUN. Ứng dụng gửi dữ liệu như bình thường, client đọc từng gói IP từ card này, mã hóa rồi gửi qua UDP tới server. Chiều ngược lại do một vòng riêng xử lý, vì cả hai thao tác đọc đều phải chờ. Client chỉ mở card ảo sau khi server đã xác thực xong, nên kết nối thất bại thì máy người dùng không bị thay đổi gì.

## Slide 2. Tuyến /32 tới server ngăn gói tin chạy vòng

**Nội dung**
- Hai tuyến /1 phủ toàn bộ IPv4, thắng tuyến mặc định
- Tuyến /32 giữ đường tới server qua gateway cũ
- Tuyến mặc định gốc không bị sửa
- Khi ngắt: hoàn tác theo thứ tự ngược

**Hình:** bảng ba tuyến ở mục 4.1, tô màu riêng tuyến /32.

**Lời thuyết trình:** Để đưa toàn bộ lưu lượng vào VPN, client thêm hai tuyến /1. Hai tuyến này bao trùm cả địa chỉ server, nên nếu không xử lý thì gói đã mã hóa sẽ quay lại card ảo và lặp mãi. Tuyến /32 cụ thể hơn nên gói tới server luôn đi ra bằng card thật. Vì tuyến mặc định cũ còn nguyên, khôi phục mạng chỉ là xóa những tuyến đã thêm.

## Slide 3. Kết nối tự duy trì, đổi mạng trên lab phục hồi sau 2,43 giây

**Nội dung**
- Keepalive: 15 giây khi không gửi dữ liệu
- Rekey: 120 giây hoặc 2^20 gói
- Mất địa chỉ nguồn: hoàn tác, chờ 2 giây, bắt tay lại
- Bị quản trị viên ngắt: dừng hẳn, không tự nối lại

**Hình:** sơ đồ vòng đời kết nối ở mục 2.3.

**Lời thuyết trình:** Client đổi khóa mỗi 120 giây và vẫn dùng khóa cũ trong lúc chờ để tránh gián đoạn dữ liệu. Khi máy đổi mạng, client phát hiện địa chỉ cũ không còn rồi bắt tay lại. Trong kiểm thử tự động do Vũ chạy trên lab, tunnel hoạt động lại sau 2,43 giây, yêu cầu là dưới 20 giây. Đây là đổi mạng giả lập trên máy ảo, nhóm chưa thử với Wi-Fi và 4G trên thiết bị thật.

**Nguồn số liệu:** PR #72.

## Slide 4. Bản Windows dùng lại engine, thay phần giao tiếp hệ điều hành

**Nội dung**
- Wintun thay cho `/dev/net/tun`
- `netsh` và IP Helper API thay cho lệnh `ip`
- Đã thử split-tunnel, full-tunnel IPv4, DNS, HTTPS; server chạy bằng Docker và trong máy ảo có IP riêng
- Chưa xác nhận: kết nối tới server trên một máy vật lý khác

**Hình:** bảng so sánh Linux và Windows ở mục 5.

**Lời thuyết trình:** Phần bắt tay, mã hóa và lập kế hoạch route được dùng chung. Chỉ những phần chạm tới hệ điều hành mới viết riêng cho Windows. Bản này đã chạy được trên một máy Windows 11, với server Docker cục bộ và với server trong một máy ảo Ubuntu có IP riêng. Cả split-tunnel lẫn full-tunnel IPv4 đều đạt, mạng được trả lại sạch sau khi ngắt. Nhóm chưa nghiệm thu với server trên một máy vật lý khác. Bản Windows chạy trong terminal hoặc trong GUI, chưa chạy nền.

**Nguồn số liệu:** PR #83, nhật ký nghiệm thu VH-09 ngày 15/12, bảng ở mục 9 (GUI full-tunnel ngày 25/12).

## Slide 5. Web admin quản lý từ cấp cấu hình đến khóa thiết bị

**Nội dung**
- Tạo người dùng, tạo thiết bị, tải cấu hình
- Theo dõi phiên online, làm mới mỗi 8 giây
- Ngắt phiên hoặc khóa thiết bị
- Thống kê lưu lượng và nhật ký thao tác

**Hình:** `docs/reports/VH-12/web-tong-quan.png` hoặc `docs/reports/VH-12/web-phien-online.png` (dữ liệu mẫu)

**Lời thuyết trình:** Quản trị viên tạo người dùng và thiết bị, sau đó tải tệp cấu hình để giao cho người dùng. Khi client kết nối, phiên xuất hiện trên trang Phiên online. Quản trị viên có thể ngắt phiên hoặc khóa hẳn thiết bị. Trong kiểm thử qua API trên lab, client thoát 5 mili giây sau khi API trả lời.

**Nguồn số liệu:** PR #77.

## Slide 6. JavaScript không đọc được token, server không lưu khóa riêng

**Nội dung**
- JWT nằm trong cookie HttpOnly, SameSite=Strict
- Server chỉ lưu khóa công khai của thiết bị
- Cấu hình có khóa riêng chỉ hiển thị một lần
- Trang chỉ mở trong VPN hoặc localhost

**Hình:** sơ đồ tuần tự ở mục 7.4.

**Lời thuyết trình:** Nhóm không lưu token trong localStorage vì mọi đoạn mã chạy trên trang đều đọc được. Cookie HttpOnly do trình duyệt giữ, mã JavaScript không đọc được token. Với thiết bị mới, server sinh khóa, trả về đúng một lần và chỉ lưu khóa công khai. Nếu cơ sở dữ liệu bị lộ, khóa riêng của thiết bị vẫn an toàn.

## Slide 7. Chức năng chính đã đạt trên lab, còn ba việc cần làm tiếp

**Nội dung**
- M2: 5/5 kịch bản đạt trên lab
- M3: đợt đầu đã chạy, chưa hoàn tất
- Hạn chế: chỉ IPv4, không có kill switch
- Tiếp theo: nghiệm thu Windows, phát hiện mất kết nối nhanh hơn, hiển thị trạng thái nối lại

**Hình:** `docs/reports/M2/M2-01-ip-before-after.png`

**Lời thuyết trình:** Ở mốc M2, Cường đã nghiệm thu năm kịch bản trên lab, gồm truy cập qua NAT, DNS, tải tệp 20 MB, kiểm tra gói đã mã hóa và hai client liên lạc với nhau. Mốc M3 mới chạy đợt đầu nên nhóm chưa kết luận. Hạn chế lớn nhất là IPv6 chưa đi qua VPN và lưu lượng có thể đi đường thường trong lúc nối lại. Việc tiếp theo là nghiệm thu bản Windows và rút ngắn thời gian phát hiện server mất kết nối.

**Nguồn số liệu:** `docs/reports/kiem-thu-M2.md`, PR #86 (đang mở).

---

## Câu hỏi thầy có thể hỏi

**1. Vì sao cần tuyến /32 tới server?**
Hai tuyến /1 bao trùm cả IP server. Thiếu tuyến /32, gói UDP đã mã hóa sẽ đi ngược vào TUN và lặp vô hạn. Tuyến /32 cụ thể nhất nên gói này luôn ra bằng gateway cũ.
Code: `planNetwork` trong `internal/client/network.go`.

**2. Vì sao không thay luôn tuyến mặc định?**
Nếu thay, client phải nhớ và dựng lại tuyến cũ, nếu chương trình chết giữa chừng thì máy có thể mất mạng. Với hai tuyến /1, tuyến cũ còn nguyên. Khi TUN đóng, kernel cũng tự bỏ các tuyến gắn với card đó.
Code: `apply` trong `internal/client/network_linux.go`.

**3. Client bị `kill -9` thì sao?**
Hàm khôi phục không chạy được. Bản gốc của `resolv.conf` đã được lưu sẵn ở `/run/veilnet-client`, nên lần `up` hoặc `down` sau sẽ khôi phục. Tuyến /32 có thể còn sót và phải xóa bằng tay nếu gateway đã đổi.
Code: `internal/client/resolver_linux.go`, `openControl` và `inactiveControl` trong `control_linux.go`.

**4. Đổi khóa giữa chừng có mất gói không?**
Thiết kế nhằm tránh mất gói: khóa cũ vẫn gửi trong lúc chờ, gói xác nhận được gửi trước dữ liệu dùng khóa mới, khóa cũ được giữ để nhận gói đến muộn. Kiểm thử `TestRekeyKeepsTraffic` xác nhận dữ liệu đi qua ở cả hai khóa. UDP không bảo đảm giao gói, nên không thể khẳng định mất 0 gói trên mọi mạng.
Code: `internal/client/rekey.go`, `rekey_test.go`.

**5. Client biết đổi mạng bằng cách nào?**
Khoảng mỗi giây client kiểm tra địa chỉ nguồn của socket còn thuộc máy hay không. Nếu mất, client hoàn tác route, chờ 2 giây rồi bắt tay lại. Cách này không phát hiện được trường hợp server im lặng mà địa chỉ mạng không đổi, khi đó phải chờ tới mốc rekey hoặc khóa hết hạn.
Code: `sourceAvailable` và `recoverSession` trong `internal/client/recovery.go`.

**6. Vì sao dùng cookie HttpOnly thay vì localStorage? Còn CSRF thì sao?**
JavaScript đọc được `localStorage`, nên lỗi XSS có thể làm lộ token, còn cookie HttpOnly thì không đọc được. Cookie tự gửi kèm nên phải tính tới CSRF, vì vậy server đặt `SameSite=Strict`. HttpOnly không ngăn được XSS, chỉ giảm hậu quả.
Code: `setSessionCookie` trong `internal/admin/auth.go` (phần của Trí), `web/admin/src/api.ts`.

**7. Mất tệp cấu hình thì lấy lại thế nào?**
Không lấy lại được, vì server chỉ lưu khóa công khai. Quản trị viên khóa thiết bị cũ và tạo thiết bị mới. Đây là đánh đổi có chủ ý: bất tiện hơn, nhưng lộ cơ sở dữ liệu không làm lộ khóa riêng.
Code: `handleCreateDevice` trong `internal/admin/server.go`, `Devices` trong `web/admin/src/pages/Devices.tsx`.

**8. Bật VPN rồi, có trường hợp nào dữ liệu vẫn đi ngoài VPN không?**
Có. IPv6 chưa được đưa vào tunnel, chế độ split-tunnel chỉ đưa các dải đã chọn, và trong lúc nối lại thì route tạm thời được hoàn tác. Nhóm không làm kill switch để giảm khối lượng và ghi rõ đây là hạn chế.
Code: `internal/client/README.md`, `runEncryptedSession` trong `internal/client/encrypted.go`.
