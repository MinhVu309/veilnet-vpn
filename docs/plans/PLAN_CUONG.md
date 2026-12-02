# PLAN_CUONG.md — Kiểm thử (QA), tài liệu và thiết kế giao diện (repo `veilnet-vpn`)

> Cho **Cường** và AI hỗ trợ. Đọc kèm `CONVENTIONS.md`.
> **Vai trò:** bảo đảm sản phẩm chạy đúng như kế hoạch, ghi lại bằng chứng kiểm thử, viết tài liệu cho người dùng, thiết kế giao diện, chuẩn bị slide và demo.
> **Phạm vi:** `test/manual/`, `docs/user-guide.md`, `docs/admin-guide.md`, `docs/design/`, `docs/meetings/`, `docs/reports/kiem-thu-*.md`, GitHub Issues, Google Sheet (cập nhật cùng Vũ). Code duy nhất: dữ liệu demo (seed) ở tuần 3, Trí góp ý, Vũ merge.
> **Không sửa:** code trong `internal/`, `cmd/`, `web/admin/src`. Thấy lỗi thì mở Issue cho chủ package.

## 0. Cách làm việc

**Thiết kế giao diện (Figma):**
- Web admin: Đăng nhập · Tổng quan · Người dùng · Thiết bị (tạo, tải cấu hình, mã QR, khóa) · Phiên online (nút ngắt kết nối) · Thống kê · Nhật ký.
- App client: một màn hình với nút Bật/Tắt, trạng thái, IP ảo, tốc độ, nút chọn file cấu hình.
- Vĩnh dựng giao diện bằng React + Tailwind + shadcn/ui, nên thiết kế dùng các thành phần có sẵn của shadcn (bảng, form, dialog, nút) để Vĩnh làm nhanh. Xuất ảnh PNG vào `docs/design/`.

**Test case thủ công** (`test/manual/<mốc>.md`), mỗi ca một dòng:

| Mã | Mục tiêu | Các bước | Kết quả mong đợi | Kết quả thực tế | Đạt/Không | Bằng chứng |
|---|---|---|---|---|---|---|
| M1-01 | Ping qua tunnel thô | Trên client-a chạy `ping 10.8.0.1` | Có phản hồi | | | ảnh/log |

**Báo lỗi** bằng GitHub Issue:
- Tiêu đề: `[package] mô tả ngắn`, ví dụ `[client] down không trả lại DNS cũ`.
- Nội dung: các bước tái hiện, kết quả mong đợi, kết quả thực tế, ảnh/log, máy/hệ điều hành.
- Nhãn: `bug` + mức `P1` (chặn demo) / `P2` (sai chức năng) / `P3` (giao diện, chữ). Gán chủ package (xem CONVENTIONS mục 2).
- Khi PR sửa lỗi merge, Cường kiểm lại rồi mới đóng Issue.

**Biên bản họp** (`docs/meetings/YYYY-MM-DD.md`): ai có mặt, demo được gì, việc trễ, quyết định mới (chép sang tab Quyết định), việc tuần sau.

**Dùng Git ở mức cơ bản:** tạo nhánh `docs/CU-xx-...`, thêm file markdown/ảnh, mở PR. Không cần biết Go. Nếu vướng Git, nhờ Vũ hoặc nhờ AI giải thích từng lệnh.

## 1. Việc theo tuần

**Tuần 0 (03–06/12)**
- **CU-01** Thiết kế Figma cho web admin và app client theo mục 0; tạo mẫu biên bản họp; tạo nhãn Issue (`bug`, `P1`, `P2`, `P3`, tên package). *Xong khi:* nhóm duyệt thiết kế trong họp 06/12, ảnh nằm trong `docs/design/`.

**Tuần 1 (07–13/12)**
- **CU-02** Viết test case mốc M1 (`test/manual/M1.md`): dựng lab theo hướng dẫn của Trí, ping qua tunnel thô, server/client khởi động và tắt sạch. Chạy thử trên lab vào thứ Bảy, ghi kết quả. Ghi biên bản họp Chủ nhật, cập nhật sheet cùng Vũ. *Xong khi:* có bảng kết quả M1 kèm ảnh.

**Tuần 2 (14–20/12)**
- **CU-03** Kiểm thử ra Internet qua VPN: `curl ifconfig.me` trước/sau khi bật, DNS qua tunnel, tải file lớn, mở Wireshark chứng minh gói tin đã mã hóa; hai client ping nhau. Viết `docs/reports/kiem-thu-M2.md`, mở Issue cho lỗi tìm được. *Xong khi:* báo cáo có kết quả từng phép thử.
- **CU-04** Viết test case cho web admin và app client (`test/manual/M3-web-admin.md`, `M3-app.md`) dựa trên thiết kế và `docs/admin-api.md` của Trí: đăng nhập đúng/sai, tạo user, tạo thiết bị, tải cấu hình, kết nối, ngắt kết nối, khóa thiết bị.

**Tuần 3 (21–27/12)**
- **CU-05** Chạy toàn bộ test case M3, mở Issue, kiểm lại sau khi sửa. Kiểm thử đổi mạng (Wi-Fi sang 4G) và tự kết nối lại. *Xong khi:* không còn Issue P1 mở.
- **CU-06** Viết `docs/user-guide.md` (cài và dùng client Linux/Windows) và `docs/admin-guide.md` (dùng web admin), có ảnh chụp từng bước.
- **CU-07** Dữ liệu demo: soạn danh sách user/thiết bị mẫu (tên, email, ghi chú) và nhờ AI viết lệnh seed theo hướng dẫn của Trí; Trí góp ý, Vũ merge PR. *Xong khi:* chạy lệnh seed, web admin hiện đủ dữ liệu demo.

**Tuần 4 (28/12–03/01)**
- **CU-08** Chạy benchmark bằng `lab/bench.sh` của Trí theo đúng hướng dẫn (không tự điền số), chụp kết quả, điền bảng trong `docs/reports/benchmark.md`.
- **CU-09** Làm slide bảo vệ (khung chung, mỗi người gửi nội dung phần mình), soạn kịch bản demo cùng Vũ, quay video demo dự phòng.
- **CU-10** Chương báo cáo "Kiểm thử và đánh giá": phương pháp, danh sách test case, kết quả, lỗi đã tìm và đã sửa, số liệu benchmark. Nộp cho Vũ trước 31/12.

## 2. Phối hợp

| Bạn cần | Từ ai | Hạn |
|---|---|---|
| Hướng dẫn dựng lab | Trí (TR-01) | 06/12 |
| Bản chạy được để test M1 | Vũ, Vĩnh | 12/12 |
| `docs/admin-api.md` | Trí | 13/12 |
| Web admin + app bản đầu | Vĩnh | 24/12 |
| `lab/bench.sh` | Trí (TR-10) | 29/12 |

| Người khác cần từ bạn | Hạn |
|---|---|
| Thiết kế Figma (Vĩnh) | 06/12 |
| Kết quả kiểm thử + Issue mỗi tuần (cả nhóm) | thứ Bảy hằng tuần |
| Biên bản họp | tối Chủ nhật |
| Slide khung | 30/12 |

## 3. Rủi ro và dự phòng
- **Chưa quen lab Linux:** ngồi cùng Trí buổi đầu dựng lab; ghi lại từng lệnh vào `test/manual/lab-notes.md`.
- **Bản build chưa sẵn để test:** viết trước test case, khi có bản thì chạy ngay; ghi rõ ca nào chưa chạy được và vì sao.
- **Không chắc một kết quả là lỗi hay đúng:** hỏi chủ package trong nhóm chat trước khi mở Issue.

## 4. Quy tắc cho AI (khi Cường dùng)
- Đọc `CONVENTIONS.md` và file này trước mỗi phiên.
- Dùng AI để: giải thích lệnh Linux/Git, soạn test case, sửa câu chữ tài liệu, gợi ý bố cục slide, viết lệnh seed (Trí góp ý).
- Không để AI sửa code trong `internal/`, `cmd/`, `web/admin/src`.
- Kết quả kiểm thử và số liệu benchmark phải là kết quả chạy thật, không để AI tự điền.
- Không dán khóa riêng, mật khẩu, token vào AI.

## 5. Prompt mở đầu
> Đọc CONVENTIONS.md và PLAN_CUONG.md. Giúp mình viết **CU-02**: file `test/manual/M1.md` gồm các test case cho mốc M1 (lab 3 máy, ping qua tunnel thô, server/client khởi động và tắt sạch) theo bảng mẫu ở mục 0. Giải thích từng lệnh Linux cần chạy.
