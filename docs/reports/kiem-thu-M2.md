# Báo cáo kiểm thử thực nghiệm — Mốc M2 (Tunnel mã hóa, NAT Internet & Multi-Client)

- **Mục tiêu:** Xác minh toàn bộ luồng truyền thông đã mã hóa (ChaCha20-Poly1305) trên nhánh `main` mới nhất: truy cập ra ngoài qua NAT (`ifconfig.me`), phân giải DNS qua tunnel, tải file dung lượng lớn, xác minh gói tin mã hóa trên đường truyền ngoài (`tcpdump`/Wireshark) và định tuyến giữa 2 client (`client-a` <-> `client-b`).
- **Môi trường:** Ubuntu 24.04.5 LTS (WSL2, `ip netns` 3-node: `server`, `client-a`, `client-b`), Go 1.26+, `tcpdump`.
- **Ngày thực hiện:** 2026-12-14 — **Người thực hiện:** Hoàng Hùng Cường (`CU-03`).
- **Phiên bản kiểm thử:** Nhánh `main` mới nhất (chế độ mã hóa mặc định, không dùng `--insecure-plain`).

## Tóm tắt kết quả

| Mã | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế | Đánh giá | Bằng chứng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **M2-01** | Kiểm tra IP công cộng trước và sau khi bật VPN | Trước VPN thấy IP gốc của client (`192.168.101.2`); sau khi bật VPN thấy IP WAN của server (`203.0.113.10`). | Trước khi bật VPN: `192.168.101.2`. Sau khi bật `veilnet up`: `veilnet0` nhận IP `10.8.0.2/24`, IP nguồn ra ngoài đổi thành `203.0.113.10` qua NAT của server. | Đạt | [M2-01-ip-before-after.png](M2/M2-01-ip-before-after.png) |
| **M2-02** | Cấu hình định tuyến full-tunnel & truy vấn DNS qua tunnel | Client tự cài route `/1` qua `veilnet0` kèm route ngoại lệ tới server; truy vấn DNS đi qua tunnel. | Tự động thêm `0.0.0.0/1` và `128.0.0.0/1` qua `veilnet0`, giữ tuyến `203.0.113.10 via 192.168.101.1 dev eth0`. Truy vấn DNS tới `198.51.100.1:53` phân giải thành công `198.51.100.1`. | Đạt | [M2-02-dns-tunnel.png](M2/M2-02-dns-tunnel.png) |
| **M2-03** | Tải file dung lượng lớn (20MB) qua tunnel mã hóa | Tải trọn vẹn file 20MB không rớt kết nối, mã băm SHA-256 hai đầu trùng khớp 100%. | Tải đủ `20971520` bytes (HTTP 200) trong `1.400172s`, tốc độ đạt `14,977,817 B/s` (~14.98 MB/s). Mã SHA-256 gốc và file tải về trùng khớp 100% (`4505a3f6...`). | Đạt | [M2-03-large-file.png](M2/M2-03-large-file.png) |
| **M2-04** | Bắt gói `tcpdump` / Wireshark chứng minh mã hóa | Gói tin UDP cổng `51900` có payload mã hóa hoàn toàn, không lộ nội dung HTTP dạng rõ. | Gửi HTTP kèm chuỗi `VEILNET_SECRET_PLAINTEXT_TEST`, bắt gói UDP cổng `51900` trên `vn-srv-h` (`length 92`): toàn bộ payload sau header bị mã hóa hoàn toàn, không lộ văn bản rõ. | Đạt | [M2-04-wireshark-encrypted.png](M2/M2-04-wireshark-encrypted.png) |
| **M2-05** | Hai client (`client-a` & `client-b`) ping thông nhau | `client-a` (`10.8.0.2`) và `client-b` (`10.8.0.3`) ping 2 chiều thành công (0% packet loss). | `client-b` nhận `10.8.0.3/24`. Ping `10.8.0.2 -> 10.8.0.3`: 4/4 gói thành công (`0% loss`, avg `2.652 ms`). Ping `10.8.0.3 -> 10.8.0.2`: 4/4 gói thành công (`0% loss`, avg `1.594 ms`). | Đạt | [M2-05-client-to-client.png](M2/M2-05-client-to-client.png) |

## Ghi chú kỹ thuật & môi trường
- Trên WSL2, `/etc/resolv.conf` là symlink do WSL tự quản lý nên client giữ nguyên tệp này theo đúng thiết kế an toàn; lưu lượng DNS thực tế vẫn định tuyến trọn vẹn qua `veilnet0` khi truy vấn máy chủ DNS VPN.
- Khi chạy đồng thời 2 client Linux trên cùng một máy vật lý/VM để mô phỏng lab, cần tách biệt thư mục khóa điều khiển `/run/veilnet-client` (`mode=0700`) cho từng tiến trình client.
- Không phát hiện lỗi chặn luồng (P1/P2) trong các kịch bản kiểm thử M2.
