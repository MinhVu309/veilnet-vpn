# Báo cáo kiểm thử thực nghiệm — Mốc M2 (Tunnel mã hóa, NAT Internet & Multi-Client)

- **Mục tiêu:** Xác minh toàn bộ luồng truyền thông đã mã hóa (ChaCha20-Poly1305) trên nhánh `main` (commit `73feb46`): truy cập ra ngoài qua NAT (`ifconfig.me`), phân giải DNS qua tunnel, tải file dung lượng lớn, xác minh gói tin mã hóa trên đường truyền ngoài (`tcpdump`/Wireshark) đối chiếu với `veilnet0` và định tuyến giữa 2 client (`client-a` <-> `client-b`).
- **Môi trường:** Ubuntu 24.04.5 LTS (WSL2, `ip netns` 3-node: `server`, `client-a`, `client-b`), Go 1.26+, `tcpdump`.
- **Ngày thực hiện:** 2026-12-14 (cập nhật bằng chứng M2-04 ngày 2026-12-15) — **Người thực hiện:** Hoàng Hùng Cường (`CU-03`).
- **Phiên bản kiểm thử:** Nhánh `main` tại commit `73feb46` (chế độ mã hóa mặc định ChaCha20-Poly1305, không dùng `--insecure-plain`).

## Tóm tắt kết quả

| Mã | Kịch bản kiểm thử | Kết quả mong đợi | Kết quả thực tế | Đánh giá | Bằng chứng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **M2-01** | Kiểm tra IP công cộng trước và sau khi bật VPN | Trước VPN thấy IP gốc của client (`192.168.101.2`); sau khi bật VPN thấy IP WAN của server (`203.0.113.10`). | Trước khi bật VPN: `192.168.101.2`. Sau khi bật `veilnet up`: `veilnet0` nhận IP `10.8.0.2/24`, IP nguồn ra ngoài đổi thành `203.0.113.10` qua NAT của server. | Đạt | [M2-01-ip-before-after.png](M2/M2-01-ip-before-after.png) |
| **M2-02** | Cấu hình định tuyến full-tunnel & truy vấn DNS qua tunnel | Client tự cài ngoại lệ tới server; truy vấn DNS đi qua tunnel. | Tự động thêm `0.0.0.0/1` và `128.0.0.0/1` qua `veilnet0`, giữ tuyến `203.0.113.10 via 192.168.101.1 dev eth0`. Truy vấn DNS tới `198.51.100.1:53` phân giải thành công `198.51.100.1`. | Đạt | [M2-02-dns-tunnel.png](M2/M2-02-dns-tunnel.png) |
| **M2-03** | Tải tệp dung lượng lớn (20MB) toàn vẹn qua tunnel mã hóa | Tải đủ 20MB qua tunnel mã hóa, không mất dữ liệu hoặc treo luồng. | Tải thành công tệp `20,971,520 bytes` qua tunnel mã hóa; mã băm SHA-256 trên client trùng khớp 100% với tệp gốc trên máy chủ (`4505a3f6...`). | Đạt | [M2-03-large-file.png](M2/M2-03-large-file.png) |
| **M2-04** | Xác minh gói tin đã mã hóa trên đường truyền ngoài (`tcpdump`) | Gói UDP cổng `51900` không lộ văn bản rõ; đối chiếu trên `veilnet0` thấy dữ liệu gốc. | Bắt trọn phiên `curl` mang chuỗi `VEILNET_SECRET_PLAINTEXT_TEST` đồng thời trên `vn-srv-h` và `veilnet0`: `grep -c "VEILNET_SECRET"` trên gói UDP ngoài (`vn-srv-h:51900`) trả về `0`, trong khi bắt trên `veilnet0` thấy rõ chuỗi `GET /ip?secret=VEILNET_SECRET_PLAINTEXT_TEST`. | Đạt | [M2-04-wireshark-encrypted.png](M2/M2-04-wireshark-encrypted.png) |
| **M2-05** | Giao tiếp giữa 2 client (`client-a` <-> `client-b`) qua server | Hai client đồng thời kết nối tới server và ping thông nhau qua IP ảo. | `client-a` (`10.8.0.2`) và `client-b` (`10.8.0.3`) ping thông 2 chiều (`4 packets transmitted, 4 received, 0% packet loss`, RTT avg `2.652/1.594 ms`). | Đạt | [M2-05-client-to-client.png](M2/M2-05-client-to-client.png) |

## Kết luận
Toàn bộ **5/5 kịch bản kiểm thử mốc M2** trên commit `73feb46` đều **Đạt**, xác nhận đường truyền tunnel mã hóa ChaCha20-Poly1305 hoạt động ổn định, không rò rỉ dữ liệu văn bản rõ ra đường truyền ngoài và định tuyến thông suốt cả chiều ra Internet (NAT/DNS) lẫn chiều nội bộ giữa nhiều client.
