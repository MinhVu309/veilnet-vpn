# Nhật ký quyết định

Nguồn chính: tab **Quyết định** trong Google Sheet. File này chép lại để đọc cùng code. Trạng thái hiện tại của cả D01–D14: **Đề xuất, chốt qua tin nhắn nhóm**. Khi sheet đổi sang "Đã chốt" thì cập nhật cột Trạng thái ở đây.

| Mã | Quyết định | Lý do | Chịu trách nhiệm | Trạng thái |
|---|---|---|---|---|
| D01 | Tên sản phẩm VeilNet, repo `veilnet-vpn` | Ngắn, ít trùng dự án có sẵn | Vũ | Đề xuất |
| D02 | Go cho server, client và admin API, một Go module | Goroutine hợp xử lý mạng đồng thời, có sẵn thư viện TUN và mật mã | Vũ | Đề xuất (xem ghi chú) |
| D03 | X25519 + HKDF-SHA256 + ChaCha20-Poly1305 (`x/crypto`), handshake Noise IK rút gọn; dự phòng `flynn/noise` | Thuật toán chuẩn, không tự cài | Việt | Đề xuất |
| D04 | UDP 51900, số nguyên little-endian, MTU TUN 1400 | Tránh phân mảnh khi cộng 32 byte overhead | Vũ | Đề xuất |
| D05 | Server Linux (Ubuntu 24.04); client Linux trước, Windows tuần 3 | NAT và TUN trên Linux đơn giản nhất | Vũ | Đề xuất |
| D06 | TUN qua `golang.zx2c4.com/wireguard/tun` (Linux `/dev/net/tun`, Windows Wintun) | Một API cho hai hệ điều hành | Vĩnh | Đề xuất |
| D07 | Mạng ảo `10.8.0.0/24`, server `10.8.0.1`; NAT nftables (iptables dự phòng) | Đủ 253 thiết bị cho demo | Trí | Đề xuất |
| D08 | SQLite qua `modernc.org/sqlite`, migration SQL đánh số | Không cần DB server, không cần CGO | Trí | Đề xuất |
| D09 | Admin API chung tiến trình server, chỉ nghe `10.8.0.1:8080` và `127.0.0.1:8080`; web admin nhúng vào binary | Chỉ vào được khi đã kết nối VPN; triển khai một file | Trí, Vĩnh | Đề xuất |
| D10 | Auth admin: bcrypt + JWT trong cookie HttpOnly SameSite=Strict, hết hạn 8 giờ, khóa 5 phút sau 5 lần sai | Đơn giản, đủ an toàn | Trí | Đề xuất |
| D11 | Server không lưu khóa riêng client; khi server sinh khóa thì trả cấu hình đúng một lần | Lộ DB không lộ khóa client | Trí, Việt | Đề xuất |
| D12 | GUI client bằng Wails v2; CLI bắt buộc, GUI mục tiêu tuần 3 | Dùng chung Go engine | Vĩnh | Đề xuất |
| D13 | Dùng AI với `CONVENTIONS.md` + `PLAN_<TÊN>.md` làm ngữ cảnh; thư viện được duyệt: wireguard/tun, x/crypto, modernc sqlite, chi, golang-jwt, yaml.v3, wails, flynn/noise (dự phòng) | Thống nhất, tránh mỗi người thêm thư viện riêng | Vũ | Đề xuất |
| D14 | Frontend: React, Vite, TypeScript, React Router, TanStack Query, Tailwind CSS, shadcn/ui, Recharts, qrcode.react, React Hook Form, Zod | Một bộ cho web admin và GUI | Vĩnh | Đề xuất |

**Ghi chú D02 (09/12):** PR #8 (VH-02) nâng `go.mod` lên `go 1.25.0` vì `golang.org/x/net` bản vá GHSA-5cv4-jp36-h3mw cần Go 1.25. Cả nhóm cài Go **1.25+**; cần sửa D02 trên sheet từ "Go 1.23+" thành "Go 1.25+".

**Ghi chú D02 (09/12, cập nhật):** PR #18 (VI-02/03) nâng `golang.org/x/crypto` lên v0.60.0 để vá GHSA (dependency-review), bản này cần `go 1.26.0` trong `go.mod`. Vũ chốt cả nhóm cài Go **1.26+**; sửa D02 trên sheet thành "Go 1.26+".

**Ghi chú D14:** Web admin dùng `lucide-react` cho biểu tượng, cùng bộ icon mặc định của shadcn/ui theo review PR #58.
