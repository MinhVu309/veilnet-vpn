# VeilNet VPN

Đồ án môn Lập trình mạng máy tính (HUTECH): **Xây dựng ứng dụng mạng riêng ảo (VPN) tự phát triển với đường hầm mã hóa qua UDP, tích hợp ứng dụng client và hệ thống quản trị người dùng.**

Nhóm: Vũ (nhóm trưởng), Việt, Vĩnh, Trí, Cường.

> Đây là đồ án học tập, không dùng thay thế VPN thương mại.

## Bắt đầu
1. Cài Go 1.26+, `golangci-lint`, Git.
2. `git clone https://github.com/MinhVu309/veilnet-vpn && cd veilnet-vpn`
3. `make build && make test`
4. Đọc `CONVENTIONS.md`, sau đó đọc file plan của mình trong `docs/plans/`.

## Tài liệu
| File | Nội dung |
|---|---|
| `CONVENTIONS.md` | Quy ước, định dạng gói tin, interface giữa các package |
| `docs/plans/PLAN_<TÊN>.md` | Kế hoạch riêng từng người, dùng làm ngữ cảnh cho AI |
| `docs/architecture.md` | Kiến trúc (VU-02) |
| `docs/protocol.md` | Đặc tả giao thức (VU-03, VI-04) |
| `docs/decisions.md` | Nhật ký quyết định D-xx |
| `docs/release.md` | Quy trình đóng băng và phát hành v1.0.0 (VU-13) |

Tiến độ và phân công: Google Sheet của nhóm (tab Công việc).

## Phân vai
| Người | Mảng |
|---|---|
| Vũ | BE: server core, nhóm trưởng |
| Việt | BE: mật mã, bảo mật |
| Vĩnh | App client + FE web admin |
| Trí | Hạ tầng mạng + BE quản trị (DB, API) |
| Cường | Kiểm thử, tài liệu, thiết kế UI |

## Lệnh
| Lệnh | Việc |
|---|---|
| `make build` | Build `bin/veilnet-server`, `bin/veilnet` |
| `make test` | `go test -race -cover ./...` |
| `make lint` | gofmt, go vet, golangci-lint |
| `make fmt` | Định dạng code |
| `make cover` | Test kèm coverage từng package |
| `make vuln` | Quét lỗ hổng thư viện (govulncheck) |
| `make ci` | Chạy lint, test, build như CI trước khi mở PR |
