# Phát hành v1.0.0 (VU-13)

Mốc tuần 4: **đóng băng tính năng 30/12**, tổng duyệt **02/01**, nộp **03/01**.
Người gắn tag và duyệt release: Vũ.

## 1. Đóng băng tính năng (từ 30/12)

- Chỉ nhận PR sửa lỗi (`fix/...`), test (`test/...`), tài liệu (`docs/...`). Không nhận `feat`.
- PR sửa lỗi phải có issue: nhãn `bug`, nhãn package, mức `P1`/`P2`/`P3`; mô tả PR ghi `Fixes #<số>`.
- Ưu tiên `P1 (chặn demo)`; `P3` để sau v1.0.0 nếu không kịp.
- Vũ duyệt và squash merge như thường lệ; PR đụng `internal/crypto` hoặc `docs/protocol.md` nhờ Việt đọc trước.
- Cần ngoại lệ (tính năng nhỏ bắt buộc cho demo): nhắn nhóm, Vũ quyết, ghi vào `docs/decisions.md`.

## 2. Trước khi gắn tag

- [ ] `main` mới nhất, CI (`go`) và Security xanh.
- [ ] Cục bộ: `make ci` xanh; `cd web/admin && npm ci && npm run lint && npm run build`.
- [ ] Trên lab (Linux, root): `sudo env "PATH=$PATH" make e2e` xanh, không skip.
- [ ] `make release-local VERSION=v1.0.0` đóng được đủ 3 gói trong `dist/` (xem mục 5).
- [ ] Giải nén gói Linux trên VM: `./veilnet-server --version`, `./veilnet` (không tham số) in đúng version; `sudo ./deploy/install.sh` chạy xong thì service `active`, web admin mở được.
- [ ] Giải nén gói Windows trên máy Windows thật: mở `veilnet-gui.exe` bằng quyền Administrator, kết nối được, `https://1.1.1.1/cdn-cgi/trace` ra IP server.
- [ ] README: hướng dẫn cài/chạy khớp với binary; dòng "đồ án học tập, không thay thế VPN thương mại".
- [ ] `docs/protocol.md` khớp code; tag `protocol-v1.0` đã có (nếu giao thức đổi thì tag `protocol-v1.1` trước).
- [ ] CHANGELOG: repo chưa có; release dùng `--generate-notes` của GitHub (danh sách PR). Muốn có thì thêm `CHANGELOG.md` qua PR riêng.
- [ ] Sheet Công việc: mọi việc M4 ở `Xong` hoặc ghi rõ phần bỏ.

## 3. Gắn tag v1.0.0

Chỉ Vũ chạy, trên `main` đã cập nhật:

```bash
git switch main && git pull --ff-only
git describe --tags --always          # kiểm commit đang đứng
git tag -a v1.0.0 -m "VeilNet v1.0.0"
git push origin v1.0.0
```

Push tag `v*` kích hoạt `.github/workflows/release.yml`: chạy lại CI, build
linux/amd64, linux/arm64, windows/amd64, đóng gói `.tar.gz`/`.zip`, tạo `SHA256SUMS.txt`
và GitHub Release (tag có `-`, vd `v1.0.0-rc.1`, thành pre-release).

Nên thử trước bằng `v1.0.0-rc.1` (pre-release) vài ngày trước 30/12 để chắc workflow chạy.

## 4. Kiểm release trên GitHub

```bash
mkdir /tmp/veilnet-rel && cd /tmp/veilnet-rel
gh release download v1.0.0 -R MinhVu309/veilnet-vpn
sha256sum -c SHA256SUMS.txt            # macOS: shasum -a 256 -c SHA256SUMS.txt
tar -xzf veilnet-v1.0.0-linux-amd64.tar.gz
./veilnet-v1.0.0-linux-amd64/veilnet-server --version   # in: veilnet-server v1.0.0
./veilnet-v1.0.0-linux-amd64/veilnet                    # in: veilnet v1.0.0
```

Windows: giải nén zip, chạy `veilnet.exe` trong PowerShell, phải in `veilnet v1.0.0`.

Nội dung gói:

| Gói | Có gì |
|---|---|
| `linux-amd64`, `linux-arm64` | `veilnet-server`, `veilnet`, `web-admin/`, `deploy/` (cài bằng `sudo ./deploy/install.sh`), file cấu hình mẫu |
| `windows-amd64` | `veilnet.exe`, `veilnet-gui.exe`, `wintun.dll` kèm giấy phép, file cấu hình mẫu |

GUI Linux không có trong gói vì phải build với WebKit của đúng bản Ubuntu; cần thì chạy `make gui`.

## 5. Build thử cục bộ: `make release-local`

```bash
make release-local                  # VERSION = git describe --tags --always --dirty
make release-local VERSION=v1.0.0   # ép version khi build thử
```

Lệnh này và `release.yml` cùng gọi `scripts/package-release.sh` nên gói thử giống gói phát hành.
Kết quả trong `dist/` (đã có trong `.gitignore`, không commit): hai gói `.tar.gz`, một gói `.zip`
và `SHA256SUMS.txt`. Cần Node, `curl`, `zip`, `unzip`; Wintun tải từ wintun.net và được kiểm SHA-256
(đặt `WINTUN_ZIP=<file>` để dùng bản tải sẵn).

Lưu ý:
- Với `-trimpath`, `go version -m` không hiện `-ldflags`; kiểm version bằng cách chạy binary
  hoặc `strings <file> | grep v1.0.0`.
- Server chỉ hỗ trợ Linux (D05) nên gói Windows không có `veilnet-server`.
- Chưa có tag `v*` thì version là mã commit (vd `df1b133`). Khi HEAD đứng đúng tag `v1.0.0` thì ra `v1.0.0`.

## 6. Khi release lỗi

1. Xóa release và tag (Vũ chạy):
   ```bash
   gh release delete v1.0.0 -R MinhVu309/veilnet-vpn --yes
   git push origin :refs/tags/v1.0.0 && git tag -d v1.0.0
   ```
   Chỉ xóa khi chưa ai tải/dùng bản đó. Đã nộp hoặc đã gửi link thì **không** xóa, làm bước 3.
2. Sửa lỗi qua PR `fix/...` như bình thường, merge vào `main`.
3. Gắn tag mới `v1.0.1` (không gắn lại `v1.0.0` lên commit khác) và kiểm lại theo mục 4.
4. Workflow lỗi giữa chừng (build ok, publish fail): xóa release nháp nếu có, sửa workflow qua PR, rồi gắn tag mới.

## 7. Ghi chú về `release.yml`

- `SHA256SUMS.txt` là mã băm của gói nén, không phải của từng binary bên trong.
- Build bằng Go `stable` thay vì bản trong `go.mod` để có bản vá bảo mật mới nhất; CI test cả hai bản.
- Chỉ tag `v*` kích hoạt workflow, `protocol-v1.0` thì không.
