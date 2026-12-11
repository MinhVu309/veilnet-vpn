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
- [ ] `make release-local VERSION=v1.0.0` build được đủ 3 file trong `dist/` (xem mục 5).
- [ ] Chạy thử binary Linux trong lab: `./veilnet-server-linux-amd64 --version`, `./veilnet-linux-amd64` (không tham số in version).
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

## 5. Build thử cục bộ: `make release-local`

```bash
make release-local                  # VERSION = git describe --tags --always --dirty
make release-local VERSION=v1.0.0   # ép version khi build thử
```

Kết quả trong `dist/` (đã có trong `.gitignore`, không commit):
`veilnet-server-linux-amd64`, `veilnet-linux-amd64`, `veilnet-windows-amd64.exe`, `SHA256SUMS`.
Build `CGO_ENABLED=0 -trimpath -ldflags "-s -w -X .../internal/config.Version=$(VERSION)"`.

Lưu ý:
- Với `-trimpath`, `go version -m` không hiện `-ldflags`; kiểm version bằng cách chạy binary
  hoặc `strings <file> | grep v1.0.0`.
- Server bản Windows vẫn compile được nhưng `tun.Open` trả `ErrUnsupported` ngoài Linux, nên không phát hành.
- Chưa có tag `v*` thì `git describe` lấy tag `protocol-v1.0` (vd `protocol-v1.0-17-g55718f5`).
  Khi HEAD đứng đúng tag `v1.0.0` thì ra `v1.0.0`.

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

## 7. Đề xuất cho `.github/workflows/release.yml`

Chưa sửa, để Vũ quyết:

1. **Version của build CI lấy nhầm tag giao thức.** `ci.yml` (job build) và `Makefile` dùng
   `git describe --tags`, nên đang ra `protocol-v1.0-N-g<hash>`. Đề xuất thêm
   `--match 'v[0-9]*'`. `release.yml` dùng `github.ref_name` nên không bị.
2. **`web/admin/dist` được build nhưng không đóng gói.** Bước "Build web admin" chạy `npm run build`
   rồi bỏ kết quả: server không `go:embed` và gói tar không chép `web/admin/dist`. Chọn một:
   (a) chép `web/admin/dist` vào gói Linux (vd `$stage/web/`) và ghi cách phục vụ trong
   `docs/admin-guide.md`; (b) nhúng bằng `go:embed` (cần sửa `internal/admin`, việc của Trí);
   (c) bỏ bước build web khỏi release để đỡ thời gian.
3. **`SHA256SUMS.txt` chỉ có tên gói nén**, không có hash từng binary. Đủ dùng, nhưng nên ghi rõ
   trong release notes là kiểm file `.tar.gz`/`.zip`.
4. **Windows client chưa chạy thật** (TUN Windows chờ VH-09; `tun.Open` trả `ErrUnsupported`).
   Nếu đến 30/12 VH-09 chưa xong: bỏ `windows/amd64` khỏi matrix, hoặc ghi rõ trong release notes
   "Windows: chỉ `genkey`".
5. **Gói thiếu `deploy/`** (`nat.sh`, sau này unit systemd). Đề xuất `cp -r deploy "$stage/"` cho gói Linux.
6. Cân nhắc build `go-version: go.mod` thay vì `stable` để binary phát hành dùng đúng toolchain
   đã test trong CI (job test chạy cả hai).
7. `-trimpath`, `CGO_ENABLED=0`, `-s -w` đã có; trigger chỉ tag `v*` (không khớp `protocol-v1.0`); OK.
