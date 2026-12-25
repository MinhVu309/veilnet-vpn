#!/usr/bin/env bash
# Đóng gói một bản phát hành vào dist/ (VU-13). Dùng chung cho release.yml và
# `make release-local`, để gói thử trên máy giống hệt gói trên GitHub Release.
#
#   scripts/package-release.sh <version> <goos> <goarch>
#
# Cần build trước: web/admin/dist (gói Linux) và cmd/veilnet-gui/frontend/dist
# (gói Windows). Gói Windows tải Wintun từ wintun.net và kiểm SHA-256; đặt
# WINTUN_ZIP=<file> để dùng bản đã tải sẵn.
set -euo pipefail

die() { echo "package-release: $*" >&2; exit 1; }

[ $# -eq 3 ] || die "cách dùng: $0 <version> <goos> <goarch>"
version=$1 goos=$2 goarch=$3

cd "$(dirname "${BASH_SOURCE[0]}")/.."
root=$PWD

# Cùng phiên bản và mã băm với cmd/veilnet/package-windows.ps1.
wintun_url="https://www.wintun.net/builds/wintun-0.14.1.zip"
wintun_sha256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

name="veilnet-${version}-${goos}-${goarch}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/$name"
mkdir -p "$stage" dist

ldflags="-s -w -X github.com/MinhVu309/veilnet-vpn/internal/config.Version=${version}"
export CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch

cp veilnet.example.yaml README.md "$stage/"

case "$goos" in
  linux)
    [ -f web/admin/dist/index.html ] || die "chưa có web/admin/dist (cd web/admin && npm ci && npm run build)"
    go build -trimpath -ldflags "$ldflags" -o "$stage/veilnet" ./cmd/veilnet
    go build -trimpath -ldflags "$ldflags" -o "$stage/veilnet-server" ./cmd/veilnet-server
    cp server.example.yaml "$stage/"
    # deploy/install.sh tìm binary, web-admin/ và server.example.yaml ở thư mục cha của nó.
    cp -R web/admin/dist "$stage/web-admin"
    cp -R deploy "$stage/deploy"
    # COPYFILE_DISABLE, --no-xattrs: tar của macOS không chèn file ._* và xattr vào gói.
    COPYFILE_DISABLE=1 tar --no-xattrs -C "$work" -czf "dist/${name}.tar.gz" "$name"
    ;;
  windows)
    [ -f cmd/veilnet-gui/frontend/dist/index.html ] ||
      die "chưa có cmd/veilnet-gui/frontend/dist (cd cmd/veilnet-gui/frontend && npm ci && npm run build)"
    go build -trimpath -ldflags "$ldflags" -o "$stage/veilnet.exe" ./cmd/veilnet
    # -H windowsgui: mở GUI không kèm cửa sổ console.
    (cd cmd/veilnet-gui && go build -trimpath -tags desktop,production \
      -ldflags "$ldflags -H windowsgui" -o "$stage/veilnet-gui.exe" .)

    # Client Windows không chạy được nếu thiếu wintun.dll cạnh file exe.
    zip_file=${WINTUN_ZIP:-}
    if [ -z "$zip_file" ]; then
      zip_file="$work/wintun.zip"
      curl -fsSL --retry 3 -o "$zip_file" "$wintun_url"
    fi
    [ "$(sha256 "$zip_file")" = "$wintun_sha256" ] || die "sai SHA-256 của $zip_file"
    unzip -q "$zip_file" -d "$work/wintun-zip"
    cp "$work/wintun-zip/wintun/bin/${goarch}/wintun.dll" "$stage/"
    cp "$work/wintun-zip/wintun/LICENSE.txt" "$stage/LICENSE-wintun.txt"
    rm -f "dist/${name}.zip"
    (cd "$work" && zip -qr "$root/dist/${name}.zip" "$name")
    ;;
  *) die "chưa hỗ trợ GOOS=$goos" ;;
esac

ls -l dist/"$name".*
