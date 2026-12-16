#!/usr/bin/env bash
set -euo pipefail

# Cài đặt VeilNet Server lên VM Linux sạch (Debian/Ubuntu) và kích hoạt systemd.
# Biến môi trường tùy chọn:
#   VEILNET_BIN_DIR        Thư mục chứa veilnet-server và veilnet (mặc định: thư mục chứa script hoặc ./bin)
#   VEILNET_ADMIN_USER     Tên tài khoản admin khởi tạo lần đầu (mặc định: admin)
#   VEILNET_ADMIN_PASSWORD Mật khẩu admin (nếu bỏ trống sẽ tự sinh ngẫu nhiên và in ra một lần)
#   VEILNET_ENDPOINT       Địa chỉ public host:port cấp cho client (mặc định: tự dò IP máy chủ + :51900)
#   VEILNET_WEB_DIR        Thư mục chứa web admin đã build (nếu không có sẽ đặt webDir: "" dùng bản nhúng)
#   VEILNET_ENABLE_NAT     Đặt =1 để bật tự động NAT trong /etc/veilnet/server.yaml (mặc định: 1)
#   VEILNET_SKIP_START     Đặt =1 để chỉ cài tệp, không chạy systemctl enable --now (dùng khi test)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ETC_DIR="/etc/veilnet"
VAR_DIR="/var/lib/veilnet"
RUN_DIR="/run/veilnet"
INSTALL_BIN_DIR="/usr/local/bin"
SYSTEMD_UNIT="/etc/systemd/system/veilnet-server.service"

log() { printf '[veilnet-install] %s\n' "$*"; }
die() { printf '[veilnet-install] LỖI: %s\n' "$*" >&2; exit 1; }

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  die "Cần chạy với quyền root (ví dụ: sudo ./deploy/install.sh)"
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  die "Chỉ hỗ trợ cài đặt trên hệ điều hành Linux"
fi

find_binary() {
  local name="$1"
  local candidates=(
    "${VEILNET_BIN_DIR:-}/${name}"
    "${SCRIPT_DIR}/${name}"
    "${REPO_ROOT}/bin/${name}"
    "${REPO_ROOT}/${name}"
  )
  for c in "${candidates[@]}"; do
    if [[ -n "$c" && -x "$c" && ! -d "$c" ]]; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 1
}

SERVER_BIN="$(find_binary veilnet-server)" || die "Không tìm thấy binary veilnet-server (hãy chạy make build hoặc đặt VEILNET_BIN_DIR)"
CLIENT_BIN="$(find_binary veilnet)" || die "Không tìm thấy binary veilnet (hãy chạy make build hoặc đặt VEILNET_BIN_DIR)"

if command -v apt-get >/dev/null 2>&1; then
  MISSING_PKGS=()
  command -v nft >/dev/null 2>&1 || MISSING_PKGS+=(nftables)
  command -v ip >/dev/null 2>&1 || MISSING_PKGS+=(iproute2)
  if [[ "${#MISSING_PKGS[@]}" -gt 0 ]]; then
    log "Cài đặt gói hệ thống thiếu: ${MISSING_PKGS[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${MISSING_PKGS[@]}"
  fi
fi

log "Cài đặt binary vào ${INSTALL_BIN_DIR}"
install -m 0755 "${SERVER_BIN}" "${INSTALL_BIN_DIR}/veilnet-server"
install -m 0755 "${CLIENT_BIN}" "${INSTALL_BIN_DIR}/veilnet"

install -d -m 0750 "${ETC_DIR}" "${VAR_DIR}" "${RUN_DIR}"
install -d -m 0755 /opt/veilnet/deploy
install -m 0755 "${SCRIPT_DIR}/nat.sh" /opt/veilnet/deploy/nat.sh

if [[ ! -f "${ETC_DIR}/server.key" ]]; then
  log "Sinh khóa riêng cho server tại ${ETC_DIR}/server.key"
  umask 077
  "${INSTALL_BIN_DIR}/veilnet" genkey > "${ETC_DIR}/server.key"
  chmod 0600 "${ETC_DIR}/server.key"
else
  chmod 0600 "${ETC_DIR}/server.key"
  log "Giữ nguyên ${ETC_DIR}/server.key hiện có"
fi

WEB_DST="/usr/local/share/veilnet/web-admin"
WEB_SRC=""
for cand in "${VEILNET_WEB_DIR:-}" "${SCRIPT_DIR}/web-admin" "${REPO_ROOT}/web-admin" "${REPO_ROOT}/web/admin/dist"; do
  if [[ -n "$cand" && -f "$cand/index.html" ]]; then
    WEB_SRC="$cand"
    break
  fi
done

if [[ -n "${WEB_SRC}" ]]; then
  rm -rf "${WEB_DST}"
  install -d -m 0755 "${WEB_DST}"
  cp -R "${WEB_SRC}/." "${WEB_DST}/"
  log "Đã cài đặt web admin vào ${WEB_DST}"
fi

resolve_endpoint() {
  local ep="${VEILNET_ENDPOINT:-}"
  if [[ -z "$ep" ]]; then
    local ip=""
    if command -v ip >/dev/null 2>&1; then
      ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
    fi
    if [[ -z "$ip" ]] && command -v hostname >/dev/null 2>&1; then
      ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    fi
    ep="${ip:-127.0.0.1}:51900"
  elif [[ "$ep" != *:* ]]; then
    ep="${ep}:51900"
  fi
  printf '%s\n' "$ep"
}

ENDPOINT_VAL="$(resolve_endpoint)"

if [[ ! -f "${ETC_DIR}/server.yaml" ]]; then
  EXAMPLE_CFG=""
  for cand in "${SCRIPT_DIR}/server.example.yaml" "${REPO_ROOT}/server.example.yaml"; do
    if [[ -f "$cand" ]]; then
      EXAMPLE_CFG="$cand"
      break
    fi
  done
  [[ -n "${EXAMPLE_CFG}" ]] || die "Không tìm thấy server.example.yaml"
  install -m 0640 "${EXAMPLE_CFG}" "${ETC_DIR}/server.yaml"
  if [[ "${VEILNET_ENABLE_NAT:-1}" == "1" ]]; then
    sed -i -E '/^nat:/,/^[^[:space:]#]/ s|^([[:space:]]*enabled:[[:space:]]*)false|\1true|' "${ETC_DIR}/server.yaml"
  fi
  sed -i "s|203\.0\.113\.10:51900|${ENDPOINT_VAL}|g" "${ETC_DIR}/server.yaml"
  if [[ -z "${WEB_SRC}" ]]; then
    sed -i 's|webDir: /usr/local/share/veilnet/web-admin|webDir: ""|' "${ETC_DIR}/server.yaml"
  fi
  log "Đã tạo cấu hình mặc định tại ${ETC_DIR}/server.yaml (endpoint: ${ENDPOINT_VAL})"
else
  if [[ -n "${VEILNET_ENDPOINT:-}" ]]; then
    sed -i -E "/^admin:/,/^[^[:space:]#]/ s|^([[:space:]]+endpoint:[[:space:]]*).*$|\1${ENDPOINT_VAL}|" "${ETC_DIR}/server.yaml"
    log "Đã cập nhật admin.endpoint=${ENDPOINT_VAL} trong ${ETC_DIR}/server.yaml"
  fi
  if [[ -z "${WEB_SRC}" && ! -f "${WEB_DST}/index.html" ]]; then
    sed -i 's|webDir: /usr/local/share/veilnet/web-admin|webDir: ""|' "${ETC_DIR}/server.yaml"
  fi
  log "Giữ nguyên ${ETC_DIR}/server.yaml hiện có"
fi

ENV_FILE="${ETC_DIR}/veilnet-server.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  JWT_SECRET="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  umask 077
  printf 'VEILNET_JWT_SECRET=%s\n' "${JWT_SECRET}" > "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
  log "Đã sinh VEILNET_JWT_SECRET mới tại ${ENV_FILE}"
else
  chmod 0600 "${ENV_FILE}"
  log "Giữ nguyên ${ENV_FILE} hiện có"
fi

DB_PATH="${VAR_DIR}/veilnet.db"
ADMIN_USER="${VEILNET_ADMIN_USER:-admin}"
if [[ ! -f "${DB_PATH}" ]]; then
  GENERATED_PW=0
  ADMIN_PW="${VEILNET_ADMIN_PASSWORD:-}"
  if [[ -z "${ADMIN_PW}" ]]; then
    ADMIN_PW="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
    GENERATED_PW=1
  fi
  log "Khởi tạo database và tài khoản quản trị '${ADMIN_USER}'"
  VEILNET_ADMIN_PASSWORD="${ADMIN_PW}" "${INSTALL_BIN_DIR}/veilnet-server" admin create \
    --db "${DB_PATH}" \
    --username "${ADMIN_USER}" >/dev/null
  chmod 0640 "${DB_PATH}"
  if [[ "${GENERATED_PW}" -eq 1 ]]; then
    log "Mật khẩu quản trị lần đầu (lưu lại ngay): ${ADMIN_PW}"
  fi
else
  log "Database ${DB_PATH} đã tồn tại, bỏ qua bước tạo admin mặc định"
fi

UNIT_SRC="${SCRIPT_DIR}/veilnet-server.service"
[[ -f "${UNIT_SRC}" ]] || die "Không tìm thấy ${UNIT_SRC}"
install -m 0644 "${UNIT_SRC}" "${SYSTEMD_UNIT}"

if [[ "${VEILNET_SKIP_START:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
  log "Nạp lại systemd và kích hoạt dịch vụ veilnet-server"
  systemctl daemon-reload
  systemctl enable --now veilnet-server.service
  systemctl status --no-pager veilnet-server.service || true
else
  log "Bỏ qua khởi động systemd (VEILNET_SKIP_START=1 hoặc không có systemctl)"
fi

log "Hoàn tất cài đặt VeilNet Server."
