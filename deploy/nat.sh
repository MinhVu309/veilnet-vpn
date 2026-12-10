#!/usr/bin/env bash
# Script cấu hình NAT và chuyển tiếp gói tin cho VeilNet VPN Server (nftables, dự phòng iptables).
# Cách dùng: sudo ./deploy/nat.sh {up|down|status}
# Biến môi trường: VPN_IFACE (mặc định veilnet0), VPN_SUBNET (10.8.0.0/24), WAN_IFACE (tự dò).
set -euo pipefail

ACTION="${1:-}"
VPN_IFACE="${VPN_IFACE:-veilnet0}"
VPN_SUBNET="${VPN_SUBNET:-10.8.0.0/24}"
WAN_IFACE="${WAN_IFACE:-}"
STATE_DIR="/run/veilnet"
FWD_PREV_FILE="${STATE_DIR}/ip_forward.prev"

usage() {
  echo "Cách dùng: sudo $0 {up|down|status}" >&2
  echo "Biến môi trường: VPN_IFACE (veilnet0), VPN_SUBNET (10.8.0.0/24), WAN_IFACE (tự dò)" >&2
  exit 1
}

validate_iface() {
  local name="$1" val="$2"
  if [[ ! "${val}" =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; then
    echo "Lỗi: ${name}='${val}' không hợp lệ (1..15 ký tự: chữ, số, _, ., -)" >&2
    exit 1
  fi
}

validate_cidr() {
  local cidr="$1"
  if [[ ! "${cidr}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]|[12][0-9]|3[0-2])$ ]]; then
    echo "Lỗi: VPN_SUBNET='${cidr}' không đúng định dạng IPv4 CIDR" >&2
    exit 1
  fi
  local o
  for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
    if (( 10#${o} > 255 )); then
      echo "Lỗi: VPN_SUBNET='${cidr}' có octet vượt quá 255" >&2
      exit 1
    fi
  done
}

detect_wan_iface() {
  command -v ip >/dev/null 2>&1 || return 0
  ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' || true
}

nat_down() {
  local rc=0
  if [[ -f "${FWD_PREV_FILE}" ]]; then
    local prev
    prev="$(tr -d '[:space:]' < "${FWD_PREV_FILE}" 2>/dev/null || true)"
    if [[ "${prev}" != "0" && "${prev}" != "1" ]]; then
      echo "CẢNH BÁO: giá trị trong ${FWD_PREV_FILE} không hợp lệ ('${prev}'); giữ nguyên file và không ghi đè ip_forward." >&2
      rc=1
    elif sysctl -qw "net.ipv4.ip_forward=${prev}" 2>/dev/null; then
      rm -f "${FWD_PREV_FILE}"
    else
      echo "CẢNH BÁO: không thể khôi phục net.ipv4.ip_forward=${prev}; giữ lại ${FWD_PREV_FILE}." >&2
      rc=1
    fi
  fi
  if command -v nft >/dev/null 2>&1; then
    nft delete table ip veilnet 2>/dev/null || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -t nat -D POSTROUTING -j VEILNET_NAT 2>/dev/null || true
    iptables -t nat -F VEILNET_NAT 2>/dev/null || true
    iptables -t nat -X VEILNET_NAT 2>/dev/null || true
    iptables -D FORWARD -j VEILNET_FWD 2>/dev/null || true
    iptables -F VEILNET_FWD 2>/dev/null || true
    iptables -X VEILNET_FWD 2>/dev/null || true
  fi
  return "${rc}"
}

nat_up() {
  validate_iface "VPN_IFACE" "${VPN_IFACE}"
  validate_cidr "${VPN_SUBNET}"
  [[ -z "${WAN_IFACE}" ]] && WAN_IFACE="$(detect_wan_iface)"
  if [[ -z "${WAN_IFACE}" ]]; then
    echo "Lỗi: không dò được card mạng WAN mặc định; hãy truyền WAN_IFACE=<tên_card>" >&2
    exit 1
  fi
  validate_iface "WAN_IFACE" "${WAN_IFACE}"

  if command -v nft >/dev/null 2>&1; then
    nft -f - <<NFT
table ip veilnet {}
delete table ip veilnet
table ip veilnet {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "${VPN_IFACE}" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    oifname "${VPN_IFACE}" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    iifname "${VPN_IFACE}" oifname "${WAN_IFACE}" accept
    iifname "${WAN_IFACE}" oifname "${VPN_IFACE}" ct state established,related accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "${WAN_IFACE}" ip saddr ${VPN_SUBNET} masquerade
  }
}
NFT
    echo "[OK] Đã bật NAT VeilNet qua nftables (vpn: ${VPN_IFACE} ${VPN_SUBNET} -> wan: ${WAN_IFACE})"
  elif command -v iptables >/dev/null 2>&1; then
    iptables -t nat -D POSTROUTING -j VEILNET_NAT 2>/dev/null || true
    iptables -t nat -F VEILNET_NAT 2>/dev/null || true
    iptables -t nat -X VEILNET_NAT 2>/dev/null || true
    iptables -D FORWARD -j VEILNET_FWD 2>/dev/null || true
    iptables -F VEILNET_FWD 2>/dev/null || true
    iptables -X VEILNET_FWD 2>/dev/null || true
    iptables -t nat -N VEILNET_NAT
    iptables -t nat -A VEILNET_NAT -s "${VPN_SUBNET}" -o "${WAN_IFACE}" -j MASQUERADE
    iptables -t nat -A POSTROUTING -j VEILNET_NAT
    iptables -N VEILNET_FWD
    iptables -A VEILNET_FWD -i "${VPN_IFACE}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    iptables -A VEILNET_FWD -o "${VPN_IFACE}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    iptables -A VEILNET_FWD -i "${VPN_IFACE}" -o "${WAN_IFACE}" -j ACCEPT
    iptables -A VEILNET_FWD -i "${WAN_IFACE}" -o "${VPN_IFACE}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -j VEILNET_FWD
    echo "[OK] Đã bật NAT VeilNet qua iptables dự phòng (vpn: ${VPN_IFACE} ${VPN_SUBNET} -> wan: ${WAN_IFACE})"
  else
    echo "Lỗi: hệ thống chưa cài đặt nft hoặc iptables" >&2
    exit 1
  fi
  mkdir -p "${STATE_DIR}"
  [[ ! -f "${FWD_PREV_FILE}" ]] && { sysctl -n net.ipv4.ip_forward 2>/dev/null > "${FWD_PREV_FILE}" || echo 0 > "${FWD_PREV_FILE}"; }
  sysctl -qw net.ipv4.ip_forward=1
}

nat_status() {
  local fwd wan_disp
  fwd="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
  wan_disp="${WAN_IFACE:-$(detect_wan_iface)}"
  echo "ip_forward: ${fwd} | VPN_IFACE: ${VPN_IFACE} | VPN_SUBNET: ${VPN_SUBNET} | WAN_IFACE: ${wan_disp:-không rõ}"
  if command -v iptables >/dev/null 2>&1 && grep -q '^-P FORWARD DROP' < <(iptables -S FORWARD 2>/dev/null); then
    echo "CẢNH BÁO: Chain FORWARD có chính sách -P FORWARD DROP (Docker/ufw/firewalld); gói VPN có thể bị chặn." >&2
  elif command -v nft >/dev/null 2>&1 && grep -Eq 'hook forward .*policy drop' < <(nft list ruleset 2>/dev/null); then
    echo "CẢNH BÁO: Chain hook forward đặt policy drop; gói VPN có thể bị chặn ở bảng khác." >&2
  fi
  if command -v nft >/dev/null 2>&1 && nft list table ip veilnet >/dev/null 2>&1; then
    echo "Trạng thái: ĐANG BẬT (nftables bảng ip veilnet)"
    nft list table ip veilnet
  elif command -v iptables >/dev/null 2>&1 && iptables -t nat -L VEILNET_NAT -n >/dev/null 2>&1; then
    echo "Trạng thái: ĐANG BẬT (iptables dự phòng)"
    iptables -t nat -L VEILNET_NAT -n -v
    iptables -L VEILNET_FWD -n -v
  else
    echo "Trạng thái: ĐANG TẮT (chưa nạp rule NAT của VeilNet)"
  fi
}

case "${ACTION}" in up|down|status) ;; *) usage ;; esac
if [[ ${EUID} -ne 0 ]]; then echo "Lỗi: cần quyền root để chạy '${ACTION}' (hãy dùng sudo)" >&2; exit 1; fi
case "${ACTION}" in
  up) nat_up ;;
  down)
    if nat_down; then
      echo "[OK] Đã gỡ sạch rule NAT và khôi phục trạng thái ip_forward ban đầu."
    else
      echo "[CẢNH BÁO] Đã gỡ rule NAT nhưng chưa khôi phục được net.ipv4.ip_forward." >&2
      exit 1
    fi
    ;;
  status) nat_status ;;
esac
