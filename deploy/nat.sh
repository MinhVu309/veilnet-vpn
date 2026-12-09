#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Error: root privileges required (run with sudo)" >&2
  exit 1
fi

ACTION="${1:-}"
VPN_IFACE="${VPN_IFACE:-veilnet0}"
VPN_SUBNET="${VPN_SUBNET:-10.8.0.0/24}"
WAN_IFACE="${WAN_IFACE:-$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')}"

usage() {
  echo "Usage: sudo $0 {up|down|status}" >&2
  exit 1
}

nat_down() {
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
}

nat_up() {
  if [[ -z "${WAN_IFACE}" ]]; then
    echo "Error: could not detect default WAN interface; set WAN_IFACE explicitly" >&2
    exit 1
  fi

  sysctl -qw net.ipv4.ip_forward=1

  # Reset existing VeilNet rules first to guarantee idempotency
  nat_down

  if command -v nft >/dev/null 2>&1; then
    nft -f - <<NFT
table ip veilnet {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "${VPN_IFACE}" oifname "${WAN_IFACE}" accept
    iifname "${WAN_IFACE}" oifname "${VPN_IFACE}" ct state established,related accept
    iifname "${VPN_IFACE}" tcp flags syn tcp option maxseg size set rt mtu
    oifname "${VPN_IFACE}" tcp flags syn tcp option maxseg size set rt mtu
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "${WAN_IFACE}" ip saddr ${VPN_SUBNET} masquerade
  }
}
NFT
    echo "[OK] VeilNet NAT enabled via nftables (table: veilnet, vpn: ${VPN_IFACE} ${VPN_SUBNET} -> wan: ${WAN_IFACE})"
  elif command -v iptables >/dev/null 2>&1; then
    iptables -t nat -N VEILNET_NAT
    iptables -t nat -A VEILNET_NAT -s "${VPN_SUBNET}" -o "${WAN_IFACE}" -j MASQUERADE
    iptables -t nat -A POSTROUTING -j VEILNET_NAT

    iptables -N VEILNET_FWD
    iptables -A VEILNET_FWD -i "${VPN_IFACE}" -o "${WAN_IFACE}" -j ACCEPT
    iptables -A VEILNET_FWD -i "${WAN_IFACE}" -o "${VPN_IFACE}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A VEILNET_FWD -i "${VPN_IFACE}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    iptables -A VEILNET_FWD -o "${VPN_IFACE}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    iptables -A FORWARD -j VEILNET_FWD
    echo "[OK] VeilNet NAT enabled via iptables fallback (vpn: ${VPN_IFACE} ${VPN_SUBNET} -> wan: ${WAN_IFACE})"
  else
    echo "Error: neither nft nor iptables is installed" >&2
    exit 1
  fi
}

nat_status() {
  local fwd
  fwd="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
  echo "ip_forward: ${fwd} | VPN_IFACE: ${VPN_IFACE} | VPN_SUBNET: ${VPN_SUBNET} | WAN_IFACE: ${WAN_IFACE:-none}"

  if command -v nft >/dev/null 2>&1 && nft list table ip veilnet >/dev/null 2>&1; then
    echo "Status: ACTIVE (nftables table ip veilnet)"
    nft list table ip veilnet
  elif command -v iptables >/dev/null 2>&1 && iptables -t nat -L VEILNET_NAT -n >/dev/null 2>&1; then
    echo "Status: ACTIVE (iptables fallback)"
    iptables -t nat -L VEILNET_NAT -n -v
    iptables -L VEILNET_FWD -n -v
  else
    echo "Status: INACTIVE (no VeilNet NAT rules loaded)"
  fi
}

case "${ACTION}" in
  up)
    nat_up
    ;;
  down)
    nat_down
    echo "[OK] VeilNet NAT rules removed cleanly."
    ;;
  status)
    nat_status
    ;;
  *)
    usage
    ;;
esac
