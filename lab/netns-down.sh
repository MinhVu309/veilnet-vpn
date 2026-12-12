#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Lỗi: cần chạy với quyền root (ví dụ: sudo $0)" >&2
  exit 1
fi

for ns in server client-a client-b; do
  if ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "${ns}"; then
    pids="$(ip netns pids "${ns}" 2>/dev/null || true)"
    if [[ -n "${pids}" ]]; then
      kill -TERM ${pids} 2>/dev/null || true
      sleep 0.1
      pids="$(ip netns pids "${ns}" 2>/dev/null || true)"
      [[ -n "${pids}" ]] && kill -KILL ${pids} 2>/dev/null || true
    fi
    ip netns del "${ns}" 2>/dev/null || true
  fi
done

for iface in vn-srv-h vn-ca-h vn-cb-h; do
  ip link del "${iface}" 2>/dev/null || true
done

ip addr del 198.51.100.1/32 dev lo 2>/dev/null || true

if command -v nft >/dev/null 2>&1; then
  nft delete table ip veilnet_lab 2>/dev/null || true
fi

if command -v iptables >/dev/null 2>&1; then
  iptables -t nat -D POSTROUTING -s 192.168.101.0/24 -o vn-srv-h -j MASQUERADE 2>/dev/null || true
  iptables -t nat -D POSTROUTING -s 192.168.102.0/24 -o vn-srv-h -j MASQUERADE 2>/dev/null || true
fi

echo "[OK] Đã dọn sạch lab 3 namespace (server, client-a, client-b)."
