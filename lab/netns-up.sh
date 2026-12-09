#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Lỗi: cần chạy với quyền root (ví dụ: sudo $0)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Dọn trạng thái cũ trước để đảm bảo idempotent khi chạy lại nhiều lần
"${SCRIPT_DIR}/netns-down.sh" >/dev/null

# 1. Tạo 3 network namespace
ip netns add server
ip netns add client-a
ip netns add client-b

# 2. Tạo 3 cặp veth nối từ host vào từng namespace (đổi tên thành eth0 bên trong)
ip link add vn-srv-h type veth peer name vn-srv-ns
ip link add vn-ca-h type veth peer name vn-ca-ns
ip link add vn-cb-h type veth peer name vn-cb-ns

ip link set vn-srv-ns netns server
ip link set vn-ca-ns netns client-a
ip link set vn-cb-ns netns client-b

ip netns exec server ip link set vn-srv-ns name eth0
ip netns exec client-a ip link set vn-ca-ns name eth0
ip netns exec client-b ip link set vn-cb-ns name eth0

# 3. Cấu hình IP phía host (đóng vai trò router/NAT và mạng Internet giả lập)
ip addr add 203.0.113.1/24 dev vn-srv-h
ip addr add 192.168.101.1/24 dev vn-ca-h
ip addr add 192.168.102.1/24 dev vn-cb-h
ip addr add 198.51.100.1/32 dev lo 2>/dev/null || true

ip link set vn-srv-h up
ip link set vn-ca-h up
ip link set vn-cb-h up

sysctl -qw net.ipv4.ip_forward=1

# 4. Cấu hình loopback, IP và default gateway cho 3 máy
for ns in server client-a client-b; do
  ip netns exec "${ns}" ip link set lo up
  ip netns exec "${ns}" ip link set eth0 up
done

ip netns exec server ip addr add 203.0.113.10/24 dev eth0
ip netns exec server ip route add default via 203.0.113.1

ip netns exec client-a ip addr add 192.168.101.2/24 dev eth0
ip netns exec client-a ip route add default via 192.168.101.1

ip netns exec client-b ip addr add 192.168.102.2/24 dev eth0
ip netns exec client-b ip route add default via 192.168.102.1

# 5. Giả lập NAT (SNAT/Masquerade) bằng bảng nftables riêng (fallback iptables)
if command -v nft >/dev/null 2>&1 && nft -f - <<'NFT'
table ip veilnet_lab {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname { "vn-srv-h", "vn-ca-h", "vn-cb-h" } accept
    oifname { "vn-srv-h", "vn-ca-h", "vn-cb-h" } accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "vn-srv-h" ip saddr { 192.168.101.0/24, 192.168.102.0/24 } masquerade
  }
}
NFT
then
  NAT_BACKEND="nftables (table veilnet_lab)"
else
  iptables -t nat -A POSTROUTING -s 192.168.101.0/24 -o vn-srv-h -j MASQUERADE
  iptables -t nat -A POSTROUTING -s 192.168.102.0/24 -o vn-srv-h -j MASQUERADE
  NAT_BACKEND="iptables (fallback)"
fi

echo "[OK] Lab 3 máy VeilNet đã sẵn sàng (${NAT_BACKEND}):"
echo "  - server   : 203.0.113.10/24 (gw 203.0.113.1)"
echo "  - client-a : 192.168.101.2/24 (gw 192.168.101.1, sau NAT)"
echo "  - client-b : 192.168.102.2/24 (gw 192.168.102.1, sau NAT)"
