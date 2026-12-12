// Package netcfg cấu hình mạng phía server Linux cho VeilNet VPN: bật ip_forward,
// thiết lập NAT (MASQUERADE) và kẹp TCP MSS bằng nftables (dự phòng iptables),
// đảm bảo idempotent và gỡ sạch trạng thái khi tắt máy chủ.
package netcfg
