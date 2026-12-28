// Package e2e chứa kịch bản kiểm thử đầu-cuối (VU-12) chạy trên lab netns
// của Trí (lab/netns-up.sh): một server và các client trong network
// namespace riêng, nối qua NAT giả lập.
//
// Mọi test nằm sau build tag "e2e && linux" và cần quyền root, nên
// `go test ./...` thường (và trên macOS) không chạy chúng. Chạy thật trên
// Linux:
//
//	sudo env "PATH=$PATH" make e2e
//
// Kịch bản hiện có:
//   - TestEncryptedTwoClients: handshake mã hóa, 2 client ping chéo và ping
//     server, payload không lộ trên dây (kiểm bằng tcpdump nếu có).
//   - TestKick: kick và khóa thiết bị cắt phiên trong ≤ 2 s.
//   - TestRekey: rekey mỗi 2 s khi ping liên tục, mất ≤ 1 gói.
//   - TestRoaming: đổi IP nguồn giữa chừng, server học endpoint mới.
//   - TestInitFlood: một IP khác bắn khoảng 10.000 INIT/s, client thật vẫn
//     handshake và ping được (VI-08).
//   - TestInternetViaNAT: NAT bật bằng deploy/nat.sh, đích "Internet" giả lập
//     198.51.100.1 thấy IP nguồn là IP server.
//   - TestServerManagedNAT: server tự bật NAT bằng nat.enabled, dừng server thì
//     rule và ip_forward được dọn, lặp 3 lần.
//   - TestAdminAPIRealClient: client và server thật, điều khiển qua admin API.
//   - TestClientNetworkSwitch: client thật đổi mạng Wi-Fi, 4G, Wi-Fi; tunnel
//     ping lại 10.8.0.1 dưới 20 s (VU-10).
//   - TestFullTunnelRealClient: client thật với routing.mode full ra Internet
//     bằng IP server; ngắt VPN thì route, DNS và IP nguồn về như cũ.
//
// Ba kịch bản cuối chạy cmd/veilnet thật; các kịch bản khác dùng client test tối giản trong package này
// (TestHelperEncryptedClient, tiến trình con trong netns). TestKick và
// TestRoaming dùng server điều khiển (TestHelperControlServer) để gọi thẳng
// server.Core.
//
// Đặt VEILNET_E2E_BIN=<thư mục> để dùng sẵn bin/veilnet-server thay vì build
// lại trong thư mục tạm.
package e2e
