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
// Kịch bản hiện có: TestEncryptedTwoClients (M2: handshake mã hóa, 2 client,
// ping chéo và ping server, kiểm payload không lộ trên dây bằng tcpdump nếu
// có), TestKick (kick/disable cắt ≤ 2 s), TestRekey (rekey mỗi 2 s khi
// ping liên tục, mất ≤ 1 gói),
// TestRoaming (đổi IP nguồn giữa chừng, server học endpoint mới),
// TestInternetViaNAT (bật NAT bằng deploy/nat.sh, ping "Internet" giả lập
// 198.51.100.1 và kiểm đích thấy IP nguồn là IP server) và TestInitFlood
// (một IP khác bắn ~10.000 INIT/s, client thật vẫn handshake và ping được,
// nghiệm thu VI-08 phía server) và TestServerManagedNAT (server tự bật NAT bằng
// nat.enabled, không dùng nat.sh: ping "Internet" và ping đủ MTU, đích thấy IP
// nguồn là IP server, dừng server thì rule và ip_forward được dọn/khôi phục, lặp
// 3 lần) và TestClientNetworkSwitch (VU-10: client thật cmd/veilnet đổi
// mạng Wi-Fi → 4G → Wi-Fi, IP và gateway khác hẳn, tunnel phải ping lại
// 10.8.0.1 dưới 20 s và client khác vẫn tới được IP ảo tĩnh của nó). Client mã
// hóa dùng client test tối giản trong package này (TestHelperEncryptedClient
// chạy như tiến trình con trong netns) tới khi client thật VH-04 vào main.
// TestKick và TestRoaming dùng server điều khiển (TestHelperControlServer)
// vì binary server chưa có admin API để kick hay xem phiên từ ngoài.
//
// Đặt VEILNET_E2E_BIN=<thư mục> để dùng sẵn bin/veilnet-server thay vì build
// lại trong thư mục tạm.
package e2e
