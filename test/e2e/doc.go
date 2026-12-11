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
// Kịch bản hiện có: TestPlainPing (M1, --insecure-plain),
// TestEncryptedTwoClients (M2: handshake mã hóa, 2 client, ping chéo, kiểm
// payload không lộ trên dây bằng tcpdump nếu có), TestKick (kick/disable cắt
// ≤ 2 s), TestRekey (rekey mỗi 2 s khi ping liên tục, mất ≤ 1 gói) và
// TestRoaming (đổi IP nguồn giữa chừng, server học endpoint mới). Client mã
// hóa dùng client test tối giản trong package này (TestHelperEncryptedClient
// chạy như tiến trình con trong netns) tới khi client thật VH-04 vào main.
// TestKick và TestRoaming dùng server điều khiển (TestHelperControlServer)
// vì binary server chưa có admin API để kick hay xem phiên từ ngoài.
//
// Đặt VEILNET_E2E_BIN=<thư mục> để dùng sẵn bin/veilnet-server và bin/veilnet
// thay vì build lại trong thư mục tạm.
package e2e
