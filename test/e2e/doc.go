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
// Đặt VEILNET_E2E_BIN=<thư mục> để dùng sẵn bin/veilnet-server và bin/veilnet
// thay vì build lại trong thư mục tạm.
package e2e
