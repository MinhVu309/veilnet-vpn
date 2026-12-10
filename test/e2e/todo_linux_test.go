//go:build e2e && linux

package e2e

import "testing"

// Kịch bản còn chờ phụ thuộc. Kick, rekey, roaming đã chạy ở
// scenarios_linux_test.go; 2 client + ping chéo ở TestEncryptedTwoClients.

// TestInternetViaNAT: client full-tunnel `curl` ra ngoài thấy IP server.
func TestInternetViaNAT(t *testing.T) {
	t.Skip("TODO VU-12: cần netcfg NAT của Trí (TR-02) bật trong server và đích 'Internet' giả trong lab " +
		"(đề xuất lab/ cho Trí); client test hiện chỉ route 10.8.0.0/24 (split)")
}
