//go:build e2e && linux

package e2e

import "testing"

// Các kịch bản dưới đây là khung cho VU-12, bật dần khi phần phụ thuộc đã merge.
// Kịch bản 2 client + ping chéo đã chạy ở TestEncryptedTwoClients.

// TestInternetViaNAT: client full-tunnel `curl` ra ngoài thấy IP server.
func TestInternetViaNAT(t *testing.T) {
	t.Skip("TODO VU-12: cần netcfg NAT của Trí (TR-02) bật trong server và đích 'Internet' giả trong lab " +
		"(đề xuất lab/ cho Trí); client test hiện chỉ route 10.8.0.0/24 (split)")
}

// TestKick: admin kick/disable thiết bị, client mất kết nối trong ≤ 2 s và
// handshake sau đó bị từ chối.
func TestKick(t *testing.T) {
	t.Skip("TODO VU-12: server chưa nối admin API (Core.Kick/DisableDevice) vào tiến trình chạy thật, " +
		"test chưa có đường gọi kick từ ngoài; client test đã thoát khi nhận DISCONNECT")
}

// TestRekey: ép REKEY_AFTER_TIME ngắn, ping liên tục không mất gói khi đổi khóa.
func TestRekey(t *testing.T) {
	t.Skip("TODO VU-12: client test chưa rekey; chờ client thật VH-04 (#39) và VI-07 phía client, " +
		"server cần cờ/cấu hình rút ngắn REKEY_AFTER_TIME cho lab")
}

// TestRoaming: đổi địa chỉ eth0 của client-a giữa chừng, tunnel tự chạy lại < 20 s.
func TestRoaming(t *testing.T) {
	t.Skip("TODO VU-12: cần client thật VH-04 (#39) có keepalive/reconnect; " +
		"đổi IP eth0 trong netns client-a đụng lab/ của Trí (cần thêm subnet thứ hai)")
}
