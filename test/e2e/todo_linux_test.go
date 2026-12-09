//go:build e2e && linux

package e2e

import "testing"

// Các kịch bản dưới đây là khung cho VU-12, bật dần khi phần phụ thuộc đã merge.

// TestTwoClientsPing: client-a và client-b (lab: 192.168.101.2, 192.168.102.2)
// cùng kết nối, ping chéo qua IP ảo, và chặn gói có IP nguồn giả.
func TestTwoClientsPing(t *testing.T) {
	t.Skip("TODO VU-12: cần VU-07 (handshake + IP động qua ipam) và VU-08 (định tuyến nhiều client); " +
		"chế độ plaintext chỉ hỗ trợ một client IP tĩnh 10.8.0.2")
}

// TestInternetViaNAT: client full-tunnel `curl` ra ngoài thấy IP server.
func TestInternetViaNAT(t *testing.T) {
	t.Skip("TODO VU-12: cần VU-08 (gói ra ngoài 10.8.0.0/24 ghi vào TUN server) và netcfg NAT của Trí (TR-02); " +
		"lab cần thêm đích 'Internet' giả trong netns (xem đề xuất lab/ trong PR)")
}

// TestKick: admin kick/disable thiết bị, client mất kết nối trong ≤ 2 s và
// handshake sau đó bị từ chối.
func TestKick(t *testing.T) {
	t.Skip("TODO VU-12: cần VU-11 (Kick/DisableDevice realtime + DISCONNECT) và admin API của Trí")
}

// TestRekey: ép REKEY_AFTER_TIME ngắn, ping liên tục không mất gói khi đổi khóa.
func TestRekey(t *testing.T) {
	t.Skip("TODO VU-12: cần VU-07 (handshake mã hóa), VI-07 (rekey) và VU-10 (giữ khóa cũ lúc rekey)")
}

// TestRoaming: đổi địa chỉ eth0 của client-a giữa chừng, tunnel tự chạy lại < 20 s.
func TestRoaming(t *testing.T) {
	t.Skip("TODO VU-12: cần VU-10 (cập nhật endpoint khi roaming) và VH reconnect/keepalive phía client")
}
