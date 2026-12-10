//go:build e2e && linux

package e2e

import (
	"context"
	"testing"
	"time"
)

// TestPlainPing là mốc M1 chạy tự động: server --insecure-plain trong netns
// server, client --insecure-plain trong netns client-a (sau NAT), rồi
// client-a ping IP ảo server 10.8.0.1 qua tunnel.
func TestPlainPing(t *testing.T) {
	requireLab(t)
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	setupLab(t, root) // đăng ký dọn lab trước, nên lab bị xóa SAU khi tiến trình đã dừng
	dir := t.TempDir()

	srv := startInNetns(t, nsServer, "veilnet-server",
		bin.server, "-c", serverConfig(t, dir), "--insecure-plain", "-v")
	waitLink(t, srv, nsServer, tunName)

	cli := startInNetns(t, nsClientA, "veilnet (client-a)",
		bin.client, "up", "-c", clientConfig(t, dir, "client-a.yaml"), "--insecure-plain")
	waitLink(t, cli, nsClientA, tunName)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// -w 10: ping chỉ trả 0 khi nhận đủ 3 reply trước hạn.
	out, err := runInNetns(ctx, nsClientA, "ping", "-n", "-c", "3", "-w", "10", serverVIP)
	if err != nil {
		t.Fatalf("ping %s từ client-a qua tunnel thất bại: %v\n%s", serverVIP, err, out)
	}
	t.Logf("ping qua tunnel:\n%s", out)
}
