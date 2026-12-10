//go:build e2e && linux

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tên namespace và địa chỉ lấy đúng từ lab/netns-up.sh (TR-01).
const (
	nsServer  = "server"
	nsClientA = "client-a" // client-b dành cho kịch bản 2 client

	serverWANIP = "203.0.113.10" // eth0 trong netns server
	listenPort  = "51900"
	tunName     = "veilnet0"
	serverVIP   = "10.8.0.1" // IP ảo server (.1 của 10.8.0.0/24)

	startTimeout = 10 * time.Second
	stopTimeout  = 5 * time.Second
)

// binaries là đường dẫn hai binary đã build.
type binaries struct {
	server string
	client string
}

// repoRoot trả thư mục gốc repo (go test chạy với cwd = test/e2e).
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("không tìm thấy go.mod ở %s: %v", root, err)
	}
	return root
}

// requireLab bỏ qua test nếu máy không chạy được lab: cần root và các lệnh
// ip, bash, ping.
func requireLab(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("cần root: sudo env \"PATH=$PATH\" make e2e")
	}
	for _, bin := range []string{"ip", "bash", "ping"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("thiếu lệnh %q (cài iproute2, iputils-ping)", bin)
		}
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("không có /dev/net/tun: %v", err)
	}
}

// setupLab dựng lab netns và đăng ký dọn dẹp khi test kết thúc.
func setupLab(t *testing.T, root string) {
	t.Helper()
	up := filepath.Join(root, "lab", "netns-up.sh")
	down := filepath.Join(root, "lab", "netns-down.sh")
	t.Cleanup(func() {
		if out, err := exec.Command("bash", down).CombinedOutput(); err != nil { // #nosec G204 -- script cố định trong repo.
			t.Errorf("netns-down.sh: %v\n%s", err, out)
		}
	})
	if out, err := exec.Command("bash", up).CombinedOutput(); err != nil { // #nosec G204 -- script cố định trong repo.
		t.Fatalf("netns-up.sh: %v\n%s", err, out)
	}
}

// buildBinaries build veilnet-server và veilnet vào thư mục tạm, hoặc dùng
// thư mục VEILNET_E2E_BIN nếu có.
func buildBinaries(t *testing.T, root string) binaries {
	t.Helper()
	if dir := os.Getenv("VEILNET_E2E_BIN"); dir != "" {
		b := binaries{server: filepath.Join(dir, "veilnet-server"), client: filepath.Join(dir, "veilnet")}
		for _, p := range []string{b.server, b.client} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("VEILNET_E2E_BIN: %v", err)
			}
		}
		return b
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("không thấy lệnh go trong PATH (chạy qua sudo thì dùng: sudo env \"PATH=$PATH\" ...): %v", err)
	}
	dir := t.TempDir()
	cmd := exec.Command(goBin, "build", "-o", dir+string(os.PathSeparator), "./cmd/veilnet-server", "./cmd/veilnet") // #nosec G204 -- đối số cố định.
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return binaries{server: filepath.Join(dir, "veilnet-server"), client: filepath.Join(dir, "veilnet")}
}

// writeFile ghi file cấu hình tạm và trả đường dẫn.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// serverConfig sinh server.yaml tạm. privateKeyFile và db chỉ để qua bước
// kiểm tra cấu hình; chế độ --insecure-plain không đọc chúng.
func serverConfig(t *testing.T, dir string) string {
	t.Helper()
	return writeFile(t, dir, "server.yaml", fmt.Sprintf(`listen: 0.0.0.0:%s
privateKeyFile: %s
tun: { name: %s, mtu: 1400 }
network: 10.8.0.0/24
dns: 1.1.1.1
db: %s
`, listenPort, filepath.Join(dir, "server.key.unused"), tunName, filepath.Join(dir, "veilnet.db.unused")))
}

// clientConfig sinh veilnet.yaml tạm cho client plaintext (IP ảo cố định
// 10.8.0.2 trong client.RunPlain).
func clientConfig(t *testing.T, dir, name string) string {
	t.Helper()
	return writeFile(t, dir, name, fmt.Sprintf(`interface: { name: %s, privateKey: "" }
server: { endpoint: "%s:%s", publicKey: "" }
routing: { mode: split, splitRoutes: [10.8.0.0/24] }
keepaliveSeconds: 15
killSwitch: false
`, tunName, serverWANIP, listenPort))
}

// syncBuffer gom output của tiến trình con, an toàn khi đọc lúc nó đang chạy.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// proc là một tiến trình chạy trong netns.
type proc struct {
	name  string
	cmd   *exec.Cmd
	out   *syncBuffer
	stdin io.WriteCloser // chỉ có khi tạo bằng startInNetnsStdin
	done  chan struct{}
	err   error
}

// startInNetns chạy argv trong netns ns. t.Cleanup gửi SIGINT, chờ tối đa
// stopTimeout rồi mới SIGKILL, và in log tiến trình.
func startInNetns(t *testing.T, ns, name string, argv ...string) *proc {
	t.Helper()
	return startProc(t, ns, name, false, argv...)
}

// startInNetnsStdin như startInNetns nhưng giữ pipe stdin của tiến trình
// (p.stdin) để gửi lệnh; pipe được đóng trước khi dừng tiến trình.
func startInNetnsStdin(t *testing.T, ns, name string, argv ...string) *proc {
	t.Helper()
	return startProc(t, ns, name, true, argv...)
}

func startProc(t *testing.T, ns, name string, withStdin bool, argv ...string) *proc {
	t.Helper()
	args := append([]string{"netns", "exec", ns}, argv...)
	p := &proc{name: name, out: &syncBuffer{}, done: make(chan struct{})}
	p.cmd = exec.Command("ip", args...) // #nosec G204 -- binary do test tự build, đối số cố định.
	p.cmd.Stdout = p.out
	p.cmd.Stderr = p.out
	if withStdin {
		// StdinPipe (pipe của hệ điều hành) thay vì io.Pipe: Wait không phải chờ
		// goroutine chép stdin, nên không treo khi tiến trình con thoát trước.
		w, err := p.cmd.StdinPipe()
		if err != nil {
			t.Fatalf("stdin %s: %v", name, err)
		}
		p.stdin = w
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("chạy %s: %v", name, err)
	}
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		if p.stdin != nil {
			_ = p.stdin.Close()
		}
		p.stop(t)
		t.Logf("--- log %s ---\n%s", name, p.out.String())
	})
	return p
}

// exited báo tiến trình đã thoát chưa.
func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// stop dừng tiến trình sạch sẽ: SIGINT (cả hai binary bắt qua
// signal.NotifyContext), quá hạn thì SIGKILL.
func (p *proc) stop(t *testing.T) {
	t.Helper()
	if p.exited() {
		return
	}
	_ = p.cmd.Process.Signal(os.Interrupt)
	select {
	case <-p.done:
		if p.err != nil {
			t.Errorf("%s thoát với lỗi sau SIGINT: %v", p.name, p.err)
		}
	case <-time.After(stopTimeout):
		_ = p.cmd.Process.Kill()
		<-p.done
		t.Errorf("%s không dừng sau %v kể từ SIGINT, đã SIGKILL", p.name, stopTimeout)
	}
}

// waitLink chờ interface dev xuất hiện trong netns ns (tiến trình p đã mở TUN).
func waitLink(t *testing.T, p *proc, ns, dev string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	for {
		if p.exited() {
			t.Fatalf("%s thoát sớm: %v\n%s", p.name, p.err, p.out.String())
		}
		if exec.CommandContext(ctx, "ip", "-n", ns, "link", "show", dev).Run() == nil { // #nosec G204 -- đối số cố định.
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("hết %v chờ %s trong netns %s\n%s", startTimeout, dev, ns, p.out.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// runInNetns chạy một lệnh ngắn trong netns, trả output gộp.
func runInNetns(ctx context.Context, ns string, argv ...string) (string, error) {
	args := append([]string{"netns", "exec", ns}, argv...)
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput() // #nosec G204 -- đối số do test cố định.
	if err != nil {
		return string(out), fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
	}
	return string(out), nil
}
