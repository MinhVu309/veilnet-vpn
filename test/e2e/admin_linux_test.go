//go:build e2e && linux

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

const (
	// kickLimit là mục "Xong khi" của VU-11: khóa trên web admin, client mất kết nối trong ≤ 2 s.
	kickLimit = 2 * time.Second

	e2eJWTSecret     = "e2e-jwt-secret-0123456789abcdef01" // #nosec G101 -- secret giả cho lab.
	e2eAdminPassword = "e2e-mat-khau-admin"                // #nosec G101 -- mật khẩu giả cho lab.
	webMarker        = "VeilNetE2E-web-admin"
)

// adminServerConfig sinh server.yaml dùng SQLite thật, bật admin ở IP server
// trong VPN và loopback, web admin lấy từ webDir.
func adminServerConfig(t *testing.T, dir, keyFile, db, webDir string) string {
	t.Helper()
	return writeFile(t, dir, "server-admin.yaml", fmt.Sprintf(`listen: 0.0.0.0:%s
privateKeyFile: %s
tun: { name: %s, mtu: 1400 }
network: 10.8.0.0/24
dns: 1.1.1.1
db: %s
admin:
  listen: [%s:8080, 127.0.0.1:8080]
  endpoint: "%s:%s"
  webDir: %s
`, listenPort, keyFile, tunName, db, serverVIP, serverWANIP, listenPort, webDir))
}

// adminAPI gọi admin API bằng curl trong netns ns, giữ cookie phiên trong jar.
type adminAPI struct {
	t    *testing.T
	ns   string
	base string
	jar  string
}

// call trả mã HTTP và body.
func (a *adminAPI) call(method, path string, body any) (int, []byte) {
	a.t.Helper()
	args := []string{"curl", "-sS", "--max-time", "5", "-b", a.jar, "-c", a.jar, "-X", method,
		"-o", "/dev/stdout", "-w", "\n%{http_code}"}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		args = append(args, "-H", "Content-Type: application/json", "--data-binary", string(b))
	}
	args = append(args, a.base+path)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := runInNetns(ctx, a.ns, args...)
	if err != nil {
		a.t.Fatalf("%s %s: %v\n%s", method, path, err, out)
	}
	i := strings.LastIndex(out, "\n")
	code, err := strconv.Atoi(strings.TrimSpace(out[i+1:]))
	if err != nil {
		a.t.Fatalf("%s %s: không đọc được mã HTTP: %q", method, path, out)
	}
	return code, []byte(out[:i])
}

func (a *adminAPI) must(method, path string, body any, want int, v any) {
	a.t.Helper()
	code, out := a.call(method, path, body)
	if code != want {
		a.t.Fatalf("%s %s = %d, muốn %d: %s", method, path, code, want, out)
	}
	if v != nil {
		if err := json.Unmarshal(out, v); err != nil {
			a.t.Fatalf("%s %s: %v: %s", method, path, err, out)
		}
	}
}

// createAdmin tạo tài khoản quản trị bằng `veilnet-server admin create`.
func createAdmin(t *testing.T, bin, db string) {
	t.Helper()
	cmd := exec.Command(bin, "admin", "create", "--db", db, "--username", "admin") // #nosec G204 -- binary vừa build.
	cmd.Env = append(os.Environ(), "VEILNET_ADMIN_PASSWORD="+e2eAdminPassword)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("admin create: %v\n%s", err, out)
	}
}

// TestAdminAPIRealClient nghiệm thu VU-11 với server thật có admin API, client
// thật (cmd/veilnet) và web admin:
//   - tạo user + thiết bị qua API; client dùng khóa trong veilnet.yaml API sinh ra để kết nối;
//   - từ trong VPN mở http://10.8.0.1:8080 thấy web admin; API liệt kê đúng phiên;
//   - kick qua API: client nhận DISCONNECT và thoát trong ≤ 2 s;
//   - khóa thiết bị (PATCH enabled=false): client đang chạy thoát trong ≤ 2 s,
//     chạy lại cũng không handshake được; mở khóa thì kết nối lại được.
func TestAdminAPIRealClient(t *testing.T) {
	requireLab(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("thiếu curl")
	}
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	client := buildClient(t, root)
	setupLab(t, root)
	dir := t.TempDir()

	srvKey, srvKeyFile := genKeyFile(t, dir, "server.key")
	db := filepath.Join(dir, "veilnet.db")
	createAdmin(t, bin.server, db)
	webDir := filepath.Join(dir, "web-admin")
	if err := os.MkdirAll(webDir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, webDir, "index.html", "<!doctype html><title>"+webMarker+"</title>")

	srv := startInNetns(t, nsServer, "veilnet-server (admin)", "env", "VEILNET_JWT_SECRET="+e2eJWTSecret,
		bin.server, "-c", adminServerConfig(t, dir, srvKeyFile, db, webDir))
	waitLink(t, srv, nsServer, tunName)
	waitLog(t, srv, "admin API đã chạy", startTimeout)

	api := &adminAPI{t: t, ns: nsServer, base: "http://127.0.0.1:8080", jar: filepath.Join(dir, "cookies.txt")}
	api.must("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": e2eAdminPassword}, 200, nil)
	var user struct{ ID string }
	api.must("POST", "/api/v1/users", map[string]string{"fullName": "Client A", "email": "a@lab.test"}, 201, &user)
	var created struct {
		Device       struct{ ID string }
		ClientConfig string
	}
	api.must("POST", "/api/v1/users/"+user.ID+"/devices",
		map[string]string{"name": "client-a", "staticIp": clientAStaticIP}, 201, &created)

	var cc struct {
		Interface struct {
			PrivateKey string `yaml:"privateKey"`
		} `yaml:"interface"`
		Server struct {
			Endpoint  string `yaml:"endpoint"`
			PublicKey string `yaml:"publicKey"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal([]byte(created.ClientConfig), &cc); err != nil {
		t.Fatal(err)
	}
	if cc.Server.Endpoint != serverWANIP+":"+listenPort || cc.Server.PublicKey != crypto.EncodeKey(srvKey.Public) {
		t.Fatalf("veilnet.yaml sai server: %+v", cc.Server)
	}
	// Dùng khóa riêng API sinh ra; routing split để không đổi route/DNS của lab.
	keyFileA := writeFile(t, dir, "client-a.key", cc.Interface.PrivateKey+"\n")

	srvVIP := netip.MustParseAddr(serverVIP)
	connect := func() *proc {
		t.Helper()
		cli := startRealClient(t, client, nsClientA, dir, keyFileA, srvKey.Public)
		waitLink(t, cli, nsClientA, tunName)
		if _, ok := waitTunnel(t, cli, srvVIP, time.Now(), readyTimeout); !ok {
			t.Fatalf("client-a không ping được %s\n%s", srvVIP, cli.out.String())
		}
		return cli
	}
	cli := connect()

	// Web admin mở được từ trong VPN (D09: nghe 10.8.0.1:8080).
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	page, err := runInNetns(ctx, nsClientA, "curl", "-sS", "--max-time", "5", "http://"+serverVIP+":8080/")
	cancel()
	if err != nil || !strings.Contains(page, webMarker) {
		t.Fatalf("http://%s:8080/ không trả web admin: %v\n%s", serverVIP, err, page)
	}

	var sessions struct {
		Items []struct {
			DeviceID  string `json:"deviceId"`
			VirtualIP string `json:"virtualIp"`
		} `json:"items"`
	}
	api.must("GET", "/api/v1/sessions", nil, 200, &sessions)
	if len(sessions.Items) != 1 || sessions.Items[0].DeviceID != created.Device.ID || sessions.Items[0].VirtualIP != clientAStaticIP {
		t.Fatalf("sessions = %+v", sessions)
	}

	t.Run("kick", func(t *testing.T) {
		start := time.Now()
		api.must("POST", "/api/v1/sessions/"+created.Device.ID+"/kick", nil, 204, nil)
		took := waitExit(t, cli, kickLimit)
		t.Logf("kick: client thoát sau %v (API %v)", took.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
	})

	t.Run("khóa thiết bị", func(t *testing.T) {
		cli = connect()
		start := time.Now()
		api.must("PATCH", "/api/v1/devices/"+created.Device.ID, map[string]bool{"enabled": false}, 200, nil)
		took := waitExit(t, cli, kickLimit)
		t.Logf("khóa: client thoát sau %v (API %v)", took.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))

		// Thiết bị bị khóa: chạy lại client cũng không có tunnel.
		blocked := startRealClient(t, client, nsClientA, dir, keyFileA, srvKey.Public)
		if _, ok := waitTunnel(t, blocked, srvVIP, time.Now(), 8*time.Second); ok {
			t.Fatal("thiết bị đã khóa vẫn kết nối được")
		}
		// Client chưa từng handshake được nên thoát với mã lỗi khi nhận SIGINT: không coi là lỗi test.
		_ = blocked.cmd.Process.Signal(os.Interrupt)
		select {
		case <-blocked.done:
		case <-time.After(stopTimeout):
			_ = blocked.cmd.Process.Kill()
			<-blocked.done
		}

		api.must("PATCH", "/api/v1/devices/"+created.Device.ID, map[string]bool{"enabled": true}, 200, nil)
		cli = connect()
		cli.stop(t)
	})

	var audit struct {
		Items []struct{ Action string } `json:"items"`
	}
	api.must("GET", "/api/v1/audit", nil, 200, &audit)
	var kicked bool
	for _, e := range audit.Items {
		kicked = kicked || e.Action == "session.kick"
	}
	if !kicked {
		t.Errorf("audit log thiếu session.kick: %+v", audit.Items)
	}
}
