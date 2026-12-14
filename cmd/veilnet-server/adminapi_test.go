package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/store"
)

const (
	testJWTSecret     = "0123456789abcdef0123456789abcdef" // #nosec G101 -- secret giả cho test.
	testAdminPassword = "mat-khau-admin-test"              // #nosec G101 -- mật khẩu giả cho test.
)

// freeTCPPort lấy một cổng TCP trống trên loopback.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// adminClient gọi admin API bằng cookie phiên như web admin.
type adminClient struct {
	t    *testing.T
	base string
	hc   *http.Client
}

func (c *adminClient) do(method, path string, body any, wantCode int) []byte {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	if resp.StatusCode != wantCode {
		c.t.Fatalf("%s %s = %d, muốn %d: %s", method, path, resp.StatusCode, wantCode, out)
	}
	return out
}

// TestServeEncryptedWithAdmin: admin API chạy chung tiến trình với server mã
// hóa. Tạo user + thiết bị qua API, client dùng cấu hình API sinh ra để
// handshake, API thấy phiên, kick qua API thì client nhận DISCONNECT ngay.
func TestServeEncryptedWithAdmin(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLiteContext(ctx, filepath.Join(t.TempDir(), "veilnet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	hash, err := store.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAdmin(ctx, store.Admin{ID: "adm1", Username: "admin", PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpAddr := conn.LocalAddr().(*net.UDPAddr)
	adminPort := freeTCPPort(t)
	yml := fmt.Sprintf("privateKeyFile: k\ndb: d\nadmin: {listen: [127.0.0.1:%d], endpoint: %q}\n", adminPort, udpAddr.String())
	cfg, err := config.ParseServer(strings.NewReader(yml), func(k string) (string, bool) {
		return testJWTSecret, k == config.EnvJWTSecret
	})
	if err != nil {
		t.Fatal(err)
	}
	serverKP, _ := crypto.GenerateKeyPair()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	startAdmin := newAdminStarter(cfg, st, serverKP.Public, log)
	if startAdmin == nil {
		t.Fatal("có store và JWT secret thì phải bật admin")
	}

	dev := newChanTUN()
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- serveEncryptedWithGuard(runCtx, cfg, serverKP, storeLookup(st), st, store.NewTimestampGuard(st), nil, conn, dev, log, startAdmin)
	}()
	var once sync.Once
	var stopErr error
	stop := func() error {
		once.Do(func() { cancel(); stopErr = <-done })
		return stopErr
	}
	defer func() { _ = stop() }()

	jar, _ := cookiejar.New(nil)
	ac := &adminClient{t: t, base: fmt.Sprintf("http://127.0.0.1:%d", adminPort), hc: &http.Client{Jar: jar, Timeout: 5 * time.Second}}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := ac.hc.Get(ac.base + "/api/v1/health")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("admin API không lên: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	ac.do(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": testAdminPassword}, http.StatusOK)
	var user struct{ ID string }
	if err := json.Unmarshal(ac.do(http.MethodPost, "/api/v1/users", map[string]string{"fullName": "An", "email": "an@example.com"}, http.StatusCreated), &user); err != nil || user.ID == "" {
		t.Fatalf("tạo user: %+v %v", user, err)
	}
	var created struct {
		Device       struct{ ID string }
		ClientConfig string
	}
	if err := json.Unmarshal(ac.do(http.MethodPost, "/api/v1/users/"+user.ID+"/devices", map[string]string{"name": "laptop"}, http.StatusCreated), &created); err != nil {
		t.Fatal(err)
	}
	var clientCfg struct {
		Interface struct {
			PrivateKey string `yaml:"privateKey"`
		} `yaml:"interface"`
		Server struct {
			Endpoint  string `yaml:"endpoint"`
			PublicKey string `yaml:"publicKey"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal([]byte(created.ClientConfig), &clientCfg); err != nil {
		t.Fatal(err)
	}
	if clientCfg.Server.Endpoint != udpAddr.String() || clientCfg.Server.PublicKey != crypto.EncodeKey(serverKP.Public) {
		t.Fatalf("veilnet.yaml sai endpoint/publicKey: %+v", clientCfg.Server)
	}
	var clientKP crypto.KeyPair
	if clientKP.Private, err = crypto.ParseKey(clientCfg.Interface.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if clientKP.Public, err = crypto.PublicKeyFromPrivate(clientKP.Private); err != nil {
		t.Fatal(err)
	}

	// Client handshake bằng khóa trong cấu hình admin sinh ra.
	c, err := net.DialUDP("udp4", nil, udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ini := crypto.NewInitiator(clientKP, serverKP.Public)
	init, err := ini.CreateInit(11, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(protocol.Encode(init)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("không nhận RESP: %v", err)
	}
	msg, err := protocol.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	resp := msg.(*protocol.HandshakeResponse)
	keys, tc, err := ini.ConsumeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	ci, err := crypto.NewCipher(keys)
	if err != nil {
		t.Fatal(err)
	}
	// Gói DATA đầu tiên xác nhận phiên (server chỉ coi phiên là trực tuyến từ đây).
	ping := ipv4Packet(tc.VirtualIP, cfg.ServerIP(), "ping")
	ctr, out, err := ci.Seal(make([]byte, protocol.DataHeaderLen), ping)
	if err != nil {
		t.Fatal(err)
	}
	protocol.AppendDataHeader(out[:0], resp.SenderIndex, ctr)
	if _, err := c.Write(out); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dev.out:
	case <-time.After(2 * time.Second):
		t.Fatal("server không ghi gói vào TUN")
	}

	var sessions struct {
		Items []struct {
			DeviceID string `json:"deviceId"`
			UserID   string `json:"userId"`
		} `json:"items"`
	}
	if err := json.Unmarshal(ac.do(http.MethodGet, "/api/v1/sessions", nil, http.StatusOK), &sessions); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != 1 || sessions.Items[0].DeviceID != created.Device.ID || sessions.Items[0].UserID != user.ID {
		t.Fatalf("sessions = %+v", sessions)
	}

	// Kick qua API: client phải nhận DISCONNECT ngay (VU-11: ≤ 2 s).
	kickAt := time.Now()
	ac.do(http.MethodPost, "/api/v1/sessions/"+created.Device.ID+"/kick", nil, http.StatusNoContent)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = c.Read(buf)
	if err != nil {
		t.Fatalf("không nhận DISCONNECT sau kick: %v", err)
	}
	msg, err = protocol.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	d, ok := msg.(*protocol.Data)
	if !ok {
		t.Fatalf("gói sau kick = %T, muốn DATA", msg)
	}
	pt, err := ci.Open(nil, d.Counter, d.Ciphertext)
	if err != nil || !bytes.Equal(pt, []byte{0x00, 0x01}) {
		t.Fatalf("DISCONNECT sai: %x %v", pt, err)
	}
	if took := time.Since(kickAt); took > 2*time.Second {
		t.Fatalf("DISCONNECT tới sau %s", took)
	}
	if err := json.Unmarshal(ac.do(http.MethodGet, "/api/v1/sessions", nil, http.StatusOK), &sessions); err != nil || len(sessions.Items) != 0 {
		t.Fatalf("sau kick vẫn còn phiên: %+v %v", sessions, err)
	}

	// Web admin được phục vụ ở "/".
	if page := ac.do(http.MethodGet, "/", nil, http.StatusOK); !bytes.Contains(page, []byte("VeilNet Admin")) {
		t.Fatalf("trang / không phải web admin: %.80s", page)
	}

	if err := stop(); err != nil {
		t.Fatalf("serveEncryptedWithGuard: %v", err)
	}
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", adminPort), 200*time.Millisecond); err == nil {
		t.Fatal("admin API vẫn nghe sau khi server dừng")
	}
}

func TestNewAdminStarterDisabled(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := config.ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLiteContext(context.Background(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if newAdminStarter(cfg, st, [32]byte{}, log) != nil {
		t.Fatal("thiếu JWT secret thì không bật admin")
	}
	cfg.Admin.JWTSecret = testJWTSecret
	if newAdminStarter(cfg, nil, [32]byte{}, log) != nil {
		t.Fatal("chạy --peers (không store) thì không bật admin")
	}
}

func TestWebFS(t *testing.T) {
	if f, err := webFS(""); f != nil || err != nil {
		t.Fatalf("webDir trống: %v %v", f, err)
	}
	dir := t.TempDir()
	if _, err := webFS(dir); err == nil {
		t.Fatal("thiếu index.html phải lỗi")
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>dist</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := webFS(dir)
	if err != nil || f == nil {
		t.Fatalf("webDir hợp lệ: %v", err)
	}
}

func TestServeAdminListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	busy := ln.Addr().(*net.TCPAddr).AddrPort()
	free := freeTCPPort(t)
	yml := fmt.Sprintf("privateKeyFile: k\ndb: d\nadmin: {listen: [127.0.0.1:%d, %s]}\n", free, busy)
	cfg, err := config.ParseServer(strings.NewReader(yml), func(k string) (string, bool) {
		return testJWTSecret, k == config.EnvJWTSecret
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLiteContext(context.Background(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	start := newAdminStarter(cfg, st, [32]byte{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := start(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "admin: nghe") {
		t.Fatalf("cổng bận phải lỗi: %v", err)
	}
	// Listener đã mở trước đó phải được đóng lại.
	ln2, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", free))
	if err != nil {
		t.Fatalf("listener đầu chưa được đóng: %v", err)
	}
	_ = ln2.Close()
}
