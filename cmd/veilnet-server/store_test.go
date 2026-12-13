package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/store"
)

var errStoreDown = errors.New("store hỏng")

type brokenStore struct{ store.DeviceStore }

func (brokenStore) GetDeviceByPublicKey(context.Context, [32]byte) (store.Device, error) {
	return store.Device{}, errStoreDown
}

func newFakeDevices(t *testing.T, userEnabled bool, keys ...crypto.KeyPair) *store.FakeStore {
	t.Helper()
	fs := store.NewFakeStore()
	if err := fs.PutUser(store.User{ID: "u1", FullName: "An", Email: "an@example.com", Enabled: userEnabled}); err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		id := "dev-" + string(rune('a'+i))
		if err := fs.PutDevice(store.DeviceRecord{ID: id, UserID: "u1", Name: id, PublicKey: k.Public, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	return fs
}

func TestStoreLookup(t *testing.T) {
	kp, _ := crypto.GenerateKeyPair()
	ctx := context.Background()
	d, err := storeLookup(newFakeDevices(t, true, kp))(ctx, kp.Public)
	if err != nil || d.ID != "dev-a" || !d.Enabled {
		t.Fatalf("thiết bị bật: %+v %v", d, err)
	}
	if d, _ := storeLookup(newFakeDevices(t, false, kp))(ctx, kp.Public); d.Enabled {
		t.Fatal("người dùng bị khóa thì thiết bị phải Enabled = false")
	}
	if _, err := storeLookup(newFakeDevices(t, true))(ctx, kp.Public); !errors.Is(err, server.ErrDeviceNotFound) {
		t.Fatalf("khóa lạ: %v", err)
	}
	if _, err := storeLookup(brokenStore{})(ctx, kp.Public); !errors.Is(err, errStoreDown) {
		t.Fatalf("lỗi store phải giữ nguyên: %v", err)
	}
}

func TestNewInitLimiter(t *testing.T) {
	if _, err := newInitLimiter(config.InitLimit{Rate: 1, Burst: 5, GlobalRate: 10, GlobalBurst: 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := newInitLimiter(config.InitLimit{Rate: 1, Burst: 5, GlobalRate: 10}); !errors.Is(err, crypto.ErrInvalidLimiterConfig) {
		t.Fatalf("err = %v", err)
	}
}

func TestDeviceSourceSQLite(t *testing.T) {
	ctx := context.Background()
	kp, _ := crypto.GenerateKeyPair()
	cfg := &config.Server{DB: filepath.Join(t.TempDir(), "veilnet.db")}
	src, err := deviceSource(ctx, cfg, options{})
	if err != nil {
		t.Fatal(err)
	}
	lookup, closeFn := src.lookup, src.close
	st := src.rec.(*store.SQLiteStore)
	if src.guard == nil || src.admin == nil {
		t.Fatal("guard và admin phải khác nil khi dùng SQLite")
	}
	if !strings.Contains(src.desc, "sqlite") {
		t.Fatalf("desc = %q", src.desc)
	}
	if err := st.CreateUser(ctx, store.User{ID: "u1", FullName: "An", Email: "an@example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDevice(ctx, store.DeviceRecord{ID: "d1", UserID: "u1", Name: "laptop", PublicKey: kp.Public, Enabled: true,
		StaticIP: netip.MustParseAddr("10.8.0.9")}); err != nil {
		t.Fatal(err)
	}
	d, err := lookup(ctx, kp.Public)
	if err != nil || d.ID != "d1" || d.StaticIP != netip.MustParseAddr("10.8.0.9") || !d.Enabled {
		t.Fatalf("lookup: %+v %v", d, err)
	}
	if _, err := lookup(ctx, [32]byte{1}); !errors.Is(err, server.ErrDeviceNotFound) {
		t.Fatalf("khóa lạ: %v", err)
	}
	if err := closeFn(); err != nil {
		t.Fatal(err)
	}

	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.DB = filepath.Join(notDir, "x.db") // cha là file thường
	if _, err := deviceSource(ctx, cfg, options{}); err == nil || !strings.Contains(err.Error(), "mở store") {
		t.Fatalf("DB không mở được phải lỗi: %v", err)
	}
}

// chanTUN là tun.Device trong bộ nhớ cho test.
type chanTUN struct {
	in, out chan []byte
	once    sync.Once
	closed  chan struct{}
}

func newChanTUN() *chanTUN {
	return &chanTUN{in: make(chan []byte, 8), out: make(chan []byte, 8), closed: make(chan struct{})}
}

func (c *chanTUN) Read(b []byte) (int, error) {
	select {
	case p := <-c.in:
		return copy(b, p), nil
	case <-c.closed:
		return 0, os.ErrClosed
	}
}

func (c *chanTUN) Write(p []byte) (int, error) {
	select {
	case c.out <- append([]byte(nil), p...):
		return len(p), nil
	case <-c.closed:
		return 0, os.ErrClosed
	}
}

func (c *chanTUN) Name() string { return "chan0" }
func (c *chanTUN) MTU() int     { return 1400 }
func (c *chanTUN) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

func ipv4Packet(src, dst netip.Addr, payload string) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p))) // #nosec G115 -- gói test nhỏ.
	p[8], p[9] = 64, 1
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	copy(p[20:], payload)
	return p
}

// TestServeEncryptedStoreAndLimiter: handshake thật qua UDP loopback, thiết bị
// tra trong store, phiên ghi vào store, INIT thứ hai bị InitLimiter chặn.
func TestServeEncryptedStoreAndLimiter(t *testing.T) {
	serverKP, _ := crypto.GenerateKeyPair()
	clientKP, _ := crypto.GenerateKeyPair()
	fs := newFakeDevices(t, true, clientKP)
	cfg, err := config.ParseServer(strings.NewReader("privateKeyFile: k\ndb: d\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := newInitLimiter(config.InitLimit{Rate: 0.001, Burst: 1})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dev := newChanTUN()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() {
		done <- serveEncrypted(ctx, cfg, serverKP, storeLookup(fs), fs, limiter, conn, dev, log)
	}()
	stopped := false
	stop := func() error {
		if stopped {
			return nil
		}
		stopped = true
		cancel()
		return <-done
	}
	defer func() { _ = stop() }()

	c, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	read := func() ([]byte, bool) {
		buf := make([]byte, 2048)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := c.Read(buf)
		return buf[:n], err == nil
	}

	ini := crypto.NewInitiator(clientKP, serverKP.Public)
	init, err := ini.CreateInit(7, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(protocol.Encode(init)); err != nil {
		t.Fatal(err)
	}
	b, ok := read()
	if !ok {
		t.Fatal("không nhận RESP")
	}
	msg, err := protocol.Decode(b)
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
	ping := ipv4Packet(tc.VirtualIP, cfg.ServerIP(), "ping-mat")
	ctr, out, err := ci.Seal(make([]byte, protocol.DataHeaderLen), ping)
	if err != nil {
		t.Fatal(err)
	}
	protocol.AppendDataHeader(out[:0], resp.SenderIndex, ctr)
	if _, err := c.Write(out); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-dev.out:
		if !bytes.Equal(got, ping) {
			t.Fatal("TUN nhận sai gói")
		}
	case <-time.After(time.Second):
		t.Fatal("server không ghi gói vào TUN")
	}

	// INIT thứ hai từ cùng IP: bucket burst 1 đã hết nên bị bỏ im lặng.
	init2, err := ini.CreateInit(8, time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(protocol.Encode(init2)); err != nil {
		t.Fatal(err)
	}
	if _, ok := read(); ok {
		t.Fatal("INIT vượt giới hạn vẫn nhận RESP")
	}

	if err := stop(); err != nil {
		t.Fatalf("serveEncrypted: %v", err)
	}
	s, ok := fs.GetSession(1)
	if !ok || s.DeviceID != "dev-a" || s.VirtualIP != tc.VirtualIP || s.EndedAt == nil || s.EndReason != server.ReasonShutdown || s.RxBytes == 0 {
		t.Fatalf("lịch sử phiên: ok=%v %+v", ok, s)
	}
}

// TestServeEncryptedSQLiteReplayAcrossRestart kiểm tra vòng đời đầy đủ của TR-07:
// server dùng SQLiteStore thật ghi phiên, lưu last_handshake_ts và chặn gói INIT phát lại sau khi khởi động lại server.
func TestServeEncryptedSQLiteReplayAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "veilnet.db")
	st1, err := store.OpenSQLiteContext(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	serverKP, _ := crypto.GenerateKeyPair()
	clientKP, _ := crypto.GenerateKeyPair()
	if err := st1.CreateUser(ctx, store.User{
		ID: "u1", FullName: "Bình", Email: "binh@example.com", Enabled: true, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st1.CreateDevice(ctx, store.DeviceRecord{
		ID: "dev-sql", UserID: "u1", Name: "pc", PublicKey: clientKP.Public, Enabled: true, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.ParseServer(strings.NewReader("privateKeyFile: k\ndb: "+dbPath+"\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	startInstance := func(st *store.SQLiteStore) (*net.UDPAddr, func() error) {
		conn, listenErr := net.ListenPacket("udp4", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		dev := newChanTUN()
		runCtx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serveEncryptedWithGuard(runCtx, cfg, serverKP, storeLookup(st), st, store.NewTimestampGuard(st), nil, conn, dev, log, nil)
		}()
		var once sync.Once
		var stopErr error
		return conn.LocalAddr().(*net.UDPAddr), func() error {
			once.Do(func() {
				cancel()
				stopErr = <-done
			})
			return stopErr
		}
	}

	addr1, stop1 := startInstance(st1)
	defer func() { _ = stop1() }()

	c1, err := net.DialUDP("udp4", nil, addr1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()

	ini1 := crypto.NewInitiator(clientKP, serverKP.Public)
	initPkt1, err := ini1.CreateInit(11, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rawInit1 := protocol.Encode(initPkt1)
	if _, err := c1.Write(rawInit1); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c1.Read(buf)
	if err != nil {
		t.Fatalf("không nhận RESP lần 1: %v", err)
	}
	msg1, err := protocol.Decode(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	resp1 := msg1.(*protocol.HandshakeResponse)
	keys1, tc1, err := ini1.ConsumeResponse(resp1)
	if err != nil {
		t.Fatal(err)
	}
	ci1, err := crypto.NewCipher(keys1)
	if err != nil {
		t.Fatal(err)
	}
	ctr, out, err := ci1.Seal(make([]byte, protocol.DataHeaderLen), nil)
	if err != nil {
		t.Fatal(err)
	}
	protocol.AppendDataHeader(out[:0], resp1.SenderIndex, ctr)
	if _, err := c1.Write(out); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	if err := stop1(); err != nil {
		t.Fatalf("stop1: %v", err)
	}
	devRec, err := st1.GetDevice(ctx, "dev-sql")
	if err != nil || len(devRec.LastHandshakeTS) != protocol.TimestampLen {
		t.Fatalf("LastHandshakeTS chưa lưu vào SQLite: rec=%+v err=%v", devRec, err)
	}
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := store.OpenSQLiteContext(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()

	addr2, stop2 := startInstance(st2)
	defer func() { _ = stop2() }()

	c2, err := net.DialUDP("udp4", nil, addr2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()

	if _, err := c2.Write(rawInit1); err != nil {
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := c2.Read(buf); err == nil {
		t.Fatal("gói INIT phát lại sau restart vẫn nhận được RESP")
	}

	ini2 := crypto.NewInitiator(clientKP, serverKP.Public)
	initPkt2, err := ini2.CreateInit(22, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write(protocol.Encode(initPkt2)); err != nil {
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	n2, err := c2.Read(buf)
	if err != nil {
		t.Fatalf("gói INIT mới sau restart phải thành công: %v", err)
	}
	msg2, err := protocol.Decode(buf[:n2])
	if err != nil {
		t.Fatal(err)
	}
	_, tc2, err := ini2.ConsumeResponse(msg2.(*protocol.HandshakeResponse))
	if err != nil || tc2.VirtualIP != tc1.VirtualIP {
		t.Fatalf("ConsumeResponse lần 2: ip=%s (trước %s) err=%v", tc2.VirtualIP, tc1.VirtualIP, err)
	}
	if err := stop2(); err != nil {
		t.Fatalf("stop2: %v", err)
	}
}
