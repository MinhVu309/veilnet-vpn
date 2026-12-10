package crypto

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
)

// Vector từ docs/protocol.md mục 4.9.
const (
	vecInit = "010000004433221134e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847622ec83babc6cf3f39b4a9c15cbf17703ff98b14fc6d9af44c3ac976f12bc402cf3738d16f28db97cffcfdb88a647c794a6e9d76b5c64d7221e7278984ef78f297724e99879bc7d03eb00537711752ee6e5b2fcfc40eba3856abb69000000000000000000000000000000000"
	vecResp = "02000000887766554433221179a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a2fd252296611487e7fed9a868b2b3e793642a49e4cd5db229eda7497e5f7cb5133500d99e301d239d24a0ce58dcc265b00000000000000000000000000000000"
	vecI2R  = "179220b06d30f6a9702894a4eaaf5a0d8344ea070d05f4f956390d71b8bcfd03"
	vecR2I  = "4686c2626f46ef73b7afd53fe8f9f1eb7ed13a7f0f11c7ba9aad6d54c44e0165"
	vecTime = "2026-12-13T00:00:00Z"
)

func seqKey(start byte) (k [32]byte) {
	for i := range k {
		k[i] = start + byte(i)
	}
	return k
}

func keyPairFrom(t *testing.T, private [32]byte) KeyPair {
	t.Helper()
	pub, err := PublicKeyFromPrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	return KeyPair{Private: private, Public: pub}
}

func fixedEphemeral(kp KeyPair) func() (KeyPair, error) {
	return func() (KeyPair, error) { return kp, nil }
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testConfig() protocol.TunnelConfig {
	return protocol.TunnelConfig{
		VirtualIP:        netip.MustParseAddr("10.8.0.2"),
		PrefixLen:        24,
		FullTunnel:       true,
		MTU:              1400,
		DNS:              netip.MustParseAddr("1.1.1.1"),
		KeepaliveSeconds: 15,
	}
}

type env struct {
	client, server KeyPair
	init           *Initiator
	resp           *Responder
	now            time.Time
	enabled        bool
	known          bool
	guard          *MemoryTimestamps
	lookups        atomic.Int32
}

// newEnv dựng client và server với khóa cố định của test vector.
func newEnv(t *testing.T) *env {
	t.Helper()
	now, err := time.Parse(time.RFC3339, vecTime)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		client:  keyPairFrom(t, seqKey(0x10)),
		server:  keyPairFrom(t, seqKey(0x20)),
		now:     now,
		enabled: true,
		known:   true,
		guard:   NewMemoryTimestamps(),
	}
	e.init = NewInitiator(e.client, e.server.Public)
	e.init.newEphemeral = fixedEphemeral(keyPairFrom(t, seqKey(0x30)))
	e.resp = NewResponder(e.server, func(pub [32]byte) (string, bool, error) {
		e.lookups.Add(1)
		if !e.known || pub != e.client.Public {
			return "", false, ErrUnknownPeer
		}
		return "dev-1", e.enabled, nil
	}, e.guard)
	e.resp.now = func() time.Time { return e.now }
	e.resp.newEphemeral = fixedEphemeral(keyPairFrom(t, seqKey(0x40)))
	return e
}

func TestHandshakeVector(t *testing.T) {
	e := newEnv(t)
	init, err := e.init.CreateInit(0x11223344, e.now)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(protocol.Encode(init)); got != vecInit {
		t.Fatalf("INIT khác vector:\n got %s\nwant %s", got, vecInit)
	}

	pending, err := e.resp.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if pending.DeviceID != "dev-1" || pending.ClientPublic != e.client.Public {
		t.Fatalf("Pending sai: %+v", pending)
	}
	resp, serverKeys, err := e.resp.CreateResponse(pending, 0x55667788, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(protocol.Encode(resp)); got != vecResp {
		t.Fatalf("RESP khác vector:\n got %s\nwant %s", got, vecResp)
	}

	clientKeys, cfg, err := e.init.ConsumeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if cfg != testConfig() {
		t.Fatalf("TunnelConfig sai: %+v", cfg)
	}
	i2r, r2i := mustHex(t, vecI2R), mustHex(t, vecR2I)
	if string(clientKeys.Send[:]) != string(i2r) || string(clientKeys.Recv[:]) != string(r2i) {
		t.Fatal("khóa client khác vector")
	}
	if clientKeys.Send != serverKeys.Recv || clientKeys.Recv != serverKeys.Send {
		t.Fatal("khóa hai phía không đảo chiều khớp nhau")
	}

	// DATA đầu tiên của vector: keepalive và gói 45 00 00 14, mỗi trường hợp một cipher mới.
	for _, tc := range []struct{ name, plain, want string }{
		{"keepalive", "", "1b413831e517875646c2f86d78ab576f"},
		{"ip", "45000014", "2fb5b2e5dcd00d17eb895f239de2dcf2a7e61829"},
	} {
		c, err := NewCipher(clientKeys)
		if err != nil {
			t.Fatal(err)
		}
		counter, out, err := c.Seal(nil, mustHex(t, tc.plain))
		if err != nil || counter != 0 {
			t.Fatalf("%s: counter=%d err=%v", tc.name, counter, err)
		}
		if hex.EncodeToString(out) != tc.want {
			t.Fatalf("%s: got %x want %s", tc.name, out, tc.want)
		}
		sc, err := NewCipher(serverKeys)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := sc.Open(nil, 0, out)
		if err != nil || hex.EncodeToString(plain) != tc.plain {
			t.Fatalf("%s: server giải mã sai: %x %v", tc.name, plain, err)
		}
	}
}

func TestHandshakeRandomKeys(t *testing.T) {
	client, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	server, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ini := NewInitiator(client, server.Public)
	rsp := NewResponder(server, func(pub [32]byte) (string, bool, error) {
		if pub != client.Public {
			return "", false, ErrUnknownPeer
		}
		return "d", true, nil
	}, NewMemoryTimestamps())

	init, err := ini.CreateInit(7, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, err := rsp.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	resp, sk, err := rsp.CreateResponse(p, 9, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	ck, _, err := ini.ConsumeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if ck.Send != sk.Recv || ck.Recv != sk.Send || ck.Send == ck.Recv {
		t.Fatal("khóa phiên không khớp")
	}
}

func TestInitFailures(t *testing.T) {
	cases := []struct {
		name  string
		setup func(e *env)
		want  error
	}{
		{"khóa server sai", func(e *env) {
			e.init = NewInitiator(e.client, keyPairFrom(t, seqKey(0x70)).Public)
		}, ErrBadMAC},
		{"client lạ", func(e *env) { e.known = false }, ErrUnknownPeer},
		{"client bị khóa", func(e *env) { e.enabled = false }, ErrPeerDisabled},
		{"timestamp tương lai xa", func(e *env) { e.now = e.now.Add(-3 * time.Minute) }, ErrBadTimestamp},
		{"timestamp quá cũ khi chưa có lastTS", func(e *env) { e.now = e.now.Add(3 * time.Minute) }, ErrBadTimestamp},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			clientNow := e.now
			tc.setup(e)
			init, err := e.init.CreateInit(1, clientNow)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.resp.ConsumeInit(init); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestInitReplayed(t *testing.T) {
	e := newEnv(t)
	init, err := e.init.CreateInit(1, e.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.resp.ConsumeInit(init); err != nil {
		t.Fatal(err)
	}
	if _, err := e.resp.ConsumeInit(init); !errors.Is(err, ErrReplayedHandshake) {
		t.Fatalf("INIT phát lại: %v", err)
	}
	// INIT mới (timestamp lớn hơn) vẫn được nhận.
	init2, err := e.init.CreateInit(2, e.now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.resp.ConsumeInit(init2); err != nil {
		t.Fatalf("INIT mới: %v", err)
	}
}

func TestInitTamperEveryByte(t *testing.T) {
	e := newEnv(t)
	init, err := e.init.CreateInit(0x11223344, e.now)
	if err != nil {
		t.Fatal(err)
	}
	raw := protocol.Encode(init)
	// mac2 (byte 132..147) được bỏ qua ở v1.0 nên không tính.
	for i := 0; i < protocol.InitMAC2Offset; i++ {
		bad := append([]byte(nil), raw...)
		bad[i] ^= 0x01
		msg, err := protocol.Decode(bad)
		if err != nil {
			continue // gói bị từ chối ngay ở tầng protocol
		}
		fresh := newEnv(t)
		if _, err := fresh.resp.ConsumeInit(msg.(*protocol.HandshakeInit)); err == nil {
			t.Fatalf("sửa byte %d của INIT vẫn được nhận", i)
		}
	}
	// mac2 bị bỏ qua.
	bad := append([]byte(nil), raw...)
	bad[protocol.InitMAC2Offset] = 0xff
	msg, err := protocol.Decode(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newEnv(t).resp.ConsumeInit(msg.(*protocol.HandshakeInit)); err != nil {
		t.Fatalf("mac2 phải bị bỏ qua: %v", err)
	}
}

func TestRespTamperEveryByte(t *testing.T) {
	base := func() (*env, []byte) {
		e := newEnv(t)
		init, err := e.init.CreateInit(0x11223344, e.now)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.resp.ConsumeInit(init)
		if err != nil {
			t.Fatal(err)
		}
		resp, _, err := e.resp.CreateResponse(p, 0x55667788, testConfig())
		if err != nil {
			t.Fatal(err)
		}
		return e, protocol.Encode(resp)
	}
	_, raw := base()
	for i := 0; i < protocol.RespMAC2Offset; i++ {
		e, _ := base()
		bad := append([]byte(nil), raw...)
		bad[i] ^= 0x01
		msg, err := protocol.Decode(bad)
		if err != nil {
			continue
		}
		if _, _, err := e.init.ConsumeResponse(msg.(*protocol.HandshakeResponse)); err == nil {
			t.Fatalf("sửa byte %d của RESP vẫn được nhận", i)
		}
	}
}

func TestResponseWrongIndexKeepsPending(t *testing.T) {
	e := newEnv(t)
	init, _ := e.init.CreateInit(0x11223344, e.now)
	p, err := e.resp.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := e.resp.CreateResponse(p, 0x55667788, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	bogus := *resp
	bogus.ReceiverIndex = 1
	if _, _, err := e.init.ConsumeResponse(&bogus); !errors.Is(err, ErrInvalidIndex) {
		t.Fatalf("receiver_idx lạ: %v", err)
	}
	// RESP giả không làm mất trạng thái chờ: RESP thật vẫn xong.
	if _, _, err := e.init.ConsumeResponse(resp); err != nil {
		t.Fatalf("RESP thật sau RESP giả: %v", err)
	}
	// Đã hoàn tất: dùng lại RESP thì lỗi trạng thái.
	if _, _, err := e.init.ConsumeResponse(resp); !errors.Is(err, ErrHandshakeState) {
		t.Fatalf("dùng lại RESP: %v", err)
	}
}

func TestStateAndIndexErrors(t *testing.T) {
	e := newEnv(t)
	if _, err := e.init.CreateInit(0, e.now); !errors.Is(err, ErrInvalidIndex) {
		t.Fatalf("sender_idx 0: %v", err)
	}
	if _, _, err := e.init.ConsumeResponse(&protocol.HandshakeResponse{}); !errors.Is(err, ErrHandshakeState) {
		t.Fatalf("chưa có INIT: %v", err)
	}
	init, _ := e.init.CreateInit(5, e.now)
	p, err := e.resp.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.resp.CreateResponse(p, 0, testConfig()); !errors.Is(err, ErrInvalidIndex) {
		t.Fatalf("sender_idx' 0: %v", err)
	}
	if _, _, err := e.resp.CreateResponse(p, 6, protocol.TunnelConfig{}); err == nil {
		t.Fatal("TunnelConfig rỗng phải bị từ chối")
	}
	if _, _, err := e.resp.CreateResponse(p, 6, testConfig()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.resp.CreateResponse(p, 6, testConfig()); !errors.Is(err, ErrHandshakeState) {
		t.Fatalf("dùng lại Pending: %v", err)
	}
	if _, _, err := e.resp.CreateResponse(nil, 6, testConfig()); !errors.Is(err, ErrHandshakeState) {
		t.Fatalf("Pending nil: %v", err)
	}
}

func TestLookupError(t *testing.T) {
	e := newEnv(t)
	boom := errors.New("db down")
	e.resp.lookup = func([32]byte) (string, bool, error) { return "", false, boom }
	init, _ := e.init.CreateInit(1, e.now)
	if _, err := e.resp.ConsumeInit(init); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func TestRetryCreatesFreshInit(t *testing.T) {
	e := newEnv(t)
	a, err := e.init.CreateInit(1, e.now)
	if err != nil {
		t.Fatal(err)
	}
	e.init.newEphemeral = GenerateKeyPair
	b, err := e.init.CreateInit(2, e.now.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if a.Ephemeral == b.Ephemeral || a.EncTimestamp == b.EncTimestamp {
		t.Fatal("INIT thử lại phải dùng ephemeral và timestamp mới")
	}
	// RESP của INIT cũ không còn được nhận.
	pa, err := e.resp.ConsumeInit(a)
	if err != nil {
		t.Fatal(err)
	}
	respA, _, err := e.resp.CreateResponse(pa, 9, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.init.ConsumeResponse(respA); !errors.Is(err, ErrInvalidIndex) {
		t.Fatalf("RESP của INIT cũ: %v", err)
	}
}

func TestTimestampsAdvance(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	g := NewMemoryTimestamps()
	if err := g.Advance("a", tai64n(now), now); err != nil {
		t.Fatal(err)
	}
	if err := g.Advance("a", tai64n(now), now); !errors.Is(err, ErrReplayedHandshake) {
		t.Fatalf("bằng lastTS: %v", err)
	}
	if err := g.Advance("a", tai64n(now.Add(-time.Second)), now); !errors.Is(err, ErrReplayedHandshake) {
		t.Fatalf("nhỏ hơn lastTS: %v", err)
	}
	if err := g.Advance("a", tai64n(now.Add(121*time.Second)), now); !errors.Is(err, ErrBadTimestamp) {
		t.Fatalf("tương lai xa: %v", err)
	}
	// Thiết bị khác độc lập; có lastTS thì timestamp cũ hơn 120 s so với đồng hồ vẫn xét theo lastTS.
	if err := g.Advance("b", tai64n(now.Add(-119*time.Second)), now); err != nil {
		t.Fatalf("trong cửa sổ: %v", err)
	}
	if err := g.Advance("c", tai64n(now.Add(-121*time.Second)), now); !errors.Is(err, ErrBadTimestamp) {
		t.Fatalf("quá cũ khi chưa có lastTS: %v", err)
	}
	if err := g.Advance("b", tai64n(now.Add(-120*time.Second)), now); !errors.Is(err, ErrReplayedHandshake) {
		t.Fatalf("lùi sau khi đã có: %v", err)
	}
	if err := g.Advance("b", tai64n(now.Add(-time.Hour)), now.Add(time.Hour)); !errors.Is(err, ErrReplayedHandshake) {
		t.Fatalf("lastTS thắng cửa sổ dưới: %v", err)
	}
}

func TestTimestampsConcurrentOnlyOnePasses(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	g := NewMemoryTimestamps()
	ts := tai64n(now)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if g.Advance("dev", ts, now) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d INIT song song cùng qua, mong đợi 1", ok.Load())
	}
}

func TestTAI64N(t *testing.T) {
	got := tai64n(time.Date(2026, 12, 13, 0, 0, 0, 5, time.UTC))
	if hex.EncodeToString(got[:]) != "400000006b1de00000000005" {
		t.Fatalf("TAI64N: %x", got)
	}
	if tai64n(time.Unix(-5, 0)) != tai64n(time.Unix(0, 0)) {
		t.Fatal("thời gian âm phải bị chặn về 0")
	}
}

func TestVerifyInitMAC(t *testing.T) {
	e := newEnv(t)
	init, _ := e.init.CreateInit(1, e.now)
	if err := e.resp.VerifyInitMAC(init); err != nil {
		t.Fatal(err)
	}
	if got := e.lookups.Load(); got != 0 {
		t.Fatalf("VerifyInitMAC không được tra thiết bị, đã gọi %d lần", got)
	}
	init.MAC1[0] ^= 1
	if err := e.resp.VerifyInitMAC(init); !errors.Is(err, ErrBadMAC) {
		t.Fatalf("got %v", err)
	}
}

func TestLowOrderEphemeralRejected(t *testing.T) {
	e := newEnv(t)
	init, _ := e.init.CreateInit(1, e.now)
	init.Ephemeral = [32]byte{} // điểm bậc thấp
	init.MAC1 = handshakeMAC1(e.server.Public, init.AppendTo(nil)[:protocol.InitMAC1Offset])
	if _, err := e.resp.ConsumeInit(init); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("got %v", err)
	}
}

func BenchmarkHandshake(b *testing.B) {
	client, _ := GenerateKeyPair()
	server, _ := GenerateKeyPair()
	cfg := testConfig()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		ini := NewInitiator(client, server.Public)
		rsp := NewResponder(server, func([32]byte) (string, bool, error) { return "d", true, nil }, NewMemoryTimestamps())
		init, err := ini.CreateInit(1, time.Now())
		if err != nil {
			b.Fatal(err)
		}
		p, err := rsp.ConsumeInit(init)
		if err != nil {
			b.Fatal(err)
		}
		resp, _, err := rsp.CreateResponse(p, 2, cfg)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := ini.ConsumeResponse(resp); err != nil {
			b.Fatal(err)
		}
	}
}

func TestZeroSenderIndexRejected(t *testing.T) {
	e := newEnv(t)
	init, err := e.init.CreateInit(1, e.now)
	if err != nil {
		t.Fatal(err)
	}
	init.SenderIndex = 0
	init.MAC1 = handshakeMAC1(e.server.Public, init.AppendTo(nil)[:protocol.InitMAC1Offset])
	if _, err := e.resp.ConsumeInit(init); !errors.Is(err, ErrInvalidIndex) {
		t.Fatalf("INIT có sender_idx 0: %v", err)
	}

	e = newEnv(t)
	init, _ = e.init.CreateInit(0x11223344, e.now)
	p, err := e.resp.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := e.resp.CreateResponse(p, 0x55667788, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	resp.SenderIndex = 0
	resp.MAC1 = handshakeMAC1(e.client.Public, resp.AppendTo(nil)[:protocol.RespMAC1Offset])
	if _, _, err := e.init.ConsumeResponse(resp); !errors.Is(err, ErrInvalidIndex) {
		t.Fatalf("RESP có sender_idx 0: %v", err)
	}
}

func TestPendingPeerIndexAndDiscard(t *testing.T) {
	e := newEnv(t)
	init, _ := e.init.CreateInit(0x11223344, e.now)
	p, err := e.resp.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if p.PeerIndex() != 0x11223344 {
		t.Fatalf("PeerIndex = %#x", p.PeerIndex())
	}
	p.Discard()
	p.Discard() // gọi lại vẫn an toàn
	if p.t.ck != ([32]byte{}) || p.t.h != ([32]byte{}) {
		t.Fatal("Discard phải xóa transcript")
	}
	if _, _, err := e.resp.CreateResponse(p, 9, testConfig()); !errors.Is(err, ErrHandshakeState) {
		t.Fatalf("CreateResponse sau Discard: %v", err)
	}
}

func TestInitiatorClockInjection(t *testing.T) {
	e := newEnv(t)
	fake := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	e.init.SetClock(func() time.Time { return fake })
	init, _ := e.init.CreateInit(0x11223344, e.now)
	p, err := e.resp.ConsumeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := e.resp.CreateResponse(p, 0x55667788, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	keys, _, err := e.init.ConsumeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if !keys.CreatedAt.Equal(fake) {
		t.Fatalf("CreatedAt = %v, want %v", keys.CreatedAt, fake)
	}
}

func TestMixKeyWipesCallerSecret(t *testing.T) {
	tr := newTranscript(seqKey(0x20))
	dh := seqKey(0x01)
	k, err := tr.mixKey(&dh)
	if err != nil {
		t.Fatal(err)
	}
	if dh != ([32]byte{}) {
		t.Fatal("mixKey phải xóa bí mật DH của người gọi")
	}
	if err := tr.seal(&k, []byte("x"), make([]byte, 17)); err != nil {
		t.Fatal(err)
	}
	if k != ([32]byte{}) {
		t.Fatal("seal phải xóa khóa AEAD của người gọi")
	}
}
