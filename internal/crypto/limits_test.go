package crypto

import (
	"errors"
	"testing"
	"time"
)

func TestLimitConstantsMatchSpec(t *testing.T) {
	if RekeyAfterTime != 120*time.Second || RejectAfterTime != 180*time.Second {
		t.Fatalf("thời gian: %v %v", RekeyAfterTime, RejectAfterTime)
	}
	if RekeyAfterMessages != 1<<20 {
		t.Fatalf("RekeyAfterMessages = %d", RekeyAfterMessages)
	}
	// 2^64 − 2^13 − 1 (protocol.md mục 5)
	if RejectAfterMessages != 18446744073709543423 {
		t.Fatalf("RejectAfterMessages = %d", RejectAfterMessages)
	}
	// Retry tối đa 10 × 5 s sau mốc rekey vẫn nằm trong REJECT_AFTER_TIME.
	if RekeyAfterTime+10*5*time.Second >= RejectAfterTime {
		t.Fatal("rekey + 10 lần retry phải xong trước REJECT_AFTER_TIME")
	}
}

func TestRekeyDue(t *testing.T) {
	created := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		sent uint64
		at   time.Duration
		want bool
	}{
		{"mới tạo", 0, 0, false},
		{"gần đủ tuổi", 0, 119 * time.Second, false},
		{"đủ tuổi", 0, 120 * time.Second, true},
		{"quá tuổi", 5, 500 * time.Second, true},
		{"gần đủ số gói", RekeyAfterMessages - 1, time.Second, false},
		{"đủ số gói", RekeyAfterMessages, time.Second, true},
		{"đồng hồ lùi", 0, -time.Hour, false},
	}
	for _, tc := range cases {
		if got := RekeyDue(created, tc.sent, created.Add(tc.at)); got != tc.want {
			t.Errorf("%s: RekeyDue = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestKeyExpired(t *testing.T) {
	created := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	if KeyExpired(created, created.Add(179*time.Second)) {
		t.Fatal("179 s chưa hết hạn")
	}
	if !KeyExpired(created, created.Add(180*time.Second)) {
		t.Fatal("180 s phải hết hạn")
	}
	if KeyExpired(created, created.Add(-time.Hour)) {
		t.Fatal("đồng hồ lùi không được làm khóa hết hạn")
	}
	keys := SessionKeys{CreatedAt: created}
	if keys.Expired(created.Add(time.Minute)) || !keys.Expired(created.Add(4*time.Minute)) {
		t.Fatal("SessionKeys.Expired sai")
	}
}

func TestSentCount(t *testing.T) {
	c, err := NewCipher(SessionKeys{Send: seqKey(1), Recv: seqKey(2)})
	if err != nil {
		t.Fatal(err)
	}
	for want := uint64(0); want < 3; want++ {
		got, ok := SentCount(c)
		if !ok || got != want {
			t.Fatalf("SentCount = %d, %v; want %d", got, ok, want)
		}
		if _, _, err := c.Seal(nil, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	// Open không làm đổi số gói đã gửi.
	if got, _ := SentCount(c); got != 3 {
		t.Fatalf("SentCount = %d, want 3", got)
	}
	if _, ok := SentCount(noCount{}); ok {
		t.Fatal("Cipher không đếm phải trả false")
	}
}

type noCount struct{ Cipher }

func TestOpenRejectsAtMessageLimit(t *testing.T) {
	c, err := NewCipher(SessionKeys{Send: seqKey(1), Recv: seqKey(1)})
	if err != nil {
		t.Fatal(err)
	}
	for _, counter := range []uint64{RejectAfterMessages, RejectAfterMessages + 1, ^uint64(0)} {
		if _, err := c.Open(nil, counter, make([]byte, 16)); !errors.Is(err, ErrKeyExpired) {
			t.Fatalf("Open counter %d: %v", counter, err)
		}
	}
}

// TestRekeyNoPacketLoss mô phỏng 4 lần rekey liên tiếp theo các quy tắc của mục 4.4 và 4.6:
// client gửi liên tục, gói đang bay dưới khóa cũ vẫn mở được bằng `previous`, không mất gói nào,
// và khóa quá RejectAfterTime thì bị bỏ.
func TestRekeyNoPacketLoss(t *testing.T) {
	e := newEnv(t)
	e.init.newEphemeral = GenerateKeyPair
	e.resp.newEphemeral = GenerateKeyPair
	clock := e.now
	e.init.SetClock(func() time.Time { return clock })

	type pair struct {
		client, server Cipher
		created        time.Time
	}
	handshake := func(idx uint32) pair {
		e.now = clock
		init, err := e.init.CreateInit(idx, clock)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.resp.ConsumeInit(init)
		if err != nil {
			t.Fatal(err)
		}
		resp, sk, err := e.resp.CreateResponse(p, idx+1000, testConfig())
		if err != nil {
			t.Fatal(err)
		}
		ck, _, err := e.init.ConsumeResponse(resp)
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewCipher(ck)
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewCipher(sk)
		if err != nil {
			t.Fatal(err)
		}
		return pair{client: c, server: s, created: ck.CreatedAt}
	}

	var current, previous *pair
	first := handshake(1)
	current = &first
	delivered, sent := 0, 0

	for rekey := 2; rekey <= 5; rekey++ {
		// Gửi một gói mỗi giây cho tới khi RekeyDue, rồi bắt đầu handshake mới.
		var inFlight []struct {
			counter uint64
			ct      []byte
		}
		for !RekeyDue(current.created, mustSent(t, current.client), clock) {
			clock = clock.Add(time.Second)
			counter, ct, err := current.client.Seal(nil, []byte("ip packet"))
			if err != nil {
				t.Fatal(err)
			}
			sent++
			if _, err := current.server.Open(nil, counter, ct); err != nil {
				t.Fatalf("gói %d dưới khóa hiện tại bị rớt: %v", sent, err)
			}
			delivered++
		}
		// Một gói đã gửi dưới khóa cũ nhưng còn trên đường khi server đã có khóa mới.
		counter, ct, err := current.client.Seal(nil, []byte("in flight"))
		if err != nil {
			t.Fatal(err)
		}
		sent++
		inFlight = append(inFlight, struct {
			counter uint64
			ct      []byte
		}{counter, ct})

		next := handshake(uint32(rekey)) //nolint:gosec // rekey nhỏ
		previous, current = current, &next

		// Server nhận gói đang bay bằng khóa previous: không được rớt.
		for _, f := range inFlight {
			if _, err := previous.server.Open(nil, f.counter, f.ct); err != nil {
				t.Fatalf("gói đang bay rớt sau rekey %d: %v", rekey, err)
			}
			delivered++
		}
		// Gói dưới khóa mới đi qua ngay.
		c2, ct2, err := current.client.Seal(nil, []byte("new key"))
		if err != nil {
			t.Fatal(err)
		}
		sent++
		if _, err := current.server.Open(nil, c2, ct2); err != nil {
			t.Fatalf("gói dưới khóa mới rớt: %v", err)
		}
		delivered++

		// Lúc chuyển khóa, khóa cũ đã đủ tuổi rekey nhưng chưa bị từ chối: gói đang bay mới còn mở được.
		if age := clock.Sub(previous.created); age < RekeyAfterTime || KeyExpired(previous.created, clock) {
			t.Fatalf("khóa cũ lúc rekey %d có tuổi %v, phải trong [%v, %v)", rekey, age, RekeyAfterTime, RejectAfterTime)
		}
		// Biên hết hạn tính từ thời điểm tạo thật của khóa cũ.
		if KeyExpired(previous.created, previous.created.Add(RejectAfterTime-time.Second)) ||
			!KeyExpired(previous.created, previous.created.Add(RejectAfterTime)) {
			t.Fatal("biên RejectAfterTime của khóa cũ sai")
		}
	}
	// Kiểm tra an toàn: mọi gói rớt đã làm t.Fatal ngay ở trên, nên đây không phải số liệu đo.
	if delivered != sent {
		t.Fatalf("lệch đếm: gửi %d, nhận %d", sent, delivered)
	}
}

func mustSent(t *testing.T, c Cipher) uint64 {
	t.Helper()
	n, ok := SentCount(c)
	if !ok {
		t.Fatal("Cipher không đếm")
	}
	return n
}
