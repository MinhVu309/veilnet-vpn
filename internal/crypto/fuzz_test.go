package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/protocol"
	"golang.org/x/crypto/chacha20poly1305"
)

// FuzzConsumeInit đưa byte tùy ý vào đường xử lý INIT của server: không được panic,
// và ngoài INIT hợp lệ đã biết thì mọi đầu vào đều phải bị từ chối.
func FuzzConsumeInit(f *testing.F) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	client := KeyPair{Private: seqKey(0x10)}
	client.Public, _ = PublicKeyFromPrivate(client.Private)
	server := KeyPair{Private: seqKey(0x20)}
	server.Public, _ = PublicKeyFromPrivate(server.Private)

	init := NewInitiator(client, server.Public)
	init.newEphemeral = func() (KeyPair, error) {
		kp := KeyPair{Private: seqKey(0x30)}
		kp.Public, _ = PublicKeyFromPrivate(kp.Private)
		return kp, nil
	}
	valid, err := init.CreateInit(0x11223344, now)
	if err != nil {
		f.Fatal(err)
	}
	validBytes := protocol.Encode(valid)
	f.Add(validBytes)
	f.Add(make([]byte, protocol.InitLen))
	f.Add(validBytes[:protocol.InitLen-1])

	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := protocol.Decode(data)
		if err != nil {
			return
		}
		in, ok := msg.(*protocol.HandshakeInit)
		if !ok {
			return
		}
		// Mỗi lượt dùng bảng timestamp mới để INIT hợp lệ không bị coi là phát lại.
		resp := NewResponder(server, func(pub [32]byte) (string, bool, error) {
			if pub != client.Public {
				return "", false, ErrUnknownPeer
			}
			return "dev", true, nil
		}, NewMemoryTimestamps())
		resp.now = func() time.Time { return now }

		_, err = resp.ConsumeInit(in)
		if err != nil {
			return
		}
		// Chỉ phần [0:mac2] được xác thực; mac2 bị bỏ qua nên INIT hợp lệ có thể khác ở mac2.
		if string(data[:protocol.InitMAC2Offset]) != string(validBytes[:protocol.InitMAC2Offset]) {
			t.Fatalf("INIT lạ được chấp nhận: %x", data)
		}
	})
}

// FuzzDataOpen đưa counter và ciphertext tùy ý vào Cipher.Open: không được panic,
// và chỉ gói do chính Seal tạo mới mở được, đúng một lần.
func FuzzDataOpen(f *testing.F) {
	keys := SessionKeys{Send: seqKey(0x01), Recv: seqKey(0x01)}
	sender, err := NewCipher(keys)
	if err != nil {
		f.Fatal(err)
	}
	counter, sealed, err := sender.Seal(nil, []byte{0x45, 0, 0, 20})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(counter, sealed)
	f.Add(uint64(0), []byte{})
	f.Add(^uint64(0), sealed)

	f.Fuzz(func(t *testing.T, counter uint64, ct []byte) {
		receiver, err := NewCipher(keys)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := receiver.Open(nil, counter, ct)
		if err != nil {
			return
		}
		if counter != 0 || string(ct) != string(sealed) {
			t.Fatalf("Open chấp nhận gói không do Seal tạo: counter=%d ct=%x", counter, ct)
		}
		if string(plain) != "\x45\x00\x00\x14" {
			t.Fatalf("plaintext sai: %x", plain)
		}
		if _, err := receiver.Open(nil, counter, ct); err == nil {
			t.Fatal("gói mở được lần thứ hai (replay)")
		}
	})
}

// TestDataNonceFormat chốt định dạng nonce của DATA: 4 byte 0 ‖ counter little-endian 8 byte
// (protocol.md 2.4). Round-trip giữa hai dataCipher không phát hiện nonce lệch offset,
// nên so ciphertext với AEAD chuẩn dựng nonce bằng tay.
func TestDataNonceFormat(t *testing.T) {
	keys := SessionKeys{Send: seqKey(0x41), Recv: seqKey(0x61)}
	c, err := NewCipher(keys)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.New(keys.Send[:])
	if err != nil {
		t.Fatal(err)
	}
	recvAEAD, err := chacha20poly1305.New(keys.Recv[:])
	if err != nil {
		t.Fatal(err)
	}

	plain := []byte("veilnet nonce format")
	for want := uint64(0); want < 5; want++ {
		counter, out, err := c.Seal(nil, plain)
		if err != nil {
			t.Fatal(err)
		}
		if counter != want {
			t.Fatalf("counter = %d, want %d", counter, want)
		}
		var nonce [chacha20poly1305.NonceSize]byte
		binary.LittleEndian.PutUint64(nonce[4:], counter)
		if got := aead.Seal(nil, nonce[:], plain, nil); string(got) != string(out) {
			t.Fatalf("counter %d: ciphertext khác nonce 00000000‖LE(counter)", counter)
		}
	}

	// Open phải dùng đúng cùng nonce cho chiều nhận.
	for _, counter := range []uint64{0, 1, 255, 256, 1 << 32, 1<<63 + 5} {
		var nonce [chacha20poly1305.NonceSize]byte
		binary.LittleEndian.PutUint64(nonce[4:], counter)
		ct := recvAEAD.Seal(nil, nonce[:], plain, nil)
		got, err := c.Open(nil, counter, ct)
		if err != nil || string(got) != string(plain) {
			t.Fatalf("Open counter %d: %q %v", counter, got, err)
		}
	}
}

func TestDataSealOpenRandomRoundTrip(t *testing.T) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	a, _ := NewCipher(SessionKeys{Send: k, Recv: seqKey(9)})
	b, _ := NewCipher(SessionKeys{Send: seqKey(9), Recv: k})
	for size := 0; size <= 1500; size += 100 {
		msg := make([]byte, size)
		if _, err := rand.Read(msg); err != nil {
			t.Fatal(err)
		}
		counter, ct, err := a.Seal(nil, msg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := b.Open(nil, counter, ct)
		if err != nil || string(got) != string(msg) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}
