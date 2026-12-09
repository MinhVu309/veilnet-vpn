package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// RFC 7748 Section 6.1: X25519 test vector.
func TestX25519RFC7748(t *testing.T) {
	alicePrivate, err := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	if err != nil {
		t.Fatal(err)
	}
	bobPublic, err := hex.DecodeString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	if err != nil {
		t.Fatal(err)
	}

	got, err := curve25519.X25519(alicePrivate, bobPublic)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("X25519 mismatch: got %x, want %x", got, want)
	}
}

// RFC 8439 Section 2.8.2: AEAD_CHACHA20_POLY1305 test vector.
func TestChaCha20Poly1305RFC8439(t *testing.T) {
	keyBytes, err := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := hex.DecodeString("070000004041424344454647")
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], keyBytes)
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	aad := []byte{0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7}

	ciphertext, err := Seal(key, nonce, aad, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	wantTag, err := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ciphertext[len(ciphertext)-16:], wantTag) {
		t.Fatalf("tag mismatch: got %x, want %x", ciphertext[len(ciphertext)-16:], wantTag)
	}

	opened, err := Open(key, nonce, aad, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", opened, plaintext)
	}

	ciphertext[len(ciphertext)-1] ^= 1
	if _, err := Open(key, nonce, aad, ciphertext); err == nil {
		t.Fatal("Open accepted tampered ciphertext")
	}
}

// RFC 5869 test case 1: IKM, salt and info are fixed vectors.
func TestHKDFSHA256RFC5869(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt, err := hex.DecodeString("000102030405060708090a0b0c")
	if err != nil {
		t.Fatal(err)
	}
	info, err := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	if err != nil {
		t.Fatal(err)
	}

	got, err := DeriveKey(ikm, salt, info, 42)
	if err != nil {
		t.Fatal(err)
	}

	want, err := hex.DecodeString("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("HKDF output mismatch: got %x, want %x", got, want)
	}
}

func TestGenerateAndParseKey(t *testing.T) {
	pair, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	encoded := EncodeKey(pair.Public)
	decoded, err := ParseKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != pair.Public {
		t.Fatal("parsed public key differs from original")
	}

	public, err := PublicKeyFromPrivate(pair.Private)
	if err != nil {
		t.Fatal(err)
	}
	if public != pair.Public {
		t.Fatal("derived public key differs from generated public key")
	}

	if _, err := ParseKey("not-base64!"); err == nil {
		t.Fatal("ParseKey accepted invalid base64")
	}
	if _, err := ParseKey(base64.RawStdEncoding.EncodeToString(make([]byte, 31))); err == nil {
		t.Fatal("ParseKey accepted key with wrong length")
	}
}

func TestReplayWindow(t *testing.T) {
	var replay ReplayWindow

	for _, test := range []struct {
		name    string
		counter uint64
		wantErr bool
	}{
		{name: "counter zero", counter: 0},
		{name: "counter zero duplicate", counter: 0, wantErr: true},
		{name: "counter one", counter: 1},
		{name: "counter one duplicate", counter: 1, wantErr: true},
		{name: "jump far", counter: 3000},
		{name: "old beyond window", counter: 951, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := replay.Check(test.counter)
			if test.wantErr && err == nil {
				t.Fatal("Check accepted replay or expired counter")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("Check rejected new counter: %v", err)
			}
			if err == nil {
				replay.Mark(test.counter)
			}
		})
	}

	reverse := []struct {
		name    string
		counter uint64
		wantErr bool
	}{
		{name: "reverse 2999", counter: 2999},
		{name: "reverse 2998", counter: 2998},
		{name: "reverse 952", counter: 952, wantErr: true},
		{name: "reverse 953", counter: 953},
		{name: "reverse 2999 duplicate", counter: 2999, wantErr: true},
	}
	for _, test := range reverse {
		t.Run(test.name, func(t *testing.T) {
			err := replay.Check(test.counter)
			if test.wantErr && err == nil {
				t.Fatal("Check accepted replayed reverse-order counter")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("Check rejected reverse-order counter: %v", err)
			}
			if err == nil {
				replay.Mark(test.counter)
			}
		})
	}

	var marked ReplayWindow
	marked.Mark(0)
	marked.Mark(100)
	if err := marked.Check(0); err != ErrReplay {
		t.Fatalf("Check mark 0 after mark 100 = %v, want ErrReplay", err)
	}
	if err := marked.Check(99); err != nil {
		t.Fatalf("Check mark 99 = %v, want accepted", err)
	}

	var boundary ReplayWindow
	boundary.Mark(2048)
	if err := boundary.Check(0); err != ErrReplay {
		t.Fatalf("Check at boundary = %v, want ErrReplay", err)
	}
	if err := boundary.Check(2047); err != nil {
		t.Fatalf("Check rejected newest accepted boundary neighbor: %v", err)
	}
}

func TestDataCipherCounterReplayAndTamper(t *testing.T) {
	keys := SessionKeys{
		Send: [32]byte{1, 2, 3},
		Recv: [32]byte{1, 2, 3},
	}
	cipher := NewCipher(keys)
	plaintext := []byte("veilnet data packet")

	counter, encrypted, err := cipher.Seal(nil, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if counter != 0 {
		t.Fatalf("first counter = %d, want 0", counter)
	}

	opened, err := cipher.Open(nil, counter, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("opened plaintext = %q, want %q", opened, plaintext)
	}

	if _, err := cipher.Open(nil, counter, encrypted); err != ErrReplay {
		t.Fatalf("duplicate counter error = %v, want ErrReplay", err)
	}

	counter1, encrypted1, err := cipher.Seal(nil, []byte("second packet"))
	if err != nil {
		t.Fatal(err)
	}
	if counter1 != 1 {
		t.Fatalf("second counter = %d, want 1", counter1)
	}

	tampered := append([]byte(nil), encrypted1...)
	tampered[len(tampered)-1] ^= 1
	if _, err := cipher.Open(nil, 1, tampered); err != ErrDecrypt {
		t.Fatalf("tampered ciphertext error = %v, want ErrDecrypt", err)
	}
	if _, err := cipher.Open(nil, 1, encrypted1); err != nil {
		t.Fatalf("tampered packet marked counter 1 before authentication: %v", err)
	}
}

func TestDataCipherKeyExpired(t *testing.T) {
	cipher := NewCipher(SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}}).(*dataCipher)
	cipher.sendCounter = RejectAfterMessages

	if _, _, err := cipher.Seal(nil, []byte("packet")); err != ErrKeyExpired {
		t.Fatalf("Seal expired error = %v, want ErrKeyExpired", err)
	}
	if _, err := cipher.Open(nil, RejectAfterMessages, nil); err != ErrKeyExpired {
		t.Fatalf("Open expired error = %v, want ErrKeyExpired", err)
	}

	configured := NewCipherWithConfig(SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}}, CipherConfig{
		RekeyAfterMessages:  10,
		RejectAfterMessages: 20,
	}).(*dataCipher)
	if configured.rekeyAfter != 10 {
		t.Fatalf("rekey threshold = %d, want 10", configured.rekeyAfter)
	}
	if configured.rejectAfter != 20 {
		t.Fatalf("reject threshold = %d, want 20", configured.rejectAfter)
	}
}

func BenchmarkDataCipher1400(b *testing.B) {
	cipher := NewCipher(SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}})
	packet := make([]byte, 1400)

	dst := make([]byte, 0, len(packet)+16)
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	for i := 0; i < b.N; i++ {
		_, out, err := cipher.Seal(dst[:0], packet)
		if err != nil {
			b.Fatal(err)
		}
		dst = out
	}
}

func BenchmarkOpen1400(b *testing.B) {
	cipher := NewCipher(SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}})
	packet := make([]byte, 1400)
	counter, ciphertext, err := cipher.Seal(nil, packet)
	if err != nil {
		b.Fatal(err)
	}

	dst := make([]byte, 0, len(packet))
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	b.ResetTimer()
	state := cipher.(*dataCipher)
	for i := 0; i < b.N; i++ {
		state.mu.Lock()
		state.replay = ReplayWindow{}
		state.mu.Unlock()
		if _, err := cipher.Open(dst[:0], counter, ciphertext); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPrimitiveErrorCases(t *testing.T) {
	var key [32]byte
	if _, err := DeriveKey([]byte("ikm"), nil, nil, 0); err == nil {
		t.Fatal("DeriveKey accepted zero length")
	}
	if _, err := Seal(key, make([]byte, 11), nil, nil); err == nil {
		t.Fatal("Seal accepted invalid nonce length")
	}
	if _, err := Open(key, make([]byte, 11), nil, nil); err == nil {
		t.Fatal("Open accepted invalid nonce length")
	}
	if _, err := Open(key, make([]byte, 12), nil, []byte("tampered")); err == nil {
		t.Fatal("Open accepted invalid ciphertext")
	}
}
