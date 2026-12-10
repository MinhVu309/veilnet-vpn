package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// RFC 7748 Sections 5.2 and 6.1: X25519 test vectors.
func TestX25519RFC7748(t *testing.T) {
	t.Run("Alice Bob shared secret", func(t *testing.T) {
		alicePrivate, err := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
		if err != nil {
			t.Fatal(err)
		}
		alicePublic, err := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
		if err != nil {
			t.Fatal(err)
		}
		bobPrivate, err := hex.DecodeString("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
		if err != nil {
			t.Fatal(err)
		}
		bobPublic, err := hex.DecodeString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
		if err != nil {
			t.Fatal(err)
		}

		for name, gotKey := range map[string][32]byte{
			"Alice": mustPublicKey(t, alicePrivate),
			"Bob":   mustPublicKey(t, bobPrivate),
		} {
			wantKey := alicePublic
			if name == "Bob" {
				wantKey = bobPublic
			}
			if !bytes.Equal(gotKey[:], wantKey) {
				t.Fatalf("%s public key mismatch: got %x, want %x", name, gotKey, wantKey)
			}
		}

		aliceShared, err := curve25519.X25519(alicePrivate, bobPublic)
		if err != nil {
			t.Fatal(err)
		}
		bobShared, err := curve25519.X25519(bobPrivate, alicePublic)
		if err != nil {
			t.Fatal(err)
		}
		wantShared, err := hex.DecodeString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(aliceShared, wantShared) || !bytes.Equal(bobShared, wantShared) {
			t.Fatalf("X25519 shared secret mismatch: alice=%x bob=%x want=%x", aliceShared, bobShared, wantShared)
		}
	})

	for _, test := range []struct {
		name       string
		iterations int
		want       string
	}{
		{name: "iteration 1", iterations: 1, want: "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"},
		{name: "iteration 1000", iterations: 1000, want: "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"},
	} {
		t.Run(test.name, func(t *testing.T) {
			k, err := hex.DecodeString("0900000000000000000000000000000000000000000000000000000000000000")
			if err != nil {
				t.Fatal(err)
			}
			u := append([]byte(nil), k...)
			for i := 0; i < test.iterations; i++ {
				oldK := append([]byte(nil), k...)
				k, err = curve25519.X25519(k, u)
				if err != nil {
					t.Fatal(err)
				}
				u = oldK
			}
			want, err := hex.DecodeString(test.want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(k, want) {
				t.Fatalf("X25519 iterated result = %x, want %x", k, want)
			}
		})
	}
}

func mustPublicKey(t *testing.T, privateHex []byte) [32]byte {
	t.Helper()
	derived, err := curve25519.X25519(privateHex, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	var public [32]byte
	copy(public[:], derived)
	return public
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
	wantCiphertext, err := hex.DecodeString("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116" + "1ae10b594f09e26a7e902ecbd0600691")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ciphertext, wantCiphertext) {
		t.Fatalf("ChaCha20-Poly1305 ciphertext mismatch:\n got  %x\n want %x", ciphertext, wantCiphertext)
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

// RFC 5869 test cases 1-3: fixed HKDF-SHA256 vectors.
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

func TestHKDFSHA256RFC5869TC2TC3(t *testing.T) {
	tests := []struct {
		name   string
		ikm    string
		salt   string
		info   string
		length int
		want   string
	}{
		{name: "TC3", ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", salt: "", info: "", length: 42, want: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
	}

	t.Run("TC2", func(t *testing.T) {
		ikm := make([]byte, 80)
		salt := make([]byte, 80)
		info := make([]byte, 80)
		for i := 0; i < 80; i++ {
			ikm[i] = byte(i)
			salt[i] = 0x60 + byte(i)
			info[i] = 0xb0 + byte(i)
		}
		got, err := DeriveKey(ikm, salt, info, 82)
		if err != nil {
			t.Fatal(err)
		}
		want, err := hex.DecodeString("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("HKDF TC2 output mismatch: got %x, want %x", got, want)
		}
	})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ikm, err := hex.DecodeString(test.ikm)
			if err != nil {
				t.Fatal(err)
			}
			var salt, info []byte
			if test.salt != "" {
				salt, err = hex.DecodeString(test.salt)
				if err != nil {
					t.Fatal(err)
				}
			}
			if test.info != "" {
				info, err = hex.DecodeString(test.info)
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := DeriveKey(ikm, salt, info, test.length)
			if err != nil {
				t.Fatal(err)
			}
			want, err := hex.DecodeString(test.want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("HKDF output mismatch: got %x, want %x", got, want)
			}
		})
	}
}

func TestGenerateAndParseKey(t *testing.T) {
	pair, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	encoded := EncodeKey(pair.Public)
	if len(encoded) != 44 {
		t.Fatalf("padded base64 key length = %d, want 44", len(encoded))
	}
	decoded, err := ParseKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != pair.Public {
		t.Fatal("parsed public key differs from original")
	}

	raw := base64.RawStdEncoding.EncodeToString(pair.Public[:])
	decoded, err = ParseKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != pair.Public {
		t.Fatal("parsed unpadded public key differs from original")
	}

	lowOrderPublic := [32]byte{}
	if _, err := X25519SharedSecret(pair.Private, lowOrderPublic); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("X25519SharedSecret low-order peer error = %v, want ErrInvalidKey", err)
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

	for _, test := range []struct {
		name  string
		delta uint64
	}{
		{name: "shift 63", delta: 63},
		{name: "shift 64", delta: 64},
		{name: "shift 65", delta: 65},
		{name: "shift 2047", delta: 2047},
	} {
		t.Run(test.name, func(t *testing.T) {
			var window ReplayWindow
			window.Mark(0)
			window.Mark(test.delta)
			if err := window.Check(0); err != ErrReplay {
				t.Fatalf("Check shifted counter 0 = %v, want ErrReplay", err)
			}
			if err := window.Check(test.delta - 1); err != nil {
				t.Fatalf("Check unseen counter %d = %v, want accepted", test.delta-1, err)
			}
		})
	}
}

func TestDataCipherCounterReplayAndTamper(t *testing.T) {
	keys := SessionKeys{
		Send: [32]byte{1, 2, 3},
		Recv: [32]byte{1, 2, 3},
	}
	cipher, err := NewCipher(keys)
	if err != nil {
		t.Fatal(err)
	}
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

func TestSessionKeysZero(t *testing.T) {
	keys := SessionKeys{Send: [32]byte{1}, Recv: [32]byte{2}}
	keys.Zero()
	if keys.Send != ([32]byte{}) || keys.Recv != ([32]byte{}) {
		t.Fatal("SessionKeys.Zero did not clear keys")
	}
}

func TestDataCipherCounterDoesNotWrap(t *testing.T) {
	cipherValue, err := NewCipher(SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	cipher := cipherValue.(*dataCipher)
	cipher.sendCounter = RejectAfterMessages - 1

	counter, _, err := cipher.Seal(nil, []byte("last packet"))
	if err != nil {
		t.Fatalf("Seal at max-1 counter failed: %v", err)
	}
	if counter != RejectAfterMessages-1 {
		t.Fatalf("last counter = %d, want RejectAfterMessages-1", counter)
	}
	if _, _, err := cipher.Seal(nil, []byte("wrapped packet")); err != ErrKeyExpired {
		t.Fatalf("Seal at max counter error = %v, want ErrKeyExpired", err)
	}
	if _, err := cipher.Open(nil, RejectAfterMessages, nil); err != ErrKeyExpired {
		t.Fatalf("Open at max counter error = %v, want ErrKeyExpired", err)
	}
}

func BenchmarkDataCipher1400(b *testing.B) {
	cipher, err := NewCipher(SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}})
	if err != nil {
		b.Fatal(err)
	}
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
	keys := SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}}
	sender, err := NewCipher(keys)
	if err != nil {
		b.Fatal(err)
	}
	receiver, err := NewCipher(keys)
	if err != nil {
		b.Fatal(err)
	}
	packet := make([]byte, 1400)
	const batchSize = 256
	buffers := make([][]byte, batchSize)
	counters := make([]uint64, batchSize)
	for i := range buffers {
		buffers[i] = make([]byte, 0, len(packet)+16)
	}
	dst := make([]byte, 0, len(packet))
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	b.ResetTimer()
	for completed := 0; completed < b.N; {
		batchCount := min(batchSize, b.N-completed)
		b.StopTimer()
		for i := 0; i < batchCount; i++ {
			counter, ciphertext, err := sender.Seal(buffers[i][:0], packet)
			if err != nil {
				b.Fatal(err)
			}
			counters[i] = counter
			buffers[i] = ciphertext
		}
		b.StartTimer()
		for i := 0; i < batchCount; i++ {
			opened, err := receiver.Open(dst[:0], counters[i], buffers[i])
			if err != nil {
				b.Fatal(err)
			}
			dst = opened
		}
		completed += batchCount
	}
}

func TestCipherConcurrentSealOpen(t *testing.T) {
	cipher, err := NewCipher(SessionKeys{Send: [32]byte{1}, Recv: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	errorsFound := make(chan error, 64)

	for i := 0; i < 64; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			counter, ciphertext, err := cipher.Seal(nil, []byte("packet"))
			if err != nil {
				errorsFound <- err
				return
			}
			plaintext, err := cipher.Open(nil, counter, ciphertext)
			if err != nil {
				errorsFound <- err
				return
			}
			if !bytes.Equal(plaintext, []byte("packet")) {
				errorsFound <- ErrDecrypt
			}
		}()
	}
	wait.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Errorf("concurrent Seal/Open failed: %v", err)
	}
}

func TestPrimitiveErrorCases(t *testing.T) {
	var key [32]byte
	if _, err := DeriveKey([]byte("ikm"), nil, nil, 0); err == nil {
		t.Fatal("DeriveKey accepted zero length")
	}
	if _, err := Seal(key, make([]byte, 11), nil, nil); !errors.Is(err, ErrInvalidNonce) { //nolint:gosec // cố ý nonce sai độ dài để test lỗi
		t.Fatalf("Seal invalid nonce error = %v, want ErrInvalidNonce", err)
	}
	if _, err := Open(key, make([]byte, 11), nil, nil); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("Open invalid nonce error = %v, want ErrInvalidNonce", err)
	}
	if _, err := Open(key, make([]byte, 12), nil, []byte("tampered")); err == nil {
		t.Fatal("Open accepted invalid ciphertext")
	}
}
