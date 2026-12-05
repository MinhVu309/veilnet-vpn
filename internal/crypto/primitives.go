package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

var (
	ErrInvalidKey = errors.New("invalid key")
	ErrDecrypt    = errors.New("decrypt failed")
	ErrReplay     = errors.New("replayed packet")
)

const replayWindowSize = 2048

// ReplayWindow tracks accepted DATA counters in a 2048-bit sliding window.
type ReplayWindow struct {
	mu          sync.Mutex
	highest     uint64
	initialized bool
	bitmap      [replayWindowSize / 64]uint64
}

// Check reports whether counter is inside the replay window and not seen yet.
// It does not update state; call Mark only after the ciphertext verifies.
func (w *ReplayWindow) Check(counter uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		return nil
	}
	if counter > w.highest {
		return nil
	}

	distance := w.highest - counter
	if distance >= replayWindowSize {
		return ErrReplay
	}

	word := distance / 64
	bit := uint(distance % 64)
	if w.bitmap[word]&(uint64(1)<<bit) != 0 {
		return ErrReplay
	}
	return nil
}

// Mark records an authenticated counter without accepting duplicate counters.
func (w *ReplayWindow) Mark(counter uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		w.initialized = true
		w.highest = counter
		w.bitmap[0] = 1
		return
	}

	if counter > w.highest {
		delta := counter - w.highest
		w.highest = counter
		if delta >= replayWindowSize {
			for i := range w.bitmap {
				w.bitmap[i] = 0
			}
			w.bitmap[0] = 1
			return
		}

		var shifted [replayWindowSize / 64]uint64
		for oldPosition := 0; oldPosition < replayWindowSize; oldPosition++ {
			oldWord := oldPosition / 64
			oldBit := uint(oldPosition % 64)
			if w.bitmap[oldWord]&(uint64(1)<<oldBit) == 0 {
				continue
			}
			newPosition := oldPosition + int(delta)
			if newPosition < replayWindowSize {
				newWord := newPosition / 64
				newBit := uint(newPosition % 64)
				shifted[newWord] |= uint64(1) << newBit
			}
		}
		w.bitmap = shifted
		w.bitmap[0] |= 1
		return
	}

	distance := w.highest - counter
	if distance < replayWindowSize {
		word := distance / 64
		bit := uint(distance % 64)
		w.bitmap[word] |= uint64(1) << bit
	}
}

// KeyPair contains an X25519 private/public key pair.
type KeyPair struct {
	Private [32]byte
	Public  [32]byte
}

// GenerateKeyPair creates a cryptographically random X25519 key pair.
func GenerateKeyPair() (KeyPair, error) {
	var private [32]byte
	if _, err := io.ReadFull(rand.Reader, private[:]); err != nil {
		return KeyPair{}, fmt.Errorf("generate private key: %w", err)
	}

	public, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, fmt.Errorf("derive public key: %w", err)
	}

	var result KeyPair
	copy(result.Private[:], private[:])
	copy(result.Public[:], public)
	return result, nil
}

// ParseKey decodes a 32-byte key from base64.
func ParseKey(encoded string) ([32]byte, error) {
	var key [32]byte

	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return key, fmt.Errorf("%w: invalid base64", ErrInvalidKey)
	}
	if len(decoded) != len(key) {
		return key, fmt.Errorf("%w: expected 32 bytes", ErrInvalidKey)
	}

	copy(key[:], decoded)
	return key, nil
}

// PublicKeyFromPrivate derives the X25519 public key for a private key.
func PublicKeyFromPrivate(private [32]byte) ([32]byte, error) {
	var public [32]byte
	derived, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return public, fmt.Errorf("derive public key: %w", err)
	}
	copy(public[:], derived)
	return public, nil
}

// EncodeKey encodes a 32-byte key with unpadded base64.
func EncodeKey(key [32]byte) string {
	return base64.RawStdEncoding.EncodeToString(key[:])
}

// DeriveKey applies HKDF-SHA256 to input key material.
func DeriveKey(input, salt, info []byte, length int) ([]byte, error) {
	if length < 1 {
		return nil, fmt.Errorf("derive key: invalid length %d", length)
	}

	reader := hkdf.New(sha256.New, input, salt, info)
	output := make([]byte, length)
	if _, err := io.ReadFull(reader, output); err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return output, nil
}

// Seal uses ChaCha20-Poly1305 to authenticate and encrypt plaintext.
func Seal(key [32]byte, nonce, additionalData, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("seal: invalid nonce length")
	}
	return aead.Seal(nil, nonce, plaintext, additionalData), nil
}

// Open uses ChaCha20-Poly1305 to authenticate and decrypt ciphertext.
func Open(key [32]byte, nonce, additionalData, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("%w: invalid nonce length", ErrDecrypt)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, additionalData)
	if err != nil {
		return nil, fmt.Errorf("%w", ErrDecrypt)
	}
	return plaintext, nil
}
