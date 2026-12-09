package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	// ErrInvalidKey báo khóa sai định dạng hoặc peer key không hợp lệ.
	ErrInvalidKey = errors.New("invalid key")
	// ErrInvalidNonce báo nonce AEAD không đúng 12 byte.
	ErrInvalidNonce = errors.New("invalid nonce")
	// ErrDecrypt báo xác thực AEAD hoặc giải mã thất bại.
	ErrDecrypt = errors.New("decrypt failed")
	// ErrReplay báo counter DATA trùng hoặc quá cũ.
	ErrReplay = errors.New("replayed packet")
)

const replayWindowSize = 2048

// ReplayWindow theo dõi counter DATA đã nhận trong cửa sổ trượt 2048 bit.
type ReplayWindow struct {
	mu          sync.Mutex
	highest     uint64
	initialized bool
	bitmap      [replayWindowSize / 64]uint64
}

// Check kiểm tra counter còn trong cửa sổ và chưa được nhận trước đó.
// Hàm không cập nhật trạng thái; chỉ gọi Mark sau khi xác thực ciphertext.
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

// Mark ghi nhận counter đã xác thực để từ chối các gói lặp.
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
		wordShift := int(delta / 64)
		bitShift := uint(delta % 64)
		copy(shifted[wordShift:], w.bitmap[:len(w.bitmap)-wordShift])
		if bitShift != 0 {
			var carry uint64
			for i, word := range shifted {
				shifted[i] = word<<bitShift | carry
				carry = word >> (64 - bitShift)
			}
		}
		w.bitmap = shifted
		w.bitmap[0] |= 1
		return
	}

	distance := w.highest - counter
	if distance < replayWindowSize {
		word := int(distance / 64)
		if word >= len(w.bitmap) {
			return
		}
		bit := uint(distance % 64)
		w.bitmap[word] |= uint64(1) << bit
	}
}

// KeyPair chứa cặp khóa riêng/công khai X25519.
type KeyPair struct {
	Private [32]byte
	Public  [32]byte
}

// GenerateKeyPair tạo cặp khóa X25519 ngẫu nhiên an toàn về mật mã.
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

// ParseKey giải mã khóa 32 byte từ base64 có padding hoặc không padding.
func ParseKey(encoded string) ([32]byte, error) {
	var key [32]byte

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return key, fmt.Errorf("%w: invalid base64", ErrInvalidKey)
	}
	if len(decoded) != len(key) {
		return key, fmt.Errorf("%w: expected 32 bytes", ErrInvalidKey)
	}

	copy(key[:], decoded)
	return key, nil
}

// X25519SharedSecret tạo bí mật chung và từ chối khóa peer có bậc thấp.
func X25519SharedSecret(private, peerPublic [32]byte) ([32]byte, error) {
	var secret [32]byte
	derived, err := curve25519.X25519(private[:], peerPublic[:])
	if err != nil {
		return secret, fmt.Errorf("%w: low-order or invalid peer key", ErrInvalidKey)
	}
	var zero [32]byte
	if bytesEqualConstantTime(derived, zero[:]) {
		return secret, fmt.Errorf("%w: low-order peer key", ErrInvalidKey)
	}
	copy(secret[:], derived)
	return secret, nil
}

// PublicKeyFromPrivate suy ra khóa công khai X25519 từ khóa riêng.
func PublicKeyFromPrivate(private [32]byte) ([32]byte, error) {
	var public [32]byte
	derived, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return public, fmt.Errorf("derive public key: %w", err)
	}
	var zero [32]byte
	if bytesEqualConstantTime(derived, zero[:]) {
		return public, fmt.Errorf("%w: low-order public key", ErrInvalidKey)
	}
	copy(public[:], derived)
	return public, nil
}

// EncodeKey mã hóa khóa 32 byte bằng base64 có padding.
func EncodeKey(key [32]byte) string {
	return base64.StdEncoding.EncodeToString(key[:])
}

func bytesEqualConstantTime(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// DeriveKey dẫn xuất khóa từ key material bằng HKDF-SHA256.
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

// Seal xác thực và mã hóa plaintext bằng ChaCha20-Poly1305.
func Seal(key [32]byte, nonce, additionalData, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("%w: seal nonce length %d", ErrInvalidNonce, len(nonce))
	}
	return aead.Seal(nil, nonce, plaintext, additionalData), nil
}

// Open xác thực và giải mã ciphertext bằng ChaCha20-Poly1305.
func Open(key [32]byte, nonce, additionalData, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, fmt.Errorf("create AEAD: %w", err)
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("%w: open nonce length %d", ErrInvalidNonce, len(nonce))
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, additionalData)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}
