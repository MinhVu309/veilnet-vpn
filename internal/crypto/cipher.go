package crypto

import (
	stdcipher "crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ErrKeyExpired báo counter phiên đã chạm giới hạn và không thể tăng thêm.
var ErrKeyExpired = errors.New("key expired")

// SessionKeys chứa khóa DATA theo hai chiều và thời điểm tạo phiên.
type SessionKeys struct {
	Send      [32]byte
	Recv      [32]byte
	CreatedAt time.Time
}

// Zero xóa khóa gửi và nhận khỏi bộ nhớ tiến trình.
func (k *SessionKeys) Zero() {
	for i := range k.Send {
		k.Send[i] = 0
	}
	for i := range k.Recv {
		k.Recv[i] = 0
	}
	k.CreatedAt = time.Time{}
}

// Cipher mã hóa, xác thực và chống phát lại gói DATA của một phiên.
type Cipher interface {
	Seal(dst, plaintext []byte) (counter uint64, out []byte, err error)
	Open(dst []byte, counter uint64, ciphertext []byte) ([]byte, error)
}

type dataCipher struct {
	mu          sync.Mutex
	sendKey     [32]byte
	recvKey     [32]byte
	sendCounter uint64
	replay      ReplayWindow
	sendAEAD    stdcipher.AEAD
	recvAEAD    stdcipher.AEAD
}

// NewCipher tạo cipher DATA cho một bộ khóa phiên.
func NewCipher(keys SessionKeys) Cipher {
	sendAEAD, err := chacha20poly1305.New(keys.Send[:])
	if err != nil {
		panic(fmt.Errorf("tạo AEAD gửi từ khóa 32 byte: %w", err))
	}
	recvAEAD, err := chacha20poly1305.New(keys.Recv[:])
	if err != nil {
		panic(fmt.Errorf("tạo AEAD nhận từ khóa 32 byte: %w", err))
	}
	return &dataCipher{
		sendKey:  keys.Send,
		recvKey:  keys.Recv,
		sendAEAD: sendAEAD,
		recvAEAD: recvAEAD,
	}
}

func dataNonce(counter uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	return nonce
}

func (c *dataCipher) Seal(dst, plaintext []byte) (uint64, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.sendCounter == ^uint64(0) {
		return 0, nil, ErrKeyExpired
	}

	counter := c.sendCounter
	nonce := dataNonce(counter)
	out := c.sendAEAD.Seal(dst, nonce[:], plaintext, nil)
	c.sendCounter++
	return counter, out, nil
}

func (c *dataCipher) Open(dst []byte, counter uint64, ciphertext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if counter == ^uint64(0) {
		return nil, ErrKeyExpired
	}
	if err := c.replay.Check(counter); err != nil {
		return nil, err
	}

	nonce := dataNonce(counter)
	plaintext, err := c.recvAEAD.Open(dst, nonce[:], ciphertext, nil)
	if err != nil {
		return nil, ErrDecrypt
	}

	c.replay.Mark(counter)
	return plaintext, nil
}
