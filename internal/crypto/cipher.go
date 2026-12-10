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

// ErrKeyExpired báo counter phiên đã chạm RejectAfterMessages và khóa không được dùng nữa.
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
	sendCounter uint64
	replay      ReplayWindow
	sendAEAD    stdcipher.AEAD
	recvAEAD    stdcipher.AEAD
	// Nonce dựng sẵn trong struct (bảo vệ bởi mu) để lời gọi qua interface AEAD
	// không buộc nonce cấp phát trên heap ở mỗi gói.
	sendNonce [chacha20poly1305.NonceSize]byte
	recvNonce [chacha20poly1305.NonceSize]byte
}

// NewCipher tạo cipher DATA cho một bộ khóa phiên.
func NewCipher(keys SessionKeys) (Cipher, error) {
	sendAEAD, err := chacha20poly1305.New(keys.Send[:])
	if err != nil {
		return nil, fmt.Errorf("tạo AEAD gửi: %w", err)
	}
	recvAEAD, err := chacha20poly1305.New(keys.Recv[:])
	if err != nil {
		return nil, fmt.Errorf("tạo AEAD nhận: %w", err)
	}
	return &dataCipher{
		sendAEAD: sendAEAD,
		recvAEAD: recvAEAD,
	}, nil
}

// setNonce ghi nonce DATA: 4 byte 0 rồi counter little-endian 8 byte.
func setNonce(nonce *[chacha20poly1305.NonceSize]byte, counter uint64) {
	binary.LittleEndian.PutUint64(nonce[4:], counter)
}

func (c *dataCipher) Seal(dst, plaintext []byte) (uint64, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.sendCounter >= RejectAfterMessages {
		return 0, nil, ErrKeyExpired
	}

	counter := c.sendCounter
	setNonce(&c.sendNonce, counter)
	out := c.sendAEAD.Seal(dst, c.sendNonce[:], plaintext, nil)
	c.sendCounter++
	return counter, out, nil
}

func (c *dataCipher) Open(dst []byte, counter uint64, ciphertext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if counter >= RejectAfterMessages {
		return nil, ErrKeyExpired
	}
	if err := c.replay.Check(counter); err != nil {
		return nil, err
	}

	setNonce(&c.recvNonce, counter)
	plaintext, err := c.recvAEAD.Open(dst, c.recvNonce[:], ciphertext, nil)
	if err != nil {
		return nil, ErrDecrypt
	}

	c.replay.Mark(counter)
	return plaintext, nil
}

// Sent trả số gói đã Seal (cũng là counter của gói kế tiếp). Cipher thỏa SentCounter.
func (c *dataCipher) Sent() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sendCounter
}
