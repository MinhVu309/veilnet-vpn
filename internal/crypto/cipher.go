package crypto

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

var ErrKeyExpired = errors.New("key expired")

const RejectAfterMessages uint64 = 1 << 20

// SessionKeys contains the directional keys of a DATA session.
type SessionKeys struct {
	Send      [32]byte
	Recv      [32]byte
	CreatedAt time.Time
}

// Cipher encrypts and authenticates DATA packets for one session.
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
}

// NewCipher creates a DATA cipher for a set of session keys.
func NewCipher(keys SessionKeys) Cipher {
	return &dataCipher{
		sendKey: keys.Send,
		recvKey: keys.Recv,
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

	if c.sendCounter >= RejectAfterMessages {
		return 0, nil, ErrKeyExpired
	}

	aead, err := chacha20poly1305.New(c.sendKey[:])
	if err != nil {
		return 0, nil, err
	}

	counter := c.sendCounter
	nonce := dataNonce(counter)
	out := aead.Seal(dst, nonce[:], plaintext, nil)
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

	aead, err := chacha20poly1305.New(c.recvKey[:])
	if err != nil {
		return nil, err
	}

	nonce := dataNonce(counter)
	plaintext, err := aead.Open(dst, nonce[:], ciphertext, nil)
	if err != nil {
		return nil, ErrDecrypt
	}

	c.replay.Mark(counter)
	return plaintext, nil
}
