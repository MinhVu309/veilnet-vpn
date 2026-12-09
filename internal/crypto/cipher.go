package crypto

import (
	stdcipher "crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

var ErrKeyExpired = errors.New("key expired")

const (
	// RekeyAfterMessages is the point at which a peer should start a new handshake.
	RekeyAfterMessages uint64 = 1 << 20
	// RejectAfterMessages is the point after which an old session key is rejected.
	RejectAfterMessages uint64 = 1 << 21
)

// CipherConfig sets DATA rekey and expiry thresholds for a session.
// Zero values use RekeyAfterMessages and RejectAfterMessages.
type CipherConfig struct {
	RekeyAfterMessages  uint64
	RejectAfterMessages uint64
}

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
	sendAEAD    stdcipher.AEAD
	recvAEAD    stdcipher.AEAD
	rejectAfter uint64
	rekeyAfter  uint64
}

// NewCipher creates a DATA cipher for a set of session keys.
func NewCipher(keys SessionKeys) Cipher {
	return NewCipherWithConfig(keys, CipherConfig{})
}

// NewCipherWithConfig creates a DATA cipher with configurable session thresholds.
func NewCipherWithConfig(keys SessionKeys, config CipherConfig) Cipher {
	if config.RekeyAfterMessages == 0 {
		config.RekeyAfterMessages = RekeyAfterMessages
	}
	if config.RejectAfterMessages == 0 {
		config.RejectAfterMessages = RejectAfterMessages
	}
	if config.RejectAfterMessages <= config.RekeyAfterMessages {
		config.RejectAfterMessages = config.RekeyAfterMessages + 1
	}

	sendAEAD, _ := chacha20poly1305.New(keys.Send[:])
	recvAEAD, _ := chacha20poly1305.New(keys.Recv[:])
	return &dataCipher{
		sendKey:     keys.Send,
		recvKey:     keys.Recv,
		sendAEAD:    sendAEAD,
		recvAEAD:    recvAEAD,
		rejectAfter: config.RejectAfterMessages,
		rekeyAfter:  config.RekeyAfterMessages,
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

	if c.sendCounter >= c.rejectAfter {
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

	if counter >= c.rejectAfter {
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
