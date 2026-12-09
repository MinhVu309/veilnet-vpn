package server

import (
	"context"
	"errors"
	"net/netip"
	"sync"
)

// fakeCipher: Seal/Open không mã hóa, chỉ thêm/kiểm 16 byte tag = key.
// Đủ để kiểm định tuyến; mật mã thật đã có test riêng ở internal/crypto.
type fakeCipher struct {
	key byte
	mu  sync.Mutex
	ctr uint64
}

var errFakeAuth = errors.New("fake: sai tag")

func (c *fakeCipher) Seal(dst, plaintext []byte) (uint64, []byte, error) {
	c.mu.Lock()
	n := c.ctr
	c.ctr++
	c.mu.Unlock()
	dst = append(dst, plaintext...)
	for range 16 {
		dst = append(dst, c.key)
	}
	return n, dst, nil
}

func (c *fakeCipher) Open(dst []byte, _ uint64, ct []byte) ([]byte, error) {
	if len(ct) < 16 {
		return nil, errFakeAuth
	}
	for _, b := range ct[len(ct)-16:] {
		if b != c.key {
			return nil, errFakeAuth
		}
	}
	return append(dst, ct[:len(ct)-16]...), nil
}

type fakeAlloc struct {
	mu       sync.Mutex
	released []string
}

func (a *fakeAlloc) Allocate(string, netip.Addr) (netip.Addr, error) { return netip.Addr{}, nil }
func (a *fakeAlloc) Lookup(netip.Addr) (string, bool)                { return "", false }
func (a *fakeAlloc) Release(id string) {
	a.mu.Lock()
	a.released = append(a.released, id)
	a.mu.Unlock()
}

func (a *fakeAlloc) Released() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.released...)
}

type endRec struct {
	id     int64
	rx, tx uint64
	reason string
}

type fakeRecorder struct {
	mu       sync.Mutex
	next     int64
	started  []string
	ended    []endRec
	startErr error
}

func (r *fakeRecorder) RecordSessionStart(_ context.Context, deviceID, _ string, _ netip.Addr) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.startErr != nil {
		return 0, r.startErr
	}
	r.next++
	r.started = append(r.started, deviceID)
	return r.next, nil
}

func (r *fakeRecorder) RecordSessionEnd(_ context.Context, id int64, rx, tx uint64, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ended = append(r.ended, endRec{id, rx, tx, reason})
	return nil
}

func (r *fakeRecorder) Ended() []endRec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]endRec(nil), r.ended...)
}
