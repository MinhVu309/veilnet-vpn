package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
)

func TestTimestampGuardPersistenceAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "veilnet.db")

	st1, err := OpenSQLiteContext(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteContext 1: %v", err)
	}
	if err := st1.CreateUser(ctx, User{
		ID: "u1", FullName: "An", Email: "an@example.com", Enabled: true, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := st1.CreateDevice(ctx, DeviceRecord{
		ID: "dev1", UserID: "u1", Name: "laptop", PublicKey: kp.Public, Enabled: true, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	now := time.Now().UTC()
	g1 := NewTimestampGuard(st1)

	tooOld := encodeTAI64N(now.Add(-crypto.HandshakeTimestampSkew - 5*time.Second))
	if err := g1.Advance("dev1", tooOld, now); !errors.Is(err, crypto.ErrBadTimestamp) {
		t.Fatalf("expected ErrBadTimestamp for old ts, got %v", err)
	}

	tooFuture := encodeTAI64N(now.Add(crypto.HandshakeTimestampSkew + 5*time.Second))
	if err := g1.Advance("dev1", tooFuture, now); !errors.Is(err, crypto.ErrBadTimestamp) {
		t.Fatalf("expected ErrBadTimestamp for future ts, got %v", err)
	}

	ts1 := encodeTAI64N(now)
	if err := g1.Advance("dev1", ts1, now); err != nil {
		t.Fatalf("Advance ts1: %v", err)
	}
	dev, err := st1.GetDevice(ctx, "dev1")
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if !bytes.Equal(dev.LastHandshakeTS, ts1[:]) {
		t.Fatalf("LastHandshakeTS = %x, want %x", dev.LastHandshakeTS, ts1)
	}
	if dev.LastSeenAt == nil {
		t.Fatal("expected LastSeenAt to be updated")
	}

	if err := st1.Close(); err != nil {
		t.Fatalf("Close st1: %v", err)
	}
	st2, err := OpenSQLiteContext(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteContext 2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	g2 := NewTimestampGuard(st2)

	if err := g2.Advance("dev1", ts1, now.Add(time.Second)); !errors.Is(err, crypto.ErrReplayedHandshake) {
		t.Fatalf("expected ErrReplayedHandshake after restart, got %v", err)
	}

	ts2 := encodeTAI64N(now.Add(2 * time.Second))
	if err := g2.Advance("dev1", ts2, now.Add(2*time.Second)); err != nil {
		t.Fatalf("Advance ts2: %v", err)
	}
	devAfter, err := st2.GetDevice(ctx, "dev1")
	if err != nil {
		t.Fatalf("GetDevice after ts2: %v", err)
	}
	if !bytes.Equal(devAfter.LastHandshakeTS, ts2[:]) {
		t.Fatalf("LastHandshakeTS after ts2 = %x, want %x", devAfter.LastHandshakeTS, ts2)
	}
}
