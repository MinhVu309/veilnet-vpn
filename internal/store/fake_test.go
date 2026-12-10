package store

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestFakeStore_ParityAndLifecycle(t *testing.T) {
	fs := NewFakeStore()
	ctx := context.Background()

	var pub1, pub2 [32]byte
	pub1[0] = 0xAA
	pub2[0] = 0xBB

	// Thiết bị tham chiếu user chưa tồn tại -> ErrNotFound
	if err := fs.PutDevice(DeviceRecord{ID: "d1", UserID: "missing", Name: "Laptop", PublicKey: pub1, Enabled: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing user, got %v", err)
	}

	if err := fs.PutUser(User{ID: "u1", FullName: "Alice", Email: "alice@example.com", Enabled: true}); err != nil {
		t.Fatalf("PutUser failed: %v", err)
	}
	if err := fs.PutUser(User{ID: "u2", FullName: "Alice 2", Email: "alice@example.com", Enabled: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate email, got %v", err)
	}

	hs := []byte{1, 2, 3, 4}
	if err := fs.PutDevice(DeviceRecord{
		ID:              "d1",
		UserID:          "u1",
		Name:            "Laptop",
		PublicKey:       pub1,
		StaticIP:        netip.MustParseAddr("10.8.0.2"),
		Enabled:         true,
		LastHandshakeTS: hs,
	}); err != nil {
		t.Fatalf("PutDevice d1 failed: %v", err)
	}
	hs[0] = 0xFF // Sửa slice gốc không được ảnh hưởng dữ liệu đã lưu
	savedRec, ok := fs.GetDeviceRecord("d1")
	if !ok || len(savedRec.LastHandshakeTS) != 4 || savedRec.LastHandshakeTS[0] != 1 {
		t.Fatalf("expected deep-copied LastHandshakeTS[0]=1, got %v", savedRec.LastHandshakeTS)
	}
	if err := fs.UpdateLastHandshake(ctx, "d1", []byte{9, 8, 7}); err != nil {
		t.Fatalf("UpdateLastHandshake failed: %v", err)
	}
	if err := fs.UpdateDevice(ctx, "d1", "Laptop Pro", true, netip.MustParseAddr("10.8.0.2")); err != nil {
		t.Fatalf("UpdateDevice failed: %v", err)
	}
	if err := fs.UpdateDevice(ctx, "missing", "X", true, netip.Addr{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on UpdateDevice missing, got %v", err)
	}

	// Trùng PublicKey -> ErrConflict
	if err := fs.PutDevice(DeviceRecord{ID: "d2", UserID: "u1", Name: "Phone", PublicKey: pub1, Enabled: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate public key, got %v", err)
	}
	// Trùng StaticIP -> ErrConflict
	if err := fs.PutDevice(DeviceRecord{ID: "d2", UserID: "u1", Name: "Phone", PublicKey: pub2, StaticIP: netip.MustParseAddr("10.8.0.2"), Enabled: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate static ip, got %v", err)
	}

	dev, err := fs.GetDeviceByPublicKey(ctx, pub1)
	if err != nil || !dev.Enabled || dev.ID != "d1" {
		t.Fatalf("GetDeviceByPublicKey failed: dev=%+v err=%v", dev, err)
	}

	// Khóa user -> Enabled trả về false
	if err := fs.PutUser(User{ID: "u1", FullName: "Alice", Email: "alice@example.com", Enabled: false}); err != nil {
		t.Fatalf("disable user failed: %v", err)
	}
	dev, err = fs.GetDeviceByPublicKey(ctx, pub1)
	if err != nil || dev.Enabled {
		t.Fatalf("expected Enabled=false when user disabled, got %+v (err=%v)", dev, err)
	}

	// Session lifecycle
	sessID, err := fs.RecordSessionStart(ctx, "d1", "10.0.0.2:51900", netip.MustParseAddr("10.8.0.2"))
	if err != nil || sessID != 1 {
		t.Fatalf("RecordSessionStart failed: id=%d err=%v", sessID, err)
	}
	if err := fs.RecordSessionEnd(ctx, sessID, 512, 1024, "normal"); err != nil {
		t.Fatalf("RecordSessionEnd failed: %v", err)
	}
	sess, ok := fs.GetSession(sessID)
	if !ok || sess.RxBytes != 512 || sess.TxBytes != 1024 || sess.EndedAt == nil {
		t.Fatalf("unexpected session state: %+v (ok=%v)", sess, ok)
	}

	// DeleteUser cascade
	if err := fs.DeleteUser("u1"); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
	if _, err := fs.GetDeviceByPublicKey(ctx, pub1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteUser cascade, got %v", err)
	}
}

func TestFakeStore_ErrorPaths(t *testing.T) {
	fs := NewFakeStore()
	ctx := context.Background()

	if _, err := fs.RecordSessionStart(ctx, "missing", "127.0.0.1:1234", netip.MustParseAddr("10.8.0.2")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on RecordSessionStart, got %v", err)
	}
	if err := fs.RecordSessionEnd(ctx, 999, 0, 0, "none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on RecordSessionEnd, got %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	var pub [32]byte
	if _, err := fs.GetDeviceByPublicKey(canceledCtx, pub); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := fs.RecordSessionStart(canceledCtx, "d1", "127.0.0.1:1", netip.MustParseAddr("10.8.0.2")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if err := fs.RecordSessionEnd(canceledCtx, 1, 0, 0, "cancel"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
