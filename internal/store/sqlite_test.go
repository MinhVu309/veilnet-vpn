package store

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func openTestSQLite(t *testing.T) *SQLiteStore {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "veilnet_test.db")
	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite(%q) failed: %v", dbPath, err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func TestSQLiteStore_MigrationsIdempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "reopen.db")
	ctx := context.Background()

	st1, err := OpenSQLiteContext(ctx, dbPath)
	if err != nil {
		t.Fatalf("first OpenSQLiteContext failed: %v", err)
	}
	var count1 int
	if err := st1.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations").Scan(&count1); err != nil {
		t.Fatalf("query schema_migrations failed: %v", err)
	}
	if count1 != 1 {
		t.Fatalf("expected 1 applied migration, got %d", count1)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("close first store failed: %v", err)
	}

	// Mở lại lần 2 không được chạy lại migration đã áp dụng
	st2, err := OpenSQLiteContext(ctx, dbPath)
	if err != nil {
		t.Fatalf("second OpenSQLiteContext failed: %v", err)
	}
	defer func() { _ = st2.Close() }()

	var count2 int
	if err := st2.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations").Scan(&count2); err != nil {
		t.Fatalf("query schema_migrations second open failed: %v", err)
	}
	if count2 != count1 {
		t.Fatalf("expected migration count %d on second open, got %d", count1, count2)
	}
}

func TestSQLiteStore_UsersAndDevicesTableDriven(t *testing.T) {
	st := openTestSQLite(t)
	ctx := context.Background()

	hash, err := HashPassword("SuperSecret123")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if err := st.CreateAdmin(ctx, Admin{ID: "a1", Username: "admin", PasswordHash: hash}); err != nil {
		t.Fatalf("CreateAdmin failed: %v", err)
	}
	if err := st.CreateAdmin(ctx, Admin{ID: "a2", Username: "admin", PasswordHash: hash}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate admin, got %v", err)
	}
	adm, err := st.GetAdminByUsername(ctx, "admin")
	if err != nil || !VerifyPassword(adm.PasswordHash, "SuperSecret123") {
		t.Fatalf("GetAdminByUsername/VerifyPassword failed: %v", err)
	}

	// Tạo user nền cho các ca kiểm thử thiết bị
	if err := st.CreateUser(ctx, User{
		ID:       "u1",
		FullName: "Nguyen Van_A 100%",
		Email:    "a@example.com",
		Note:     "staff",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("CreateUser u1 failed: %v", err)
	}

	var pub1, pub2, pubMissing [32]byte
	pub1[0] = 1
	pub2[0] = 2
	pubMissing[0] = 99

	createDeviceCases := []struct {
		name    string
		dev     DeviceRecord
		wantErr error
	}{
		{
			name:    "missing required fields",
			dev:     DeviceRecord{ID: "", UserID: "u1", Name: "bad"},
			wantErr: ErrInvalidInput,
		},
		{
			name:    "non-existent user returns ErrNotFound",
			dev:     DeviceRecord{ID: "d_orphan", UserID: "missing_user", Name: "Orphan", PublicKey: pubMissing, Enabled: true},
			wantErr: ErrNotFound,
		},
		{
			name:    "valid device with static ip",
			dev:     DeviceRecord{ID: "d1", UserID: "u1", Name: "Laptop", PublicKey: pub1, StaticIP: netip.MustParseAddr("10.8.0.10"), Enabled: true},
			wantErr: nil,
		},
		{
			name:    "duplicate public_key returns ErrConflict",
			dev:     DeviceRecord{ID: "d_dup_key", UserID: "u1", Name: "CloneKey", PublicKey: pub1, Enabled: true},
			wantErr: ErrConflict,
		},
		{
			name:    "duplicate static_ip returns ErrConflict",
			dev:     DeviceRecord{ID: "d_dup_ip", UserID: "u1", Name: "CloneIP", PublicKey: pub2, StaticIP: netip.MustParseAddr("10.8.0.10"), Enabled: true},
			wantErr: ErrConflict,
		},
		{
			name:    "disabled device with dynamic ip",
			dev:     DeviceRecord{ID: "d2", UserID: "u1", Name: "Phone", PublicKey: pub2, Enabled: false},
			wantErr: nil,
		},
	}

	for _, tc := range createDeviceCases {
		t.Run(tc.name, func(t *testing.T) {
			err := st.CreateDevice(ctx, tc.dev)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CreateDevice(%+v) err=%v, want %v", tc.dev, err, tc.wantErr)
			}
		})
	}

	// Kiểm tra escape ký tự % và _ trong ListUsers
	matched, err := st.ListUsers(ctx, "_A 100%", 10, 0)
	if err != nil || len(matched) != 1 || matched[0].ID != "u1" {
		t.Fatalf("ListUsers escaped wildcard failed: got=%+v err=%v", matched, err)
	}
	unmatched, err := st.ListUsers(ctx, "%nonexistent%", 10, 0)
	if err != nil || len(unmatched) != 0 {
		t.Fatalf("ListUsers wildcard should not match all rows: got=%+v err=%v", unmatched, err)
	}

	// Kiểm tra GetDeviceByPublicKey cho các trạng thái enabled/disabled/not_found
	lookupCases := []struct {
		name        string
		pub         [32]byte
		userEnabled bool
		wantEnabled bool
		wantErr     error
	}{
		{name: "unknown public key", pub: pubMissing, userEnabled: true, wantErr: ErrNotFound},
		{name: "active user and active device", pub: pub1, userEnabled: true, wantEnabled: true},
		{name: "active user and disabled device", pub: pub2, userEnabled: true, wantEnabled: false},
		{name: "disabled user disables active device", pub: pub1, userEnabled: false, wantEnabled: false},
	}

	for _, tc := range lookupCases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := st.GetUser(ctx, "u1")
			if err != nil {
				t.Fatalf("GetUser failed: %v", err)
			}
			u.Enabled = tc.userEnabled
			if err := st.UpdateUser(ctx, u); err != nil {
				t.Fatalf("UpdateUser failed: %v", err)
			}

			dev, err := st.GetDeviceByPublicKey(ctx, tc.pub)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("GetDeviceByPublicKey err=%v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && dev.Enabled != tc.wantEnabled {
				t.Fatalf("GetDeviceByPublicKey Enabled=%v, want %v", dev.Enabled, tc.wantEnabled)
			}
		})
	}
}

func TestSQLiteStore_SessionsCascadeAndRetention(t *testing.T) {
	st := openTestSQLite(t)
	ctx := context.Background()

	if err := st.CreateUser(ctx, User{ID: "u1", FullName: "User One", Email: "u1@example.com", Enabled: true}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	var pub [32]byte
	pub[0] = 7
	if err := st.CreateDevice(ctx, DeviceRecord{ID: "d1", UserID: "u1", Name: "Box", PublicKey: pub, Enabled: true}); err != nil {
		t.Fatalf("CreateDevice failed: %v", err)
	}

	// Session lifecycle & error paths
	if _, err := st.RecordSessionStart(ctx, "unknown_dev", "1.2.3.4:51900", netip.MustParseAddr("10.8.0.2")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on unknown device session start, got %v", err)
	}
	sessID, err := st.RecordSessionStart(ctx, "d1", "1.2.3.4:51900", netip.MustParseAddr("10.8.0.2"))
	if err != nil || sessID <= 0 {
		t.Fatalf("RecordSessionStart failed: id=%d err=%v", sessID, err)
	}
	if err := st.RecordSessionEnd(ctx, sessID, 1024, 2048, "disconnect"); err != nil {
		t.Fatalf("RecordSessionEnd failed: %v", err)
	}
	if err := st.RecordSessionEnd(ctx, 99999, 0, 0, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing session end, got %v", err)
	}

	// Traffic retention: bản ghi cũ hơn 7 ngày phải bị xóa
	now := time.Now().UTC()
	if err := st.InsertTrafficSample(ctx, TrafficSample{DeviceID: "d1", At: now.Add(-8 * 24 * time.Hour), RxBytes: 10, TxBytes: 20}); err != nil {
		t.Fatalf("InsertTrafficSample old failed: %v", err)
	}
	if err := st.InsertTrafficSample(ctx, TrafficSample{DeviceID: "d1", At: now, RxBytes: 100, TxBytes: 200}); err != nil {
		t.Fatalf("InsertTrafficSample recent failed: %v", err)
	}
	var sampleCount int
	if err := st.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM traffic_samples WHERE device_id = ?", "d1").Scan(&sampleCount); err != nil {
		t.Fatalf("count traffic_samples failed: %v", err)
	}
	if sampleCount != 1 {
		t.Fatalf("expected 1 traffic sample after pruning >7d, got %d", sampleCount)
	}

	// Audit log
	if err := st.AppendAuditLog(ctx, AuditEntry{AdminID: "a1", Action: "user.delete", TargetType: "user", TargetID: "u1"}); err != nil {
		t.Fatalf("AppendAuditLog failed: %v", err)
	}

	// FK CASCADE: Xóa trực tiếp user u1 khi device d1 vẫn còn -> d1 bị xóa theo, nhưng lịch sử sessions vẫn còn
	if err := st.DeleteUser(ctx, "u1"); err != nil {
		t.Fatalf("DeleteUser cascade failed: %v", err)
	}
	if _, err := st.GetDeviceByPublicKey(ctx, pub); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected device d1 to be cascade-deleted with user u1, got %v", err)
	}
	var sessCount int
	if err := st.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM sessions WHERE device_id = ?", "d1").Scan(&sessCount); err != nil {
		t.Fatalf("count sessions failed: %v", err)
	}
	if sessCount != 1 {
		t.Fatalf("expected session history to be preserved after user/device delete, got %d", sessCount)
	}
}

func TestSQLiteStore_UserDeviceCRUDAndParseErrors(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "crud.db")
	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()

	// Tạo 3 user có ký tự đặc biệt % và _ để kiểm tra LIKE ESCAPE
	users := []User{
		{ID: "u_pct", FullName: "100% Real User", Email: "pct@example.com", Note: "test", Enabled: true},
		{ID: "u_und", FullName: "user_name_one", Email: "und@example.com", Note: "test", Enabled: true},
		{ID: "u_nor", FullName: "Normal User", Email: "nor@example.com", Note: "test", Enabled: true},
	}
	for _, u := range users {
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser %s failed: %v", u.ID, err)
		}
	}

	gotUser, err := st.GetUser(ctx, "u_pct")
	if err != nil || gotUser.FullName != "100% Real User" {
		t.Fatalf("GetUser failed: %+v err=%v", gotUser, err)
	}
	if err := st.UpdateUser(ctx, User{ID: "u_nor", FullName: "Normal Updated", Email: "nor@example.com", Note: "updated", Enabled: false}); err != nil {
		t.Fatalf("UpdateUser failed: %v", err)
	}

	// Tìm kiếm với '%' chỉ khớp đúng u_pct (không khớp toàn bộ bảng)
	listPct, err := st.ListUsers(ctx, "100%", 10, 0)
	if err != nil || len(listPct) != 1 || listPct[0].ID != "u_pct" {
		t.Fatalf("ListUsers('100%%') expected 1 match u_pct, got %+v (err=%v)", listPct, err)
	}
	// Tìm kiếm với '_' chỉ khớp đúng u_und
	listUnd, err := st.ListUsers(ctx, "user_name_", 10, 0)
	if err != nil || len(listUnd) != 1 || listUnd[0].ID != "u_und" {
		t.Fatalf("ListUsers('user_name_') expected 1 match u_und, got %+v (err=%v)", listUnd, err)
	}

	// CRUD thiết bị: CreateDevice -> ListDevicesByUser -> UpdateDevice -> UpdateLastHandshake -> DeleteDevice
	var pubA, pubB [32]byte
	pubA[0], pubB[0] = 0x11, 0x22
	if err := st.CreateDevice(ctx, DeviceRecord{
		ID: "devA", UserID: "u_pct", Name: "Dev A", PublicKey: pubA,
		StaticIP: netip.MustParseAddr("10.8.0.30"), Enabled: true,
	}); err != nil {
		t.Fatalf("CreateDevice devA failed: %v", err)
	}
	if err := st.CreateDevice(ctx, DeviceRecord{
		ID: "devB", UserID: "u_pct", Name: "Dev B", PublicKey: pubB, Enabled: true,
	}); err != nil {
		t.Fatalf("CreateDevice devB failed: %v", err)
	}

	if err := st.UpdateLastHandshake(ctx, "devA", []byte{1, 2, 3, 4, 5, 6, 7, 8}); err != nil {
		t.Fatalf("UpdateLastHandshake failed: %v", err)
	}
	if err := st.UpdateDevice(ctx, "devA", "Dev A Renamed", false, netip.MustParseAddr("10.8.0.31")); err != nil {
		t.Fatalf("UpdateDevice failed: %v", err)
	}

	devs, err := st.ListDevicesByUser(ctx, "u_pct")
	if err != nil || len(devs) != 2 {
		t.Fatalf("ListDevicesByUser expected 2 devices, got %+v (err=%v)", devs, err)
	}

	if err := st.DeleteDevice(ctx, "devB"); err != nil {
		t.Fatalf("DeleteDevice devB failed: %v", err)
	}
	if err := st.DeleteDevice(ctx, "devB"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second DeleteDevice, got %v", err)
	}

	// Kiểm tra lỗi parse thời gian hỏng và static_ip hỏng trong DB
	if _, err := st.db.ExecContext(ctx, "UPDATE users SET created_at = 'bad-time' WHERE id = 'u_pct'"); err != nil {
		t.Fatalf("corrupt user timestamp failed: %v", err)
	}
	if _, err := st.GetUser(ctx, "u_pct"); err == nil {
		t.Fatalf("expected parse error for invalid user created_at")
	}
	if _, err := st.db.ExecContext(ctx, "UPDATE devices SET static_ip = 'not-an-ip' WHERE id = 'devA'"); err != nil {
		t.Fatalf("corrupt static_ip failed: %v", err)
	}
	if _, err := st.ListDevicesByUser(ctx, "u_pct"); err == nil {
		t.Fatalf("expected parse error for invalid device static_ip")
	}
}

func TestOpenSQLite_InMemorySingleConn(t *testing.T) {
	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite(:memory:) failed: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.CreateUser(context.Background(), User{ID: "u_mem", FullName: "Mem User", Email: "mem@example.com", Enabled: true}); err != nil {
		t.Fatalf("CreateUser in :memory: failed: %v", err)
	}
}

func TestSQLiteStore_HistorySummaryTrafficAndAudit(t *testing.T) {
	st := openTestSQLite(t)
	ctx := context.Background()

	u1 := User{ID: "usr_1", FullName: "An", Email: "an@test.local", Enabled: true, CreatedAt: time.Now().UTC()}
	u2 := User{ID: "usr_2", FullName: "Binh", Email: "binh@test.local", Enabled: false, CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, u1); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, u2); err != nil {
		t.Fatal(err)
	}

	var pub [32]byte
	pub[0] = 7
	d1 := DeviceRecord{ID: "dev_1", UserID: u1.ID, Name: "PC", PublicKey: pub, Enabled: true, CreatedAt: time.Now().UTC()}
	if err := st.CreateDevice(ctx, d1); err != nil {
		t.Fatal(err)
	}

	sid, err := st.RecordSessionStart(ctx, d1.ID, "1.2.3.4:1234", netip.MustParseAddr("10.8.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordSessionEnd(ctx, sid, 500, 1500, "kick"); err != nil {
		t.Fatal(err)
	}

	hist, total, err := st.ListSessionHistory(ctx, d1.ID, time.Time{}, time.Time{}, 10, 0)
	if err != nil || total != 1 || len(hist) != 1 || hist[0].EndReason != "kick" {
		t.Fatalf("ListSessionHistory = %+v, total=%d, err=%v", hist, total, err)
	}

	tu, eu, td, rx, tx, err := st.GetSummaryStats(ctx)
	if err != nil || tu != 2 || eu != 1 || td != 1 || rx != 500 || tx != 1500 {
		t.Fatalf("GetSummaryStats = (%d,%d,%d,%d,%d), err=%v", tu, eu, td, rx, tx, err)
	}

	t0 := time.Now().UTC().Truncate(time.Second)
	if err := st.InsertTrafficSample(ctx, TrafficSample{DeviceID: d1.ID, At: t0, RxBytes: 120, TxBytes: 340}); err != nil {
		t.Fatal(err)
	}
	samples, err := st.QueryTrafficSamples(ctx, "", t0.Add(-time.Minute), 10*time.Second)
	if err != nil || len(samples) != 1 || samples[0].RxBytes != 120 || samples[0].TxBytes != 340 {
		t.Fatalf("QueryTrafficSamples = %+v, err=%v", samples, err)
	}

	if err := st.AppendAuditLog(ctx, AuditEntry{AdminID: "adm_1", Action: "session.kick", TargetType: "device", TargetID: d1.ID, At: t0}); err != nil {
		t.Fatal(err)
	}
	audits, aTotal, err := st.ListAuditLogs(ctx, 10, 0)
	if err != nil || aTotal != 1 || len(audits) != 1 || audits[0].Action != "session.kick" {
		t.Fatalf("ListAuditLogs = %+v, total=%d, err=%v", audits, aTotal, err)
	}
}
