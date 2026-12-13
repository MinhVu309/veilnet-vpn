package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite" // Đăng ký driver SQLite thuần Go
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// fixedTimeLayout đảm bảo chuỗi thời gian UTC luôn có độ rộng cố định 30 ký tự để ORDER BY và so sánh < > chính xác.
const fixedTimeLayout = "2006-01-02T15:04:05.000000000Z"

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// SQLiteStore cài đặt DeviceStore và các kho dữ liệu quản trị trên nền SQLite.
type SQLiteStore struct {
	db *sql.DB
}

var _ DeviceStore = (*SQLiteStore)(nil)

// OpenSQLite mở cơ sở dữ liệu SQLite tại dbPath và chạy các migration chưa áp dụng.
func OpenSQLite(dbPath string) (*SQLiteStore, error) {
	return OpenSQLiteContext(context.Background(), dbPath)
}

// OpenSQLiteContext mở cơ sở dữ liệu SQLite với context hỗ trợ hủy và chạy các migration chưa áp dụng.
func OpenSQLiteContext(ctx context.Context, dbPath string) (*SQLiteStore, error) {
	if dbPath == "" {
		return nil, fmt.Errorf("%w: empty db path", ErrInvalidInput)
	}
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	dsn := buildSQLiteDSN(dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if dbPath == ":memory:" {
		db.SetMaxOpenConns(1)
	}

	s := &SQLiteStore{db: db}
	if err := s.verifyConnection(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func buildSQLiteDSN(dbPath string) string {
	if dbPath == ":memory:" {
		return "file::memory:?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	}
	pragmas := "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	if strings.HasPrefix(dbPath, "file:") {
		if strings.Contains(dbPath, "?") {
			return dbPath + "&" + pragmas
		}
		return dbPath + "?" + pragmas
	}
	return "file:" + filepath.ToSlash(dbPath) + "?" + pragmas
}

func (s *SQLiteStore) verifyConnection(ctx context.Context) error {
	var fk int
	if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fk); err != nil {
		return fmt.Errorf("verify foreign_keys pragma: %w", err)
	}
	if fk != 1 {
		return fmt.Errorf("sqlite foreign_keys pragma is disabled (got %d)", fk)
	}
	return nil
}

// Close đóng kết nối cơ sở dữ liệu SQLite.
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SQLiteStore) migrate(ctx context.Context) error {
	const createTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL
    );`
	if _, err := s.db.ExecContext(ctx, createTable); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		name := entry.Name()
		var exists int
		err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations WHERE version = ?", name).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists > 0 {
			continue
		}

		raw, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(raw)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(
			ctx,
			"INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
			name,
			formatTime(time.Now()),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

// CreateAdmin thêm mới một tài khoản quản trị viên; trả về ErrConflict nếu trùng username.
func (s *SQLiteStore) CreateAdmin(ctx context.Context, a Admin) error {
	if a.ID == "" || a.Username == "" || a.PasswordHash == "" {
		return fmt.Errorf("%w: admin id, username, and password_hash are required", ErrInvalidInput)
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(
		ctx,
		"INSERT INTO admins (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
		a.ID,
		a.Username,
		a.PasswordHash,
		formatTime(a.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("create admin: %w", mapSQLiteErr(err))
	}
	return nil
}

// GetAdminByUsername tìm quản trị viên theo username; trả về ErrNotFound nếu không tồn tại.
func (s *SQLiteStore) GetAdminByUsername(ctx context.Context, username string) (Admin, error) {
	var a Admin
	var createdStr string
	err := s.db.QueryRowContext(
		ctx,
		"SELECT id, username, password_hash, created_at FROM admins WHERE username = ?",
		username,
	).Scan(&a.ID, &a.Username, &a.PasswordHash, &createdStr)
	if err != nil {
		return Admin{}, fmt.Errorf("get admin by username: %w", mapSQLiteErr(err))
	}
	t, err := parseTime(createdStr)
	if err != nil {
		return Admin{}, fmt.Errorf("parse admin created_at: %w", err)
	}
	a.CreatedAt = t
	return a, nil
}

// CreateUser thêm mới một người dùng VPN; trả về ErrConflict nếu trùng email.
func (s *SQLiteStore) CreateUser(ctx context.Context, u User) error {
	if u.ID == "" || u.FullName == "" || u.Email == "" {
		return fmt.Errorf("%w: user id, full_name, and email are required", ErrInvalidInput)
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(
		ctx,
		"INSERT INTO users (id, full_name, email, note, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)",
		u.ID,
		u.FullName,
		u.Email,
		u.Note,
		boolToInt(u.Enabled),
		formatTime(u.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("create user: %w", mapSQLiteErr(err))
	}
	return nil
}

// GetUser lấy thông tin người dùng theo ID; trả về ErrNotFound nếu không tồn tại.
func (s *SQLiteStore) GetUser(ctx context.Context, id string) (User, error) {
	var u User
	var enabledInt int
	var createdStr string
	err := s.db.QueryRowContext(
		ctx,
		"SELECT id, full_name, email, note, enabled, created_at FROM users WHERE id = ?",
		id,
	).Scan(&u.ID, &u.FullName, &u.Email, &u.Note, &enabledInt, &createdStr)
	if err != nil {
		return User{}, fmt.Errorf("get user %q: %w", id, mapSQLiteErr(err))
	}
	u.Enabled = enabledInt != 0
	t, err := parseTime(createdStr)
	if err != nil {
		return User{}, fmt.Errorf("parse user created_at: %w", err)
	}
	u.CreatedAt = t
	return u, nil
}

// CountUsers đếm tổng số người dùng khớp từ khóa tìm kiếm.
func (s *SQLiteStore) CountUsers(ctx context.Context, search string) (int, error) {
	escaped := likeEscaper.Replace(strings.TrimSpace(search))
	pattern := "%" + escaped + "%"
	var total int
	err := s.db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM users WHERE full_name LIKE ? ESCAPE '\' OR email LIKE ? ESCAPE '\'`,
		pattern,
		pattern,
	).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("count users: %w", mapSQLiteErr(err))
	}
	return total, nil
}

// ListUsers liệt kê người dùng theo từ khóa tìm kiếm (escape ký tự đặc biệt LIKE) và phân trang.
func (s *SQLiteStore) ListUsers(ctx context.Context, search string, limit, offset int) ([]User, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	escaped := likeEscaper.Replace(strings.TrimSpace(search))
	pattern := "%" + escaped + "%"
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, full_name, email, note, enabled, created_at
         FROM users
         WHERE full_name LIKE ? ESCAPE '\' OR email LIKE ? ESCAPE '\'
         ORDER BY created_at DESC
         LIMIT ? OFFSET ?`,
		pattern,
		pattern,
		limit,
		offset,
	)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", mapSQLiteErr(err))
	}
	defer func() { _ = rows.Close() }()

	var out []User
	for rows.Next() {
		var u User
		var enabledInt int
		var createdStr string
		if err := rows.Scan(&u.ID, &u.FullName, &u.Email, &u.Note, &enabledInt, &createdStr); err != nil {
			return nil, fmt.Errorf("scan user row: %w", err)
		}
		u.Enabled = enabledInt != 0
		t, err := parseTime(createdStr)
		if err != nil {
			return nil, fmt.Errorf("parse user created_at: %w", err)
		}
		u.CreatedAt = t
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate user rows: %w", err)
	}
	return out, nil
}

// UpdateUser cập nhật thông tin người dùng; trả về ErrNotFound nếu ID không tồn tại.
func (s *SQLiteStore) UpdateUser(ctx context.Context, u User) error {
	res, err := s.db.ExecContext(
		ctx,
		"UPDATE users SET full_name = ?, email = ?, note = ?, enabled = ? WHERE id = ?",
		u.FullName,
		u.Email,
		u.Note,
		boolToInt(u.Enabled),
		u.ID,
	)
	if err != nil {
		return fmt.Errorf("update user %q: %w", u.ID, mapSQLiteErr(err))
	}
	return requireRowsAffected(res, "update user")
}

// DeleteUser xóa người dùng và tự động xóa cascade các thiết bị thuộc người dùng đó; trả về ErrNotFound nếu không tồn tại.
func (s *SQLiteStore) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete user %q: %w", id, mapSQLiteErr(err))
	}
	return requireRowsAffected(res, "delete user")
}

// CreateDevice đăng ký thiết bị mới cho người dùng; trả về ErrNotFound nếu user_id không tồn tại, ErrConflict nếu trùng khóa hoặc IP tĩnh.
func (s *SQLiteStore) CreateDevice(ctx context.Context, d DeviceRecord) error {
	if d.ID == "" || d.UserID == "" || d.Name == "" {
		return fmt.Errorf("%w: device id, user_id, and name are required", ErrInvalidInput)
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	var staticIP sql.NullString
	if d.StaticIP.IsValid() {
		staticIP = sql.NullString{String: d.StaticIP.Unmap().String(), Valid: true}
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO devices (id, user_id, name, public_key, static_ip, enabled, last_handshake_ts, created_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
		d.ID,
		d.UserID,
		d.Name,
		d.PublicKey[:],
		staticIP,
		boolToInt(d.Enabled),
		d.LastHandshakeTS,
		formatTime(d.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("create device %q: %w", d.ID, mapSQLiteErr(err))
	}
	return nil
}

// GetDeviceByPublicKey thực thi DeviceStore; trả về ErrNotFound nếu không tìm thấy và Enabled=false nếu thiết bị hoặc user bị khóa.
func (s *SQLiteStore) GetDeviceByPublicKey(ctx context.Context, pub [32]byte) (Device, error) {
	var dev Device
	var pubBytes []byte
	var staticStr sql.NullString
	var devEnabled, userEnabled int

	err := s.db.QueryRowContext(
		ctx,
		`SELECT d.id, d.user_id, d.name, d.public_key, d.static_ip, d.enabled, u.enabled
         FROM devices d
         JOIN users u ON u.id = d.user_id
         WHERE d.public_key = ?`,
		pub[:],
	).Scan(&dev.ID, &dev.UserID, &dev.Name, &pubBytes, &staticStr, &devEnabled, &userEnabled)
	if err != nil {
		return Device{}, fmt.Errorf("get device by public key: %w", mapSQLiteErr(err))
	}
	if len(pubBytes) == 32 {
		copy(dev.PublicKey[:], pubBytes)
	}
	if staticStr.Valid && staticStr.String != "" {
		addr, parseErr := netip.ParseAddr(staticStr.String)
		if parseErr != nil {
			return Device{}, fmt.Errorf("parse static_ip %q: %w", staticStr.String, parseErr)
		}
		dev.StaticIP = addr
	}
	dev.Enabled = (devEnabled != 0) && (userEnabled != 0)
	return dev, nil
}

// GetDevice trả về thông tin đầy đủ của một thiết bị theo ID; trả về ErrNotFound nếu không tồn tại.
func (s *SQLiteStore) GetDevice(ctx context.Context, id string) (DeviceRecord, error) {
	var rec DeviceRecord
	var pubBytes []byte
	var staticStr, lastSeenStr sql.NullString
	var enabledInt int
	var createdStr string
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, user_id, name, public_key, static_ip, enabled, last_handshake_ts, created_at, last_seen_at
		 FROM devices
		 WHERE id = ?`,
		id,
	).Scan(
		&rec.ID,
		&rec.UserID,
		&rec.Name,
		&pubBytes,
		&staticStr,
		&enabledInt,
		&rec.LastHandshakeTS,
		&createdStr,
		&lastSeenStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceRecord{}, ErrNotFound
	}
	if err != nil {
		return DeviceRecord{}, fmt.Errorf("get device %q: %w", id, mapSQLiteErr(err))
	}
	if len(pubBytes) == 32 {
		copy(rec.PublicKey[:], pubBytes)
	}
	if staticStr.Valid && staticStr.String != "" {
		addr, parseErr := netip.ParseAddr(staticStr.String)
		if parseErr != nil {
			return DeviceRecord{}, fmt.Errorf("parse static_ip %q: %w", staticStr.String, parseErr)
		}
		rec.StaticIP = addr
	}
	rec.Enabled = enabledInt != 0
	createdAt, parseErr := parseTime(createdStr)
	if parseErr != nil {
		return DeviceRecord{}, fmt.Errorf("parse device created_at: %w", parseErr)
	}
	rec.CreatedAt = createdAt
	if lastSeenStr.Valid && lastSeenStr.String != "" {
		t, parseErr := parseTime(lastSeenStr.String)
		if parseErr != nil {
			return DeviceRecord{}, fmt.Errorf("parse device last_seen_at: %w", parseErr)
		}
		rec.LastSeenAt = &t
	}
	return rec, nil
}

// ListDevicesByUser trả về danh sách thiết bị của userID.
func (s *SQLiteStore) ListDevicesByUser(ctx context.Context, userID string) ([]DeviceRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, user_id, name, public_key, static_ip, enabled, last_handshake_ts, created_at, last_seen_at
         FROM devices
         WHERE user_id = ?
         ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("list devices for user %q: %w", userID, mapSQLiteErr(err))
	}
	defer func() { _ = rows.Close() }()

	var out []DeviceRecord
	for rows.Next() {
		var rec DeviceRecord
		var pubBytes []byte
		var staticStr, lastSeenStr sql.NullString
		var enabledInt int
		var createdStr string
		if err := rows.Scan(
			&rec.ID,
			&rec.UserID,
			&rec.Name,
			&pubBytes,
			&staticStr,
			&enabledInt,
			&rec.LastHandshakeTS,
			&createdStr,
			&lastSeenStr,
		); err != nil {
			return nil, fmt.Errorf("scan device row: %w", err)
		}
		if len(pubBytes) == 32 {
			copy(rec.PublicKey[:], pubBytes)
		}
		if staticStr.Valid && staticStr.String != "" {
			addr, parseErr := netip.ParseAddr(staticStr.String)
			if parseErr != nil {
				return nil, fmt.Errorf("parse static_ip %q: %w", staticStr.String, parseErr)
			}
			rec.StaticIP = addr
		}
		rec.Enabled = enabledInt != 0
		createdAt, parseErr := parseTime(createdStr)
		if parseErr != nil {
			return nil, fmt.Errorf("parse device created_at: %w", parseErr)
		}
		rec.CreatedAt = createdAt
		if lastSeenStr.Valid && lastSeenStr.String != "" {
			t, parseErr := parseTime(lastSeenStr.String)
			if parseErr != nil {
				return nil, fmt.Errorf("parse device last_seen_at: %w", parseErr)
			}
			rec.LastSeenAt = &t
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate device rows: %w", err)
	}
	return out, nil
}

// UpdateDevice cập nhật tên, trạng thái kích hoạt và IP tĩnh của thiết bị; trả về ErrNotFound nếu không tồn tại.
func (s *SQLiteStore) UpdateDevice(ctx context.Context, id, name string, enabled bool, staticIP netip.Addr) error {
	var staticVal sql.NullString
	if staticIP.IsValid() {
		staticVal = sql.NullString{String: staticIP.Unmap().String(), Valid: true}
	}
	res, err := s.db.ExecContext(
		ctx,
		"UPDATE devices SET name = ?, enabled = ?, static_ip = ? WHERE id = ?",
		name,
		boolToInt(enabled),
		staticVal,
		id,
	)
	if err != nil {
		return fmt.Errorf("update device %q: %w", id, mapSQLiteErr(err))
	}
	return requireRowsAffected(res, "update device")
}

// UpdateLastHandshake lưu dấu thời gian chống phát lại của handshake và cập nhật last_seen_at; trả về ErrNotFound nếu thiết bị không tồn tại.
func (s *SQLiteStore) UpdateLastHandshake(ctx context.Context, deviceID string, ts []byte) error {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(
		ctx,
		"UPDATE devices SET last_handshake_ts = ?, last_seen_at = ? WHERE id = ?",
		ts,
		now,
		deviceID,
	)
	if err != nil {
		return fmt.Errorf("update last handshake for %q: %w", deviceID, mapSQLiteErr(err))
	}
	return requireRowsAffected(res, "update last handshake")
}

// DeleteDevice xóa thiết bị theo ID; trả về ErrNotFound nếu không tồn tại.
func (s *SQLiteStore) DeleteDevice(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM devices WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete device %q: %w", id, mapSQLiteErr(err))
	}
	return requireRowsAffected(res, "delete device")
}

// RecordSessionStart ghi nhận phiên mới và cập nhật last_seen_at cho thiết bị; trả về ErrNotFound nếu deviceID không tồn tại.
func (s *SQLiteStore) RecordSessionStart(ctx context.Context, deviceID, endpoint string, ip netip.Addr) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin record session start: %w", err)
	}

	now := formatTime(time.Now())
	updRes, err := tx.ExecContext(ctx, "UPDATE devices SET last_seen_at = ? WHERE id = ?", now, deviceID)
	if err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("update device last_seen_at: %w", mapSQLiteErr(err))
	}
	if err := requireRowsAffected(updRes, "record session start device"); err != nil {
		_ = tx.Rollback()
		return 0, err
	}

	res, err := tx.ExecContext(
		ctx,
		"INSERT INTO sessions (device_id, endpoint, virtual_ip, started_at) VALUES (?, ?, ?, ?)",
		deviceID,
		endpoint,
		ip.String(),
		now,
	)
	if err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("insert session: %w", mapSQLiteErr(err))
	}
	sessID, err := res.LastInsertId()
	if err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("read session insert id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit session start: %w", err)
	}
	return sessID, nil
}

// RecordSessionEnd cập nhật kết thúc phiên; trả về ErrNotFound nếu sessionID không tồn tại.
func (s *SQLiteStore) RecordSessionEnd(ctx context.Context, sessionID int64, rx, tx uint64, reason string) error {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(
		ctx,
		"UPDATE sessions SET ended_at = ?, rx_bytes = ?, tx_bytes = ?, end_reason = ? WHERE id = ?",
		now,
		clampInt64(rx),
		clampInt64(tx),
		reason,
		sessionID,
	)
	if err != nil {
		return fmt.Errorf("record session end %d: %w", sessionID, mapSQLiteErr(err))
	}
	return requireRowsAffected(res, "record session end")
}

// InsertTrafficSample lưu mẫu lưu lượng định kỳ và xóa các mẫu cũ hơn 7 ngày.
func (s *SQLiteStore) InsertTrafficSample(ctx context.Context, sample TrafficSample) error {
	if sample.At.IsZero() {
		sample.At = time.Now().UTC()
	}
	_, err := s.db.ExecContext(
		ctx,
		"INSERT INTO traffic_samples (device_id, at, rx, tx) VALUES (?, ?, ?, ?)",
		sample.DeviceID,
		formatTime(sample.At),
		clampInt64(sample.RxBytes),
		clampInt64(sample.TxBytes),
	)
	if err != nil {
		return fmt.Errorf("insert traffic sample: %w", mapSQLiteErr(err))
	}
	cutoff := formatTime(sample.At.UTC().Add(-7 * 24 * time.Hour))
	if _, err := s.db.ExecContext(ctx, "DELETE FROM traffic_samples WHERE at < ?", cutoff); err != nil {
		return fmt.Errorf("prune expired traffic samples: %w", mapSQLiteErr(err))
	}
	return nil
}

// ListSessionHistory truy vấn lịch sử phiên VPN theo khoảng thời gian và thiết bị (mới nhất trước).
func (s *SQLiteStore) ListSessionHistory(ctx context.Context, deviceID string, from, to time.Time, limit, offset int) ([]SessionRecord, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	if trimmed := strings.TrimSpace(deviceID); trimmed != "" {
		conds = append(conds, "device_id = ?")
		args = append(args, trimmed)
	}
	if !from.IsZero() {
		conds = append(conds, "started_at >= ?")
		args = append(args, formatTime(from))
	}
	if !to.IsZero() {
		conds = append(conds, "started_at <= ?")
		args = append(args, formatTime(to))
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	countQuery := "SELECT COUNT(*) FROM sessions" + whereClause
	if err := s.db.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count session history: %w", mapSQLiteErr(err))
	}

	listQuery := `SELECT id, device_id, endpoint, virtual_ip, started_at, ended_at, rx_bytes, tx_bytes, COALESCE(end_reason, '')
		FROM sessions` + whereClause + ` ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`
	queryArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, listQuery, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list session history: %w", mapSQLiteErr(err))
	}
	defer func() { _ = rows.Close() }()

	var out []SessionRecord
	for rows.Next() {
		var (
			rec        SessionRecord
			ipStr      string
			startedStr string
			endedStr   sql.NullString
			rx, tx     int64
		)
		if err := rows.Scan(&rec.ID, &rec.DeviceID, &rec.Endpoint, &ipStr, &startedStr, &endedStr, &rx, &tx, &rec.EndReason); err != nil {
			return nil, 0, fmt.Errorf("scan session history: %w", err)
		}
		if ipStr != "" {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				return nil, 0, fmt.Errorf("parse session virtual_ip %q: %w", ipStr, err)
			}
			rec.VirtualIP = addr
		}
		rec.StartedAt, err = parseTime(startedStr)
		if err != nil {
			return nil, 0, fmt.Errorf("parse session started_at: %w", err)
		}
		if endedStr.Valid && endedStr.String != "" {
			t, err := parseTime(endedStr.String)
			if err != nil {
				return nil, 0, fmt.Errorf("parse session ended_at: %w", err)
			}
			rec.EndedAt = &t
		}
		if rx > 0 {
			rec.RxBytes = uint64(rx)
		}
		if tx > 0 {
			rec.TxBytes = uint64(tx)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate session history: %w", err)
	}
	return out, total, nil
}

// GetSummaryStats trả về số liệu tổng hợp người dùng, thiết bị và lưu lượng các phiên đã ghi nhận.
func (s *SQLiteStore) GetSummaryStats(ctx context.Context) (totalUsers, enabledUsers, totalDevices int, totalRx, totalTx uint64, err error) {
	if err = s.db.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0) FROM users").Scan(&totalUsers, &enabledUsers); err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("query user summary: %w", mapSQLiteErr(err))
	}
	if err = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices").Scan(&totalDevices); err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("query device summary: %w", mapSQLiteErr(err))
	}
	var rxSum, txSum int64
	if err = s.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(rx_bytes), 0), COALESCE(SUM(tx_bytes), 0) FROM sessions WHERE ended_at IS NOT NULL").Scan(&rxSum, &txSum); err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("query traffic summary: %w", mapSQLiteErr(err))
	}
	if rxSum > 0 {
		totalRx = uint64(rxSum)
	}
	if txSum > 0 {
		totalTx = uint64(txSum)
	}
	return totalUsers, enabledUsers, totalDevices, totalRx, totalTx, nil
}

// QueryTrafficSamples truy vấn các mẫu lưu lượng từ thời điểm since.
// Nếu bucket > 10s, dữ liệu được gộp nhóm theo khung thời gian (5 phút cho 24h, 1 giờ cho 7d).
func (s *SQLiteStore) QueryTrafficSamples(ctx context.Context, deviceID string, since time.Time, bucket time.Duration) ([]TrafficSample, error) {
	trimmed := strings.TrimSpace(deviceID)
	sinceStr := formatTime(since)
	bucketSec := int64(bucket / time.Second)

	if bucketSec > 10 {
		var (
			rows *sql.Rows
			err  error
		)
		if trimmed != "" {
			rows, err = s.db.QueryContext(
				ctx,
				`SELECT bucket_ts, COALESCE(SUM(max_rx), 0), COALESCE(SUM(max_tx), 0)
					FROM (
						SELECT device_id,
							(CAST(strftime('%s', at) AS INTEGER) / ?) * ? AS bucket_ts,
							MAX(rx) AS max_rx,
							MAX(tx) AS max_tx
						FROM traffic_samples
						WHERE at >= ? AND device_id = ?
						GROUP BY device_id, bucket_ts
					)
					GROUP BY bucket_ts
					ORDER BY bucket_ts ASC`,
				bucketSec, bucketSec, sinceStr, trimmed,
			)
		} else {
			rows, err = s.db.QueryContext(
				ctx,
				`SELECT bucket_ts, COALESCE(SUM(max_rx), 0), COALESCE(SUM(max_tx), 0)
					FROM (
						SELECT device_id,
							(CAST(strftime('%s', at) AS INTEGER) / ?) * ? AS bucket_ts,
							MAX(rx) AS max_rx,
							MAX(tx) AS max_tx
						FROM traffic_samples
						WHERE at >= ?
						GROUP BY device_id, bucket_ts
					)
					GROUP BY bucket_ts
					ORDER BY bucket_ts ASC`,
				bucketSec, bucketSec, sinceStr,
			)
		}
		if err != nil {
			return nil, fmt.Errorf("query bucketed traffic samples: %w", mapSQLiteErr(err))
		}
		defer func() { _ = rows.Close() }()

		var out []TrafficSample
		for rows.Next() {
			var (
				bucketEpoch int64
				rx, tx      int64
			)
			if err := rows.Scan(&bucketEpoch, &rx, &tx); err != nil {
				return nil, fmt.Errorf("scan bucketed traffic sample: %w", err)
			}
			sample := TrafficSample{DeviceID: trimmed, At: time.Unix(bucketEpoch, 0).UTC()}
			if rx > 0 {
				sample.RxBytes = uint64(rx)
			}
			if tx > 0 {
				sample.TxBytes = uint64(tx)
			}
			out = append(out, sample)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("iterate bucketed traffic samples: %w", err)
		}
		return out, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if trimmed != "" {
		rows, err = s.db.QueryContext(ctx, "SELECT device_id, at, rx, tx FROM traffic_samples WHERE device_id = ? AND at >= ? ORDER BY at ASC", trimmed, sinceStr)
	} else {
		rows, err = s.db.QueryContext(ctx, "SELECT '', at, COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0) FROM traffic_samples WHERE at >= ? GROUP BY at ORDER BY at ASC", sinceStr)
	}
	if err != nil {
		return nil, fmt.Errorf("query traffic samples: %w", mapSQLiteErr(err))
	}
	defer func() { _ = rows.Close() }()

	var out []TrafficSample
	for rows.Next() {
		var (
			sample TrafficSample
			atStr  string
			rx, tx int64
		)
		if err := rows.Scan(&sample.DeviceID, &atStr, &rx, &tx); err != nil {
			return nil, fmt.Errorf("scan traffic sample: %w", err)
		}
		sample.At, err = parseTime(atStr)
		if err != nil {
			return nil, fmt.Errorf("parse traffic sample time: %w", err)
		}
		if rx > 0 {
			sample.RxBytes = uint64(rx)
		}
		if tx > 0 {
			sample.TxBytes = uint64(tx)
		}
		out = append(out, sample)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate traffic samples: %w", err)
	}
	return out, nil
}

// ListAuditLogs truy vấn nhật ký kiểm toán theo thứ tự mới nhất trước.
func (s *SQLiteStore) ListAuditLogs(ctx context.Context, limit, offset int) ([]AuditEntry, int, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit logs: %w", mapSQLiteErr(err))
	}

	rows, err := s.db.QueryContext(
		ctx,
		"SELECT id, admin_id, action, target_type, target_id, at, detail_json FROM audit_log ORDER BY at DESC, id DESC LIMIT ? OFFSET ?",
		limit,
		offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list audit logs: %w", mapSQLiteErr(err))
	}
	defer func() { _ = rows.Close() }()

	var out []AuditEntry
	for rows.Next() {
		var (
			entry AuditEntry
			atStr string
		)
		if err := rows.Scan(&entry.ID, &entry.AdminID, &entry.Action, &entry.TargetType, &entry.TargetID, &atStr, &entry.DetailJSON); err != nil {
			return nil, 0, fmt.Errorf("scan audit log: %w", err)
		}
		entry.At, err = parseTime(atStr)
		if err != nil {
			return nil, 0, fmt.Errorf("parse audit log time: %w", err)
		}
		out = append(out, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate audit logs: %w", err)
	}
	return out, total, nil
}

// AppendAuditLog ghi một bản ghi kiểm toán thao tác của quản trị viên.
func (s *SQLiteStore) AppendAuditLog(ctx context.Context, entry AuditEntry) error {
	if entry.At.IsZero() {
		entry.At = time.Now().UTC()
	}
	if entry.DetailJSON == "" {
		entry.DetailJSON = "{}"
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO audit_log (admin_id, action, target_type, target_id, at, detail_json)
         VALUES (?, ?, ?, ?, ?, ?)`,
		entry.AdminID,
		entry.Action,
		entry.TargetType,
		entry.TargetID,
		formatTime(entry.At),
		entry.DetailJSON,
	)
	if err != nil {
		return fmt.Errorf("append audit log: %w", mapSQLiteErr(err))
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func formatTime(t time.Time) string {
	return t.UTC().Format(fixedTimeLayout)
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(fixedTimeLayout, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", s)
}

func requireRowsAffected(res sql.Result, op string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s rows affected: %w", op, err)
	}
	if n == 0 {
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	}
	return nil
}

func mapSQLiteErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	msg := err.Error()
	if strings.Contains(msg, "FOREIGN KEY constraint failed") {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	if strings.Contains(msg, "UNIQUE constraint failed") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}
