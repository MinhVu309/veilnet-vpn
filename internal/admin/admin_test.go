package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/store"
)

type fakeCore struct {
	mu       sync.Mutex
	sessions []server.SessionInfo
	kicked   []string
	disabled []string
	enabled  []string
}

func (f *fakeCore) ListSessions() []server.SessionInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]server.SessionInfo(nil), f.sessions...)
}

func (f *fakeCore) Kick(deviceID, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, s := range f.sessions {
		if s.DeviceID == deviceID {
			f.sessions = append(f.sessions[:i], f.sessions[i+1:]...)
			f.kicked = append(f.kicked, deviceID)
			return nil
		}
	}
	return server.ErrNoSession
}
func (f *fakeCore) DisableDevice(deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disabled = append(f.disabled, deviceID)
	return nil
}

func (f *fakeCore) EnableDevice(deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled = append(f.enabled, deviceID)
	return nil
}

func (f *fakeCore) disabledIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.disabled...)
}

func (f *fakeCore) enabledIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.enabled...)
}

type testEnv struct {
	srv      *Server
	store    *store.SQLiteStore
	core     *fakeCore
	now      time.Time
	mu       sync.Mutex
	serverKP crypto.KeyPair
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, err := store.HashPassword("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateAdmin(context.Background(), store.Admin{
		ID:           "adm_test01",
		Username:     "admin",
		PasswordHash: hash,
		CreatedAt:    time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	env := &testEnv{
		store:    st,
		core:     &fakeCore{},
		now:      time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		serverKP: kp,
	}
	srv, err := New(Options{
		Store:           st,
		Core:            env.core,
		JWTSecret:       "0123456789abcdef0123456789abcdef",
		ServerEndpoint:  "203.0.113.10:51900",
		ServerPublicKey: kp.Public,
		VPNNetwork:      netip.MustParsePrefix("10.8.0.0/24"),
		Now: func() time.Time {
			env.mu.Lock()
			defer env.mu.Unlock()
			return env.now
		},
	})
	if err != nil {
		t.Fatalf("admin.New: %v", err)
	}
	env.srv = srv
	return env
}

func (e *testEnv) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func (e *testEnv) do(method, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
	var rBody *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rBody = bytes.NewReader(b)
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) loginCookie(t *testing.T) *http.Cookie {
	t.Helper()
	rec := e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": "CorrectHorseBatteryStaple!",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatal("không nhận được cookie veilnet_session")
	return nil
}

func TestAuthAndRateLimiterLifecycle(t *testing.T) {
	env := newTestEnv(t)

	h := env.do(http.MethodGet, "/api/v1/health", nil, nil)
	if h.Code != http.StatusOK || !strings.Contains(h.Body.String(), `"status":"ok"`) {
		t.Fatalf("health = %d %s", h.Code, h.Body.String())
	}

	// Sai 5 lần liên tiếp (bao gồm user không tồn tại vẫn chạy dummy bcrypt) -> khóa 5 phút (429).
	for i := 0; i < 5; i++ {
		bad := env.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
			"username": "admin",
			"password": "wrong-password",
		}, nil)
		if bad.Code != http.StatusUnauthorized {
			t.Fatalf("lần sai %d status = %d, want 401", i+1, bad.Code)
		}
	}
	locked := env.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": "CorrectHorseBatteryStaple!",
	}, nil)
	if locked.Code != http.StatusTooManyRequests {
		t.Fatalf("locked login status = %d, want 429", locked.Code)
	}

	env.advance(5*time.Minute + time.Second)

	cookie := env.loginCookie(t)
	me := env.do(http.MethodGet, "/api/v1/auth/me", nil, cookie)
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), `"username":"admin"`) {
		t.Fatalf("/auth/me = %d %s", me.Code, me.Body.String())
	}

	// Logout thu hồi token ngay lập tức (#71).
	out := env.do(http.MethodPost, "/api/v1/auth/logout", nil, cookie)
	if out.Code != http.StatusNoContent {
		t.Fatalf("/auth/logout = %d, want 204", out.Code)
	}
	reused := env.do(http.MethodGet, "/api/v1/auth/me", nil, cookie)
	if reused.Code != http.StatusUnauthorized {
		t.Fatalf("token sau logout vẫn dùng được: status = %d, want 401", reused.Code)
	}
}

func TestLoginRateLimiterPrunesStaleEntries(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	lim := newLoginRateLimiter(func() time.Time { return now })

	for i := 0; i < limiterPruneThresh; i++ {
		lim.recordFailure(fmt.Sprintf("10.0.0.%d|user%d", i%250, i))
	}
	if len(lim.entries) != limiterPruneThresh {
		t.Fatalf("entries = %d, want %d", len(lim.entries), limiterPruneThresh)
	}

	// Sau thời gian hết hạn, lần ghi nhận mới phải dọn toàn bộ entry cũ chưa khóa.
	now = now.Add(loginLockDuration + time.Second)
	lim.recordFailure("10.0.0.1|fresh")
	if len(lim.entries) != 1 {
		t.Fatalf("entries sau khi dọn = %d, want 1", len(lim.entries))
	}
}

func TestAdminErrorStatusTableDriven(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.loginCookie(t)

	// Tạo sẵn 1 user để kiểm tra các ca lỗi thiết bị.
	uRec := env.do(http.MethodPost, "/api/v1/users", map[string]any{
		"fullName": "Trần Văn Bình",
		"email":    "binh@example.com",
	}, cookie)
	if uRec.Code != http.StatusCreated {
		t.Fatalf("create user = %d %s", uRec.Code, uRec.Body.String())
	}
	var usr userDTO
	_ = json.Unmarshal(uRec.Body.Bytes(), &usr)

	dRec := env.do(http.MethodPost, "/api/v1/users/"+usr.ID+"/devices", map[string]any{
		"name": "Phone",
	}, cookie)
	if dRec.Code != http.StatusCreated {
		t.Fatalf("create device = %d %s", dRec.Code, dRec.Body.String())
	}
	var devResp struct {
		Device deviceDTO `json:"device"`
	}
	_ = json.Unmarshal(dRec.Body.Bytes(), &devResp)

	cases := []struct {
		name       string
		method     string
		path       string
		rawBody    string
		withCookie bool
		wantStatus int
	}{
		{
			name:       "401 chưa đăng nhập",
			method:     http.MethodGet,
			path:       "/api/v1/users",
			withCookie: false,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "401 đăng nhập sai username không tồn tại",
			method:     http.MethodPost,
			path:       "/api/v1/auth/login",
			rawBody:    `{"username":"khong-ton-tai","password":"wrong"}`,
			withCookie: false,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "400 tạo user thiếu email hợp lệ",
			method:     http.MethodPost,
			path:       "/api/v1/users",
			rawBody:    `{"fullName":"Test","email":"invalid-email"}`,
			withCookie: true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "400 tạo device với staticIp chuỗi rỗng",
			method:     http.MethodPost,
			path:       "/api/v1/users/" + usr.ID + "/devices",
			rawBody:    `{"name":"Laptop","staticIp":""}`,
			withCookie: true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "400 cập nhật device với staticIp chuỗi rỗng",
			method:     http.MethodPatch,
			path:       "/api/v1/devices/" + devResp.Device.ID,
			rawBody:    `{"staticIp":""}`,
			withCookie: true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "400 staticIp trùng IP server",
			method:     http.MethodPost,
			path:       "/api/v1/users/" + usr.ID + "/devices",
			rawBody:    `{"name":"Laptop","staticIp":"10.8.0.1"}`,
			withCookie: true,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "404 user không tồn tại",
			method:     http.MethodGet,
			path:       "/api/v1/users/usr_khong_ton_tai",
			withCookie: true,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "404 device không tồn tại",
			method:     http.MethodPatch,
			path:       "/api/v1/devices/dev_khong_ton_tai",
			rawBody:    `{"enabled":false}`,
			withCookie: true,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "413 body vượt 64KB",
			method:     http.MethodPost,
			path:       "/api/v1/users",
			rawBody:    `{"fullName":"` + strings.Repeat("a", 70*1024) + `","email":"big@example.com"}`,
			withCookie: true,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.rawBody))
			if tc.rawBody != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			if tc.withCookie {
				req.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			env.srv.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestUsersAndDevicesCRUDAndCoreIntegration(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.loginCookie(t)

	createU := env.do(http.MethodPost, "/api/v1/users", map[string]any{
		"fullName": "Nguyễn Văn An",
		"email":    "an@example.com",
		"note":     "Team Dev",
	}, cookie)
	if createU.Code != http.StatusCreated {
		t.Fatalf("create user = %d %s", createU.Code, createU.Body.String())
	}
	var createdUser userDTO
	if err := json.Unmarshal(createU.Body.Bytes(), &createdUser); err != nil {
		t.Fatal(err)
	}

	listU := env.do(http.MethodGet, "/api/v1/users?search=An&limit=10&offset=0", nil, cookie)
	if listU.Code != http.StatusOK || !strings.Contains(listU.Body.String(), `"total":1`) {
		t.Fatalf("list users = %d %s", listU.Code, listU.Body.String())
	}

	// Tạo 2 thiết bị cho user: dev1 (IP tĩnh), dev2 (IP động).
	createD1 := env.do(http.MethodPost, "/api/v1/users/"+createdUser.ID+"/devices", map[string]any{
		"name":     "Laptop Ubuntu",
		"staticIp": "10.8.0.10",
	}, cookie)
	if createD1.Code != http.StatusCreated {
		t.Fatalf("create device 1 = %d %s", createD1.Code, createD1.Body.String())
	}
	var devResp1 struct {
		Device       deviceDTO `json:"device"`
		ClientConfig string    `json:"clientConfig"`
	}
	if err := json.Unmarshal(createD1.Body.Bytes(), &devResp1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(devResp1.ClientConfig, "privateKey:") || !strings.Contains(devResp1.ClientConfig, "203.0.113.10:51900") {
		t.Fatalf("clientConfig không hợp lệ:\n%s", devResp1.ClientConfig)
	}

	createD2 := env.do(http.MethodPost, "/api/v1/users/"+createdUser.ID+"/devices", map[string]any{
		"name":     "Tablet",
		"staticIp": nil,
	}, cookie)
	if createD2.Code != http.StatusCreated {
		t.Fatalf("create device 2 = %d %s", createD2.Code, createD2.Body.String())
	}
	var devResp2 struct {
		Device deviceDTO `json:"device"`
	}
	_ = json.Unmarshal(createD2.Body.Bytes(), &devResp2)

	listD := env.do(http.MethodGet, "/api/v1/users/"+createdUser.ID+"/devices", nil, cookie)
	if listD.Code != http.StatusOK || strings.Contains(listD.Body.String(), "privateKey") {
		t.Fatalf("list devices = %d %s", listD.Code, listD.Body.String())
	}

	// 1. Khóa dev1 -> gọi Core.DisableDevice(dev1), chuyển staticIp về null (động).
	patchD1Off := env.do(http.MethodPatch, "/api/v1/devices/"+devResp1.Device.ID, map[string]any{
		"staticIp": nil,
		"enabled":  false,
	}, cookie)
	if patchD1Off.Code != http.StatusOK || !strings.Contains(patchD1Off.Body.String(), `"staticIp":null`) {
		t.Fatalf("patch device off = %d %s", patchD1Off.Code, patchD1Off.Body.String())
	}
	if got := env.core.disabledIDs(); !slices.Equal(got, []string{devResp1.Device.ID}) {
		t.Fatalf("DisableDevice = %v, want [%s]", got, devResp1.Device.ID)
	}

	// 2. Mở khóa dev1 (false -> true) -> phải gọi Core.EnableDevice(dev1).
	patchD1On := env.do(http.MethodPatch, "/api/v1/devices/"+devResp1.Device.ID, map[string]any{
		"enabled": true,
	}, cookie)
	if patchD1On.Code != http.StatusOK {
		t.Fatalf("patch device on = %d %s", patchD1On.Code, patchD1On.Body.String())
	}
	if got := env.core.enabledIDs(); !slices.Equal(got, []string{devResp1.Device.ID}) {
		t.Fatalf("EnableDevice sau PATCH device = %v, want [%s]", got, devResp1.Device.ID)
	}

	// Khóa riêng dev2 trước khi khóa user để kiểm tra khi mở lại user chỉ EnableDevice cho dev1.
	_ = env.do(http.MethodPatch, "/api/v1/devices/"+devResp2.Device.ID, map[string]any{"enabled": false}, cookie)

	// 3. Khóa user -> gọi DisableDevice cho các thiết bị của user.
	patchUOff := env.do(http.MethodPatch, "/api/v1/users/"+createdUser.ID, map[string]any{
		"enabled": false,
	}, cookie)
	if patchUOff.Code != http.StatusOK {
		t.Fatalf("patch user off = %d %s", patchUOff.Code, patchUOff.Body.String())
	}

	// 4. Mở khóa user (false -> true) -> chỉ gọi EnableDevice cho dev1 (đang enabled), bỏ qua dev2 (đang disabled).
	patchUOn := env.do(http.MethodPatch, "/api/v1/users/"+createdUser.ID, map[string]any{
		"enabled": true,
	}, cookie)
	if patchUOn.Code != http.StatusOK {
		t.Fatalf("patch user on = %d %s", patchUOn.Code, patchUOn.Body.String())
	}
	wantEnabled := []string{devResp1.Device.ID, devResp1.Device.ID}
	if got := env.core.enabledIDs(); !slices.Equal(got, wantEnabled) {
		t.Fatalf("EnableDevice sau PATCH user = %v, want %v", got, wantEnabled)
	}

	delD := env.do(http.MethodDelete, "/api/v1/devices/"+devResp1.Device.ID, nil, cookie)
	if delD.Code != http.StatusNoContent {
		t.Fatalf("delete device = %d", delD.Code)
	}
	delU := env.do(http.MethodDelete, "/api/v1/users/"+createdUser.ID, nil, cookie)
	if delU.Code != http.StatusNoContent {
		t.Fatalf("delete user = %d", delU.Code)
	}
}
