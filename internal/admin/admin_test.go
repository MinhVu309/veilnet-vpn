package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	disabled []string
}

func (f *fakeCore) ListSessions() []server.SessionInfo { return nil }
func (f *fakeCore) Kick(string, string) error          { return nil }
func (f *fakeCore) DisableDevice(deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disabled = append(f.disabled, deviceID)
	return nil
}

func (f *fakeCore) disabledIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.disabled...)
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

func TestHealthAndAuthLifecycle(t *testing.T) {
	env := newTestEnv(t)

	h := env.do(http.MethodGet, "/api/v1/health", nil, nil)
	if h.Code != http.StatusOK || !strings.Contains(h.Body.String(), `"status":"ok"`) {
		t.Fatalf("health = %d %s", h.Code, h.Body.String())
	}

	unauth := env.do(http.MethodGet, "/api/v1/auth/me", nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /me = %d, want 401", unauth.Code)
	}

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

	env.mu.Lock()
	env.now = env.now.Add(5*time.Minute + time.Second)
	env.mu.Unlock()

	cookie := env.loginCookie(t)
	me := env.do(http.MethodGet, "/api/v1/auth/me", nil, cookie)
	if me.Code != http.StatusOK || !strings.Contains(me.Body.String(), `"username":"admin"`) {
		t.Fatalf("/auth/me = %d %s", me.Code, me.Body.String())
	}

	out := env.do(http.MethodPost, "/api/v1/auth/logout", nil, cookie)
	if out.Code != http.StatusNoContent {
		t.Fatalf("/auth/logout = %d, want 204", out.Code)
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

	createD := env.do(http.MethodPost, "/api/v1/users/"+createdUser.ID+"/devices", map[string]any{
		"name":     "Laptop Ubuntu",
		"staticIp": "10.8.0.10",
	}, cookie)
	if createD.Code != http.StatusCreated {
		t.Fatalf("create device = %d %s", createD.Code, createD.Body.String())
	}
	var devResp struct {
		Device       deviceDTO `json:"device"`
		ClientConfig string    `json:"clientConfig"`
	}
	if err := json.Unmarshal(createD.Body.Bytes(), &devResp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(devResp.ClientConfig, "privateKey:") || !strings.Contains(devResp.ClientConfig, "203.0.113.10:51900") {
		t.Fatalf("clientConfig không hợp lệ:\n%s", devResp.ClientConfig)
	}

	listD := env.do(http.MethodGet, "/api/v1/users/"+createdUser.ID+"/devices", nil, cookie)
	if listD.Code != http.StatusOK || strings.Contains(listD.Body.String(), "privateKey") {
		t.Fatalf("list devices = %d %s", listD.Code, listD.Body.String())
	}

	patchD := env.do(http.MethodPatch, "/api/v1/devices/"+devResp.Device.ID, map[string]any{
		"staticIp": nil,
		"enabled":  false,
	}, cookie)
	if patchD.Code != http.StatusOK || !strings.Contains(patchD.Body.String(), `"staticIp":null`) {
		t.Fatalf("patch device = %d %s", patchD.Code, patchD.Body.String())
	}
	if got := env.core.disabledIDs(); len(got) != 1 || got[0] != devResp.Device.ID {
		t.Fatalf("DisableDevice chưa được gọi cho %s (got %v)", devResp.Device.ID, got)
	}

	patchU := env.do(http.MethodPatch, "/api/v1/users/"+createdUser.ID, map[string]any{
		"enabled": false,
	}, cookie)
	if patchU.Code != http.StatusOK {
		t.Fatalf("patch user = %d %s", patchU.Code, patchU.Body.String())
	}
	if got := env.core.disabledIDs(); len(got) != 2 {
		t.Fatalf("khóa user phải gọi DisableDevice (got %v)", got)
	}

	oversized := strings.Repeat("a", 70*1024)
	reqBig := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(`{"fullName":"`+oversized+`","email":"b@example.com"}`))
	reqBig.AddCookie(cookie)
	recBig := httptest.NewRecorder()
	env.srv.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", recBig.Code)
	}

	delD := env.do(http.MethodDelete, "/api/v1/devices/"+devResp.Device.ID, nil, cookie)
	if delD.Code != http.StatusNoContent {
		t.Fatalf("delete device = %d", delD.Code)
	}
	delU := env.do(http.MethodDelete, "/api/v1/users/"+createdUser.ID, nil, cookie)
	if delU.Code != http.StatusNoContent {
		t.Fatalf("delete user = %d", delU.Code)
	}
}
