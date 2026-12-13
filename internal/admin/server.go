package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/MinhVu309/veilnet-vpn/internal/config"
	"github.com/MinhVu309/veilnet-vpn/internal/crypto"
	"github.com/MinhVu309/veilnet-vpn/internal/server"
	"github.com/MinhVu309/veilnet-vpn/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

const maxRequestBodyBytes = 64 << 10 // 64 KB theo PLAN_TRI.md TR-06.

// dummyPasswordHash dùng để chạy bcrypt khi username không tồn tại, tránh lộ tài khoản qua thời gian phản hồi (#69).
var dummyPasswordHash, _ = store.HashPassword("dummy-timing-check")

// Store định nghĩa các thao tác lưu trữ mà Admin API cần từ tầng store.
type Store interface {
	GetAdminByUsername(ctx context.Context, username string) (store.Admin, error)
	CreateUser(ctx context.Context, u store.User) error
	GetUser(ctx context.Context, id string) (store.User, error)
	ListUsers(ctx context.Context, search string, limit, offset int) ([]store.User, error)
	CountUsers(ctx context.Context, search string) (int, error)
	UpdateUser(ctx context.Context, u store.User) error
	DeleteUser(ctx context.Context, id string) error
	CreateDevice(ctx context.Context, d store.DeviceRecord) error
	GetDevice(ctx context.Context, id string) (store.DeviceRecord, error)
	ListDevicesByUser(ctx context.Context, userID string) ([]store.DeviceRecord, error)
	UpdateDevice(ctx context.Context, id, name string, enabled bool, staticIP netip.Addr) error
	DeleteDevice(ctx context.Context, id string) error
	ListSessionHistory(ctx context.Context, deviceID string, from, to time.Time, limit, offset int) ([]store.SessionRecord, int, error)
	GetSummaryStats(ctx context.Context) (totalUsers, enabledUsers, totalDevices int, totalRx, totalTx uint64, err error)
	InsertTrafficSample(ctx context.Context, sample store.TrafficSample) error
	QueryTrafficSamples(ctx context.Context, deviceID string, since time.Time, bucket time.Duration) ([]store.TrafficSample, error)
	AppendAuditLog(ctx context.Context, entry store.AuditEntry) error
	ListAuditLogs(ctx context.Context, limit, offset int) ([]store.AuditEntry, int, error)
}

// Options cấu hình khởi tạo Admin HTTP Server.
type Options struct {
	Store           Store
	Core            server.Core
	JWTSecret       string
	ServerEndpoint  string
	ServerPublicKey [32]byte
	VPNNetwork      netip.Prefix
	TUNName         string
	MTU             int
	WebFS           fs.FS
	Logger          *slog.Logger
	Now             func() time.Time
}

// Server cung cấp http.Handler cho Admin REST API (`/api/v1`).
type Server struct {
	store     Store
	core      server.Core
	jwt       *jwtManager
	limiter   *loginRateLimiter
	log       *slog.Logger
	now       func() time.Time
	endpoint  string
	serverPub [32]byte
	network   netip.Prefix
	tunName   string
	mtu       int
	webFS     fs.FS
	router    chi.Router
}

// New tạo Admin Server và kiểm tra các tham số bắt buộc.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("admin: store không được nil")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	jm, err := newJWTManager(opts.JWTSecret, nowFn)
	if err != nil {
		return nil, err
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	network := opts.VPNNetwork
	if !network.IsValid() {
		network = netip.MustParsePrefix(config.DefaultNetwork)
	}
	tunName := strings.TrimSpace(opts.TUNName)
	if tunName == "" {
		tunName = config.DefaultTUNName
	}
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = config.DefaultMTU
	}
	endpoint := strings.TrimSpace(opts.ServerEndpoint)
	if endpoint == "" {
		endpoint = "127.0.0.1:51900"
	}

	webFS := opts.WebFS
	if webFS == nil {
		webFS = defaultWebFS()
	}

	s := &Server{
		store:     opts.Store,
		core:      opts.Core,
		jwt:       jm,
		limiter:   newLoginRateLimiter(nowFn),
		log:       log,
		now:       nowFn,
		endpoint:  endpoint,
		serverPub: opts.ServerPublicKey,
		network:   network,
		tunName:   tunName,
		mtu:       mtu,
		webFS:     webFS,
	}
	s.router = s.buildRouter()
	return s, nil
}

// ServeHTTP triển khai http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}

type authContextKey struct{}

type authPrincipal struct {
	AdminID  string
	Username string
}

func (s *Server) buildRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(s.recoverMiddleware)
	r.Use(s.bodyLimitMiddleware)

	r.Route("/api/v1", func(api chi.Router) {
		api.Get("/health", s.handleHealth)
		api.Post("/auth/login", s.handleLogin)
		api.Post("/auth/logout", s.handleLogout)

		api.Group(func(priv chi.Router) {
			priv.Use(s.authMiddleware)
			priv.Get("/auth/me", s.handleMe)

			priv.Get("/users", s.handleListUsers)
			priv.Post("/users", s.handleCreateUser)
			priv.Get("/users/{id}", s.handleGetUser)
			priv.Patch("/users/{id}", s.handlePatchUser)
			priv.Delete("/users/{id}", s.handleDeleteUser)

			priv.Get("/users/{id}/devices", s.handleListUserDevices)
			priv.Post("/users/{id}/devices", s.handleCreateDevice)
			priv.Patch("/devices/{id}", s.handlePatchDevice)
			priv.Delete("/devices/{id}", s.handleDeleteDevice)

			priv.Get("/sessions", s.handleListSessions)
			priv.Post("/sessions/{deviceId}/kick", s.handleKickSession)
			priv.Get("/sessions/history", s.handleSessionHistory)

			priv.Get("/stats/summary", s.handleStatsSummary)
			priv.Get("/stats/traffic", s.handleStatsTraffic)

			priv.Get("/audit", s.handleListAudit)
		})
	})

	r.NotFound(s.handleSPA)
	return r
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("admin api panic", "panic", fmt.Sprint(rec), "request_id", middleware.GetReqID(r.Context()))
				writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) bodyLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookieName)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "chưa đăng nhập")
			return
		}
		adminID, username, err := s.jwt.verify(c.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "phiên đăng nhập không hợp lệ hoặc đã hết hạn")
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey{}, authPrincipal{AdminID: adminID, Username: username})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func currentPrincipal(ctx context.Context) authPrincipal {
	p, _ := ctx.Value(authContextKey{}).(authPrincipal)
	return p
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type adminDTO struct {
	ID        string  `json:"id"`
	Username  string  `json:"username"`
	CreatedAt *string `json:"createdAt,omitempty"`
}

type userDTO struct {
	ID        string `json:"id"`
	FullName  string `json:"fullName"`
	Email     string `json:"email"`
	Note      string `json:"note"`
	Enabled   bool   `json:"enabled"`
	CreatedAt string `json:"createdAt"`
}

type deviceDTO struct {
	ID         string  `json:"id"`
	UserID     string  `json:"userId"`
	Name       string  `json:"name"`
	PublicKey  string  `json:"publicKey"`
	StaticIP   *string `json:"staticIp"`
	Enabled    bool    `json:"enabled"`
	CreatedAt  string  `json:"createdAt"`
	LastSeenAt *string `json:"lastSeenAt"`
}

func toUserDTO(u store.User) userDTO {
	return userDTO{
		ID:        u.ID,
		FullName:  u.FullName,
		Email:     u.Email,
		Note:      u.Note,
		Enabled:   u.Enabled,
		CreatedAt: u.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func toDeviceDTO(d store.DeviceRecord) deviceDTO {
	var staticIP *string
	if d.StaticIP.IsValid() {
		v := d.StaticIP.String()
		staticIP = &v
	}
	var lastSeen *string
	if d.LastSeenAt != nil {
		v := d.LastSeenAt.UTC().Format(time.RFC3339)
		lastSeen = &v
	}
	return deviceDTO{
		ID:         d.ID,
		UserID:     d.UserID,
		Name:       d.Name,
		PublicKey:  crypto.EncodeKey(d.PublicKey),
		StaticIP:   staticIP,
		Enabled:    d.Enabled,
		CreatedAt:  d.CreatedAt.UTC().Format(time.RFC3339),
		LastSeenAt: lastSeen,
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": config.Version,
		"time":    s.now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "tên đăng nhập và mật khẩu không được để trống")
		return
	}

	limitKey := clientIPKey(r) + "|" + strings.ToLower(username)
	if retryAfter, blocked := s.limiter.check(limitKey); blocked {
		secs := max(int(retryAfter.Seconds()), 1)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "too_many_requests", fmt.Sprintf("đăng nhập sai quá nhiều lần, thử lại sau %d giây", secs))
		return
	}

	adm, err := s.store.GetAdminByUsername(r.Context(), username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_ = store.VerifyPassword(dummyPasswordHash, req.Password)
			s.limiter.recordFailure(limitKey)
			writeError(w, http.StatusUnauthorized, "unauthorized", "tên đăng nhập hoặc mật khẩu không đúng")
			return
		}
		s.log.Error("tra cứu admin thất bại", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
		return
	}

	if !store.VerifyPassword(adm.PasswordHash, req.Password) {
		s.limiter.recordFailure(limitKey)
		writeError(w, http.StatusUnauthorized, "unauthorized", "tên đăng nhập hoặc mật khẩu không đúng")
		return
	}

	s.limiter.reset(limitKey)
	tok, exp, err := s.jwt.issue(adm.ID, adm.Username)
	if err != nil {
		s.log.Error("ký token thất bại", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
		return
	}

	setSessionCookie(w, r, tok, int(sessionTTL.Seconds()))
	writeJSON(w, http.StatusOK, map[string]any{
		"admin":     adminDTO{ID: adm.ID, Username: adm.Username},
		"expiresAt": exp.Format(time.RFC3339),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.jwt.revoke(c.Value)
	}
	setSessionCookie(w, r, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := currentPrincipal(r.Context())
	adm, err := s.store.GetAdminByUsername(r.Context(), p.Username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "tài khoản quản trị không tồn tại")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
		return
	}
	created := adm.CreatedAt.UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, adminDTO{ID: adm.ID, Username: adm.Username, CreatedAt: &created})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	search := q.Get("search")
	limit := parseIntQuery(q.Get("limit"), 50, 1, 200)
	offset := parseIntQuery(q.Get("offset"), 0, 0, 1_000_000)

	total, err := s.store.CountUsers(r.Context(), search)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	users, err := s.store.ListUsers(r.Context(), search, limit, offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	items := make([]userDTO, 0, len(users))
	for _, u := range users {
		items = append(items, toUserDTO(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FullName string `json:"fullName"`
		Email    string `json:"email"`
		Note     string `json:"note"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	fullName := strings.TrimSpace(req.FullName)
	email := strings.TrimSpace(req.Email)
	if fullName == "" || email == "" || !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "invalid_input", "họ tên và email hợp lệ là bắt buộc")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id, err := randomID("usr_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
		return
	}
	u := store.User{
		ID:        id,
		FullName:  fullName,
		Email:     email,
		Note:      strings.TrimSpace(req.Note),
		Enabled:   enabled,
		CreatedAt: s.now().UTC(),
	}
	if err := s.store.CreateUser(r.Context(), u); err != nil {
		writeStoreError(w, err)
		return
	}
	s.recordAudit(r.Context(), "user.create", "user", u.ID, map[string]any{"email": u.Email})
	writeJSON(w, http.StatusCreated, toUserDTO(u))
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserDTO(u))
}

func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var req struct {
		FullName *string `json:"fullName"`
		Email    *string `json:"email"`
		Note     *string `json:"note"`
		Enabled  *bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	updated := existing
	if req.FullName != nil {
		updated.FullName = strings.TrimSpace(*req.FullName)
		if updated.FullName == "" {
			writeError(w, http.StatusBadRequest, "invalid_input", "họ tên không được để trống")
			return
		}
	}
	if req.Email != nil {
		updated.Email = strings.TrimSpace(*req.Email)
		if updated.Email == "" || !strings.Contains(updated.Email, "@") {
			writeError(w, http.StatusBadRequest, "invalid_input", "email không hợp lệ")
			return
		}
	}
	if req.Note != nil {
		updated.Note = strings.TrimSpace(*req.Note)
	}
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}

	if err := s.store.UpdateUser(r.Context(), updated); err != nil {
		writeStoreError(w, err)
		return
	}
	if existing.Enabled && !updated.Enabled {
		s.disableUserDevices(r.Context(), updated.ID)
	} else if !existing.Enabled && updated.Enabled {
		s.enableUserDevices(r.Context(), updated.ID)
	}
	s.recordAudit(r.Context(), "user.update", "user", updated.ID, map[string]any{"enabled": updated.Enabled})
	writeJSON(w, http.StatusOK, toUserDTO(updated))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.store.GetUser(r.Context(), id); err != nil {
		writeStoreError(w, err)
		return
	}
	s.disableUserDevices(r.Context(), id)
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		writeStoreError(w, err)
		return
	}
	s.recordAudit(r.Context(), "user.delete", "user", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) disableUserDevices(ctx context.Context, userID string) {
	if s.core == nil {
		return
	}
	devs, err := s.store.ListDevicesByUser(ctx, userID)
	if err != nil {
		s.log.Warn("không lấy được danh sách thiết bị khi khóa user", "user_id", userID, "err", err)
		return
	}
	for _, d := range devs {
		if err := s.core.DisableDevice(d.ID); err != nil {
			s.log.Warn("DisableDevice thất bại", "device_id", d.ID, "err", err)
		}
	}
}

func (s *Server) enableUserDevices(ctx context.Context, userID string) {
	if s.core == nil {
		return
	}
	devs, err := s.store.ListDevicesByUser(ctx, userID)
	if err != nil {
		s.log.Warn("không lấy được danh sách thiết bị khi mở khóa user", "user_id", userID, "err", err)
		return
	}
	for _, d := range devs {
		if !d.Enabled {
			continue
		}
		if err := s.core.EnableDevice(d.ID); err != nil {
			s.log.Warn("EnableDevice thất bại", "device_id", d.ID, "err", err)
		}
	}
}

func (s *Server) handleListUserDevices(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if _, err := s.store.GetUser(r.Context(), userID); err != nil {
		writeStoreError(w, err)
		return
	}
	devs, err := s.store.ListDevicesByUser(r.Context(), userID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	items := make([]deviceDTO, 0, len(devs))
	for _, d := range devs {
		items = append(items, toDeviceDTO(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) parseClientStaticIP(raw string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, errors.New("staticIp không được là chuỗi rỗng; bỏ qua hoặc dùng null để cấp động")
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, errors.New("staticIp phải là địa chỉ IPv4 hợp lệ")
	}
	if !s.network.Contains(addr) || addr == s.network.Addr() || addr == s.network.Addr().Next() {
		return netip.Addr{}, fmt.Errorf("staticIp %s phải là địa chỉ client trong dải %s", addr, s.network)
	}
	return addr, nil
}

func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "id")
	if _, err := s.store.GetUser(r.Context(), userID); err != nil {
		writeStoreError(w, err)
		return
	}
	var req struct {
		Name      string  `json:"name"`
		PublicKey string  `json:"publicKey"`
		StaticIP  *string `json:"staticIp"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "invalid_input", "tên thiết bị không được để trống")
		return
	}

	var staticAddr netip.Addr
	if req.StaticIP != nil {
		addr, err := s.parseClientStaticIP(*req.StaticIP)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
			return
		}
		staticAddr = addr
	}

	var pubKey [32]byte
	var generatedPriv *[32]byte
	rawPub := strings.TrimSpace(req.PublicKey)
	if rawPub == "" {
		kp, err := crypto.GenerateKeyPair()
		if err != nil {
			s.log.Error("sinh cặp khóa client thất bại", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
			return
		}
		pubKey = kp.Public
		privCopy := kp.Private
		generatedPriv = &privCopy
		defer clear(kp.Private[:])
	} else {
		parsed, err := crypto.ParseKey(rawPub)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_input", "publicKey phải là khóa base64 32 byte hợp lệ")
			return
		}
		pubKey = parsed
	}

	devID, err := randomID("dev_")
	if err != nil {
		if generatedPriv != nil {
			clear(generatedPriv[:])
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
		return
	}
	rec := store.DeviceRecord{
		ID:        devID,
		UserID:    userID,
		Name:      name,
		PublicKey: pubKey,
		StaticIP:  staticAddr,
		Enabled:   true,
		CreatedAt: s.now().UTC(),
	}
	if err := s.store.CreateDevice(r.Context(), rec); err != nil {
		if generatedPriv != nil {
			clear(generatedPriv[:])
		}
		writeStoreError(w, err)
		return
	}

	s.recordAudit(r.Context(), "device.create", "device", rec.ID, map[string]any{"userId": userID})
	resp := map[string]any{"device": toDeviceDTO(rec)}
	if generatedPriv != nil {
		resp["clientConfig"] = s.renderClientYAML(*generatedPriv, staticAddr)
		clear(generatedPriv[:])
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) renderClientYAML(priv [32]byte, staticIP netip.Addr) string {
	var b strings.Builder
	fmt.Fprintf(&b, "interface:\n  name: %s\n  privateKey: %s\n", s.tunName, crypto.EncodeKey(priv))
	if staticIP.IsValid() {
		fmt.Fprintf(&b, "  address: %s/%d\n", staticIP, s.network.Bits())
	}
	fmt.Fprintf(&b, "  mtu: %d\n", s.mtu)
	fmt.Fprintf(&b, "server:\n  endpoint: %s\n  publicKey: %s\n", s.endpoint, crypto.EncodeKey(s.serverPub))
	b.WriteString("routing:\n  mode: full\n")
	return b.String()
}

func (s *Server) handlePatchDevice(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, err := s.store.GetDevice(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var raw map[string]json.RawMessage
	if err := decodeJSON(r, &raw); err != nil {
		writeDecodeError(w, err)
		return
	}

	name := existing.Name
	if v, ok := raw["name"]; ok {
		var sName string
		if err := json.Unmarshal(v, &sName); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_input", "name phải là chuỗi")
			return
		}
		name = strings.TrimSpace(sName)
		if name == "" {
			writeError(w, http.StatusBadRequest, "invalid_input", "tên thiết bị không được để trống")
			return
		}
	}

	enabled := existing.Enabled
	if v, ok := raw["enabled"]; ok {
		if err := json.Unmarshal(v, &enabled); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_input", "enabled phải là boolean")
			return
		}
	}

	staticIP := existing.StaticIP
	if v, ok := raw["staticIp"]; ok {
		trimmed := bytes.TrimSpace(v)
		if bytes.Equal(trimmed, []byte("null")) {
			staticIP = netip.Addr{}
		} else {
			var ipStr string
			if err := json.Unmarshal(trimmed, &ipStr); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_input", "staticIp phải là chuỗi IPv4 hoặc null")
				return
			}
			addr, err := s.parseClientStaticIP(ipStr)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_input", err.Error())
				return
			}
			staticIP = addr
		}
	}

	if err := s.store.UpdateDevice(r.Context(), id, name, enabled, staticIP); err != nil {
		writeStoreError(w, err)
		return
	}
	if s.core != nil {
		if existing.Enabled && !enabled {
			if err := s.core.DisableDevice(id); err != nil {
				s.log.Warn("DisableDevice thất bại", "device_id", id, "err", err)
			}
		} else if !existing.Enabled && enabled {
			if err := s.core.EnableDevice(id); err != nil {
				s.log.Warn("EnableDevice thất bại", "device_id", id, "err", err)
			}
		}
	}
	s.recordAudit(r.Context(), "device.update", "device", id, map[string]any{"enabled": enabled})

	updated, err := s.store.GetDevice(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toDeviceDTO(updated))
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.store.GetDevice(r.Context(), id); err != nil {
		writeStoreError(w, err)
		return
	}
	if s.core != nil {
		if err := s.core.DisableDevice(id); err != nil {
			s.log.Warn("DisableDevice thất bại khi xóa thiết bị", "device_id", id, "err", err)
		}
	}
	if err := s.store.DeleteDevice(r.Context(), id); err != nil {
		writeStoreError(w, err)
		return
	}
	s.recordAudit(r.Context(), "device.delete", "device", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) recordAudit(ctx context.Context, action, targetType, targetID string, detail map[string]any) {
	p := currentPrincipal(ctx)
	detailJSON := "{}"
	if len(detail) > 0 {
		if b, err := json.Marshal(detail); err == nil {
			detailJSON = string(b)
		}
	}
	entry := store.AuditEntry{
		AdminID:    p.AdminID,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		At:         s.now().UTC(),
		DetailJSON: detailJSON,
	}
	if err := s.store.AppendAuditLog(ctx, entry); err != nil {
		s.log.Warn("ghi audit_log thất bại", "action", action, "target_id", targetID, "err", err)
	}
}

func decodeJSON(r *http.Request, dst any) error {
	return json.NewDecoder(r.Body).Decode(dst)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeError(w, http.StatusRequestEntityTooLarge, "invalid_input", "kích thước dữ liệu vượt quá 64 KB")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid_input", "dữ liệu JSON không hợp lệ")
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "không tìm thấy tài nguyên")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "dữ liệu bị trùng lặp")
	case errors.Is(err, store.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid_input", "dữ liệu đầu vào không hợp lệ")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "lỗi máy chủ nội bộ")
	}
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	var body apiErrorBody
	body.Error.Code = code
	body.Error.Message = msg
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func parseIntQuery(raw string, def, minVal, maxVal int) int {
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func clientIPKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		return r.RemoteAddr
	}
	return host
}
