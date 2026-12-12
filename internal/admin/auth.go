package admin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	sessionCookieName = "veilnet_session"
	sessionTTL        = 8 * time.Hour
	maxLoginFailures  = 5
	loginLockDuration = 5 * time.Minute
)

var errInvalidToken = errors.New("token không hợp lệ hoặc đã hết hạn")

type adminClaims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

type jwtManager struct {
	secret []byte
	now    func() time.Time
}

func newJWTManager(secret string, now func() time.Time) (*jwtManager, error) {
	if len(secret) < 32 {
		return nil, errors.New("admin: jwtSecret phải có ít nhất 32 ký tự")
	}
	if now == nil {
		now = time.Now
	}
	return &jwtManager{secret: []byte(secret), now: now}, nil
}

func (j *jwtManager) issue(adminID, username string) (string, time.Time, error) {
	now := j.now().UTC()
	exp := now.Add(sessionTTL)
	claims := adminClaims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   adminID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(j.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("ký JWT: %w", err)
	}
	return signed, exp, nil
}

func (j *jwtManager) verify(tokenStr string) (adminID, username string, err error) {
	if tokenStr == "" {
		return "", "", errInvalidToken
	}
	var claims adminClaims
	tok, err := jwt.ParseWithClaims(
		tokenStr,
		&claims,
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, errInvalidToken
			}
			return j.secret, nil
		},
		jwt.WithTimeFunc(j.now),
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
	)
	if err != nil || !tok.Valid || claims.Subject == "" || claims.Username == "" {
		return "", "", errInvalidToken
	}
	return claims.Subject, claims.Username, nil
}

type attemptState struct {
	failures    int
	lockedUntil time.Time
}

type loginRateLimiter struct {
	mu      sync.Mutex
	entries map[string]attemptState
	now     func() time.Time
}

func newLoginRateLimiter(now func() time.Time) *loginRateLimiter {
	if now == nil {
		now = time.Now
	}
	return &loginRateLimiter{entries: make(map[string]attemptState), now: now}
}

func (l *loginRateLimiter) check(key string) (retryAfter time.Duration, blocked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.entries[key]
	if !ok {
		return 0, false
	}
	now := l.now()
	if now.Before(st.lockedUntil) {
		return st.lockedUntil.Sub(now), true
	}
	if !st.lockedUntil.IsZero() {
		delete(l.entries, key)
	}
	return 0, false
}

func (l *loginRateLimiter) recordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	st := l.entries[key]
	if !st.lockedUntil.IsZero() && !now.Before(st.lockedUntil) {
		st = attemptState{}
	}
	st.failures++
	if st.failures >= maxLoginFailures {
		st.lockedUntil = now.Add(loginLockDuration)
	}
	l.entries[key] = st
}

func (l *loginRateLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func randomID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("sinh ID ngẫu nhiên: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	// #nosec G124 -- admin API chỉ nghe trên IP nội bộ VPN (10.8.0.1) và loopback (127.0.0.1) qua HTTP (D09).
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/api/v1",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	})
}
