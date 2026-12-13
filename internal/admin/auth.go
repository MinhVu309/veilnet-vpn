package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	sessionCookieName  = "veilnet_session"
	sessionTTL         = 8 * time.Hour
	maxLoginFailures   = 5
	loginLockDuration  = 5 * time.Minute
	maxLimiterEntries  = 4096
	limiterPruneThresh = 512
)

var errInvalidToken = errors.New("token không hợp lệ hoặc đã hết hạn")

type adminClaims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

type jwtManager struct {
	secret  []byte
	now     func() time.Time
	mu      sync.Mutex
	revoked map[[32]byte]time.Time
}

func newJWTManager(secret string, now func() time.Time) (*jwtManager, error) {
	if len(secret) < 32 {
		return nil, errors.New("admin: jwtSecret phải có ít nhất 32 ký tự")
	}
	if now == nil {
		now = time.Now
	}
	return &jwtManager{
		secret:  []byte(secret),
		now:     now,
		revoked: make(map[[32]byte]time.Time),
	}, nil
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
	if j.isRevoked(tokenStr) {
		return "", "", errInvalidToken
	}
	return claims.Subject, claims.Username, nil
}

func (j *jwtManager) revoke(tokenStr string) {
	if tokenStr == "" {
		return
	}
	now := j.now().UTC()
	sum := sha256.Sum256([]byte(tokenStr))
	j.mu.Lock()
	defer j.mu.Unlock()
	for k, exp := range j.revoked {
		if !now.Before(exp) {
			delete(j.revoked, k)
		}
	}
	j.revoked[sum] = now.Add(sessionTTL)
}

func (j *jwtManager) isRevoked(tokenStr string) bool {
	now := j.now().UTC()
	sum := sha256.Sum256([]byte(tokenStr))
	j.mu.Lock()
	defer j.mu.Unlock()
	exp, ok := j.revoked[sum]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(j.revoked, sum)
		return false
	}
	return true
}

type attemptState struct {
	failures    int
	lastAttempt time.Time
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
	if !st.lockedUntil.IsZero() || now.Sub(st.lastAttempt) >= loginLockDuration {
		delete(l.entries, key)
	}
	return 0, false
}

func (l *loginRateLimiter) recordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) >= limiterPruneThresh {
		l.pruneLocked(now)
	}
	st, exists := l.entries[key]
	if exists && ((!st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)) || now.Sub(st.lastAttempt) >= loginLockDuration) {
		st = attemptState{}
		exists = false
	}
	if !exists && len(l.entries) >= maxLimiterEntries {
		l.evictOldestLocked()
	}
	st.failures++
	st.lastAttempt = now
	if st.failures >= maxLoginFailures {
		st.lockedUntil = now.Add(loginLockDuration)
	}
	l.entries[key] = st
}

func (l *loginRateLimiter) pruneLocked(now time.Time) {
	for k, st := range l.entries {
		expiredLock := !st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)
		staleUnblocked := st.lockedUntil.IsZero() && now.Sub(st.lastAttempt) >= loginLockDuration
		if expiredLock || staleUnblocked {
			delete(l.entries, k)
		}
	}
}

func (l *loginRateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, st := range l.entries {
		if first || st.lastAttempt.Before(oldestTime) {
			first = false
			oldestKey = k
			oldestTime = st.lastAttempt
		}
	}
	if !first {
		delete(l.entries, oldestKey)
	}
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
