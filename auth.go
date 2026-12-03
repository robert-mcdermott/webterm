package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName       = "webterm_session"
	secureSessionCookieName = "__Host-webterm_session"
	loginCSRFCookieName     = "webterm_login_csrf"
	secureLoginCSRFCookie   = "__Host-webterm_login_csrf"
	maxLoginFailures        = 5
	loginRateLimitWindow    = time.Minute
)

type session struct {
	csrfToken string
	expiresAt time.Time
}

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]session
	ttl      time.Duration
	now      func() time.Time
}

func newSessionStore(ttl time.Duration) *sessionStore {
	return &sessionStore{
		sessions: make(map[string]session),
		ttl:      ttl,
		now:      time.Now,
	}
}

func (s *sessionStore) create() (string, session, error) {
	token, err := randomToken()
	if err != nil {
		return "", session{}, err
	}
	csrfToken, err := randomToken()
	if err != nil {
		return "", session{}, err
	}
	now := s.now()
	created := session{
		csrfToken: csrfToken,
		expiresAt: now.Add(s.ttl),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpiredLocked(now)
	s.sessions[sessionKey(token)] = created
	return token, created, nil
}

func (s *sessionStore) get(token string) (session, bool) {
	if token == "" {
		return session{}, false
	}
	now := s.now()
	key := sessionKey(token)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpiredLocked(now)
	stored, ok := s.sessions[key]
	if !ok || !now.Before(stored.expiresAt) {
		delete(s.sessions, key)
		return session{}, false
	}
	return stored, true
}

func (s *sessionStore) delete(token string) {
	if token == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, sessionKey(token))
	s.mu.Unlock()
}

func (s *sessionStore) removeExpiredLocked(now time.Time) {
	for key, stored := range s.sessions {
		if !now.Before(stored.expiresAt) {
			delete(s.sessions, key)
		}
	}
}

func sessionKey(token string) string {
	digest := sha256.Sum256([]byte(token))
	return string(digest[:])
}

func passwordMatches(candidate, expected string) bool {
	candidateHash := sha256.Sum256([]byte(candidate))
	expectedHash := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(candidateHash[:], expectedHash[:]) == 1
}

func tokensEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type loginLimiter struct {
	mu        sync.Mutex
	attempts  map[string][]time.Time
	limit     int
	window    time.Duration
	now       func() time.Time
	lastPrune time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		attempts: make(map[string][]time.Time),
		limit:    maxLoginFailures,
		window:   loginRateLimitWindow,
		now:      time.Now,
	}
}

func (l *loginLimiter) take(key string) (bool, time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.pruneLocked(now)
	attempts := l.recentAttemptsLocked(key, now)
	if len(attempts) >= l.limit {
		retryAfter := attempts[0].Add(l.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}
	l.attempts[key] = append(attempts, now)
	return true, 0
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.attempts, key)
	l.mu.Unlock()
}

func (l *loginLimiter) recentAttemptsLocked(key string, now time.Time) []time.Time {
	attempts := l.attempts[key]
	cutoff := now.Add(-l.window)
	firstRecent := 0
	for firstRecent < len(attempts) && !attempts[firstRecent].After(cutoff) {
		firstRecent++
	}
	if firstRecent > 0 {
		attempts = append([]time.Time(nil), attempts[firstRecent:]...)
	}
	if len(attempts) == 0 {
		delete(l.attempts, key)
		return nil
	}
	l.attempts[key] = attempts
	return attempts
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	if !l.lastPrune.IsZero() && now.Sub(l.lastPrune) < l.window {
		return
	}
	for key := range l.attempts {
		l.recentAttemptsLocked(key, now)
	}
	l.lastPrune = now
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func requestIsSecure(r *http.Request, forceSecure bool) bool {
	if forceSecure || r.TLS != nil {
		return true
	}
	return requestScheme(r) == "https"
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	// A TLS-terminating reverse proxy normally supplies this header. Only the
	// first value is relevant when a request passes through multiple proxies.
	forwardedProto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	if strings.EqualFold(forwardedProto, "https") {
		return "https"
	}
	return "http"
}

func bearerToken(r *http.Request, cookieName string) string {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(cookie.Value)
}

func sessionCookieNameFor(r *http.Request, forceSecure bool) string {
	if requestIsSecure(r, forceSecure) {
		return secureSessionCookieName
	}
	return sessionCookieName
}

func loginCSRFCookieFor(r *http.Request, forceSecure bool) (name, path string) {
	if requestIsSecure(r, forceSecure) {
		// __Host- cookies must be Secure, use Path=/, and have no Domain.
		return secureLoginCSRFCookie, "/"
	}
	return loginCSRFCookieName, "/login"
}
