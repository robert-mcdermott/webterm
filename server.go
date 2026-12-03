package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// webFiles contains the complete browser UI. No CDN or runtime files are needed.
//
//go:embed web
var webFiles embed.FS

type application struct {
	cfg       config
	sessions  *sessionStore
	limiter   *loginLimiter
	templates *template.Template
	static    http.Handler
	terminals *terminalHub
	hostname  string
	username  string
}

type pageData struct {
	Title     string
	CSRFToken string
	Error     string
	Hostname  string
	Username  string
	Shell     string
	Version   string
}

func newApplication(cfg config) (*application, error) {
	templates, err := template.ParseFS(webFiles, "web/templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse embedded templates: %w", err)
	}
	staticFiles, err := fs.Sub(webFiles, "web/static")
	if err != nil {
		return nil, fmt.Errorf("open embedded static files: %w", err)
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "localhost"
	}
	username := os.Getenv("USER")
	if username == "" {
		username = "user"
	}

	return &application{
		cfg:       cfg,
		sessions:  newSessionStore(cfg.sessionTTL),
		limiter:   newLoginLimiter(),
		templates: templates,
		static:    http.FileServer(http.FS(staticFiles)),
		terminals: newTerminalHub(cfg.maxSessions),
		hostname:  hostname,
		username:  username,
	}, nil
}

func (a *application) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.handleHealth)
	mux.HandleFunc("GET /login", a.handleLoginPage)
	mux.HandleFunc("POST /login", a.handleLogin)
	mux.HandleFunc("POST /logout", a.handleLogout)
	mux.HandleFunc("GET /ws", a.handleWebSocket)
	mux.HandleFunc("GET /{$}", a.handleIndex)
	mux.Handle("GET /static/", http.StripPrefix("/static/", a.static))
	return a.securityHeaders(mux)
}

func (a *application) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			header.Set("Cache-Control", "public, max-age=86400")
		} else {
			header.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *application) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (a *application) handleIndex(w http.ResponseWriter, r *http.Request) {
	current, ok := a.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.render(w, http.StatusOK, "terminal.html", pageData{
		Title:     a.hostname + " — webterm",
		CSRFToken: current.csrfToken,
		Hostname:  a.hostname,
		Username:  a.username,
		Shell:     filepath.Base(a.cfg.shell),
		Version:   version,
	})
}

func (a *application) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrfToken, err := a.ensureLoginCSRFToken(w, r)
	if err != nil {
		http.Error(w, "Could not create a login token.", http.StatusInternalServerError)
		return
	}
	a.render(w, http.StatusOK, "login.html", pageData{
		Title:     "Sign in — webterm",
		CSRFToken: csrfToken,
		Hostname:  a.hostname,
	})
}

func (a *application) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid login form.", http.StatusBadRequest)
		return
	}

	cookieName, _ := loginCSRFCookieFor(r, a.cfg.cookieSecure)
	cookie, err := r.Cookie(cookieName)
	if err != nil || !tokensEqual(cookie.Value, r.PostForm.Get("csrf_token")) {
		http.Error(w, "Your login form expired. Go back and try again.", http.StatusForbidden)
		return
	}

	ip := clientIP(r)
	allowed, retryAfter := a.limiter.take(ip)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		a.renderLoginError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again shortly.", cookie.Value)
		return
	}

	if !passwordMatches(r.PostForm.Get("password"), a.cfg.password) {
		a.renderLoginError(w, http.StatusUnauthorized, "Incorrect password.", cookie.Value)
		return
	}

	a.limiter.reset(ip)
	token, _, err := a.sessions.create()
	if err != nil {
		http.Error(w, "Could not create a session.", http.StatusInternalServerError)
		return
	}
	a.setSessionCookie(w, r, token, int(a.cfg.sessionTTL.Seconds()))
	a.clearLoginCSRFCookie(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *application) handleLogout(w http.ResponseWriter, r *http.Request) {
	current, ok := a.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || !tokensEqual(current.csrfToken, r.PostForm.Get("csrf_token")) {
		http.Error(w, "Invalid logout request.", http.StatusForbidden)
		return
	}

	a.sessions.delete(bearerToken(r, sessionCookieNameFor(r, a.cfg.cookieSecure)))
	a.setSessionCookie(w, r, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *application) renderLoginError(w http.ResponseWriter, status int, message, csrfToken string) {
	a.render(w, status, "login.html", pageData{
		Title:     "Sign in — webterm",
		CSRFToken: csrfToken,
		Error:     message,
		Hostname:  a.hostname,
	})
}

func (a *application) render(w http.ResponseWriter, status int, name string, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := a.templates.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func (a *application) currentSession(r *http.Request) (session, bool) {
	return a.sessions.get(bearerToken(r, sessionCookieNameFor(r, a.cfg.cookieSecure)))
}

func (a *application) ensureLoginCSRFToken(w http.ResponseWriter, r *http.Request) (string, error) {
	cookieName, _ := loginCSRFCookieFor(r, a.cfg.cookieSecure)
	if cookie, err := r.Cookie(cookieName); err == nil && len(cookie.Value) == 64 {
		return cookie.Value, nil
	}
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	a.setLoginCSRFCookie(w, r, token, 3600)
	return token, nil
}

func (a *application) setLoginCSRFCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	cookieName, cookiePath := loginCSRFCookieFor(r, a.cfg.cookieSecure)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    value,
		Path:     cookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   requestIsSecure(r, a.cfg.cookieSecure),
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *application) clearLoginCSRFCookie(w http.ResponseWriter, r *http.Request) {
	a.setLoginCSRFCookie(w, r, "", -1)
}

func (a *application) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	cookie := &http.Cookie{
		Name:     sessionCookieNameFor(r, a.cfg.cookieSecure),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   requestIsSecure(r, a.cfg.cookieSecure),
		SameSite: http.SameSiteStrictMode,
	}
	if maxAge > 0 {
		cookie.Expires = time.Now().Add(time.Duration(maxAge) * time.Second)
	}
	http.SetCookie(w, cookie)
}

func requestHasSameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	if parsed.Scheme != requestScheme(r) {
		return false
	}
	return strings.EqualFold(parsed.Host, r.Host)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
