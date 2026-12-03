package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordMatching(t *testing.T) {
	if !passwordMatches("correct horse", "correct horse") {
		t.Fatal("matching passwords were rejected")
	}
	if passwordMatches("correct horse", "correct horsf") {
		t.Fatal("different passwords matched")
	}
	if passwordMatches("short", "a much longer password") {
		t.Fatal("passwords of different lengths matched")
	}
}

func TestSessionStoreLifecycle(t *testing.T) {
	store := newSessionStore(time.Hour)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	store.now = func() time.Time { return now }

	token, created, err := store.create()
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if len(token) != 64 || len(created.csrfToken) != 64 {
		t.Fatalf("unexpected token lengths: session=%d csrf=%d", len(token), len(created.csrfToken))
	}
	if _, ok := store.get(token); !ok {
		t.Fatal("new session was not found")
	}
	if _, ok := store.get(token + "tampered"); ok {
		t.Fatal("tampered session token was accepted")
	}

	store.now = func() time.Time { return now.Add(2 * time.Hour) }
	if _, ok := store.get(token); ok {
		t.Fatal("expired session was accepted")
	}

	store.now = func() time.Time { return now }
	token, _, err = store.create()
	if err != nil {
		t.Fatalf("create second session: %v", err)
	}
	store.delete(token)
	if _, ok := store.get(token); ok {
		t.Fatal("deleted session was accepted")
	}
}

func TestLoginLimiter(t *testing.T) {
	limiter := newLoginLimiter()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	for i := 0; i < maxLoginFailures; i++ {
		if allowed, _ := limiter.take("192.0.2.1"); !allowed {
			t.Fatalf("attempt %d was limited too early", i+1)
		}
	}
	allowed, retryAfter := limiter.take("192.0.2.1")
	if allowed {
		t.Fatal("login attempts were not limited")
	}
	if retryAfter <= 0 || retryAfter > loginRateLimitWindow {
		t.Fatalf("unexpected retry duration %v", retryAfter)
	}
	if allowed, _ := limiter.take("192.0.2.2"); !allowed {
		t.Fatal("one client's failures affected another client")
	}

	now = now.Add(loginRateLimitWindow + time.Second)
	if allowed, _ := limiter.take("192.0.2.1"); !allowed {
		t.Fatal("rate limit did not expire")
	}
	limiter.reset("192.0.2.1")
	if allowed, _ := limiter.take("192.0.2.1"); !allowed {
		t.Fatal("rate limit was not reset")
	}
}

func TestLoginShellConfiguration(t *testing.T) {
	for _, shell := range []string{"sh", "bash", "zsh", "dash", "ash", "ksh", "mksh"} {
		cmd := exec.Command("/bin/" + shell)
		configureLoginShell(cmd)
		if cmd.Args[0] != "-"+shell {
			t.Fatalf("login shell argv[0] for %s = %q", shell, cmd.Args[0])
		}
	}

	fish := exec.Command("/usr/bin/fish")
	configureLoginShell(fish)
	if len(fish.Args) != 2 || fish.Args[1] != "-l" {
		t.Fatalf("fish login arguments = %q", fish.Args)
	}

	other := exec.Command("/bin/csh")
	configureLoginShell(other)
	if len(other.Args) != 1 || other.Args[0] != "/bin/csh" {
		t.Fatalf("unexpected login handling for csh: %q", other.Args)
	}
}

func TestLoginLimiterPrunesStaleClients(t *testing.T) {
	limiter := newLoginLimiter()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	limiter.take("192.0.2.1")

	now = now.Add(2 * loginRateLimitWindow)
	limiter.take("192.0.2.2")

	limiter.mu.Lock()
	_, exists := limiter.attempts["192.0.2.1"]
	limiter.mu.Unlock()
	if exists {
		t.Fatal("stale client entry was not pruned")
	}
}

func TestRequestHasSameOrigin(t *testing.T) {
	tests := []struct {
		name   string
		origin string
		host   string
		secure bool
		want   bool
	}{
		{name: "http", origin: "http://webterm.example", host: "webterm.example", want: true},
		{name: "https case insensitive", origin: "https://WEBTERM.example", host: "webterm.example", secure: true, want: true},
		{name: "different scheme", origin: "https://webterm.example", host: "webterm.example", want: false},
		{name: "different host", origin: "https://evil.example", host: "webterm.example", secure: true, want: false},
		{name: "different port", origin: "https://webterm.example:8443", host: "webterm.example", secure: true, want: false},
		{name: "missing", origin: "", host: "webterm.example", want: false},
		{name: "invalid scheme", origin: "file://webterm.example", host: "webterm.example", want: false},
		{name: "malformed", origin: "://bad", host: "webterm.example", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/ws", nil)
			request.Host = test.host
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.secure {
				request.Header.Set("X-Forwarded-Proto", "https")
			}
			if got := requestHasSameOrigin(request); got != test.want {
				t.Fatalf("requestHasSameOrigin() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestReadPasswordFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "password")
	if err := os.WriteFile(path, []byte("a strong test password\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	password, err := readPasswordFile(path)
	if err != nil {
		t.Fatalf("read password: %v", err)
	}
	if password != "a strong test password" {
		t.Fatalf("unexpected password %q", password)
	}

	emptyPath := filepath.Join(directory, "empty")
	if err := os.WriteFile(emptyPath, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPasswordFile(emptyPath); err == nil {
		t.Fatal("empty password file was accepted")
	}
}

func TestLoadConfigRequiresPassword(t *testing.T) {
	t.Setenv("WEBTERM_PASSWORD", "")
	t.Setenv("WEBTERM_PASSWORD_FILE", "")
	_, err := loadConfig([]string{"-shell", "/bin/sh", "-work-dir", t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "password is required") {
		t.Fatalf("expected missing password error, got %v", err)
	}
}

func TestLoginAndLogoutFlow(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()

	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	response, err := client.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/login" {
		t.Fatalf("unauthenticated index returned %s, location %q", response.Status, response.Header.Get("Location"))
	}

	response, err = client.Get(server.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("login page returned %s", response.Status)
	}
	loginCookie := findCookie(response.Cookies(), loginCSRFCookieName)
	if loginCookie == nil || len(loginCookie.Value) != 64 {
		t.Fatal("login did not issue a CSRF cookie")
	}
	csrfToken := loginCookie.Value

	response = postLoginForm(t, client, server.URL, csrfToken, "wrong password", loginCookie)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("incorrect password returned %s", response.Status)
	}
	response.Body.Close()

	response = postLoginForm(t, client, server.URL, csrfToken, testPassword, loginCookie)
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("correct password returned %s", response.Status)
	}
	sessionCookie := findCookie(response.Cookies(), sessionCookieName)
	response.Body.Close()
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("login did not issue a session cookie")
	}
	if !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie lacks protections: %+v", sessionCookie)
	}

	request, _ := http.NewRequest(http.MethodGet, server.URL+"/", nil)
	request.AddCookie(sessionCookie)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("authenticated index returned %s", response.Status)
	}

	storedSession, ok := app.sessions.get(sessionCookie.Value)
	if !ok {
		t.Fatal("session cookie does not correspond to a stored session")
	}
	response = postLogout(t, client, server.URL, storedSession.csrfToken, sessionCookie)
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout returned %s", response.Status)
	}
	response.Body.Close()
	if _, ok := app.sessions.get(sessionCookie.Value); ok {
		t.Fatal("logout did not invalidate the session")
	}
}

func TestLoginRequiresCSRFToken(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()

	response, err := http.PostForm(server.URL+"/login", url.Values{
		"password": {testPassword},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("login without CSRF token returned %s", response.Status)
	}
}

func TestSecurityHeadersAndEmbeddedAssets(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()

	response, err := http.Get(server.URL + "/static/xterm/xterm.js")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("embedded xterm.js returned %s", response.Status)
	}
	if response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing X-Content-Type-Options header")
	}
	if !strings.Contains(response.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("missing script CSP")
	}

	response, err = http.Get(server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("health endpoint returned %s", response.Status)
	}
}

const testPassword = "correct horse battery staple"

func newTestApplication(t *testing.T) *application {
	t.Helper()
	app, err := newApplication(config{
		addr:        "127.0.0.1:0",
		password:    testPassword,
		shell:       "/bin/sh",
		workDir:     t.TempDir(),
		sessionTTL:  time.Hour,
		loginShell:  false,
		maxSessions: 4,
	})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	t.Cleanup(app.terminals.closeAll)
	return app
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func postLoginForm(t *testing.T, client *http.Client, baseURL, csrfToken, password string, cookie *http.Cookie) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, baseURL+"/login", strings.NewReader(url.Values{
		"csrf_token": {csrfToken},
		"password":   {password},
	}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func postLogout(t *testing.T, client *http.Client, baseURL, csrfToken string, cookie *http.Cookie) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, baseURL+"/logout", strings.NewReader(url.Values{
		"csrf_token": {csrfToken},
	}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}
func TestSecureLoginCookies(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	request, _ := http.NewRequest(http.MethodGet, server.URL+"/login", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	csrfCookie := findCookie(response.Cookies(), secureLoginCSRFCookie)
	if csrfCookie == nil {
		t.Fatal("HTTPS login did not issue the secure CSRF cookie")
	}
	if !csrfCookie.Secure || csrfCookie.Path != "/" {
		t.Fatalf("unexpected secure CSRF cookie: %+v", csrfCookie)
	}

	form := url.Values{
		"csrf_token": {csrfCookie.Value},
		"password":   {testPassword},
	}
	request, _ = http.NewRequest(http.MethodPost, server.URL+"/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(csrfCookie)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("HTTPS login returned %s", response.Status)
	}
	sessionCookie := findCookie(response.Cookies(), secureSessionCookieName)
	if sessionCookie == nil {
		t.Fatal("HTTPS login did not issue the secure session cookie")
	}
	if !sessionCookie.Secure || !sessionCookie.HttpOnly || sessionCookie.Path != "/" || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected secure session cookie: %+v", sessionCookie)
	}

	request, _ = http.NewRequest(http.MethodGet, server.URL+"/", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(sessionCookie)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("secure session could not load the terminal: %s", response.Status)
	}
}

func TestTerminalEnvironment(t *testing.T) {
	t.Setenv("WEBTERM_PASSWORD", "do not pass this to the shell")
	t.Setenv("WEBTERM_PASSWORD_FILE", "/tmp/password-file")
	t.Setenv("TERM", "dumb")

	environment := terminalEnvironment()
	values := make(map[string]string)
	managed := map[string]bool{
		"WEBTERM_PASSWORD":      true,
		"WEBTERM_PASSWORD_FILE": true,
		"TERM":                  true,
		"COLORTERM":             true,
		"TERM_PROGRAM":          true,
		"TERM_PROGRAM_VERSION":  true,
	}
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		if !managed[name] {
			continue
		}
		if _, exists := values[name]; exists {
			t.Fatalf("duplicate environment variable %q", name)
		}
		values[name] = value
	}
	if _, exists := values["WEBTERM_PASSWORD"]; exists {
		t.Fatal("WEBTERM_PASSWORD leaked into the terminal environment")
	}
	if _, exists := values["WEBTERM_PASSWORD_FILE"]; exists {
		t.Fatal("WEBTERM_PASSWORD_FILE leaked into the terminal environment")
	}
	if values["TERM"] != "xterm-256color" {
		t.Fatalf("TERM = %q, want xterm-256color", values["TERM"])
	}
	if values["COLORTERM"] != "truecolor" {
		t.Fatalf("COLORTERM = %q, want truecolor", values["COLORTERM"])
	}
}
