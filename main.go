// Command webterm serves a password-protected terminal in a web browser.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

type config struct {
	addr         string
	password     string
	shell        string
	workDir      string
	sessionTTL   time.Duration
	cookieSecure bool
	loginShell   bool
	maxSessions  int
}

func main() {
	log.SetFlags(log.LstdFlags)
	cfg, err := loadConfig(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "webterm: %v\n", err)
		os.Exit(2)
	}

	app, err := newApplication(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "webterm: %v\n", err)
		os.Exit(1)
	}

	server := &http.Server{
		Addr:              cfg.addr,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	server.RegisterOnShutdown(app.terminals.closeAll)

	listener, err := net.Listen("tcp", cfg.addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "webterm: listen on %s: %v\n", cfg.addr, err)
		os.Exit(1)
	}

	serverErrors := make(chan error, 1)
	go func() {
		log.Printf("webterm %s listening on http://%s (shell %s)", version, listener.Addr(), cfg.shell)
		serverErrors <- server.Serve(listener)
	}()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	select {
	case err := <-serverErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server error: %v", err)
			os.Exit(1)
		}
	case <-signals:
		log.Print("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		app.terminals.closeAll()
		if err := <-serverErrors; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server error during shutdown: %v", err)
		}
	}
}

func loadConfig(args []string) (config, error) {
	home, _ := os.UserHomeDir()
	defaultShell := getenv("WEBTERM_SHELL", os.Getenv("SHELL"))
	if defaultShell == "" {
		defaultShell = "/bin/sh"
	}

	cfg := config{}
	flags := flag.NewFlagSet("webterm", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.StringVar(&cfg.addr, "addr", getenv("WEBTERM_ADDR", "127.0.0.1:8080"), "HTTP listen address")
	flags.StringVar(&cfg.shell, "shell", defaultShell, "shell executable to start for each session")
	flags.StringVar(&cfg.workDir, "work-dir", getenv("WEBTERM_WORK_DIR", home), "initial shell working directory")
	flags.DurationVar(&cfg.sessionTTL, "session-ttl", getenvDuration("WEBTERM_SESSION_TTL", 12*time.Hour), "login session lifetime")
	flags.BoolVar(&cfg.cookieSecure, "cookie-secure", getenvBool("WEBTERM_COOKIE_SECURE", false), "always set the Secure attribute on cookies")
	flags.BoolVar(&cfg.loginShell, "login-shell", getenvBool("WEBTERM_LOGIN_SHELL", true), "start common shells as login shells")
	flags.IntVar(&cfg.maxSessions, "max-sessions", getenvInt("WEBTERM_MAX_SESSIONS", 16), "maximum simultaneous terminal sessions")
	passwordFile := flags.String("password-file", os.Getenv("WEBTERM_PASSWORD_FILE"), "read the login password from `file`")
	showVersion := flags.Bool("version", false, "print version and exit")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), `Usage: webterm [options]

Serve a password-protected xterm-256color terminal over HTTP.
Set WEBTERM_PASSWORD or use -password-file; passwords are not accepted as
command-line arguments so they do not leak into shell history or process lists.

Options:
`)
		flags.PrintDefaults()
		fmt.Fprintf(flags.Output(), `
Environment:
  WEBTERM_PASSWORD       Login password (required unless a password file is used)
  WEBTERM_PASSWORD_FILE  Password file path
  WEBTERM_ADDR           Listen address (default 127.0.0.1:8080)
  WEBTERM_SHELL          Shell executable (default $SHELL or /bin/sh)
  WEBTERM_WORK_DIR       Initial working directory (default current user's home)
  WEBTERM_SESSION_TTL    Session lifetime as a Go duration (default 12h)
  WEBTERM_COOKIE_SECURE  Always set Secure cookies when true (default false)
  WEBTERM_LOGIN_SHELL    Start common shells as login shells (default true)
  WEBTERM_MAX_SESSIONS   Maximum simultaneous terminals (default 16)

Example:
  read -r -s WEBTERM_PASSWORD; export WEBTERM_PASSWORD
  ./webterm -addr 127.0.0.1:8080
`)
	}
	if err := flags.Parse(args); err != nil {
		return config{}, err
	}
	if *showVersion {
		fmt.Printf("webterm %s\n", version)
		os.Exit(0)
	}
	if flags.NArg() != 0 {
		return config{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}

	if *passwordFile != "" {
		password, err := readPasswordFile(*passwordFile)
		if err != nil {
			return config{}, err
		}
		cfg.password = password
	} else {
		cfg.password = os.Getenv("WEBTERM_PASSWORD")
	}
	if cfg.password == "" {
		return config{}, errors.New("a password is required: set WEBTERM_PASSWORD or use -password-file")
	}
	if strings.TrimSpace(cfg.addr) == "" {
		return config{}, errors.New("listen address cannot be empty")
	}
	if cfg.sessionTTL <= 0 {
		return config{}, errors.New("session TTL must be greater than zero")
	}
	if cfg.maxSessions < 1 || cfg.maxSessions > 256 {
		return config{}, errors.New("maximum sessions must be between 1 and 256")
	}

	shell, err := exec.LookPath(cfg.shell)
	if err != nil {
		return config{}, fmt.Errorf("find shell %q: %w", cfg.shell, err)
	}
	cfg.shell, err = filepath.Abs(shell)
	if err != nil {
		return config{}, fmt.Errorf("resolve shell path: %w", err)
	}
	cfg.workDir, err = filepath.Abs(cfg.workDir)
	if err != nil {
		return config{}, fmt.Errorf("resolve working directory: %w", err)
	}
	info, err := os.Stat(cfg.workDir)
	if err != nil {
		return config{}, fmt.Errorf("working directory: %w", err)
	}
	if !info.IsDir() {
		return config{}, fmt.Errorf("working directory %q is not a directory", cfg.workDir)
	}
	return cfg, nil
}

func readPasswordFile(path string) (string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read password file: %w", err)
	}
	if len(contents) > 4096 {
		return "", errors.New("password file is too large (maximum 4096 bytes)")
	}
	// Treat the final line ending as a file-format artifact, not part of the password.
	password := strings.TrimRight(string(contents), "\r\n")
	if password == "" {
		return "", errors.New("password file is empty")
	}
	return password, nil
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func getenvBool(key string, fallback bool) bool {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getenvDuration(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getenvInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

// randomToken returns a 256-bit, URL-safe token for session identifiers.
func randomToken() (string, error) {
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return fmt.Sprintf("%x", buffer), nil
}
