package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
)

const (
	terminalRows     = 24
	terminalColumns  = 80
	maxTerminalRows  = 500
	maxTerminalCols  = 1000
	maxSocketMessage = 1 << 20
	socketPongWait   = 90 * time.Second
	socketPingPeriod = 30 * time.Second
	socketWriteWait  = 10 * time.Second
	ptyDrainTimeout  = 2 * time.Second
)

type terminalHub struct {
	mu       sync.Mutex
	sessions map[*terminalSession]struct{}
	max      int
	reserved int
	closed   bool
	wg       sync.WaitGroup
}

func newTerminalHub(max int) *terminalHub {
	return &terminalHub{
		sessions: make(map[*terminalSession]struct{}),
		max:      max,
	}
}

// reserve claims a session slot before a shell is spawned. This keeps a burst
// of connections from creating more shell processes than the configured limit.
func (h *terminalHub) reserve() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.sessions)+h.reserved >= h.max {
		return false
	}
	h.reserved++
	h.wg.Add(1)
	return true
}

func (h *terminalHub) cancelReservation() {
	h.mu.Lock()
	if h.reserved > 0 {
		h.reserved--
		h.wg.Done()
	}
	h.mu.Unlock()
}

func (h *terminalHub) releaseReservation() {
	h.wg.Done()
}

func (h *terminalHub) addReserved(session *terminalSession) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.reserved > 0 {
		h.reserved--
	}
	if h.closed {
		return false
	}
	h.sessions[session] = struct{}{}
	return true
}

func (h *terminalHub) remove(session *terminalSession) {
	h.mu.Lock()
	delete(h.sessions, session)
	h.mu.Unlock()
	h.wg.Done()
}

func (h *terminalHub) closeAll() {
	h.mu.Lock()
	h.closed = true
	sessions := make([]*terminalSession, 0, len(h.sessions))
	for session := range h.sessions {
		sessions = append(sessions, session)
	}
	h.mu.Unlock()

	for _, session := range sessions {
		session.stop()
	}

	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

type terminalSession struct {
	conn *websocket.Conn
	ptmx *os.File
	cmd  *exec.Cmd

	output    chan socketMessage
	stopCh    chan struct{}
	stopOnce  sync.Once
	ptyDone   chan struct{}
	childDone chan struct{}
	exitCode  int
}

type socketMessage struct {
	messageType int
	data        []byte
}

type resizeMessage struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

type statusMessage struct {
	Type    string `json:"type"`
	Message string `json:"message,omitempty"`
}

type exitStatusMessage struct {
	Type string `json:"type"`
	Code int    `json:"code"`
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 32 * 1024,
	CheckOrigin:     requestHasSameOrigin,
}

func (a *application) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.currentSession(r); !ok {
		writeJSON(w, http.StatusUnauthorized, statusMessage{Type: "error", Message: "authentication required"})
		return
	}
	if !requestHasSameOrigin(r) {
		writeJSON(w, http.StatusForbidden, statusMessage{Type: "error", Message: "cross-origin WebSocket refused"})
		return
	}
	if !a.terminals.reserve() {
		writeJSON(w, http.StatusTooManyRequests, statusMessage{Type: "error", Message: "too many active terminals"})
		return
	}
	reserved := true
	defer func() {
		if reserved {
			a.terminals.cancelReservation()
		}
	}()

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxSocketMessage)

	cmd := exec.Command(a.cfg.shell)
	if a.cfg.loginShell {
		configureLoginShell(cmd)
	}
	cmd.Dir = a.cfg.workDir
	cmd.Env = terminalEnvironment()
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: terminalRows, Cols: terminalColumns})
	if err != nil {
		_ = conn.WriteJSON(statusMessage{Type: "error", Message: "could not start shell"})
		_ = conn.Close()
		return
	}

	session := &terminalSession{
		conn:      conn,
		ptmx:      ptmx,
		cmd:       cmd,
		output:    make(chan socketMessage, 64),
		stopCh:    make(chan struct{}),
		ptyDone:   make(chan struct{}),
		childDone: make(chan struct{}),
	}
	if !a.terminals.addReserved(session) {
		reserved = false
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "server is shutting down"),
			time.Now().Add(socketWriteWait))
		session.stop()
		_ = session.cmd.Wait()
		a.terminals.releaseReservation()
		return
	}
	reserved = false
	defer a.terminals.remove(session)
	session.run()
}

func (s *terminalSession) run() {
	var goroutines sync.WaitGroup
	goroutines.Add(4)
	go func() {
		defer goroutines.Done()
		s.readSocket()
	}()
	go func() {
		defer goroutines.Done()
		s.readPTY()
	}()
	go func() {
		defer goroutines.Done()
		s.waitForChild()
	}()
	go func() {
		defer goroutines.Done()
		s.finishWhenDrained()
	}()

	s.writeSocket()
	s.stop()
	goroutines.Wait()
}

func (s *terminalSession) readSocket() {
	_ = s.conn.SetReadDeadline(time.Now().Add(socketPongWait))
	s.conn.SetPongHandler(func(string) error {
		return s.conn.SetReadDeadline(time.Now().Add(socketPongWait))
	})

	for {
		messageType, data, err := s.conn.ReadMessage()
		if err != nil {
			s.stop()
			return
		}
		switch messageType {
		case websocket.BinaryMessage:
			if len(data) == 0 {
				continue
			}
			if _, err := s.ptmx.Write(data); err != nil {
				s.stop()
				return
			}
		case websocket.TextMessage:
			var message resizeMessage
			if err := json.Unmarshal(data, &message); err != nil {
				continue
			}
			if message.Type != "resize" || message.Cols < 1 || message.Rows < 1 ||
				message.Cols > maxTerminalCols || message.Rows > maxTerminalRows {
				continue
			}
			if err := pty.Setsize(s.ptmx, &pty.Winsize{
				Rows: uint16(message.Rows),
				Cols: uint16(message.Cols),
			}); err != nil {
				s.stop()
				return
			}
		}
	}
}

func (s *terminalSession) readPTY() {
	defer close(s.ptyDone)
	buffer := make([]byte, 32*1024)
	for {
		count, err := s.ptmx.Read(buffer)
		if count > 0 {
			data := append([]byte(nil), buffer[:count]...)
			select {
			case s.output <- socketMessage{messageType: websocket.BinaryMessage, data: data}:
			case <-s.stopCh:
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *terminalSession) waitForChild() {
	defer close(s.childDone)
	err := s.cmd.Wait()
	s.exitCode = 0
	if err != nil {
		s.exitCode = 1
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			s.exitCode = exitError.ExitCode()
		}
	}
}

// finishWhenDrained keeps the WebSocket writer alive until the PTY has yielded
// its final output and the shell has been reaped. It then closes output, which
// lets the writer flush queued messages before closing the connection.
func (s *terminalSession) finishWhenDrained() {
	<-s.childDone

	// A background process can keep the PTY slave open after the shell exits.
	// Give output a brief chance to drain, then close the master so the session
	// cannot hang forever.
	drainTimer := time.NewTimer(ptyDrainTimeout)
	select {
	case <-s.ptyDone:
		drainTimer.Stop()
	case <-drainTimer.C:
		_ = s.ptmx.Close()
		<-s.ptyDone
	case <-s.stopCh:
		drainTimer.Stop()
		_ = s.ptmx.Close()
		<-s.ptyDone
	}

	data, _ := json.Marshal(exitStatusMessage{Type: "exit", Code: s.exitCode})
	select {
	case s.output <- socketMessage{messageType: websocket.TextMessage, data: data}:
	case <-s.stopCh:
	}
	close(s.output)
}

func (s *terminalSession) writeSocket() {
	ticker := time.NewTicker(socketPingPeriod)
	defer ticker.Stop()

	for {
		select {
		case message, ok := <-s.output:
			if !ok {
				_ = s.conn.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, "shell exited"),
					time.Now().Add(socketWriteWait))
				return
			}
			_ = s.conn.SetWriteDeadline(time.Now().Add(socketWriteWait))
			if err := s.conn.WriteMessage(message.messageType, message.data); err != nil {
				return
			}
		case <-ticker.C:
			if err := s.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(socketWriteWait)); err != nil {
				return
			}
		case <-s.stopCh:
			return
		}
	}
}

func configureLoginShell(cmd *exec.Cmd) {
	name := filepath.Base(cmd.Path)
	switch name {
	case "fish":
		cmd.Args = append(cmd.Args, "-l")
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "mksh":
		cmd.Args[0] = "-" + name
	}
}

func terminalEnvironment() []string {
	environment := os.Environ()
	filtered := make([]string, 0, len(environment)+4)
	for _, entry := range environment {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "WEBTERM_PASSWORD", "WEBTERM_PASSWORD_FILE", "TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION":
			continue
		}
		filtered = append(filtered, entry)
	}
	return append(filtered,
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		"TERM_PROGRAM=webterm",
		"TERM_PROGRAM_VERSION="+version,
	)
}
func (s *terminalSession) stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		_ = s.ptmx.Close()
		if s.cmd.Process != nil {
			// The shell is a session leader, so signal its process group first to
			// avoid leaving foreground jobs behind when a browser disconnects.
			_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
			_ = s.cmd.Process.Kill()
		}
		_ = s.conn.Close()
	})
}
