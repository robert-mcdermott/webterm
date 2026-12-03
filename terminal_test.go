package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestTerminalWebSocketRequiresAuthentication(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()

	response, err := http.Get(server.URL + "/ws")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated WebSocket returned %s", response.Status)
	}
}

func TestTerminalWebSocketRejectsCrossOrigin(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()
	token, _ := createTestSession(t, app)

	header := http.Header{}
	header.Set("Origin", "https://evil.example")
	header.Add("Cookie", (&http.Cookie{Name: sessionCookieName, Value: token}).String())
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	connection, response, err := dialer.Dial(webSocketURL(server.URL), header)
	if connection != nil {
		connection.Close()
	}
	if err == nil {
		t.Fatal("cross-origin WebSocket unexpectedly connected")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin WebSocket returned %v, want 403", response)
	}
	if response != nil {
		response.Body.Close()
	}
}

func TestTerminalSessionRunsShellAndAcceptsResize(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()
	token, _ := createTestSession(t, app)

	header := http.Header{}
	header.Set("Origin", server.URL)
	header.Add("Cookie", (&http.Cookie{Name: sessionCookieName, Value: token}).String())
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	connection, response, err := dialer.Dial(webSocketURL(server.URL), header)
	if err != nil {
		if response != nil {
			t.Fatalf("dial terminal WebSocket: %v (HTTP %s)", err, response.Status)
		}
		t.Fatalf("dial terminal WebSocket: %v", err)
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(10 * time.Second))

	resize, _ := json.Marshal(resizeMessage{Type: "resize", Cols: 120, Rows: 40})
	if err := connection.WriteMessage(websocket.TextMessage, resize); err != nil {
		t.Fatalf("send resize: %v", err)
	}
	command := "stty -echo; printf 'webterm-terminal-test\\n'; stty size; exit\n"
	if err := connection.WriteMessage(websocket.BinaryMessage, []byte(command)); err != nil {
		t.Fatalf("send terminal input: %v", err)
	}

	var terminalOutput strings.Builder
	for {
		messageType, data, err := connection.ReadMessage()
		if err != nil {
			t.Fatalf("read terminal output: %v\noutput so far:\n%s", err, terminalOutput.String())
		}
		switch messageType {
		case websocket.BinaryMessage:
			terminalOutput.Write(data)
		case websocket.TextMessage:
			var status statusMessage
			if err := json.Unmarshal(data, &status); err != nil {
				t.Fatalf("decode status message %q: %v", data, err)
			}
			if status.Type == "exit" {
				var exitStatus exitStatusMessage
				if err := json.Unmarshal(data, &exitStatus); err != nil {
					t.Fatalf("decode exit status %q: %v", data, err)
				}
				output := terminalOutput.String()
				if !strings.Contains(output, "\r\nwebterm-terminal-test\r\n") {
					t.Fatalf("terminal output did not contain command output:\n%s", output)
				}
				if !strings.Contains(output, "40 120") {
					t.Fatalf("terminal did not use resized dimensions 40x120:\n%s", output)
				}
				if exitStatus.Code != 0 {
					t.Fatalf("shell exit code = %d, want 0", exitStatus.Code)
				}
				return
			}
		}
	}
}
func webSocketURL(httpURL string) string {
	return "ws" + strings.TrimPrefix(httpURL, "http") + "/ws"
}

func createTestSession(t *testing.T, app *application) (string, session) {
	t.Helper()
	token, created, err := app.sessions.create()
	if err != nil {
		t.Fatalf("create test session: %v", err)
	}
	return token, created
}
func TestTerminalClosesWhenBackgroundProcessHoldsPTY(t *testing.T) {
	app := newTestApplication(t)
	server := httptest.NewServer(app.routes())
	defer server.Close()
	token, _ := createTestSession(t, app)

	header := http.Header{}
	header.Set("Origin", server.URL)
	header.Add("Cookie", (&http.Cookie{Name: sessionCookieName, Value: token}).String())
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	connection, _, err := dialer.Dial(webSocketURL(server.URL), header)
	if err != nil {
		t.Fatalf("dial terminal WebSocket: %v", err)
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(8 * time.Second))

	// The background sleep inherits the PTY. The shell exits immediately, but
	// the PTY slave stays open in the background process until it is cleaned up.
	if err := connection.WriteMessage(websocket.BinaryMessage, []byte("sleep 30 &\nexit\n")); err != nil {
		t.Fatalf("send terminal input: %v", err)
	}

	for {
		messageType, data, err := connection.ReadMessage()
		if err != nil {
			t.Fatalf("read terminal output: %v", err)
		}
		if messageType != websocket.TextMessage {
			continue
		}
		var status statusMessage
		if err := json.Unmarshal(data, &status); err != nil {
			t.Fatalf("decode status message %q: %v", data, err)
		}
		if status.Type == "exit" {
			var exitStatus exitStatusMessage
			if err := json.Unmarshal(data, &exitStatus); err != nil {
				t.Fatalf("decode exit status %q: %v", data, err)
			}
			if exitStatus.Code != 0 {
				t.Fatalf("shell exit code = %d, want 0", exitStatus.Code)
			}
			return
		}
	}
}
