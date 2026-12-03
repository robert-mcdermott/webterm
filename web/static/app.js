(() => {
  "use strict";

  const terminalElement = document.getElementById("terminal");
  const statusElement = document.getElementById("connection-status");
  const statusLabel = document.getElementById("connection-label");
  const reconnectButton = document.getElementById("reconnect");
  const dimensionsElement = document.getElementById("dimensions");
  const messageElement = document.getElementById("terminal-message");

  const term = new Terminal({
    allowProposedApi: false,
    convertEol: false,
    cursorBlink: true,
    cursorStyle: "block",
    fontFamily: '"SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace',
    fontSize: 14,
    fontWeight: "400",
    fontWeightBold: "600",
    lineHeight: 1.2,
    scrollback: 10000,
    macOptionIsMeta: true,
    rightClickSelectsWord: true,
    theme: {
      background: "#0b1020",
      foreground: "#d7deeb",
      cursor: "#7dd3fc",
      cursorAccent: "#0b1020",
      selectionBackground: "#29466b",
      selectionForeground: "#ffffff",
      black: "#172033",
      red: "#fb7185",
      green: "#4ade80",
      yellow: "#facc15",
      blue: "#60a5fa",
      magenta: "#c084fc",
      cyan: "#22d3ee",
      white: "#d7deeb",
      brightBlack: "#64748b",
      brightRed: "#fda4af",
      brightGreen: "#86efac",
      brightYellow: "#fde047",
      brightBlue: "#93c5fd",
      brightMagenta: "#d8b4fe",
      brightCyan: "#67e8f9",
      brightWhite: "#f8fafc"
    }
  });
  const fitAddon = new FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  term.open(terminalElement);

  let socket = null;
  let resizeFrame = null;
  let exitReceived = false;

  function setStatus(state, label) {
    statusElement.dataset.state = state;
    statusLabel.textContent = label;
  }

  function showMessage(message) {
    messageElement.textContent = message;
    messageElement.hidden = false;
  }

  function hideMessage() {
    messageElement.hidden = true;
    messageElement.textContent = "";
  }

  function fitTerminal() {
    if (terminalElement.clientWidth === 0 || terminalElement.clientHeight === 0) {
      return;
    }
    fitAddon.fit();
    dimensionsElement.textContent = `${term.cols} × ${term.rows}`;
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
    }
  }

  function scheduleFit() {
    if (resizeFrame !== null) {
      cancelAnimationFrame(resizeFrame);
    }
    resizeFrame = requestAnimationFrame(() => {
      resizeFrame = null;
      fitTerminal();
    });
  }

  function connect() {
    hideMessage();
    reconnectButton.hidden = true;
    exitReceived = false;
    setStatus("connecting", "Connecting");

    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    socket = new WebSocket(`${scheme}://${window.location.host}/ws`);
    socket.binaryType = "arraybuffer";

    socket.addEventListener("open", () => {
      setStatus("connected", "Connected");
      term.focus();
      fitTerminal();
    });

    socket.addEventListener("message", (event) => {
      if (typeof event.data === "string") {
        let message;
        try {
          message = JSON.parse(event.data);
        } catch (_) {
          return;
        }
        if (message.type === "exit") {
          exitReceived = true;
          showMessage(`Shell exited with status ${message.code}.`);
        } else if (message.type === "error") {
          exitReceived = true;
          showMessage(message.message || "The terminal reported an error.");
        }
        return;
      }
      term.write(new Uint8Array(event.data));
    });

    socket.addEventListener("close", () => {
      setStatus("disconnected", "Disconnected");
      reconnectButton.hidden = false;
      if (!exitReceived) {
        showMessage("The terminal connection closed. Reconnect to start a new shell.");
      }
    });

    socket.addEventListener("error", () => {
      setStatus("disconnected", "Connection error");
    });
  }

  term.onData((data) => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(new TextEncoder().encode(data));
    }
  });

  // xterm.js uses onBinary for input that must remain byte-for-byte intact.
  term.onBinary((data) => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      const bytes = new Uint8Array(data.length);
      for (let index = 0; index < data.length; index += 1) {
        bytes[index] = data.charCodeAt(index) & 0xff;
      }
      socket.send(bytes);
    }
  });

  reconnectButton.addEventListener("click", () => {
    // Reloading also handles expired login sessions: the server redirects to
    // the login page instead of repeatedly failing the WebSocket handshake.
    window.location.reload();
  });

  window.addEventListener("resize", scheduleFit);
  if (window.ResizeObserver) {
    new ResizeObserver(scheduleFit).observe(terminalElement);
  }
  window.addEventListener("beforeunload", () => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.close(1000, "page closed");
    }
  });

  fitTerminal();
  connect();
})();