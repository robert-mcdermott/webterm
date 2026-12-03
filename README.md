# webterm

webterm is a single-binary web terminal with a password-protected browser UI.
It embeds xterm.js, starts a real pseudo-terminal for each connection, and has
no runtime dependencies beyond the selected shell.

## Features

- xterm-256color terminal with true-color support and automatic resizing
- Embedded xterm.js 5.5.0 and fit addon; no CDN or frontend build step
- Password login with in-memory sessions, CSRF protection, secure cookies, and
  per-client login rate limiting
- One shell per WebSocket connection, with cleanup when the browser disconnects
- Embedded HTML, CSS, JavaScript, system font fallbacks, and licenses
- Self-contained builds for macOS arm64, Linux x86_64, and Linux arm64

## Security model

**A successful login gives the browser a shell with the same permissions as the
webterm process.** Run webterm as a dedicated, unprivileged OS user and give it
access only to what that user should be able to reach. Do not run it as root.

webterm does not terminate TLS. The intended deployment is:

```
browser -- HTTPS --> reverse proxy -- HTTP --> webterm on 127.0.0.1:8080
```

The default listen address is `127.0.0.1:8080`, which prevents direct remote
access. If the proxy runs on another machine, set `-addr` to a private interface
and restrict access with firewall rules.

Use a long, unique password. Passwords are read from the environment or a file,
not accepted on the command line. webterm removes its password variables from
the shell environment as a precaution, but the shell still runs as the same OS
user as the server.

Login rate limiting allows five failed attempts per minute per direct client
IP address. When a reverse proxy connects from the same host, all remote
attempts share that proxy's address and therefore a single conservative limit.

Sessions and login state are held in memory and disappear when webterm restarts.
There is no terminal persistence after a disconnect: reconnecting starts a new
shell. Use tmux or screen inside the terminal if persistence is needed.

The session lifetime controls new browser logins and connections. An already
open terminal remains usable until its browser tab is closed, the shell exits,
or the server stops; signing out in another tab does not terminate it.

## Quick start

Build and run on the current platform:

```sh
make build
read -r -s WEBTERM_PASSWORD; export WEBTERM_PASSWORD
./webterm
```

Open `http://127.0.0.1:8080` and sign in. Press Ctrl-D or type `exit` to end the
shell.

You can also read the password from a file. Only trailing CR/LF characters are
removed; other whitespace is preserved.

```sh
install -m 600 /dev/null /etc/webterm.password
$EDITOR /etc/webterm.password
./webterm -password-file /etc/webterm.password
```

## Configuration

Flags take precedence over environment variables. `WEBTERM_PASSWORD_FILE` takes
precedence over `WEBTERM_PASSWORD`.

| Flag | Environment | Default | Description |
| --- | --- | --- | --- |
| `-addr` | `WEBTERM_ADDR` | `127.0.0.1:8080` | HTTP listen address |
| `-shell` | `WEBTERM_SHELL` | `$SHELL`, then `/bin/sh` | Shell executable |
| `-work-dir` | `WEBTERM_WORK_DIR` | Current user's home | Initial shell directory |
| `-password-file` | `WEBTERM_PASSWORD_FILE` | none | File containing the password |
| none | `WEBTERM_PASSWORD` | none | Login password |
| `-session-ttl` | `WEBTERM_SESSION_TTL` | `12h` | Login lifetime, as a Go duration |
| `-cookie-secure` | `WEBTERM_COOKIE_SECURE` | `false` | Always set the Secure cookie attribute |
| `-login-shell` | `WEBTERM_LOGIN_SHELL` | `true` | Start common shells as login shells |
| `-max-sessions` | `WEBTERM_MAX_SESSIONS` | `16` | Maximum simultaneous shells |
| `-version` | none | none | Print the version and exit |

The shell inherits the server environment except for webterm's password
variables, `TERM`, `COLORTERM`, `TERM_PROGRAM`, and `TERM_PROGRAM_VERSION`.
It receives `TERM=xterm-256color`, `COLORTERM=truecolor`,
`TERM_PROGRAM=webterm`, and `TERM_PROGRAM_VERSION` set to the webterm version.

Common shells are started as login shells by default so that profile files are
read. Set `-login-shell=false` if your shell or profile is not compatible.

## Reverse proxy configuration

The proxy must preserve the external `Host` header and overwrite
`X-Forwarded-Proto` with the external scheme. These values are used for secure
cookies and same-origin WebSocket checks. Do not pass through a client-supplied
`X-Forwarded-Proto` value. WebSocket upgrade headers are also required.

### nginx

```nginx
server {
    listen 443 ssl;
    server_name terminal.example.com;

    # ssl_certificate and ssl_certificate_key are configured here.

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 1h;
        proxy_buffering off;
    }
}
```

Then run webterm with an explicit secure-cookie setting:

```sh
read -r -s WEBTERM_PASSWORD; export WEBTERM_PASSWORD
./webterm -cookie-secure
```

For a local HTTP setup, leave `-cookie-secure` off. Secure cookies are also
enabled automatically when the request is HTTPS or carries
`X-Forwarded-Proto: https`.

`GET /healthz` returns `ok` without authentication and can be used for a basic
proxy or service-manager health check.

## Build and test

The only compiler requirement is Go. Dependencies are downloaded by Go at build
time; the resulting executable has no runtime module or asset dependencies.

```sh
make build          # ./webterm for the current platform
make test           # tests with the race detector
make vet            # go vet
make release        # all release binaries under dist/
```

Individual release targets:

```sh
make darwin-arm64   # dist/webterm-darwin-arm64 (Apple silicon)
make linux-amd64    # dist/webterm-linux-amd64 (x86_64)
make linux-arm64    # dist/webterm-linux-arm64 (ARM64)
```

The requested Linux "arm54" target is interpreted as ARM64. All release builds
use `CGO_ENABLED=0`. Linux binaries are statically linked and do not require
libc or other shared libraries on the target host. macOS binaries use only the
operating system's standard system libraries.

Set a release version with:

```sh
make release VERSION=1.0.0
```

## License notes

The vendored xterm.js and addon-fit files are distributed under the MIT
license. Their license and copyright notices are embedded in the binary and
served under `/static/xterm/LICENSE.txt` and
`/static/addon-fit/LICENSE.txt`.

The Go dependencies are also embedded in the binary:

- `creack/pty` (MIT): `/static/licenses/creack-pty.txt`
- `gorilla/websocket` (BSD 3-Clause): `/static/licenses/gorilla-websocket.txt`
