# task 27 — HTTP/1.1 layer over TLS (stage S7)

Status: implemented (2026-12-11). Layer 4. Dependencies: 21 (`tls.privkey`),
24 (`tls.tlsserversocket`), 25 (server interop harness). Recorded as stage S7
of `docs/plan-server.md`. Delivered: `src/tls.httpcore.pas`,
`src/tls.httpserver.pas`, `tests/test_httpcore.pas` (`THTTPCoreTests`, 50
tests) and `tests/test_httpserver.pas` (`THTTPServerTests`, 9 tests), both
registered in `tests/testrunner.lpr`; the full suite is green (620 tests),
`make leaktest` and `make check-no-openssl` are green, and
`examples/https_server.pas` has been migrated onto the new layer.

## Goal

Add a transport-independent HTTP/1.1 core and a thread-per-connection HTTPS
server on top of `tls.tlsserversocket`, so a request can be parsed, handled by
a callback and answered over TLS without any socket or HTTP-parsing code in
the server loop itself. Transport plus minimal HTTP, not a framework: routing,
static files and authentication stay outside the library.

## File

`src/tls.httpcore.pas`, `src/tls.httpserver.pas`,
`tests/test_httpcore.pas`, `tests/test_httpserver.pas` (plus registration in
`tests/testrunner.lpr`), evolution of `examples/https_server.pas` to the new
layer.

## What to implement

- **`tls.httpcore` (layer 4, no sockets)** — the HTTP/1.1 core:
  - `EHTTPError` typed error (malformed request line, headers not CRLF-
    terminated, invalid `Content-Length`, limit exceeded); parsers must raise
    it instead of returning partial data, as everywhere else in this library.
  - Request/response records (`THTTPServerRequest` / `THTTPServerResponse`:
    method, target, protocol version, headers, body; status line, headers,
    body) with request/response serialization for round-trip testing.
  - Request parsing from a byte stream: request line
    (`METHOD SP target SP HTTP/1.x CRLF`), then headers
    (`name: value CRLF`, terminated by an empty line, i.e. `CRLFCRLF`), then
    the body by `Content-Length`.
  - Explicit limits as constants in the style of `TLSRecordMaxPayload`
    (`HTTPMaxHeaderCount`, max header name/value length, `HTTPMaxBodyBytes`);
    exceeding a limit raises `EHTTPError`, never a silent truncation.
  - Rejection with a typed error when the wire carries
    `Transfer-Encoding: chunked`, `CONNECT`, an `Upgrade` header, request
    pipelining or a multipart body — unsupported on purpose, documented in the
    unit.
  - Keep-alive: several requests per connection, with correct handling of
    `Connection: close` (any simplification, e.g. closing after a `1.0`
    client, is documented in the unit).
  - I/O through an abstract byte interface modelled on `ITLSTransport`
    (`Read`/`Write`); the unit never touches a socket or a file, so the parser
    is testable over paired memory streams.
- **`tls.httpserver` (layer 4)** — server integration:
  - `THTTPServerConfig`: binds a `TTTLSServerConfig` (certificate chain in DER
    leaf-first, borrowed `RSAKey`/`ECKey`, `Host`/SNI, ALPN advertised only)
    with bind host/port and per-connection `TimeoutMs`. Key material enters
    only through this object (as in `TTTLSServerConfig`, borrowed and cloned
    by the session); it is never serialized back out or logged.
  - Handler: the interface-style callback is preferred over a class with a
    virtual `Handle`, as this spec requires: `IHTTPHandler` with
    `HandleRequest(const ARequest: THTTPServerRequest; out AResponse:
    THTTPServerResponse)`, plus a procedural form `THTTPHandlerFunc` and the
    `HTTPHandler(...)` factory for stateless handlers. Note (deviation from
    the original draft): the spec first prescribed
    `THTTPHandler = reference to procedure(...)`; FPC 3.2.2 has no anonymous
    methods, so that exact form could not compile, and the interface form
    delivers the same callback-not-virtual-class intent.
  - Accept loop: `TTLSTCPServerListener.Open`, then
    `AcceptConnection` → `TTLSServerSession.Accept` → handshake →
    parse-request / call-handler / send-response loop until connection close
    or timeout → `Shutdown`.
  - **Thread per connection** (unlike the single-threaded example): a
    `TThread` per accepted connection with correct cleanup; the accept loop
    must not block on a slow client, so the session `TimeoutMs` is used. A
    handshake failure behaves like in `TTLSServerSession`: the layer-3 alert
    goes out, the connection closes cleanly and the accept loop keeps serving.

## Acceptance criteria

All criteria met; verified 2026-12-11. Deviations from the original draft
text are noted inline in brackets.

1. [met] `make test` (and `./build.sh`) green with the new suites registered
   in `tests/testrunner.lpr`. [Deviation: the registered class names follow
   the AGENTS.md `<Area>Tests` convention — `THTTPCoreTests` and
   `THTTPServerTests`, not `HTTPCoreTests`/`HTTPServerTests` as drafted.]
2. [met] The HTTP core uses no sockets (`tls.httpcore` depends only on
   `Classes`/`SysUtils`) and its tests run only over paired in-memory streams
   via `THTTPStreamTransport`: request-line/header/body parsing, the
   `CRLFCRLF` boundary, `Content-Length` shorter and longer than the actual
   body, two requests on one connection for keep-alive, `Connection: close`,
   rejection of chunked/`CONNECT`/pipelining, oversized header/body limits,
   response serialization and a `parse(serialize(req)) == req` round-trip —
   50 tests in `tests/test_httpcore.pas`.
3. [met] Malformed input raises a typed `EHTTPError`, never a partial parse
   (every error path leaves the request record cleared and frees its managed
   buffers); `make check-no-openssl` stays green — the new units and tests
   reference no openssl unit.
4. [met] The server suite passes over a loopback socket: `GET`/`POST` through
   the handler return correct responses, parallel connections do not block
   each other, and a silent client is closed by `TimeoutMs` while the accept
   loop stays alive. [Deviation: instead of a fixture self-signed
   certificate, the suite builds a throwaway self-signed certificate in
   memory with `e2e_support.BuildSelfSignedCertificate` — the same pattern
   the TLS server suites use, so no fixture file is needed.]
5. [met] `make leaktest` green on the server paths: a handshake plus a full
   HTTP session leaves the heap allocation-neutral, and the threaded server
   neither leaks nor deadlocks when a connection breaks mid-request
   (`THTTPServerTests.TestServerNoLeak` plus the leaktest build; the run
   found and fixed a real leak in the core's error paths, now green).
6. [met] `openssl s_client` receives a correct HTTP answer over TLS:
   verified manually against `bin/https_server.exe` (harness scripts kept in
   the git-ignored `build/` directory, per the harness convention of task
   25), and `THTTPServerTests.TestOpenSSLClientGet` drives `openssl s_client`
   where the CLI is available and skips where it is not — never deleted or
   weakened.
7. [met] Keys are never logged or serialized; documentation and code
   comments are in English only, with no mention of any consuming
   application.

## Out of scope for this task

HTTP/2, WebSocket, SSE, chunked transfer, multipart bodies, gzip/deflate
encoding; path routing, static files and authorization (caller concerns);
plaintext HTTP without TLS; ALPN enforcement (advertise only, as today).

## References

- `src/tls.tlsserversocket.pas` — listener, session and `ITLSTransport`
  pattern the HTTP core mirrors; `tls.privkey` for key import.
- `examples/https_server.pas` — migrated onto the new layer (was the
  single-threaded prototype of this layer).
- `docs/tasks/24-server-socket.md`, `docs/tasks/25-server-e2e.md` — spec
  format and the interop/leak-test harness for server stages.
- `AGENTS.md` — layer rules, typed-error rule, definition of done.