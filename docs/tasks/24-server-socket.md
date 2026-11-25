# task 24 — server socket integration (stage S4)

Status: planned. Layer 4. Dependencies: 14 (`tls.tlssocket`), 22 (TLS 1.2
server), 23 (TLS 1.3 server). Milestone H, stage S4 of `docs/plan-server.md`.

## Goal

Expose the server over a real socket: a listener, an accept loop and a
per-connection session that runs the TLS 1.3 or TLS 1.2 handshake, plus an
OpenSSL-free HTTPS server example.

## File

`src/tls.tlsserversocket.pas`, `examples/https_server.pas`

## What to implement

- **Listener**: a `TInetServer`-based listener from FPC `ssockets`, an accept
  loop, and a `TTLSInetSocketTransport` adapter implementing `ITLSTransport`
  (the layer-3 servers stay transport-agnostic).
- **`TTLSServerSession`**: wraps `TTLS13Server`; the TLS 1.2 fallback is the
  task 23 `TLS12Fallback` property fed from the session configuration (the
  session does not sniff ClientHellos itself); `Accept`, `Send`, `Recv`,
  `Close`; sends an alert and closes cleanly on a failed handshake.
- **Configuration**: certificate chain and private key from PEM files or from
  memory (task 21), optional SNI host, optional ALPN (advertised only, never
  enforced). Configuration is passed in by the consumer; the library reads no
  configuration files of its own.
- **Threading**: a single-threaded accept loop; concurrency stays a host
  concern.
- **Example**: `examples/https_server.pas` answers a fixed GET over TLS 1.2 and
  TLS 1.3, mirroring `examples/https_client.pas`.

## Acceptance criteria

- [ ] The example serves a request from `openssl s_client -tls1_2` and
      `-tls1_3` (skipped when the CLI is unavailable, never weakened).
- [ ] The library's own client connects to the example over a real loopback
      socket and verifies the certificate against the embedded roots.
- [ ] A handshake failure sends an alert and leaves no open socket; sockets and
      sessions are closed on every error path (`make leaktest` green).
- [ ] `make check-no-openssl` green; the example builds with `make example`.

## References

- FPC `ssockets.pp` (`TInetServer`, `TInetSocket`); note the connect-timeout
  rounding pitfall recorded in `AGENTS.md`.
- OpenSSL reference: `programs/sserver.c` (behaviour to imitate, not code to
  reuse).
