# task 24 — server socket integration (stage S4)

Status: implemented (Linux x86_64, FPC 3.2.2) — `src/tls.tlsserversocket.pas`
(`TTTLSServerConfig`, `TTLSTCPServerListener`, `TTLSServerSocketTransport`,
`TTLSServerSession`) and `examples/https_server.pas`, with
`tests/test_tlsserversocket.pas` (15 tests, loopback rounds plus refused-
handshake and heap-neutrality checks) registered in `tests/testrunner.lpr`; the
acceptance run (`make test`, `make leaktest`, `make check-no-openssl`,
`make example`) is green and `openssl s_client` interop passes. Layer 4.
Dependencies: 14 (`tls.tlssocket`), 22 (TLS 1.2 server), 23 (TLS 1.3 server).
Milestone H, stage S4 of `docs/plan-server.md`.

## Goal

Expose the server over a real socket: a listener, an accept loop and a
per-connection session that runs the TLS 1.3 or TLS 1.2 handshake, plus an
OpenSSL-free HTTPS server example.

## File

`src/tls.tlsserversocket.pas`, `examples/https_server.pas`

## What to implement

- **Listener**: a `TInetServer`-based listener from FPC `ssockets`, an accept
  loop, and a `TTLSInetSocketTransport` adapter implementing `ITLSTransport`
  (the layer-3 servers stay transport-agnostic). Shipped as
  `TTLSServerSocketTransport` over the accepted socket — the client-side
  `TTLSInetSocketTransport` of task 14 stays for the client.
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

- [x] The example serves a request from `openssl s_client -tls1_2` and
      `-tls1_3` (skipped when the CLI is unavailable, never weakened): on
      Linux x86_64 with the CLI present it answers `GET /` with
      `HTTP/1.0 200 OK` reporting TLS 1.3 (`TLS_AES_128_GCM_SHA256`) and the
      TLS 1.2 fallback (`ECDHE-RSA`/`ECDHE-ECDSA-AES128-GCM-SHA256`) for RSA
      and ECDSA fixtures; `--tls13-only` against `-tls1_2` yields a fatal
      `protocol_version` alert and the listener keeps serving.
- [x] The library's own client connects over a real loopback socket and
      verifies the certificate chain (leaf + issuer) against a trust store
      built from the fixture CA; an untrusted CA is rejected.
- [x] A handshake failure sends an alert and leaves no open socket; sockets and
      sessions are closed on every error path (`make leaktest` green, including
      `TTLSServerSocketTests`).
- [x] `make check-no-openssl` green; the example builds with `make example`.

## References

- FPC `ssockets.pp` (`TInetServer`, `TInetSocket`); note the connect-timeout
  rounding pitfall recorded in `AGENTS.md`.
- OpenSSL reference: `programs/sserver.c` (behaviour to imitate, not code to
  reuse).
