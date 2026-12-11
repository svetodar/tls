# Plan — TLS server (milestone H)

## Goal

Add a **TLS server** to the library: it accepts a connection over
`ITLSTransport`, performs the TLS 1.2 and TLS 1.3 handshakes as the server
side, and then exchanges application data over the encrypted channel. The
server reuses every existing primitive and the record/handshake plumbing of
`tls.tls12` / `tls.tls13`; it stays transport-agnostic and testable in
memory, and stays free of external crypto dependencies.

## Scope change

Server mode was declared **out of scope** in `AGENTS.md` and `docs/plan.md`;
it is now adopted as milestone H and both files describe it (stage S0, done
2026-11-24). The server keeps the existing rules: client-side-only assumptions
are lifted, but renegotiation, TLS 1.0/1.1, CBC and static-RSA suites stay
out of scope; unsupported requests must fail loudly, never silently.

## What already exists (reuse inventory)

| Area | Existing | Server reuse |
| --- | --- | --- |
| Transport | `ITLSTransport`, `TTLSStreamTransport` | server talks through it; tests use paired memory streams |
| Record layer 1.2 | `EncodeTLSRecord`, `ReadTLSRecord`, `WriteTLSRecord`, `WriteTLSFragmented` | both directions |
| AEAD 1.2 | `TLSAEADEncryptFragment` / `TLSAEADDecryptFragment`, nonce/AAD helpers | both directions |
| Handshake framing | `TTLSHandshakeBuffer` (transcript), flight read/write | both directions |
| ClientHello | `ParseTLS12ClientHello`, `TLS12SignatureSchemeSupported`, extension decoders | server parses it |
| Server flight | parsers only (ServerHello, Certificate, SKE) | **builders missing** |
| ClientKeyExchange | `ParseTLS12ClientKeyExchange` | server parses it |
| ECDHE/DHE keys | `TTLS12ECDHEClientKey`, `TTLS12DHEClientKey`, `tls.ec`, `tls.dh`, `tls.x25519` | server-side ephemeral keys (rename/generalise) |
| Key schedule 1.2 | `tls.prf` (master secret, EMS, key block, verify_data) | direction-agnostic, reuse |
| Key schedule 1.3 | HKDF, `TLS13DeriveKeySchedule`, traffic secrets, record keys | direction-agnostic, reuse |
| Record layer 1.3 | `TLS13ProtectRecordFragment` / `TLS13UnprotectRecordFragment`, inner plaintext | both directions |
| CertificateVerify | verification only + context strings | **signing missing** (`tls.rsa.SignPSS`, `tls.ec.ECDSASign` exist) |
| Certificates | `tls.x509` parse, `tls.certstore` verify, `tls.asn1` DER encoder | serve a cert chain; sign handshake messages |
| Alerts | encode/decode, read/write | server sends alerts |
| Socket layer | `tls.tlssocket` (client `Connect`) | **listener/accept missing** |

## What is missing (gap analysis)

1. **Private-key import.** `tls.rsa` parses public keys only; there is no
   PEM/PKCS#1/PKCS#8/SEC1 private-key reader. The server needs its key.
2. **Server-side message builders**: TLS 1.2 ServerHello, Certificate,
   ServerKeyExchange (+ signature), ServerHelloDone; TLS 1.3 ServerHello,
   EncryptedExtensions, Certificate (1.3 format), CertificateVerify
   (signature), Finished.
3. **Server-side key exchange**: generate the ephemeral (EC)DHE key pair,
   compute the premaster / shared secret from the peer's public value,
   sign SKE / CertificateVerify with the server key.
4. **Negotiation logic**: cipher-suite selection, group selection, signature
   scheme selection, version negotiation (`supported_versions`), EMS,
   TLS 1.3 downgrade sentinels in the TLS 1.2 ServerHello random
   (RFC 8446 §4.2.10).
5. **Server state machines**: `TTLS12Server`, `TTLS13Server`.
6. **Server socket integration**: listening socket, accept, per-connection
   session, configuration (cert chain + key).
7. **Interop tests**: client↔server in memory, over a real socket, and
   against `openssl s_client` as the independent reference.

## Stages

### S0 — Scope and docs alignment (no code)

- Update `AGENTS.md` and `docs/plan.md`: move server mode from
  "out of scope" into scope, keeping the other exclusions (renegotiation,
  TLS 1.0/1.1, CBC, static-RSA, PSK resumption, 0-RTT, HelloRetryRequest,
  mutual TLS, ALPN enforcement). **Done** (2026-11-24).
- Add this plan and task specs `docs/tasks/21…26` (one per stage below).
  **Done** (2026-11-24).
- **Done when**: docs describe the server scope and the task specs exist.

### S1 — Key material import (layer 1/2) — task 21

- New unit `tls.privkey`: PEM reader + DER parsing of
  `PKCS#1 RSAPrivateKey`, `PKCS#8` (RSA and EC), SEC1 `ECPrivateKey`;
  returns `TRSAKey` (with `D/P/Q`) or a `TECKeypair` for P-256/P-384.
  Reuses `tls.asn1`, `tls.x509` OID logic, `tls.certstore` PEM/base64 path.
  Malformed input raises a typed error (`EKeyImportError`), never partial
  keys.
- Optional (same task, separate commit): self-signed certificate generation
  via the `tls.asn1` encoder for fixtures only; not part of the library API
  surface beyond a test helper.
- Tests: openssl-generated fixture keys (RSA 2048, P-256, P-384, PKCS#8
  variants) parsed and matched against published modulus/public-point
  values; sign/verify round-trip; truncated/garbage PEM rejected loudly.
- **Done when**: fixtures load, published values match, `make test` green.
- **Done** (2026-11-24): shipped as `src/tls.privkey.pas` with
  `tests/test_privkey.pas` (`TPrivKeyTests`, 16 cases). openssl-generated
  RSA 2048, P-256 and P-384 keys in PEM, PKCS#1, PKCS#8 and SEC1 forms parse
  to the published modulus/public-point values, sign/verify round-trips pass,
  and malformed or truncated input raises a typed `EKeyImportError` instead of
  a partial key.

### S2 — TLS 1.2 server core (layer 3) — task 22

- Builders in `tls.tls12` (or a new `tls.tls12server` unit if the unit grows
  too large): ServerHello body, Certificate message body, ServerKeyExchange
  body (ECDHE named-curve / DHE params) + signature over
  `client_random || server_random || SignedParams` (RSA PKCS#1 v1.5 /
  ECDSA), ServerHelloDone, server Finished.
- Server key exchange: generalise the existing ECDHE/DHE key classes into
  role-neutral ephemeral-key objects; compute the premaster secret from the
  parsed ClientKeyExchange.
- Negotiation: pick a suite from the ClientHello offer (only the supported
  ECDHE/DHE + AEAD suites), pick the group and signature scheme compatible
  with the server certificate, honour EMS, echo/handle SNI, reject CBC and
  static-RSA offers with `handshake_failure`, reject unknown versions.
- Downgrade sentinels: if the deployment also speaks TLS 1.3, append the
  RFC 8446 §4.2.10 TLS 1.2/1.1 marker to the ServerHello random.
- `TTLS12Server`: `Accept(ATransport)` runs the full handshake (parse
  ClientHello → flight → parse second flight → verify client Finished →
  send server Finished), then `Send`/`Recv`/`Shutdown` mirroring
  `TTLS12Client`. Optional `ClientTrustStore` for client-auth is deferred
  to S5.
- Tests: in-memory handshake against the existing `TTLS12Client` (interop
  with an already-published-vector implementation is the reference);
  key-block / verify_data values already pinned by RFC 5246 tests;
  boundary cases: unsupported suite, truncated ClientHello, bad
  ClientKeyExchange, oversized records, alert on failure.
- **Done when**: `TTLS12Client ↔ TTLS12Server` over memory streams
  exchanges application data for ECDHE-RSA and ECDHE-ECDSA AES-GCM and
  ChaCha20-Poly1305 suites.
- **Done** (2026-11-25): shipped as `src/tls.tls12server.pas` with
  `tests/test_tls12server.pas` (`TTLS12ServerTests`, 41 cases).
  `TTLS12Client ↔ TTLS12Server` over memory streams exchange application data
  for ECDHE-RSA and ECDHE-ECDSA AES-GCM and ChaCha20-Poly1305 suites, EMS and
  the RFC 8446 §4.2.10 downgrade sentinel are pinned, `ServerKeyExchange`
  signatures are checked by the client verifier and by `openssl dgst`, and the
  refusals (CBC, static-RSA, unknown suite/version, truncated ClientHello, bad
  ClientKeyExchange, oversized records) fail with typed errors and alerts.

### S3 — TLS 1.3 server core (layer 3) — task 23

- Builders in `tls.tls13` (or `tls.tls13server`): ServerHello body
  (`supported_versions`, `key_share`), EncryptedExtensions, Certificate
  (1.3 entry format), CertificateVerify signature (ECDSA P-256/P-384,
  RSA-PSS SHA-256 over the server context string), server Finished.
- Handshake flow: parse ClientHello (with `key_share`), select suite/group,
  derive handshake keys, send ServerHello in plaintext then the encrypted
  flight (EncryptedExtensions, Certificate, CertificateVerify, Finished),
  verify client Finished, switch to application keys. Reuse
  `TLS13DeriveKeySchedule` and the record layer unchanged.
- Version negotiation (decided 2026-11-25). `TTLS13Server` reads the
  ClientHello through a private recording/replay `ITLSTransport` wrapper and
  decides from `supported_versions` (extension 43):
  - `0x0304` offered — TLS 1.3 path, never downgraded, even when the client
    also offers TLS 1.2; a missing/incompatible `key_share` or an unsupported
    suite/group/scheme is `handshake_failure` (HRR stays out of scope).
  - `0x0304` absent (extension missing or only lower versions) and a fallback
    server is configured — the bytes already consumed for the ClientHello are
    replayed to that `TTLS12Server`, which completes the S2 handshake on the
    same transport; `TTLS13Server` then delegates
    `Send`/`Recv`/`Shutdown`/`Close` and reports `FallbackUsed`. Before
    delegating it sets `TLS12Fallback.SupportsTLS13 := True`, so the TLS 1.2
    ServerHello random carries the RFC 8446 §4.2.10 `DOWNGRD\x01` sentinel.
  - `0x0304` absent and no fallback configured — plaintext fatal
    `protocol_version` alert and `ETLS13Error`; never a silent downgrade.
  The fallback is a caller-configured, caller-owned `TTLS12Server` exposed as
  `TTLS13Server.TLS12Fallback`. Injecting it keeps one private-key object per
  server and avoids duplicating or transferring key ownership; a TLS 1.3-only
  deployment leaves it nil. Layer 4 (S4) only wires the property and does not
  sniff ClientHellos itself.
- HelloRetryRequest: **not implemented** in this milestone — a missing or
  incompatible client `key_share` is rejected with a clear `ETLS13Error`
  and a `handshake_failure` alert, never a silent second ClientHello.
- `TTLS13Server`: `Accept`/`Send`/`Recv`/`Shutdown`, mirroring
  `TTLS13Client`. Post-handshake `KeyUpdate` and `NewSessionTicket` are out
  of scope; incoming `NewSessionTicket`/`KeyUpdate` from a client are
  rejected loudly.
- Tests: in-memory against `TTLS13Client` for all three AEAD suites and
  X25519/P-256/P-384 groups; CertificateVerify signatures verified by the
  existing client verifier and by `openssl dgst`/`openssl verify` on
  fixtures; HRR rejection, unknown suite/group/scheme rejection, malformed
  inner plaintext, sequence-number boundary.
- **Done when**: 1-RTT handshake succeeds client↔server for
  TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and
  TLS_CHACHA20_POLY1305_SHA256.
- **Done** (2026-11-25): shipped as `src/tls.tls13server.pas` with
  `tests/test_tls13server.pas` (`TTLS13ServerTests`, 26 cases). Every builder
  is parsed back with `tls.tls13`'s own parsers, all nine suite × group
  handshakes run against `TTLS13Client`, `CertificateVerify` passes the client
  verifier and independently `openssl dgst`, and the refusals (HRR conditions,
  unknown suite/group/scheme, malformed inner plaintext, truncated and
  oversized ClientHello, unprotected alert, post-handshake
  `KeyUpdate`/`NewSessionTicket`, sequence-number boundary) plus the TLS 1.2
  fallback with its downgrade sentinel are pinned. `make test`,
  `make leaktest` and `make check-no-openssl` are green.

### S4 — Server socket integration (layer 4) — task 24

- New unit `tls.tlsserversocket` (or an accept-side handler added to
  `tls.tlssocket`): a listener over FPC `ssockets.TInetServer`, an accept
  loop, and a `TTLSServerSession` that wraps `TTLS12Server`/`TTLS13Server`
  on a `TTLSInetSocketTransport`-style adapter. Version selection per
  connection is the S3 property: bind a configured `TTLS12Server` to
  `TTLS13Server.TLS12Fallback`; the listener does not sniff ClientHellos.
- Configuration: certificate chain and private key from PEM files or from
  memory (via S1), optional SNI host, optional ALPN (advertise only).
- Single-threaded accept loop first; concurrency stays a host concern.
- Example: `examples/https_server.pas` serving a fixed GET response over
  TLS 1.2 and 1.3.
- **Done when**: the example serves a real `openssl s_client` request and
  the library's own client over a real socket.
- **Done** (2026-11-25): shipped as `src/tls.tlsserversocket.pas` with
  `tests/test_tlsserversocket.pas` (`TTLSServerSocketTests`, 15 cases). The
  listener wraps `TTLS13Server` over a `TTLSInetServer` adapter, binds a
  configured `TTLS12Server` to `TTLS13Server.TLS12Fallback` (no ClientHello
  sniffing in layer 4), and `examples/https_server.pas` serves a fixed GET
  response to `openssl s_client` and to the library's own client over a real
  socket.

### S5 — Interop and end-to-end tests — task 25

- Test suite: server driven by `openssl s_client -tls1_2` and
  `-tls1_3` (skipped when the `openssl` CLI is unavailable, never weakened),
  covering RSA and ECDSA server keys, all supported suites/groups,
  SNI, EMS, and a clean `close_notify`.
- Client↔server over a real loopback socket; multi-record application data
  (100 kB in small chunks), like the existing socket tests.
- `make leaktest` covers the server paths; heap stays allocation-neutral
  across a handshake.
- Optional follow-ups tracked separately (not blocking): mutual TLS
  (CertificateRequest + client chain verification), TLS 1.3
  NewSessionTicket/PSK resumption, HelloRetryRequest, ALPN enforcement.
- **Done when**: interop tests pass wherever `openssl` is available.
- **Done** (2026-11-26): shipped as `tests/test_server_e2e.pas`
  (`TServerE2ETests`, 61 cases) — the listener is driven by `openssl s_client`
  for TLS 1.3 and TLS 1.2 with RSA and ECDSA server keys, `openssl verify`
  and `openssl dgst` check the handshake signatures, the library's own client
  runs over a loopback socket with multi-record application data, and
  `make leaktest` stays allocation-neutral on the server paths.

### S6 — Docs and API surface — task 26

- Update `docs/architecture.md` (new units, layer diagram, data-flow
  section for the server), `docs/progress.md` (milestone H notes),
  `README.md` unit table, task-spec statuses.
- **Done when**: docs match the shipped API.
- **Done** (2026-12-01): docs brought in line with the shipped API —
  `docs/architecture.md` lists `tls.privkey`, `tls.tls12server`,
  `tls.tls13server` and `tls.tlsserversocket` with their dependencies and the
  accept→handshake→data→`close_notify` flow, `docs/progress.md` records the
  milestone-H test counts and independent references, `README.md`,
  `docs/plan.md` and `AGENTS.md` describe the server as shipped, and the task
  specs 21–26 are marked done.

### S7 — HTTP layer (layer 4) — task 27

- New units `tls.httpcore` (transport-agnostic HTTP/1.1 request parsing and
  response building over `ITLSTransport`-style read/write, so it is testable
  in memory) and `tls.httpserver` (listener + per-connection handler on top
  of `tls.tlsserversocket`).
- Request parsing: request line, headers, body strictly by `Content-Length`.
  Explicit scope narrowing: **chunked transfer-encoding, multipart bodies,
  pipelining, CONNECT and upgrade (including WebSocket) are not supported** —
  such requests are rejected loudly with `501 Not Implemented` / a typed
  error, never parsed or half-handled. Only `Content-Length` bodies are
  accepted.
- Response building: status line, headers, body, keep-alive vs `Connection:
  close`, with the library enforcing size limits on the request line, headers
  and body.
- `examples/https_server.pas` is migrated from its hand-rolled request
  sniffing to `tls.httpserver`; a fixed-GET example keeps working against
  `openssl s_client`.
- **Done when**: `make test` green, the example serves a real
  `openssl s_client` GET, and the refused cases (chunked, CONNECT, upgrade,
  pipelining) produce clear errors.

## Task mapping

| # | File | Stage | Depends on |
| --- | --- | --- | --- |
| 21 | `21-server-key-import.md` | S1 | 06, 07, 09, 10 |
| 22 | `22-tls12-server.md` | S2 | 12, 21 |
| 23 | `23-tls13-server.md` | S3 | 13, 22 |
| 24 | `24-server-socket.md` | S4 | 14, 22, 23 |
| 25 | `25-server-e2e.md` | S5 | 24 |
| 26 | `26-server-docs.md` | S6 | 21–25 |
| 27 | `27-http-server.md` | S7 | 24, 25 |

Task numbers continue the client sequence: 01–20 are taken (20 is the Russian
Trusted Root CA anchor), so the server stages are 21–26, and 27 is the
first task beyond the S0–S6 milestone (the S7 HTTP layer).

## Scope narrowing (S7 / task 27)

The HTTP layer is deliberately minimal. Supported: HTTP/1.1 requests with a
`Content-Length` body only, a small set of methods, and library-built
responses with keep-alive. **Not supported (rejected loudly, never
silently): chunked transfer-encoding, multipart bodies, request
pipelining, CONNECT, and upgrade (including WebSocket).** Only
`Content-Length`-framed messages are parsed; anything else fails with a
typed error or `501`.

## Out of scope (for this milestone)

- Renegotiation; TLS 1.0/1.1; CBC and static-RSA suites (rejected loudly).
- PSK resumption, 0-RTT/early data, NewSessionTicket, KeyUpdate.
- HelloRetryRequest (rejected explicitly).
- Client certificate authentication (mutual TLS) — tracked as a follow-up.
- ALPN enforcement beyond advertising; OCSP stapling.
- Multi-threaded accept / production server plumbing (host concern).

## Risks

- **Server signing correctness.** SKE and CertificateVerify signatures must
  match the RFC byte-for-byte; mitigation: verify them with the existing
  client code and with `openssl verify`/`dgst` on fixtures.
- **Downgrade protection.** The TLS 1.2 random sentinels are easy to miss;
  test them explicitly when the deployment offers both versions.
- **Timing side channels.** Finished/verify_data comparison stays
  constant-time on the server too; never branch on secret key material.
- **Scope creep.** Keep resumption/HRR/mutual TLS out; each becomes its own
  later task rather than bloating S2/S3.

## Definition of done (milestone H)

1. `make test` and `make leaktest` pass; `make check-no-openssl` stays green.
2. Server↔client interop passes in memory and over a socket; `openssl
   s_client` interop passes where the CLI is available.
3. New behaviour is tested against published vectors or an independent
   reference, never only against the implementation's own output.
4. `AGENTS.md`, `docs/plan.md`, `docs/architecture.md`, `docs/progress.md`
   and the README reflect the new scope and API.
