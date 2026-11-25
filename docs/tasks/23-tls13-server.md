# task 23 — TLS 1.3 server core (stage S3)

Status: implemented (Linux x86_64, FPC 3.2.2) — `src/tls.tls13server.pas`,
`tests/test_tls13server.pas` (26 tests); the acceptance run (`make test`,
`make leaktest`, `make check-no-openssl`) is green. Layer 3. Dependencies: 13
(TLS 1.3 client), 22 (TLS 1.2 server, for version fallback). Milestone H,
stage S3 of `docs/plan-server.md`.

## Goal

Implement the server side of the TLS 1.3 1-RTT handshake, reusing the existing
HKDF key schedule and AEAD record layer unchanged, so that `TTLS13Client`
completes a handshake against `TTLS13Server`.

## File

`src/tls.tls13server.pas` (builders may stay in `tls.tls13` while the unit is
small enough).

## What to implement

- **Message builders**: `ServerHello` body (legacy version, random, suite,
  `supported_versions`, `key_share`), `EncryptedExtensions`, `Certificate` in
  the TLS 1.3 entry format, `CertificateVerify` (ECDSA P-256/P-384 or
  `rsa_pss_rsae_sha256` over the `tls13 server certificate verify` context
  string), and the server `Finished`.
- **Handshake flow**: parse `ClientHello` (with `key_share`), select suite and
  group, derive handshake keys with `TLS13DeriveKeySchedule`, send `ServerHello`
  in plaintext, then the encrypted flight (EncryptedExtensions, Certificate,
  CertificateVerify, Finished), verify the client `Finished`, switch to
  application keys. Record protection reuses
  `TLS13ProtectRecordFragment`/`TLS13UnprotectRecordFragment` and the inner
  plaintext encoding.
- **Version negotiation** (decided 2026-11-25): `Accept` reads the
  `ClientHello` through a private recording/replay `ITLSTransport` wrapper.
  `supported_versions` containing `0x0304` selects the TLS 1.3 path and is
  never downgraded. Without `0x0304` a caller-supplied, caller-owned
  `TLS12Fallback: TTLS12Server` receives the replayed ClientHello and finishes
  the task 22 handshake on the same transport (with `SupportsTLS13 := True`,
  so the RFC 8446 §4.2.10 `DOWNGRD\x01` sentinel is written); `Send`/`Recv`/
  `Shutdown`/`Close` then delegate to it and `FallbackUsed` reports TLS 1.2.
  With no fallback configured the server refuses with a plaintext fatal
  `protocol_version` alert and `ETLS13Error`. A missing/incompatible
  `key_share` after a 1.3 offer is `handshake_failure` and never triggers the
  fallback.
- **HelloRetryRequest**: not implemented. A missing or incompatible client
  `key_share` is rejected with a typed `ETLS13Error` and a `handshake_failure`
  alert — never a silent second ClientHello.
- **`TTLS13Server`**: `Accept`/`Send`/`Recv`/`Shutdown` mirroring
  `TTLS13Client`. Post-handshake `KeyUpdate` and `NewSessionTicket` are out of
  scope; such messages from a client are rejected loudly. Client `Finished` is
  compared in constant time.

## Acceptance criteria

- [x] 1-RTT handshake succeeds `TTLS13Client ↔ TTLS13Server` for
      `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
      `TLS_CHACHA20_POLY1305_SHA256`, over X25519, P-256 and P-384.
- [x] The server `CertificateVerify` is verified by the existing client
      verifier and independently by `openssl dgst`/`openssl verify`; the
      traffic secrets of the run match the RFC 8448 trace method already used
      by the client tests.
- [x] Rejections are explicit: HelloRetryRequest conditions, unknown suite /
      group / signature scheme, malformed inner plaintext, sequence-number
      boundary, oversized record.
- [x] `make test` and `make leaktest` green.

## References

- RFC 8446 §4.1.4/§4.2 (ServerHello, key_share), §4.3
  (EncryptedExtensions), §4.4.2/§4.4.3 (Certificate, CertificateVerify),
  §7.1 (HKDF labels), §5.3/§5.4 (record protection, key update).
- OpenSSL reference: `ssl/tls13_both.c`, `ssl/tls13_enc.c`,
  `ssl/handshake_server.c`.
