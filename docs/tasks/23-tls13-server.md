# task 23 — TLS 1.3 server core (stage S3)

Status: planned. Layer 3. Dependencies: 13 (TLS 1.3 client), 22 (TLS 1.2
server, for version fallback). Milestone H, stage S3 of `docs/plan-server.md`.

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
- **Version negotiation**: honour `supported_versions`; offer TLS 1.3; when the
  deployment also serves TLS 1.2, fall back to task 22 including the downgrade
  sentinels.
- **HelloRetryRequest**: not implemented. A missing or incompatible client
  `key_share` is rejected with a typed `ETLS13Error` and a `handshake_failure`
  alert — never a silent second ClientHello.
- **`TTLS13Server`**: `Accept`/`Send`/`Recv`/`Shutdown` mirroring
  `TTLS13Client`. Post-handshake `KeyUpdate` and `NewSessionTicket` are out of
  scope; such messages from a client are rejected loudly. Client `Finished` is
  compared in constant time.

## Acceptance criteria

- [ ] 1-RTT handshake succeeds `TTLS13Client ↔ TTLS13Server` for
      `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
      `TLS_CHACHA20_POLY1305_SHA256`, over X25519, P-256 and P-384.
- [ ] The server `CertificateVerify` is verified by the existing client
      verifier and independently by `openssl dgst`/`openssl verify`; the
      traffic secrets of the run match the RFC 8448 trace method already used
      by the client tests.
- [ ] Rejections are explicit: HelloRetryRequest conditions, unknown suite /
      group / signature scheme, malformed inner plaintext, sequence-number
      boundary, oversized record.
- [ ] `make test` and `make leaktest` green.

## References

- RFC 8446 §4.1.4/§4.2 (ServerHello, key_share), §4.3
  (EncryptedExtensions), §4.4.2/§4.4.3 (Certificate, CertificateVerify),
  §7.1 (HKDF labels), §5.3/§5.4 (record protection, key update).
- OpenSSL reference: `ssl/tls13_both.c`, `ssl/tls13_enc.c`,
  `ssl/handshake_server.c`.
