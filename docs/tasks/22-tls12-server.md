# task 22 — TLS 1.2 server core (stage S2)

Status: implemented (Linux x86_64, FPC 3.2.2) — `src/tls.tls12server.pas`,
`tests/test_tls12server.pas` (41 tests); the acceptance run (`make test`,
`make leaktest`, `make check-no-openssl`) is recorded in `docs/progress.md`.
Layer 3. Dependencies: 12 (TLS 1.2 client), 21 (private-key import).
Milestone H, stage S2 of `docs/plan-server.md`.

## Goal

Implement the server side of the TLS 1.2 handshake and record layer, so that
`TTLS12Client` can complete a handshake against `TTLS12Server` over an
in-memory transport and exchange application data.

## File

`src/tls.tls12server.pas` (builders may stay in `tls.tls12` while the unit is
small enough; the state machine lives in its own unit either way).

## What to implement

- **Message builders**: `ServerHello` body (version, random, session id,
  suite, compression), `Certificate` body, `ServerKeyExchange` body for
  ECDHE (named curve) and DHE (params) plus the signature over
  `client_random || server_random || SignedParams` (RSA PKCS#1 v1.5 or ECDSA),
  `ServerHelloDone`, and the server `Finished` (`verify_data` from `tls.prf`).
- **Server key exchange**: generalise `TTLS12ECDHEClientKey` /
  `TTLS12DHEClientKey` into role-neutral ephemeral-key objects; generate the
  ephemeral pair from `tls.rand`; compute the premaster secret from the parsed
  `ClientKeyExchange` (RSA decryption, or the (EC)DHE shared secret).
- **Negotiation**: pick one suite from the ClientHello offer, restricted to the
  supported ECDHE/DHE + AEAD suites; pick a group and a signature scheme that
  match the server certificate; honour the extension methods (EMS); echo SNI;
  reject CBC, static-RSA, unknown versions and unknown groups with a
  `handshake_failure` alert and a typed `ETLS12Error`.
- **Downgrade sentinels**: when the deployment also serves TLS 1.3, append the
  TLS 1.2 / TLS 1.1 marker to the last 8 bytes of the ServerHello random
  (RFC 8446 §4.2.10).
- **`TTLS12Server`**: `Accept(ATransport)` runs the handshake (ClientHello →
  server flight → second client flight → verify client `Finished` → server
  `Finished`), then `Send`/`Recv`/`Shutdown` mirroring `TTLS12Client`.
  `verify_data` is compared in constant time. Client authentication
  (`CertificateRequest`) is deferred to stage S5 and is not requested here.
- The transport stays `ITLSTransport`; no socket or file access in layer 3.

## Acceptance criteria

- [x] `TTLS12Client ↔ TTLS12Server` over paired memory streams completes the
      handshake and exchanges application data for ECDHE-RSA and ECDHE-ECDSA
      with AES-GCM and with ChaCha20-Poly1305.
- [x] Key-block and `verify_data` values are the ones already pinned by the
      RFC 5246 tests; the server's `ServerKeyExchange` signature is verified by
      the existing client verifier **and** independently by
      `openssl dgst`/`openssl verify` on the fixture.
- [x] Boundary cases fail loudly: unsupported suite, truncated ClientHello,
      bad ClientKeyExchange, oversized record, unknown version, alert sent, no
      half-open session.
- [x] `make test` and `make leaktest` green; heap allocation-neutral across a
      handshake.

## References

- RFC 5246 §7.4 (handshake), §8.2 (key derivation), §7.4.3/§7.4.2
  (ServerKeyExchange, signature), RFC 8446 §4.2.10 (sentinels).
- OpenSSL reference: `ssl/t1_lib.c`, `ssl/handshake_server.c`,
  `ssl/tls12_both.c`.
