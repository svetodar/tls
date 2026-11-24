# task 25 — server interop and end-to-end tests (stage S5)

Status: planned. Layer 4 (tests). Dependencies: 24 (server socket), 16 (the
existing E2E harness, `tests/e2e_support.pas`). Milestone H, stage S5 of
`docs/plan-server.md`.

## Goal

Prove the server against an independent reference: `openssl s_client`, the
library's own client over a real socket, and paired memory transports.

## File

`tests/test_tls12_server.pas`, `tests/test_tls13_server.pas`,
`tests/test_server_e2e.pas`, extended `tests/e2e_support.pas`,
`tests/testrunner.lpr`

## What to implement

- **In-memory suites**: client↔server over paired memory streams for every
  supported suite and group, plus the rejection cases from tasks 22 and 23.
- **Loopback suite**: the library client against the library server on a real
  socket, including multi-record application data (100 kB in small chunks) and
  a clean `close_notify`.
- **`openssl s_client` suite**: `-tls1_2` and `-tls1_3` against the library
  server with RSA and ECDSA server keys, all supported suites/groups, SNI, EMS
  and a clean close. Skipped when the CLI is unavailable — never deleted or
  weakened to get green.
- **Fixtures**: server keys and certificates generated for the run by
  `tests/e2e_support.pas` in a private temporary directory (throwaway keys,
  git-ignored), or by `make fixtures` for the pinned cases.
- **Leak checks**: the server suites run under `make leaktest` and must leave
  the heap allocation-neutral across a handshake.

## Acceptance criteria

- [ ] `make test` green with the new suites registered in
      `tests/testrunner.lpr`.
- [ ] `openssl s_client` interop passes for TLS 1.2 and TLS 1.3 wherever the
      CLI is available; the skip path is explicit and reported.
- [ ] Server signatures produced during the interop runs are verified by
      `openssl verify`/`openssl dgst`, not only by our own verifier.
- [ ] `make leaktest` green on the server suites.

## Out of scope for this task

Mutual TLS (`CertificateRequest` + client chain verification), TLS 1.3
`NewSessionTicket`/PSK resumption, HelloRetryRequest and ALPN enforcement are
tracked as separate later tasks, not as blockers here.

## References

- RFC 5246 §7, RFC 8446 §4; the existing pinned vectors in
  `tests/test_tls12.pas` / `tests/test_tls13.pas` stay the key-schedule
  reference.
