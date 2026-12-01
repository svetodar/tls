# AGENTS.md — working agreement for this repository

This file describes how work is done in the `tls` repository. It applies to
every contributor, human or automated agent, and is intentionally free of
details that belong to a particular development tool or harness.

## What this project is

A pure Free Pascal implementation of a **TLS client and a TLS server** and of
all the cryptographic primitives they need. The client is the primary product;
the server (milestone H, `docs/plan-server.md`) reuses the same primitives and
record/handshake plumbing. The library must stay free of external crypto
dependencies: no OpenSSL, no libcrypto, no other C library, no `openssl`
unit from FPC. Everything is implemented in Pascal, on top of the RTL and the
standard FPC packages only.

The single permitted exception is the Windows system certificate-store API
(`crypt32.dll`): `tls.certstore` uses it on Windows to enumerate the
installed `Root` and `CA` certificates. `crypt32.dll` is a system API, not a
crypto library — it only hands over certificate DER bytes; all parsing and
verification stays in pure Pascal — so it does not violate the rule above.
It is the only external call the library makes, and it is guarded by
`{$ifdef windows}`.

Primary target: **FPC 3.2.2**, plain object Pascal (`{$mode objfpc}{$H+}`), no
LCL/Lazarus dependency inside the library.

## Language

Technical English is the main language of this repository: documentation,
source comments, identifiers, test names, commit messages, issues and reviews.
Do not introduce other natural languages in code or docs.

## Layout and conventions

- `src/tls.<area>.pas` — one unit per area, named after the repository
  (for example `tls.bn.pas`, `tls.tls12.pas`). Unit names carry the `tls.`
  prefix so that they never collide with RTL/FCL units. No unit may be named
  after, or reference, a consuming application.
- `tests/test_<area>.pas` — fpcunit tests for the matching area, registered in
  `tests/testrunner.lpr`. Test class names are `<Area>Tests`.
- `tests/fixtures/` — certificates, DER vectors and the generator script.
  Key files (`*.key`) are git-ignored: regenerate them with `make fixtures`,
  never commit them.
- `tests/tools/` — standalone debugging programs; not part of the test run.
- `docs/tasks/NN-<name>.md` — one task spec per work item, with goal, inputs,
  outputs, acceptance criteria and references. Numbers are assigned once and
  never reused: 01–20 are the client milestones, 21–26 are the server stages
  (S1–S6 of `docs/plan-server.md`).
- `docs/plan.md` — the client plan and the task table; `docs/plan-server.md` —
  the server plan (milestone H). Both are the source of truth for scope, so a
  scope change must be reflected in them and in this file.
- `docs/` — design, plan, progress notes. Update the docs together with code
  that changes documented behaviour.

## Architecture rules

The library is layered bottom-up; a layer may only depend on layers below it:

```
[0] bn, rand, sha2 -> hmac, aes, chacha20
[1] rsa, ec, x25519, dh            (use [0])
[2] asn1 -> x509 -> certstore -> roottable -> roots
    privkey (uses [0], [1] and asn1/x509)
[3] prf, tls12, tls13              (use everything below)
    tls12server, tls13server       (server side, same layers as the clients)
[4] tlssocket (client), tlsserversocket (listener), host integration
```

- Protocol code must never talk to a socket or a file directly: `tls.tls12`
  uses the abstract `ITLSTransport` (`Read`/`Write`/`BytesAvailable`). Keep new
  protocol code transport-agnostic so it stays testable in memory.
- The library must not know about its consumers. No host-specific unit names,
  paths, messages or configuration.
- Both sides of TLS are in scope: the client (milestones D, E, F) and the
  server (milestone H, `docs/plan-server.md` — shipped: tasks 21–25 delivered
  `tls.privkey`, `tls.tls12server`, `tls.tls13server` and
  `tls.tlsserversocket`; task 26 is the docs stage). Renegotiation,
  TLS 1.0/1.1, CBC cipher suites and static-RSA key exchange stay out of
  scope, and so do PSK resumption, 0-RTT/early data, `NewSessionTicket`,
  `KeyUpdate`, HelloRetryRequest, mutual TLS (client certificates), ALPN
  enforcement and OCSP stapling. Unsupported suites, groups, schemes and
  versions must produce a clear error, never a silent misbehaviour.
- Server protocol code follows the same rule as the client: it speaks through
  `ITLSTransport` (`Accept(ATransport)`), never through a socket or a file, so
  a handshake is testable over paired memory streams. The listener lives in
  layer 4.

## Definition of done

1. `make test` passes (`./build.sh` is an equivalent convenience wrapper).
2. New behaviour is covered by tests that use *published* vectors
   (NIST/FIPS/SP 800-38A/38D, RFC 4231/8439, RFC 5246 and friends) or a
   documented independent reference. Never assert against the implementation's
   own output alone.
3. The end-to-end test may be skipped where the `openssl` CLI is unavailable,
   but it must pass where it is available — never delete or weaken it to get
   green. The same holds for the server interop tests driven by
   `openssl s_client`.
4. Server code is tested against the library's own client (in memory over
   paired transports and over a loopback socket) and against `openssl
   s_client`. Handshake signatures produced by the server (`ServerKeyExchange`,
   `CertificateVerify`) are checked by an independent reference
   (`openssl dgst`/`openssl verify` on fixtures), not only by our own verifier.
5. `make leaktest` stays green on the server paths: a handshake must leave the
   heap allocation-neutral.
6. Public API or layout changes are reflected in `docs/architecture.md`
   (and `docs/progress.md` when relevant).
7. Every source file starts with a comment block containing
   `SPDX-License-Identifier: Apache-2.0`.

## Crypto engineering rules

- Secret-dependent data must be compared in constant time; never branch on or
  log secret material. Test key material is the only exception: the generator
  keys in `tests/fixtures/` (git-ignored, rebuilt by `make fixtures`) and the
  throwaway keys that `tests/e2e_support.pas` creates in a private temporary
  directory for the end-to-end tests.
- Randomness comes from `tls.rand` only; never use `Random()`/`RandSeed` for
  key material, nonces or IVs.
- Server key material enters the library only through `tls.privkey`
  (PEM/PKCS#1/PKCS#8/SEC1 readers) and is handed to the server object as an
  object, never written back out: the library must not serialize a private key
  to disk, log it, or embed it in the executable. Server-side ephemeral
  (EC)DHE key pairs are generated from `tls.rand` and freed when the session
  ends. Malformed key input raises a typed `EKeyImportError`, never a partial
  key.
- Reject malformed input loudly: parsers (DER, X.509, handshake, records) must
  raise a typed error (`EASN1Error`, `EX509Error`, `ETLS12Error`, …) instead of
  returning partial data. Lengths and bounds are always validated before use.
- Keep record/handshake limits explicit (`TLSRecordMaxPayload` and friends) and
  test the boundary conditions (truncated, oversized, unknown type).

## Known FPC 3.2.2 pitfalls (keep in mind, they cost real debugging time)

- `+` is not overloaded for `TBytes` — use a helper such as `ASN1_BytesConcat`.
- There is no `System.HexToBytes`; write a local hex decoder in tests.
- A class property named `Length` shadows the global `Length()` inside that
  class — name such properties differently (`DataLength`).
- `PosEx` is not always available — use a local character search when needed.
- `TInetSocket.Create(host, port, ConnectTimeout, ...)` silently rounds the
  timeout down to whole seconds: fcl-net's `CheckSocketConnectTimeout`
  (ssockets.pp) does `tv_sec := Timeout div 1000` and then sets
  `tv_usec := 0`. Any value below 1000 ms therefore becomes a zero timeout and
  the connect fails at once with "Connection to host:port timed out" — pass at
  least 1000 (preferably 2000) ms.
- Units are compiled into `build/`; never commit build output, `*.o` or
  `*.ppu` files.

## How to work on a task

1. Read the matching spec in `docs/tasks/` and the relevant part of
   `docs/architecture.md`; for a server stage (tasks 21–26) also read the
   stage it belongs to in `docs/plan-server.md`.
2. Implement the unit (or the change) together with its tests.
3. Run `make test`; fix until green. Run `make leaktest` and
   `make check-no-openssl` when the change touches crypto or a new unit.
4. Update docs (task spec status, `docs/progress.md` notes, README unit table
   if a unit was added).
5. Keep commits focused: one task per commit, message in the imperative mood,
   describing behaviour rather than files touched.
