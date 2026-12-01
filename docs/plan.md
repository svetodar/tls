# Plan — TLS client and cryptographic primitives in pure Free Pascal

## Goal

Provide a self-contained **TLS client** and every cryptographic primitive it
needs, implemented in pure Free Pascal and free of external crypto
dependencies. No OpenSSL, no `libcrypto`, no FPC `openssl`/`opensslsockets`
units: hashing, symmetric and asymmetric cryptography, certificate parsing,
chain verification and the TLS protocol itself live in this repository.

The result is an HTTPS-capable client that works in environments where OpenSSL
is absent, outdated (FPC 3.2.2's `openssl` unit does not know OpenSSL 3.x) or
undesirable.

The same primitives and record/handshake plumbing then serve a **TLS server**
(milestone H). The server is planned separately in
[`plan-server.md`](plan-server.md); this file keeps the client plan and the
shared task numbering.

## Scope

In scope:

1. **Primitives (layer 0):** arbitrary-precision integers (BN), a CSPRNG,
   SHA-256/384/512 + HMAC, AES (CBC, GCM), ChaCha20-Poly1305, and the TLS PRF.
2. **Asymmetric crypto (layer 1):** RSA (PKCS#1 v1.5, PSS, RSAES),
   EC (NIST P-256/P-384, ECDHE, ECDSA), X25519 (Curve25519), finite-field
   DH (DHE).
3. **Certificates and keys (layer 2):** ASN.1/DER parser, X.509 v3 parsing,
   trust store and chain/signature/validity verification, with trust anchors
   taken from an explicit store, from a root bundle embedded in the executable
   or, on Windows, from the system certificate store; plus private-key import
   (PEM, PKCS#1, PKCS#8, SEC1) for the server side.
4. **TLS (layer 3):** TLS 1.2 and TLS 1.3 clients (record layer, handshake,
   AEAD cipher suites) and the matching server side of both versions — message
   builders, negotiation and record protection in both directions.
5. **Integration (layer 4):** a client socket handler compatible with FPC
   `sslsockets`, an OpenSSL-free HTTPS example, and a server listener with an
   HTTPS server example.

Out of scope: renegotiation, TLS 1.0/1.1, CBC cipher suites and static-RSA key
exchange (only ephemeral key exchange with AEAD is supported), PSK resumption,
0-RTT/early data, `NewSessionTicket`, `KeyUpdate`, HelloRetryRequest, mutual
TLS (client certificates), ALPN enforcement beyond advertising, OCSP stapling,
PKCS#12/CMS, and certificate generation as a library API — self-signed
certificates exist only as test fixtures.

## Architecture

Layers, bottom-up; each layer depends only on the ones below it:

```
[0] bn, rand, sha2 -> hmac, aes, chacha20
[1] rsa, ec, x25519, dh            (use [0])
[2] asn1 -> x509 -> certstore -> roottable -> roots; privkey
    (verification uses [1] and sha2; privkey uses asn1/x509 and [1])
[3] prf, tls12, tls13              (use everything below)
    tls12server, tls13server       (server side, same dependencies)
[4] tlssocket (client), tlsserversocket (listener), host integration
```

- **Layer 0 (primitives):** independent of each other except HMAC → SHA-2.
- **Layer 1 (asymmetric):** RSA, EC, X25519 and DH; depend on BN and the CSPRNG.
- **Layer 2 (certificates and keys):** ASN.1 → X.509 → chain verification, the
  embedded root table, and private-key import for the server.
- **Layer 3 (TLS):** TLS 1.2/1.3 clients and servers; depend on all primitives
  and verification. Both sides speak through `ITLSTransport`, so a handshake is
  testable over paired memory streams.
- **Layer 4 (integration):** the client socket layer, the server listener and
  their consumers.

See [`architecture.md`](architecture.md) for the unit-by-unit breakdown.

## Work items

Each work item has a specification in [`docs/tasks/`](tasks/):

| # | File | Layer | Depends on |
| --- | --- | --- | --- |
| 01 | `01-bn.md` | 0 | — |
| 02 | `02-rand.md` | 0 | — |
| 03 | `03-sha2.md` | 0 | — |
| 04 | `04-aes.md` | 0 | — |
| 05 | `05-chacha20.md` | 0 | — |
| 06 | `06-rsa.md` | 1 | 01, 02, 03 |
| 07 | `07-ec.md` | 1 | 01, 02, 03 |
| 08 | `08-dh.md` | 1 | 01, 02, 03 |
| 09 | `09-asn1.md` | 2 | — |
| 10 | `10-x509.md` | 2 | 09 |
| 11 | `11-certverify.md` | 2 | 03, 06, 07, 10 |
| 12 | `12-tls12.md` | 3 | 01–11 |
| 13 | `13-tls13.md` | 3 | 01–11, 12 |
| 14 | `14-tlssocket.md` | 4 | 12 (13) |
| 15 | `15-http.md` | 4 | 14 |
| 16 | `16-e2e.md` | 4 | 15 |
| 17 | `17-x25519.md` | 1 | 01, 02 |
| 18 | `18-windows-default-cert-store.md` | 2, 4 | 10, 11, 14 |
| 19 | `19-embedded-roots.md` | 2 | 03, 10, 11 |
| 20 | `20-russian-trusted-root-ca.md` | 2 | 10, 11, 19 |
| 21 | `21-server-key-import.md` | 1, 2 | 06, 07, 09, 10 |
| 22 | `22-tls12-server.md` | 3 | 12, 21 |
| 23 | `23-tls13-server.md` | 3 | 13, 22 |
| 24 | `24-server-socket.md` | 4 | 14, 22, 23 |
| 25 | `25-server-e2e.md` | 4 | 24 |
| 26 | `26-server-docs.md` | docs | 21–25 |

Tasks 21–26 are milestone H (the server); they correspond to stages S1–S6 of
[`plan-server.md`](plan-server.md), which holds the gap analysis and the
acceptance criteria for the whole milestone.

## Milestones

- **A — primitives (01–05).** Layer 0 complete and covered by
  NIST/FIPS/SP 800-38A/38D and RFC test vectors. No network involved.
- **B — asymmetric crypto (06–08).** RSA, EC and DH complete, verified with
  published vectors (signatures, ECDH).
- **C — certificates (09–11).** ASN.1/X.509 parse real certificates; chain
  verification works with test CAs.
- **D — TLS 1.2 (12).** Client handshake and record layer; data can be
  exchanged with a real TLS server (`openssl s_server`, `stunnel` or a mock).
- **E — integration (14–16).** A complete HTTPS client works without system
  OpenSSL; end-to-end tests run against a local server. **Done.**
- **F — TLS 1.3 (13, 17).** Client-side TLS 1.3 with the 1-RTT handshake,
  HKDF key schedule, AEAD record layer and the X25519, secp256r1 and
  secp384r1 groups; interoperates with `openssl s_server -tls1_3` (all
  three mandatory cipher suites). **Done** (2026-10-12; X25519 added in the
  wip merge, 2026-10-16).

- **G — trust sources (18, 19, 20).** On Windows the system `Root`/`CA` store is
  the default trust source (`crypt32.dll`, the only external call the library
  makes), and a SHA-256-checked bundle of the Mozilla roots is linked into the
  executable instead of being read from a PEM file next to it. The file-based
  `LoadPEM`/`LoadBundle` path is unchanged. Anchors that are not in the
  certifi snapshot are added as `certs/extra/*.pem` and merged by
  `tools/rootsgen --extra` into the same table (task 20; the Russian Trusted
  Root CA is the first such anchor, `count` = 121), so the snapshot stays a
  verbatim upstream copy and the embedded table stays the single trust source.
  **Done** (2026-10-22; extra anchors added 2026-11-17) on the Windows FPC
  3.2.2 target. Two stages are tracked separately and are not part of these
  commits: the Linux verification run (`make roots` with the Linux `fpcres`,
  then `make test`/`make leaktest`) and the integration into the consuming
  `subag` project (bump `deps/tls`, make `EmbeddedRoots` the default trust
  source, drop the "put ca-bundle.pem next to the program" message) — see
  `docs/tasks/19-embedded-roots.md`, *Follow-up stages*.
- **H — TLS server (21–26).** The server side of TLS 1.2 and TLS 1.3: private
  key import (`tls.privkey`), handshake message builders and negotiation, the
  server state machines (`TTLS12Server`, `TTLS13Server`) over `ITLSTransport`,
  a layer-4 listener with an HTTPS server example, and interop with
  `openssl s_client`. Planned in [`plan-server.md`](plan-server.md), stage per
  stage: S1 keys (**Done** 2026-11-24, task 21), S2 TLS 1.2 (**Done** 2026-11-25,
  task 22), S3 TLS 1.3 (**Done** 2026-11-25, task 23), S4 socket (**Done**
  2026-11-25, task 24), S5 interop (**Done** 2026-11-26, task 25), S6 docs
  (**Done** 2026-12-01, task 26). Scope adopted 2026-11-24; tasks 21–25 are
  shipped and task 26 completes the documentation. Renegotiation, PSK resumption,
  0-RTT, HelloRetryRequest, `NewSessionTicket`/`KeyUpdate`, mutual TLS and ALPN
  enforcement stay out of scope and are rejected loudly.

## Risks

- **BN is the riskiest block.** Arbitrary precision, modular arithmetic,
  exponentiation and inversion: a mistake yields wrong signatures or keys.
  Mitigation: published test vectors; start from fixed-width arithmetic and
  generalise only afterwards.
- **Performance.** Pure Pascal without assembly is slower than OpenSSL. For
  an HTTPS client (handshake plus modest traffic) this is acceptable; AES-GCM
  and SHA-256 are the hot spots and can be optimised later.
- **Certificate verification.** Fully correct path building, CRL/OCSP and name
  constraints are complex. Mitigation: begin with a "strictly sufficient"
  check (signature, validity, SAN/CN, basic constraints); CRL/OCSP later.
- **Server compatibility.** The cipher suites that providers actually use
  must be covered (ECDHE + AES-GCM first). Mitigation: end-to-end tests
  against several real endpoints.
- **Server signing.** `ServerKeyExchange` and `CertificateVerify` must match
  the RFC byte-for-byte, including the TLS 1.3 context strings, and the TLS 1.2
  downgrade sentinels must be present when both versions are served.
  Mitigation: verify every server signature with an independent reference
  (`openssl dgst`/`openssl verify`) and drive the handshake with
  `openssl s_client`.
- **Secret handling on the server.** The private key and the ephemeral (EC)DHE
  key pair live in process memory. Mitigation: keys enter only through
  `tls.privkey`, comparisons of `Finished`/`verify_data` stay constant time,
  and nothing secret is logged or serialized.
- **Code size.** Tens of thousands of lines. Mitigation: strict modularity;
  every unit is self-contained and tested in isolation.

## General acceptance criteria

1. `make test` passes without system OpenSSL (`openssl`/`opensslsockets` are
   not in any `uses` clause); `make check-no-openssl` stays green.
2. An HTTPS request to a real endpoint returns correctly and the certificate
   is verified.
3. Every primitive is covered by tests with published vectors.
4. The server completes a handshake with the library's own client in memory and
   over a loopback socket, and with `openssl s_client` where that CLI is
   available; server signatures are checked against an independent reference.
   `make leaktest` stays green on the server paths.
5. `docs/architecture.md`, `docs/progress.md`, `docs/plan.md`,
   `docs/plan-server.md` and `AGENTS.md` reflect the current state.

## OpenSSL sources

The OpenSSL 3.5.9 sources used as a reference are downloaded locally into
`./OpenSSL/openssl-3.5.9/` (git-ignored). See
[`openssl-reference.md`](openssl-reference.md) for the location of each
algorithm.
