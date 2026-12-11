# tls — TLS client and cryptographic primitives in pure Free Pascal

`tls` is a self-contained TLS client library written in **Free Pascal**, with
its own implementations of every cryptographic primitive it needs. It does not
link against OpenSSL, libcrypto or any other C library: hashing, symmetric and
asymmetric cryptography, certificate parsing and the TLS protocol itself are
implemented in Pascal.

The library targets **FPC 3.2.2** and is written in plain Object Pascal
(`{$mode objfpc}{$H+}`), with no dependency on Lazarus/LCL.

## Status

| Milestone | Scope | State |
| --- | --- | --- |
| A | primitives: BN, CSPRNG, SHA-2/HMAC, AES, ChaCha20-Poly1305 | done |
| B | asymmetric crypto: RSA, EC (P-256/P-384), X25519, DH | done |
| C | certificates: ASN.1/DER, X.509, chain verification | done |
| D | TLS 1.2 client (record layer, handshake, AEAD suites) | done |
| E | integration: TLS socket layer, drop-in replacement for OpenSSL | done |
| F | TLS 1.3 client (1-RTT, AEAD, HKDF, X25519) | done |
| G | trust sources: Windows system store, embedded root bundle | done |
| H | TLS server: key import (21), TLS 1.2 server core (22), TLS 1.3 server (23), listener (24), interop (25), docs (26), HTTP layer (27) | done — `docs/plan-server.md`: tasks 21–25 shipped (`tls.privkey`, `tls.tls12server`, `tls.tls13server`, `tls.tlsserversocket`, `TServerE2ETests`); task 26 is the docs completion of stage S6; task 27 (stage S7) adds the HTTP layer (`tls.httpcore`, `tls.httpserver`) |

TLS 1.2 and TLS 1.3 currently interoperate end to end with a real TLS
server (`openssl s_server`): TLS 1.2 with ECDHE-RSA and ECDHE-ECDSA suites
(AES-GCM and ChaCha20-Poly1305), TLS 1.3 with `TLS_AES_128_GCM_SHA256`,
`TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` (ECDSA or
RSA-PSS CertificateVerify), with the X25519, secp256r1 and secp384r1
groups. A complete HTTPS client can be built on top of the library without
system OpenSSL (see `examples/https_client.pas`). The server side of milestone
H is shipped: server key material enters through `tls.privkey` (task 21);
`TTLS12Server` (`tls.tls12server`, task 22) accepts RFC 5246 handshakes over
`ITLSTransport` for ECDHE/DHE + AEAD suites; `TTLS13Server`
(`tls.tls13server`, task 23) drives the RFC 8446 1-RTT handshake for the same
three AEAD suites with the X25519, secp256r1 and secp384r1 groups and hands a
non-TLS-1.3 ClientHello to a configured `TTLS12Server`;
`TTLSTCPServerListener` (`tls.tlsserversocket`, task 24) binds a TCP port with
`SO_REUSEADDR` and `TTLSServerSession` runs one handshake per accepted
connection — TLS 1.3, or TLS 1.2 through the fallback — over a socket
transport whose readiness wait is bounded by `select()`. Connections are
served sequentially, one handshake per session. Verified against
`openssl s_client` (Linux x86_64, FPC 3.2.2): `examples/https_server.pas`
answers `GET /` with `HTTP/1.0 200 OK` under TLS 1.3
(`TLS_AES_128_GCM_SHA256`) and under the TLS 1.2 fallback
(`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_…` for the ECDSA
fixture); with `--tls13-only` it sends a fatal `protocol_version` alert
(number 70) to a `-tls1_2` client and keeps serving the next TLS 1.3 request.
The interop rounds of `tests/test_server_e2e.pas` (task 25) drive
`openssl s_client -tls1_2` and `-tls1_3` against the library listener over
every supported suite and group with RSA and ECDSA server keys, and check the
chain the server presents and its handshake signatures with `openssl verify`
and `openssl dgst`. Renegotiation, TLS 1.0/1.1, CBC cipher suites and
static-RSA key exchange stay out of scope, as do PSK resumption, 0-RTT,
`NewSessionTicket`/`KeyUpdate`, HelloRetryRequest, mutual TLS and ALPN
enforcement; unsupported requests are rejected with a clear error.

Test suite: **`make test` → 561 tests, 0 errors, 0 failures** (FPC
3.2.2; the end-to-end tests drive a real `openssl s_server`, and the server
interop rounds of `tests/test_server_e2e.pas` drive `openssl s_client`
against the library's own listener — TLS 1.2 and TLS 1.3 rounds over every
supported suite and group with RSA and ECDSA server keys, plus `openssl
verify`/`openssl dgst` checks of the presented chain and handshake
signatures — and both groups are skipped when the `openssl` CLI or the
regenerated certificate keys are unavailable).

Verified on the Windows x86_64 FPC 3.2.2 target. A Linux verification run
(`make roots` + `make test` there) and switching the consuming `subag` project
to the embedded roots are tracked as separate follow-up stages, not as part of
task 19 — see *Follow-up stages* in `docs/tasks/19-embedded-roots.md`.

## Requirements

- Free Pascal ≥ 3.2.2 with the standard packages (`fcl-fpcunit`, `fcl-base`,
  `fcl-web` for `ssockets`);
- `openssl` CLI — needed only by the end-to-end tests (`openssl s_server`),
  by the server interop rounds (`openssl s_client` against the library
  server, plus `openssl verify`/`openssl dgst` signature checks); without it
  those tests are skipped;
- `openssl` + `python3` — needed only to regenerate the test fixtures
  (`make fixtures`);
- `fpcres` — the resource compiler shipped with FPC — needed only to regenerate
  `src/tlsroots.res` (`make roots`) after `certs/` changes, and by
  `make check-roots`. The resource itself is committed, so building the library
  or a program that uses it needs neither `fpcres` nor `make roots`; see
  *Embedded root certificates* below.

## Build and test

```bash
make            # build the test runner and run the unit tests
make build      # build bin/testrunner only
make test       # run the tests
make leaktest   # same runner built with heaptrc; runs the leak checks
make example    # build bin/https_client and bin/https_server (OpenSSL-free HTTPS client and server)
make check-no-openssl  # verify no library/example uses clause pulls in openssl
./build.sh      # same as "make test", with a gmkdir shim when needed
make fixtures   # regenerate certificate and DER fixtures (openssl + python3)
make roots      # regenerate src/tlsroots.res from certs/ (needs fpcres)
make check-roots # verify the committed src/tlsroots.res matches certs/
make clean
```

## Layout

```
src/              library units (tls.<area>.pas)
examples/         example programs (https_client.pas, https_server.pas)
tests/            fpcunit tests, one unit per source area
tests/fixtures/   certificates, DER vectors, fixture generator (gen_certs.sh)
tests/tools/      standalone debugging programs (not part of the test run)
certs/            inputs of the embedded root bundle: the snapshot (roots.pem,
                  roots.date, distrusted.txt) and extra anchors (extra/*.pem,
                  merged with --extra) — see certs/README.md
tools/rootsgen/   generator: PEM inputs -> DER table -> tlsroots.res
docs/             design, plans, task specs, progress notes
Makefile          build of the test runner
build.sh          convenience wrapper around make
```

## Units

| Unit | Purpose |
| --- | --- |
| `tls.bn` | arbitrary-precision integers: add/sub/mul/div, modular arithmetic, ModPow, ModInverse, hex/dec/bytes conversion |
| `tls.rand` | CSPRNG: HMAC-DRBG (NIST SP 800-90A) over SHA-256, entropy from `/dev/urandom` or `BCryptGenRandom` |
| `tls.sha2` | SHA-256/384/512 |
| `tls.hmac` | HMAC (RFC 2104) |
| `tls.aes` | AES-128/192/256, CBC (with and without PKCS#7), GCM |
| `tls.chacha20` | ChaCha20, Poly1305, AEAD ChaCha20-Poly1305 |
| `tls.rsa` | RSA: key parsing/generation, PKCS#1 v1.5 and PSS signatures, RSAES-PKCS1-v1_5 |
| `tls.ec` | NIST P-256/P-384: point arithmetic, ECDH, ECDSA |
| `tls.x25519` | X25519 (Curve25519 Diffie–Hellman, RFC 7748) |
| `tls.dh` | finite-field DH (DHE), standard groups |
| `tls.prf` | TLS 1.2 PRF and key-schedule helpers (RFC 5246, RFC 7627) |
| `tls.asn1` | ASN.1/DER parser and encoder |
| `tls.x509` | X.509 v3 certificate parsing |
| `tls.certstore` | trust store and chain/signature verification; indexed lookup by canonical subject and SKI, PEM loading from a file, a stream or memory (`LoadPEM`, `LoadPEMFromMemory`, `LoadBundle`, `LoadBundleFromStream`) |
| `tls.roottable` | binary format of the embedded root table: `DecodeRootTable`, `CertStoreFromTable`/`BuildCertStore` (distrusted roots skipped), typed `ECertBundleError` |
| `tls.roots` | embedded root certificates: reads the `TLSROOTS` resource linked via `{$R}`, verifies its SHA-256, caches `EmbeddedRoots`, reports `EmbeddedRootsDate`/`EmbeddedRootsIsStale` |
| `tls.privkey` | server private-key import (task 21): PEM header dispatch (`SplitPEMKey`) and bare-DER dispatch (`DetectDERKey`) over PKCS#1 (`RSA PRIVATE KEY`), PKCS#8 (`PRIVATE KEY`) and SEC1 (`EC PRIVATE KEY`); parsers `ParsePKCS1PrivateKey`/`ParsePKCS8RSAPrivateKey` → `TRSAKey` (with `p*q = n`, `d < n` and matching CRT parameters checked) and `ParseSEC1ECPrivateKey`/`ParsePKCS8ECPrivateKey` → `TECPrivateKey` on P-256/P-384 (scalar in `[1, n-1]`, public point on the curve); `ENCRYPTED PRIVATE KEY` is rejected, never decrypted; malformed input raises `EKeyImportError`, never a partial key |
| `tls.tls12` | TLS 1.2 client: record layer, handshake, AEAD record protection, alerts, high-level `TTLS12Client` |
| `tls.tls13` | TLS 1.3 client (RFC 8446): HKDF key schedule, AEAD-only record layer, 1-RTT handshake, high-level `TTLS13Client` |
| `tls.tls12server` | TLS 1.2 server (RFC 5246, task 22): handshake builders (`ServerHello`, `Certificate` with 3-byte lengths, ECDHE/DHE `ServerKeyExchange`, `ServerHelloDone`, echoed security extensions), `ServerKeyExchange` signing (RSA PKCS#1 v1.5 and ECDSA/DER), suite/group/signature-scheme and EMS/SNI negotiation, the downgrade sentinel, and a high-level `TTLS12Server` (`Accept`, `Send`, `Recv`, `Shutdown`) that speaks only `ITLSTransport` |
| `tls.tls13server` | TLS 1.3 server (RFC 8446, task 23): TLS 1.3 ClientHello parsing and 1.3-only checks, handshake builders (`ServerHello` with session-id echo and one `key_share`, `EncryptedExtensions` with the `server_name` acknowledgement, TLS 1.3 `Certificate`, `CertificateVerify` with RSA-PSS/SHA-256 or ECDSA, `Finished`), suite/group/signature-scheme negotiation, the full handshake on `TTLS13DeriveKeySchedule` with AEAD-only records, explicit record-sequence limits, encrypted alerts, rejection of HelloRetryRequest/`KeyUpdate`/`NewSessionTicket`, the TLS 1.2 fallback, and a high-level `TTLS13Server` (`Accept`, `Send`, `Recv`, `Shutdown`, `Close`) that speaks only `ITLSTransport` |
| `tls.tlssocket` | FPC `sslsockets`-compatible socket handler (`TTLSSocketHandler`) and `ITLSTransport` over a socket |
| `tls.tlsserversocket` | server socket integration (task 24, layer 4): `TTTLSServerConfig` — DER certificate chain (leaf first), one borrowed RSA or ECDSA key imported by `tls.privkey`, optional SNI `Host`, advertised-only `ALPN` list — validated up front by `ServerConfigValidate` with the typed `ETLSServerSocketError`; `TTLSTCPServerListener` — a `TInetServer` subclass with no application handler, `SO_REUSEADDR` binding and public `Open`/`Close`/`AcceptConnection`/`Listening`; `TTLSServerSocketTransport` — an `ITLSTransport` over the accepted socket whose read/write readiness wait is bounded by `select()` (`TimeoutMs`, default `TLSServerSocketDefaultTimeoutMs`, 0 = indefinite); `TTLSServerSession` — one accepted connection: clones the configured key for each layer-3 server (both take ownership), runs TLS 1.3 through `TTLS13Server` with a `TTLS12Server` fallback (`SupportsTLS12`), then `Send`/`Recv`/`Shutdown`/`Close`, reporting `NegotiatedVersion`/`CipherSuite`/`FallbackUsed` and closing the socket and freeing the key material on every refused handshake |
| `tls.httpcore` | HTTP/1.1 core (task 27, layer 4, stage S7): transport-independent request/response records (`THTTPServerRequest`, `THTTPServerResponse`, `THTTPHeaders`), request-line and header parsing up to CRLFCRLF, body read by `Content-Length` with explicit `HTTPMax*` limits, keep-alive decision (`DecideKeepAlive`), response serialization (`WriteResponse`/`SerializeResponse`), all over the abstract `IHTTPByteTransport` (modelled on `ITLSTransport`, with `THTTPStreamTransport` as a `TStream` adapter); depends only on `Classes`/`SysUtils` — no socket, no TLS; every malformed or unsupported request (chunked, `CONNECT`, `Upgrade`, pipelining, obs-fold, oversized anything) raises the typed `EHTTPError` and never yields partial data |
| `tls.httpserver` | HTTPS server integration (task 27, layer 4, stage S7): `THTTPServerConfig` — bind host/port and per-connection `TimeoutMs` around a `TTTLSServerConfig`, validated by `HTTPServerConfigValidate` with the typed `EHTTPServerError`; the handler contract `IHTTPHandler.HandleRequest` (preferred) or `THTTPHandlerFunc` + `HTTPHandler`; `ServeHTTPConnection` — one accepted connection: TLS handshake on a `TTLSServerSession`, then parse → handle → respond with keep-alive until the request or the client ends it, answering a refused request with a matching error response; `THTTPServer` — thread-per-connection endpoint on top of `TTLSTCPServerListener` (`Start`/`Stop`/`Listening`), every connection on its own `THTTPConnectionThread`, so the accept loop never blocks on a slow client and `Stop` joins every worker |

The transport used by `tls.tls12`, `tls.tls13`, `tls.tls12server` and
`tls.tls13server` is abstract — `ITLSTransport` with `Read`, `Write` and
`BytesAvailable` — so the protocol code never touches a socket directly;
`TTLSStreamTransport` adapts any `TStream`, `TTLSInetSocketTransport` and
`TTLSServerSocketTransport` adapt sockets (the latter with a `select()`-bounded
readiness wait), and the tests use an in-memory mock.

## Integration (drop-in replacement for OpenSSL)

A consumer that uses FPC's SSL sockets can switch to this library without
rewriting its I/O code: `tls.tlssocket` registers `TTLSSocketHandler` as the
default `TSSLSocketHandler` class, and exposes the same `Connect`, `Send`,
`Recv`, `Close`, `Shutdown` and `VerifyPeerCert` surface. Certificates are
verified by default; a trust store is configured with `TrustStorePath` (a
PEM bundle) or by assigning a `TCertStore` to `TrustStore`. On Windows, when
no trust store is configured, `Connect` falls back to the Windows system
certificate store (the Root and CA stores of the current user and the local
machine) via `LoadWindowsSystemStore`; set `DisableSystemStore := True` to
opt out of that fallback. A third option that works on every platform is the
root snapshot embedded in the executable: `H.TrustStore := EmbeddedRoots`
(see *Embedded root certificates* below), which needs neither a file nor the
system store.

```pascal
uses ssockets, tls.tlssocket;

var
  H: TTLSSocketHandler;
  S: TInetSocket;
begin
  H := TTLSSocketHandler.Create;
  H.VerifyPeerCert := True;
  H.TrustStorePath := '/etc/ssl/certs/ca-certificates.crt';
  S := TInetSocket.Create('example.com', 443, H);
  try
    S.Connect;                       // TCP + TLS 1.2 handshake
    H.Send(Request[1], Length(Request));
    N := H.Recv(Buf, SizeOf(Buf));   // decrypted application data
  finally
    S.Free;                          // also frees the handler
  end;
end;
```

The complete programs are [`examples/https_client.pas`](examples/https_client.pas)
and [`examples/https_server.pas`](examples/https_server.pas) (`make example`);
`make check-no-openssl` proves that neither the library nor the examples import
the FPC OpenSSL bindings. No system `libssl`/`libcrypto` is required at build or
run time.

The server example is the layer-4 shape: it loads a certificate chain and a
private key through `tls.privkey`, validates them as a `TTTLSServerConfig`, and
serves one TLS session per accepted connection — `TTLSTCPServerListener.Open`
and `AcceptConnection` feeding `TTLSServerSession.Accept`, then `Send` and
`Shutdown`. A `--tls13-only` endpoint refuses a TLS 1.2 ClientHello with a
fatal `protocol_version` alert instead of downgrading.

## Embedded root certificates

The library can carry a Mozilla root snapshot, plus extra anchors merged into
the same table, inside the executable, so a consumer needs neither a PEM bundle
on disk nor the Windows certificate store to verify a chain. Five pieces take
part:

| Path | Role |
| --- | --- |
| `certs/roots.pem`, `certs/roots.date`, `certs/distrusted.txt` | committed inputs of the snapshot: a verbatim certifi `cacert.pem`, its date, and the SHA-256 fingerprints of distrusted roots; provenance and the pinned digests are in [`certs/README.md`](certs/README.md) |
| `certs/extra/*.pem` | committed extra anchors that are not in the Mozilla set — one self-signed root per file (currently the Russian Trusted Root CA) — merged into the same table by `tools/rootsgen --extra` |
| `tools/rootsgen/` | standalone generator: parses the PEM bundle and every repeatable `--extra FILE` with the library's own parser and writes a deterministic DER table, a `.rc` script and, through `fpcres`, `src/tlsroots.res` |
| `src/tls.roottable.pas` | the table format (`TLSROT` magic, header with snapshot date and SHA-256, fixed-size records, DER blobs) and its decoder; `BuildCertStore` turns it into a `TCertStore`, skipping records marked distrusted |
| `src/tls.roots.pas` | links the resource with `{$R tlsroots.res}` and exposes it: `EmbeddedRoots` (a cached `TCertStore`), `EmbeddedRootsDate`, `EmbeddedRootsIsStale` |

```bash
make roots      # certs/ + certs/extra/*.pem -> build/roots/{roots.bin,tlsroots.rc}
                #   -> src/tlsroots.res
```

`make roots` passes every `certs/extra/*.pem` through `--extra`, so those
anchors end up in the same table and are reachable through `EmbeddedRoots`
exactly like the snapshot records: the library keeps one flat trust store and
`tls.roots` needs no change to see them. The snapshot date is still the date of
the Mozilla set, so `EmbeddedRootsDate`/`EmbeddedRootsIsStale` do not report on
the extra files.

`make roots` is the only step that needs `fpcres` (FPC's resource compiler,
shipped with FPC; name it with `make roots FPCRES=/path/to/fpcres` when it is
not on `PATH`). It is deterministic: the committed inputs — the snapshot and
every extra PEM — always produce the same bytes, and `tests/test_roots.pas`
pins the resulting certificate count, snapshot date and `dataSha256`, so a
refreshed snapshot or a new extra anchor must update the resource and those
constants together. `make check-roots` verifies that the committed resource
still matches `certs/` (extra files included) without touching it.

`src/tlsroots.res` is committed, because `{$R tlsroots.res}` is a *compile-time*
dependency: FPC looks for the file next to `src/tls.roots.pas`, so a program that
just puts `src/` on its unit path — a consumer on another host, a checkout built
with its own build files — finds it there and links the roots without running
`make` at all. `.gitattributes` marks it binary so a checkout cannot corrupt it
(the SHA-256 self-check would reject that), and `.gitignore` re-includes it after
the global `*.res` rule. Rebuild it with `make roots` after changing `certs/`
and commit it in the same commit as the snapshot and the pinned test constants;
the test targets only check that the file is present, so they never need
`fpcres`.

Alternatively, build with `-dTLS_NO_EMBEDDED_ROOTS`, which compiles the unit
without the resource — every embedded-roots call then raises `ECertBundleError`
instead of silently trusting nothing, and only the tests in `tests/test_roots.pas`
(they expect a resource) fail on such a host.

Using the embedded store takes one assignment; the handler does not take
ownership of a `TrustStore` assigned this way:

```pascal
uses tls.roots, tls.tlssocket, tls.certstore;

H.TrustStore := EmbeddedRoots;   // cached, unit-owned; never free it
if EmbeddedRootsIsStale(Now, 365) then
  WriteLn('warning: root snapshot is ', EmbeddedRootsDate, ' (old)');
```

`EmbeddedRootsTableBytes` returns the raw table for tooling, and
`ReleaseEmbeddedRoots` drops the cache (tests and leak checks only).

Every read of the resource is integrity-checked first: SHA-256 is recomputed
over the table payload and compared with the digest in the header, so a
truncated or replaced resource raises `ECertBundleError` rather than decoding
into a quietly weaker trust store.

## Documentation

- [`docs/plan.md`](docs/plan.md) — goal, scope, layers, milestones, risks.
- [`docs/architecture.md`](docs/architecture.md) — unit layering and public API.
- [`docs/tasks/`](docs/tasks/) — task specs `01-bn.md` … `17-x25519.md`
  (one per work item; every task is complete).
- [`docs/progress.md`](docs/progress.md) — implementation notes, verified
  vectors, FPC pitfalls.
- [`docs/openssl-reference.md`](docs/openssl-reference.md) — how to obtain the
  OpenSSL sources used as a reference and where to look for each algorithm.

## Contributing

See [`AGENTS.md`](AGENTS.md) for the conventions this repository follows
(layering, test requirements, language, licensing) — they apply to human and
agent contributors alike.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
Every source file carries an `SPDX-License-Identifier: Apache-2.0` tag.
