# Architecture

This document describes the unit layering and the public surface of the
library. It is the reference to update whenever a unit or a public type is
added or changed.

## Layers

The library is layered bottom-up; a layer may only depend on the layers below
it:

```
[0] bn, rand, sha2 -> hmac, aes, chacha20
[1] rsa, ec, x25519, dh            (use [0])
[2] asn1 -> x509 -> certstore      (verification uses [1] and sha2)
                   roottable -> roots   (embedded root snapshot)
                   privkey              (server key import — task 21)
[3] prf, tls12, tls13              (use everything below)
    tls12server                    (server side — task 22)
    tls13server                    (server side — task 23)
[4] tls.tlssocket                (client socket handler — task 14)
    tls.tlsserversocket          (server listener — task 24)
    tls.httpcore                 (transport-independent HTTP/1.1 core — task 27)
    tls.httpserver               (HTTPS server integration — task 27,
                                  sits on tls.tlsserversocket, no socket of its own)
    examples                     (https_client, https_server)
```

`tls.roottable` sits beside `tls.certstore`: it depends on it (and on
`tls.x509`), and `tls.roots` depends on `tls.roottable`. Nothing below layer 2
knows about the root resource, and neither `tls.roottable` nor `tls.roots`
adds an external dependency — the snapshot is carried inside the executable
and parsed by this library.

`tls.privkey` is the only place server key material enters the library: it
decodes PEM/DER with `tls.asn1` and fills the layer-1 key objects (`tls.rsa`,
`tls.ec`). Nothing below it knows about PEM or private keys, and the layer-3
server units (tasks 22, 23) receive keys only as objects produced here — never
as bytes read from a file.

`tls.tls12server` (task 22) and `tls.tls13server` (task 23) are layer-3 server
units beside the clients: they build on `tls.tls12`'s record/handshake
primitives, on `tls.tls13`'s HKDF key schedule and record protection, on
`tls.prf` and on `tls.privkey`, and they speak through the same
`ITLSTransport`, so nothing below them needs to know that a second TLS role
exists. `tls.tls13server` also borrows `TTLS12Server` for version selection: a
caller-configured, caller-owned instance finishes the TLS 1.2 handshake when the
ClientHello offers no TLS 1.3. The layer-4 listener `tls.tlsserversocket`
(task 24, stage S4 of milestone H — [`plan-server.md`](plan-server.md)) completes
the server side: it binds a TCP port, accepts one connection at a time, adapts the
accepted socket to `ITLSTransport` and runs `TTLS13Server` with a `TTLS12Server`
fallback per connection, so no layer-3 unit ever sees a socket. The HTTP layer
sits on top of the listener, not beside it: `tls.httpcore` (task 27, stage S7)
is a transport-independent HTTP/1.1 core that reads and writes through its own
`IHTTPByteTransport` (modelled on `ITLSTransport`) and never touches a socket or
a file, and `tls.httpserver` adapts a completed `TTLSServerSession` from
`tls.tlsserversocket` to that interface and runs the thread-per-connection
accept loop — every byte of HTTP parsing and serialization stays in
`tls.httpcore`, and no HTTP unit binds a port or accepts a socket itself.

## Units

| Unit | Purpose | Depends on |
| --- | --- | --- |
| `tls.bn` | Arbitrary-precision non-negative integers: add/sub/mul/div, bitwise ops, modular arithmetic, ModPow, ModInverse, hex/dec/bytes conversion. `TSignedBN` supports the extended Euclidean algorithm. | — |
| `tls.rand` | CSPRNG: HMAC-DRBG (NIST SP 800-90A) over SHA-256; entropy from `/dev/urandom` or `BCryptGenRandom`. | `tls.sha2`, `tls.hmac` |
| `tls.sha2` | SHA-256/384/512 (incremental and one-shot). | — |
| `tls.hmac` | HMAC (RFC 2104) over the SHA-2 family. | `tls.sha2` |
| `tls.aes` | AES-128/192/256; CBC (with PKCS#7) and GCM. | — |
| `tls.chacha20` | ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD (RFC 8439). | — |
| `tls.rsa` | RSA key parsing/generation; PKCS#1 v1.5 and PSS signatures; RSAES-PKCS1-v1_5. `FromPrivate(n, e, d, p, q)` builds a key that carries the private part (all components cloned, `p*q = n` and `d < n` required) and `D`/`P`/`Q` are writable setters that clone the given value and release the previous one, so `tls.privkey` can hand a parsed PKCS#1 key to the server (task 21). The PKCS#1 v1.5 `DigestInfo` encoder is minimal — byte-identical with what `openssl dgst -sign` writes. | `tls.bn`, `tls.rand`, `tls.sha2` |
| `tls.ec` | NIST P-256/P-384: point arithmetic, ECDH, ECDSA. `TECKeypair` (private scalar + public point) is the object an imported EC key is returned in, together with the `TECCurve` it lives on. | `tls.bn`, `tls.rand`, `tls.sha2` |
| `tls.x25519` | X25519 (Curve25519 Diffie–Hellman, RFC 7748): constant-structure Montgomery ladder over GF(2^255−19) in radix 2^51. | `tls.rand` |
| `tls.dh` | Finite-field Diffie-Hellman (DHE), standard groups. | `tls.bn`, `tls.rand` |
| `tls.asn1` | ASN.1/DER parser and encoder. `TASN1Node.AddChild` and the `ASN1_Build*` helpers (SEQUENCE/SET, INTEGER from a `TBN` or a small number, BOOLEAN, NULL, OID, BIT STRING, OCTET STRING, PrintableString/UTF8String, UTCTime, explicit context tag `[n]`) assemble a node tree for DER generation on the test side; every builder is minimal-encoded and takes ownership of the children it is given. `EKeyImportError`, derived from `EASN1Error`, is the typed error for private-key import. | — |
| `tls.x509` | X.509 v3 certificate parsing (subject/issuer, validity, SPKI, extensions). | `tls.asn1`, `tls.bn`, `tls.ec`, `tls.rsa` |
| `tls.certstore` | Trust store, chain building and signature/validity verification; `TCertStore` keeps a lookup index (canonical subject name and SKI, built as certificates are added) and tracks ownership (`Add` vs `AddOwnedCert`); PEM input comes from memory (`LoadPEMFromMemory`), from a stream (`LoadBundleFromStream`) or, as thin file wrappers, from `LoadPEM`/`LoadBundle`; `LoadWindowsSystemStore` (Windows only) populates a store from the system `Root`/`CA` stores via `crypt32.dll` (raises `TWinCertStoreError` on failure). | `tls.x509`, `tls.rsa`, `tls.ec`, `tls.sha2`, `tls.asn1` |
| `tls.roottable` | Binary format of the embedded root table (header, 34-byte records, DER blobs, SHA-256 of the payload): validated `DecodeRootTable`, `CertStoreFromTable`/`BuildCertStore` builders that skip `DISTRUSTED` roots, typed `ECertBundleError`. No file or OS access. | `tls.certstore`, `tls.x509`, `tls.asn1` |
| `tls.roots` | The only unit naming the root resource: `{$R tlsroots.res}` under `{$ifndef TLS_NO_EMBEDDED_ROOTS}`, `RT_RCDATA` named `TLSROOTS`, SHA-256 self-check of every read (`VerifyEmbeddedRootsSha256`), lazily built process-wide `EmbeddedRoots` store plus `EmbeddedRootsDate`, `EmbeddedRootsIsStale` and `ReleaseEmbeddedRoots`. | `tls.certstore`, `tls.roottable` |
| `tls.privkey` | Private-key import for the server (task 21, stage S1): PEM header dispatch (`SplitPEMKey` — `RSA PRIVATE KEY` = PKCS#1, `PRIVATE KEY` = PKCS#8, `EC PRIVATE KEY` = SEC1, first block wins) and bare-DER dispatch by structure shape (`DetectDERKey`) both yield a `TKeyBlob` (format + DER). Parsers: `ParsePKCS1PrivateKey` (RFC 8016 A1.2.1 — version 0, positively minimal INTEGERs, `p*q = n`, `d < n`, `e > 1`, matching `dp`/`dq`/`c`) → `TRSAKey`; `ParsePKCS8PrivateKey` (RFC 5958 envelope, `id-rsaEncryption`/`id-ecPublicKey`, optional NULL or supported curve OID) with `ParsePKCS8RSAPrivateKey` and `ParsePKCS8ECPrivateKey` on top of it; `ParseSEC1ECPrivateKey` (RFC 5915 — version 1, fixed-size scalar in [1, n−1], public point on the curve and equal to scalar·G, curve from the named OID or from the scalar length) → `TECKeypair` plus the curve, wrapped by `TECPrivateKey` (owns curve + pair, `Sign`/`Verify`/`PublicPointBytes`). `ENCRYPTED PRIVATE KEY` and `EncryptedPrivateKeyInfo`/PBES OIDs are rejected, never decrypted. Every malformed input raises `EKeyImportError` before any key object exists; the returned object owns its secret material. | `tls.asn1`, `tls.rsa`, `tls.ec`, `tls.bn` |
| `tls.prf` | TLS 1.2 PRF and key-schedule helpers (RFC 5246, RFC 7627). | `tls.hmac` |
| `tls.tls12` | TLS 1.2 client: record layer, handshake, AEAD record protection, alerts, `ITLSTransport`, high-level `TTLS12Client`. The ephemeral key objects are role-neutral (`TTLS12ECDHEKey`, `TTLS12DHEKey` — the server half of task 22 derives its premaster secret from the same classes), and the helpers the server needs are public here: `TLSBufTriple` (3-byte lengths for `Certificate`), `EncodeTLSEmptyServerNameExtension` (the SNI acknowledgement), `TLS12CipherSuiteKeyExchange` (suite → key exchange + `TTLS12AuthKind`), `TLS12SignatureSchemeHashKind` and `TLS12RSASignatureBytes` (signature padding to the modulus length). | `tls.bn`, `tls.rand`, `tls.sha2`, `tls.hmac`, `tls.aes`, `tls.chacha20`, `tls.rsa`, `tls.ec`, `tls.dh`, `tls.prf`, `tls.x509`, `tls.certstore` |
| `tls.tls13` | TLS 1.3 client (RFC 8446): HKDF key schedule, AEAD-only record layer, 1-RTT handshake, `TTLS13Client`; HelloRetryRequest/0-RTT are rejected. | `tls.tls12`, `tls.sha2`, `tls.hmac`, `tls.rand`, `tls.bn`, `tls.ec`, `tls.x25519`, `tls.rsa`, `tls.x509`, `tls.certstore`, `tls.aes`, `tls.chacha20` |
| `tls.tls12server` | TLS 1.2 server (RFC 5246, task 22, stage S2): handshake-message builders (`BuildTLS12ServerHelloBody`/`BuildTLS12ServerHello`, `BuildTLS12CertificateBody`/`BuildTLS12Certificate` with 3-byte lengths, `BuildTLS12ECDHEServerKeyExchangeParams`/`BuildTLS12DHEServerKeyExchangeParams`, `BuildTLS12ServerKeyExchangeBody`, `BuildTLS12ServerHelloDoneBody`/`BuildTLS12ServerHelloDone`, `BuildTLS12ServerSecurityExtensions`); `ServerKeyExchange` signing over `client_random ‖ server_random ‖ params` (`SignTLS12ServerKeyExchangeRSA` — PKCS#1 v1.5 `DigestInfo`, left-padded to the modulus; `SignTLS12ServerKeyExchangeECDSA` — `TECPrivateKey.Sign` DER-encoded as `ECDSA-Sig-Value` by `EncodeTLS12ECDSASigValue`); negotiation (`SelectTLS12ServerCipherSuite` walks a server preference list of ECDHE/DHE + AEAD suites and never selects CBC, static-RSA or an unknown suite, `SelectTLS12ServerSignatureScheme` per certificate key type/curve, `SelectTLS12ServerKeyExchangeGroup` with a default group for a client without `supported_groups`, `NegotiateTLS12ServerSecurityExtensions` echoing `server_name`/`extended_master_secret`/`renegotiation_info` exactly when offered); the RFC 8446 §4.2.10 downgrade sentinel (`ApplyTLS12DowngradeSentinel`); and the high-level `TTLS12Server` (`SetRSACredentials`/`SetECDSACredentials` take ownership of the `tls.privkey` object, `Accept`, `Send`, `Recv`, `Shutdown`, `Close`, `HandshakeDone`, `CipherSuite`, `CertificateChain`, `SupportsTLS13`). | `tls.bn`, `tls.ec`, `tls.rsa`, `tls.privkey`, `tls.hmac`, `tls.tls12`; implementation: `tls.prf`, `tls.rand` |
| `tls.tls13server` | TLS 1.3 server (RFC 8446, task 23, stage S3): ClientHello parsing (`ParseTLS13ServerClientHello`/`ParseTLS13ServerClientHelloMessage`, `ParseTLS13ClientShares`/`TLS13ServerClientShares`, `ParseTLS13ProtocolVersions`) that keeps the raw extensions and refuses duplicated or truncated vectors, and the TLS 1.3-only checks (`CheckTLS13ServerClientHello`); server preference lists and selectors (`TLS13ServerCipherSuites`/`SelectTLS13ServerCipherSuite` for the three AEAD suites, `TLS13ServerGroups`/`SelectTLS13ServerKeyShare` for X25519/P-256/P-384, `TLS13ServerSignatureSchemes`/`SelectTLS13ServerSignatureScheme` for `TRSAKey` and `TECPrivateKey`); builders `BuildTLS13ServerHelloBody`/`BuildTLS13ServerHello` (session-id echo, `supported_versions`, one `key_share`, no HRR random), `BuildTLS13ServerEncryptedExtensionsBody`/`BuildTLS13ServerEncryptedExtensions` (empty `server_name` acknowledgement), `BuildTLS13ServerCertificateBody`/`BuildTLS13ServerCertificate` (TLS 1.3 entry format), `BuildTLS13ServerCertificateVerifyBody`/`BuildTLS13ServerCertificateVerify` plus `SignTLS13ServerCertificateVerify` (RSA-PSS/SHA-256, ECDSA on the key's own curve), `BuildTLS13ServerFinishedBody`/`BuildTLS13ServerFinished`; `CheckTLS13ServerRecordSequenceNumber` (RFC 8446 §5.5); and the high-level `TTLS13Server` (`SetRSACredentials`/`SetECDSACredentials` take ownership of the `tls.privkey` object, `Accept`, `Send`, `Recv`, `Shutdown`, `Close`, `HandshakeDone`, `CipherSuite`, `NegotiatedGroup`, `SignatureScheme`, `PendingBytes`, `CertificateChain`, `TLS12Fallback`/`FallbackUsed`). X25519 key shares and hashing are reached through `tls.tls13`/`tls.tls12` helpers, so `tls.x25519`, `tls.sha2` and `tls.x509` are not used directly. | `tls.bn`, `tls.ec`, `tls.rsa`, `tls.privkey`, `tls.hmac`, `tls.rand`, `tls.tls12`, `tls.tls13`, `tls.tls12server` |
| `tls.tlssocket` | FPC `sslsockets`-compatible socket handler (`TTLSSocketHandler`) and `ITLSTransport` adapter over a connected socket (`TTLSInetSocketTransport`); on Windows, `Connect` falls back to the system certificate store unless `DisableSystemStore` is set. | `tls.tls12`, `tls.certstore`, `ssockets`, `sslsockets`, `sslbase` |
| `tls.tlsserversocket` | Layer-4 server socket integration (task 24, stage S4): `TTTLSServerConfig` (DER certificate chain leaf first, exactly one **borrowed** `tls.privkey` key, optional SNI `Host`, advertised-only `ALPN`) with `ServerConfigValidate`/`ServerConfigClear`/`ServerConfigKeyAlgorithm`/`ServerConfigCheckChain`/`ServerConfigCheckHost`/`ServerConfigCheckALPN`/`ServerConfigCheckKey`/`ServerConfigAdvertisesProtocol`; `TTLSTCPServerListener` (`TInetServer` subclass with no `TSocketHandler`, `SO_REUSEADDR` before bind, `Open`/`Close`/`AcceptConnection`/`Listening`); `TTLSServerSocketTransport` (`ITLSTransport` over an accepted socket via `fprecv`/`fpsend`, `select()` readiness wait bounded by `TimeoutMs`, `TLSServerSocketDefaultTimeoutMs = 10000`); and the single-use `TTLSServerSession` (`Accept` — TLS 1.3 through `TTLS13Server` with the TLS 1.2 fallback wired through `TLS12Fallback`, `Send`/`Recv`/`Shutdown`/`Close`, `NegotiatedVersion`/`CipherSuite`/`HandshakeDone`/`FallbackUsed`/`SupportsTLS12`, key cloned once per server). Typed `ETLSServerSocketError` for configuration, listener and socket problems. | `tls.rsa`, `tls.ec`, `tls.privkey`, `tls.tls12`, `tls.tls12server`, `tls.tls13server`, `ssockets`, `sockets`, `Classes`, `SysUtils` |
| `tls.httpcore` | Transport-independent HTTP/1.1 core (task 27, stage S7): request/response records (`THTTPServerRequest`, `THTTPServerResponse`, `THTTPHeaders` with case-insensitive lookup, deep-copy on assign); parsing (`ParseRequestLine`/`ParseHeaderBlock`/`ParseRequest` — request line, header block up to CRLFCRLF, body by `Content-Length`; obs-fold, pipelining and oversized input rejected); the keep-alive rule (`DecideKeepAlive` — HTTP/1.1 defaults to keep-alive, HTTP/1.0 needs an explicit header); serialization (`SerializeResponse`/`SerializeRequest`, `WriteResponse` with guaranteed framing); the abstract `IHTTPByteTransport` (`Read`/`Write` only, no `BytesAvailable`) with a `TStream` adapter (`THTTPStreamTransport`) for in-memory tests. Explicit limits (`HTTPMaxHeaderCount`/`HTTPMaxLineBytes`/`HTTPMaxHeaderNameBytes`/`HTTPMaxHeaderValueBytes`/`HTTPMaxURIBytes`/`HTTPMaxHeaderBlockBytes`/`HTTPMaxBodyBytes`) raise the typed `EHTTPError` (`THTTPErrorKind`), never a partial record. No socket, no file, no TLS knowledge. | `Classes`, `SysUtils` |
| `tls.httpserver` | HTTPS server integration (task 27, stage S7): the only HTTP-side unit that touches a socket, and only through `tls.tlsserversocket` — it never parses a protocol byte and never binds a port itself beyond that listener. `THTTPServerConfig` (binds a `TTTLSServerConfig` — DER chain leaf first, borrowed key, SNI `Host`, advertised-only `ALPN` — with `BindHost`/`Port`/`TimeoutMs`) validated by `HTTPServerConfigValidate`/`HTTPServerConfigClear`; the handler contract (`IHTTPHandler` preferred, `THTTPHandlerFunc` + the `HTTPHandler` adapter as convenience); `THTTPSessionTransport` (an `IHTTPByteTransport` over a completed `TTLSServerSession`, so the whole HTTP core runs on the encrypted channel); `ServeHTTPConnection` (one connection end to end: handshake, the parse → `HandleRequest` → `WriteResponse` keep-alive loop, `EHTTPError` answered with a matching 4xx/5xx and `Connection: close`, the session freed on every path); and the thread-per-connection `THTTPServer` (`Start`/`Stop`/`Listening`/`Port`, `THTTPConnectionThread` workers, `Stop` idempotent and joins every thread before returning). Typed `EHTTPServerError` for HTTP-half configuration; TLS-half problems surface unchanged as `ETLSServerSocketError`. | `tls.httpcore`, `tls.tlsserversocket`, `ssockets`, `Classes`, `SysUtils` |

## Transport abstraction

Protocol code never talks to a socket or a file directly. `tls.tls12`,
`tls.tls13` and the server units `tls.tls12server`/`tls.tls13server` read and
write through `ITLSTransport`:

```pascal
ITLSTransport = interface
  function Read(var ABuffer; ACount: LongInt): LongInt;
  function Write(const ABuffer; ACount: LongInt): LongInt;
  function BytesAvailable: LongInt;
end;
```

- `TTLSStreamTransport` adapts any `TStream` (used by the tests with an
  in-memory mock).
- `TTLSInetSocketTransport` (in `tls.tlssocket`) adapts a connected
  `TSocketStream`; it uses `fprecv`/`fpsend` on the file descriptor so that
  it does not recurse through the socket's own `TSSLSocketHandler`.
- `TTLSServerSocketTransport` (in `tls.tlsserversocket`) adapts an *accepted*
  `TSocketStream` for the server side: the same `fprecv`/`fpsend` approach, plus a
  `select()` readiness wait bounded by `TimeoutMs` so a stalled peer cannot hang a
  session.
- `TTLSSocketHandler` (in `tls.tlssocket`) is the FPC
  `sslsockets.TSSLSocketHandler`-compatible entry point used by consumers
  (and registered as the default handler).

Record and handshake limits are explicit constants (`TLSRecordMaxPayload`,
`TLSRecordMaxCiphertext`, `TLSHandshakeMaxLength`,
`TLSMaxCertificateListLen`); all lengths are validated before use.

## Certificate verification

`tls.certstore` exposes a `TCertStore` (a set of trusted CA certificates) and
`VerifyChain`, which:

1. builds the chain from the leaf up to a trusted root (by
   AuthorityKeyIdentifier/SubjectKeyIdentifier and subject/issuer names);
2. verifies each signature (RSA PKCS#1 v1.5/PSS or ECDSA) over the raw
   `TBS` bytes;
3. checks validity against the current time;
4. checks basic constraints (CA flag, path length);
5. matches the host name against SAN DNS entries (falling back to CN),
   including wildcards.

The result is a `TVerifyResult` with an `OK` flag, the chain length and a
human-readable `Reason` (used by tests and by the socket layer).

On Windows, `LoadWindowsSystemStore` (Windows only) populates a new
`TCertStore` from the system certificate store: it opens the `Root` and
`CA` stores of the current user and the local machine through the system
`crypt32.dll` API (`CertOpenStore`, `CertEnumCertificatesInStore`,
`CertGetCertificateContextData`), reads each certificate's DER bytes and
parses them with `ParseCertificate`. `crypt32.dll` is a system API, not a
crypto library, so this does not violate the no-external-crypto rule;
parsing and verification stay in pure Pascal. It raises
`TWinCertStoreError` if a store cannot be opened and `EASN1Error` if a
certificate in the store is malformed.

`TCertStore` tracks ownership: `Add` keeps a reference to a certificate
owned by the caller, while `AddOwnedCert` records a certificate the store
created itself (from parsed DER); `Destroy` and `Clear` free the owned
certificates and leave the referenced ones alone. `LoadBundle` parses the
certificates it reads, so it registers them with `AddOwnedCert`: freeing the
returned store releases them, and a malformed bundle releases both the store
and the certificates parsed so far before the error propagates.

`TTLSSocketHandler` resolves the trust store in this order: the
`TrustStore` property, then a bundle loaded from
`CertificateData.CertCA.FileName`, and, on Windows only, the system store
via `LoadWindowsSystemStore` (the handler owns and frees the store it
loads itself). `DisableSystemStore := True` disables the Windows fallback:
with no store configured, `Connect` then fails.

## Embedded root certificates

`tls.roots` makes a consumer independent of a PEM file next to the binary, of
`/etc/ssl` and of the state of the OS store: the trusted roots travel inside
the executable.

- Source of truth in git: `certs/roots.pem` (a certifi/Mozilla snapshot),
  `certs/roots.date` (snapshot date) and `certs/distrusted.txt` (SHA-256
  fingerprints of roots to withhold). Anchors outside the Mozilla set live in
  `certs/extra/*.pem`, one trust anchor per file; they stay out of `roots.pem`
  so that file remains a byte-identical copy of the certifi release and
  `roots.date` keeps describing the Mozilla set, not the additions.
- `make roots` runs `tools/rootsgen`, which parses the snapshot with
  `tls.x509`, sorts the records deterministically, writes the DER table and a
  resource script under `build/roots/`, and compiles the script with `fpcres`
  into `src/tlsroots.res`. The DER table and the script are throw-away;
  `src/tlsroots.res` is committed, because `{$R}` is resolved at compile time:
  a consumer that only puts `src/` on its unit path would otherwise fail with
  "Can't open resource file". `make check-roots` re-runs the generator into
  `build/roots/` and compares the result with the committed file.
- Extra anchors enter the same table through the repeatable `--extra FILE`
  option of `tools/rootsgen`: `make roots` expands every `certs/extra/*.pem`
  into one `--extra` (wildcard order) and the generator appends those records
  after the snapshot. An extra file is read like the snapshot and passes the
  same checks (base64, DER length limit, X.509 parse, `distrusted.txt` trust
  bits), so an extra root listed there is stored as `DISTRUSTED` and never
  becomes a trust anchor. Each extra root is compared byte for byte over the
  whole DER with everything already merged — snapshot plus earlier `--extra`
  entries — and a duplicate aborts generation with the extra file, the subject
  and the file the earlier copy came from, instead of storing two records for
  one anchor; a path without a usable PEM block is likewise an error, never a
  silent skip. The table format, the resource layout and `EmbeddedRoots` are
  untouched, so a consumer still sees one flat trust store.
- `src/tls.roots.pas` links the table in with `{$R tlsroots.res}` and reads it
  back as the `RT_RCDATA` resource `TLSROOTS`, so no file is opened at run
  time. `-dTLS_NO_EMBEDDED_ROOTS` (and `make` on a host without `fpcres`)
  compiles the unit without the resource; it then raises `ECertBundleError`
  instead of returning an empty store.
- The table format lives in `tls.roottable`: a fixed header (magic `TLSROT`,
  version, record count, snapshot date as Unix days, SHA-256 of the payload),
  one 34-byte record per certificate (DER offset/length, subject hash,
  optional 20-byte SKI, trust bit mask) and back-to-back DER blobs.
  `DecodeRootTable` validates every length and offset against the real table
  size before it trusts them; `CertStoreFromTable` parses the DER blobs into a
  `TCertStore` the caller owns and skips records marked `DISTRUSTED`, so a
  distrusted root can never become a trust anchor. A malformed or truncated
  table raises `ECertBundleError`; a partially decoded table or store is never
  returned.
- Every read of the resource is integrity-checked: SHA-256 is recomputed over
  the payload and compared with the digest in the header
  (`VerifyEmbeddedRootsSha256`), so a resource truncated or replaced after
  `make roots` fails loudly instead of silently weakening the trust store.
- `EmbeddedRoots` builds the store on first use under a critical section and
  caches it for the process (the resource is read and parsed at most once, and
  the store is only searched, never mutated, afterwards, so concurrent
  verification is safe). `EmbeddedRootsDate` reports the snapshot date,
  `EmbeddedRootsIsStale(ANow, AMaxAgeDays = 365)` turns it into an age flag
  (a flag, not an error), and `ReleaseEmbeddedRoots` drops the cache for tests
  and leak checks.

The embedded snapshot is a provider, not a policy: `tls.tlssocket` still
resolves its trust store through `TrustStore`, `CertificateData.CertCA` and
the Windows system store, and a consumer that wants the embedded roots creates
the store with `EmbeddedRoots` and assigns it. Wiring it into the socket
handler and the examples is a separate task.

## Private key import

`tls.privkey` turns PEM or DER key material into usable key objects for the
server side (tasks 22, 23). It is the only reader of private keys in the
library.

- **Dispatch.** `SplitPEMKey` finds the first private-key block in a PEM text
  and reports its format by exact header match — `RSA PRIVATE KEY` (PKCS#1),
  `PRIVATE KEY` (PKCS#8), `EC PRIVATE KEY` (SEC1) — so `PRIVATE KEY` is never
  mistaken for `RSA PRIVATE KEY` or for `ENCRYPTED PRIVATE KEY`. `DetectDERKey`
  routes a bare DER blob by its shape: a version INTEGER followed by an INTEGER
  is PKCS#1, by an OCTET STRING is SEC1, by an AlgorithmIdentifier SEQUENCE is
  PKCS#8 whose algorithm OID says RSA or EC. Both return a `TKeyBlob`
  (format + DER bytes) and read no key fields.
- **Formats.** PKCS#1 RSAPrivateKey (RFC 8016 A1.2.1), PKCS#8 PrivateKeyInfo
  (RFC 5958) and SEC1 ECPrivateKey (RFC 5915); P-256 and P-384 only. An
  `ENCRYPTED PRIVATE KEY` block, a version-less `EncryptedPrivateKeyInfo`
  structure and any PBES1/PBES2 algorithm OID are rejected, never decrypted.
- **Validation before any object exists.** The version value, positively and
  minimally encoded INTEGERs, `p*q = n`, `d < n`, `e > 1`,
  `dp = d mod (p-1)`, `dq = d mod (q-1)`, `c = q^-1 mod p`; an EC scalar that is
  exactly the field size of the curve and lies in [1, n−1], and a public point
  on the curve equal to scalar·G (derived from the scalar when the structure
  carries no public key). A failure raises `EKeyImportError` and releases
  everything built so far, so no partially filled key is ever returned.
- **Ownership.** The returned `TRSAKey` owns clones of its five components. The
  EC parsers hand out a `TECKeypair` and a `TECCurve` owned by the caller, and
  `TECPrivateKey` takes ownership of both and frees both; it exposes
  `Sign`/`Verify` (ECDSA with the hash the curve selects) and
  `PublicPointBytes` (the uncompressed SEC1 point a Certificate message
  carries). Keys travel to the server as objects — the library never writes key
  material out.
- **Test-side certificates.** The DER builders added to `tls.asn1` let the tests
  produce certificates with the library itself, without `openssl`:
  `BuildSelfSignedCertificate`/`CertificatePEM` in `tests/e2e_support.pas` and
  the standalone `tests/tools/certgen.lpr` build self-signed RSA and EC
  certificates over the TBSCertificate's own DER bytes, and
  `tests/fixtures/gen_certs.sh` uses that generator for the fixture certificates
  that the interop tests serve. The export helpers added for task 25 put such a
  certificate and its key where an independent reference can read them:
  `WriteCertificateDer` writes the DER a `Certificate` message carries (`openssl
  verify` reads DER as well as PEM), and `PublicKeyInfoDER`/`PublicKeyPEM`/
  `WritePublicKeyPEM` export the key's DER SubjectPublicKeyInfo as the PEM block
  `openssl x509 -pubkey` prints, so `openssl dgst -verify` checks a handshake
  signature against the public key the client received. They are test helpers,
  not library API.

## TLS 1.2 client

`tls.tls12` implements the client side of RFC 5246:

- record layer (content types, version, fragmentation, 2^14 payload limit);
- handshake messages and flight assembly, with a running transcript hash;
- `ClientHello` with SNI, `supported_groups`, `signature_algorithms`,
  extended master secret and renegotiation info;
- parsing of `ServerHello`, `Certificate`, `ServerKeyExchange`,
  `ServerHelloDone`; `ClientKeyExchange` for ECDHE (P-256/P-384) and DHE;
- `ChangeCipherSpec`, `Finished`/VerifyData (constant-time comparison);
- AEAD record protection: AES-GCM (RFC 5288) and ChaCha20-Poly1305
  (RFC 7905); CBC and static-RSA suites are explicitly rejected.

## TLS 1.2 server

`tls.tls12server` implements the server side of RFC 5246 on the record and
handshake plumbing of `tls.tls12` (task 22, stage S2). Like the client it takes
no socket and no file — only an `ITLSTransport` — and it receives its key
material as objects from `tls.privkey`:

- Handshake builders: `ServerHello` (extension block, an empty `session_id`
  for a full non-resumable handshake, and the RFC 8446 §4.2.10 downgrade
  sentinel in the last 8 bytes of `server_random` when `SupportsTLS13` is set),
  `Certificate` (`certificate_list` with 3-byte lengths), `ServerKeyExchange`
  for ECDHE named curves (`curve_type || named_curve || ECPoint`) and for DHE
  (`dh_p || dh_g || dh_Ys`), and the empty `ServerHelloDone`.
- `ServerKeyExchange` signatures over
  `client_random || server_random || params`: RSA PKCS#1 v1.5 with the
  `DigestInfo` of the negotiated `*_sha256/384/512` scheme, left-padded to the
  modulus length, or ECDSA over the curve's hash, DER-encoded as
  `ECDSA-Sig-Value` (one minimal INTEGER per `r`/`s`).
- Negotiation: `SelectTLS12ServerCipherSuite` walks the server preference list
  of ECDHE/DHE + AEAD suites and never selects CBC, static-RSA or an unknown
  offer (the choice also reports the `TTLS12AuthKind` the certificate must
  match); `SelectTLS12ServerSignatureScheme` intersects the server list with
  the client's `signature_algorithms` and with the key type/curve;
  `SelectTLS12ServerKeyExchangeGroup` intersects the server order
  (P-256/P-384, ffdhe2048/ffdhe3072) with `supported_groups` and falls back to
  the server default when the client sent none;
  `NegotiateTLS12ServerSecurityExtensions` echoes `server_name` (as an empty
  acknowledgement), `extended_master_secret` and `renegotiation_info` exactly
  when they were offered, and rejects a malformed or duplicated one.
- Key exchange reuses the role-neutral `TTLS12ECDHEKey`/`TTLS12DHEKey` of
  `tls.tls12`: the server generates its ephemeral pair from `tls.rand`,
  publishes its share in `ServerKeyExchange`, derives the premaster secret from
  the parsed `ClientKeyExchange` and frees the pair. The master secret goes
  through the RFC 7627 session hash when EMS was negotiated, and the key block
  through `tls.prf`.
- `TTLS12Server`: `SetRSACredentials`/`SetECDSACredentials` copy the chain
  (leaf first) and take ownership of the key object, `Accept(ATransport)` runs
  the whole handshake (ClientHello → first flight →
  `ClientKeyExchange`/`ChangeCipherSpec`/`Finished` → server
  `ChangeCipherSpec`/`Finished`, with the client `verify_data` compared in
  constant time), and `Send`/`Recv`/`Shutdown`/`Close` mirror `TTLS12Client`.
  Application data is split into records of at most 2^14 plaintext bytes, each
  protected with the write key, the fixed IV and a per-direction sequence
  counter; `Recv` keeps plaintext that a record carried beyond the caller's
  request and reports `close_notify`, EOF and read timeouts as 0.
- Failures are loud and never leave a half-open session: an unsupported
  version, compression, suite, group, signature scheme or extension, a
  truncated or oversized message and a bad `ClientKeyExchange`/`Finished` all
  raise `ETLS12Error`, after a best-effort plaintext `handshake_failure` alert
  (the server `ChangeCipherSpec` has not been sent yet) and with the
  transcript, ephemeral pair and session keys released.

## TLS 1.3 server

`tls.tls13server` implements the server side of the RFC 8446 1-RTT handshake
(task 23, stage S3) on top of `tls.tls13`'s key schedule, record protection and
CertificateVerify/Finished helpers, `tls.tls12`'s transport, record framing,
alerts and shared encoders, and the keys imported by `tls.privkey`. Like the
client it takes no socket and no file — only an `ITLSTransport`:

- ClientHello parsing that keeps every extension verbatim next to the derived
  fields (SNI, `supported_versions`, `supported_groups`,
  `signature_algorithms`, `client_shares`) and refuses truncated, duplicated or
  over-long vectors; `CheckTLS13ServerClientHello` adds the requirements that
  only apply to a TLS 1.3 offer (legacy version 0x0303, one zero compression
  method, an extensions block), so a TLS 1.2 ClientHello reaches the fallback
  unjudged.
- Builders: `ServerHello` (echoed `legacy_session_id`, fixed `legacy_version`
  and compression, `supported_versions = 0x0304` and exactly one `key_share`,
  a fresh random unless the caller supplies one, and never the
  HelloRetryRequest sentinel), `EncryptedExtensions` (the empty `server_name`
  acknowledgement when the ClientHello carried SNI), `Certificate` in the
  TLS 1.3 entry format (empty `certificate_request_context`, 3-byte lengths,
  empty per-entry extensions), `CertificateVerify` and `Finished`.
- `CertificateVerify` signatures over the RFC 8446 §4.4.3 content with the
  server context string: ECDSA with the key's own curve hash, DER-encoded as
  `ECDSA-Sig-Value`, or RSASSA-PSS with SHA-256 and a 32-byte salt, left-padded
  to the modulus; a scheme that does not match the key type or curve is
  refused.
- Negotiation with a server preference list and no silent widening: the three
  AEAD suites (AES-128-GCM first), X25519/P-256/P-384 (X25519 first) and the
  signature schemes the installed key can produce. An empty offer, a pre-TLS
  1.3/CBC/static-RSA/signalling suite, an unknown group, a share for a group
  the client did not announce and a missing `signature_algorithms` are refused
  with `ETLS13Error` and a `handshake_failure` alert.
- Handshake flow: plaintext `ServerHello`, handshake secrets from
  `TLS13DeriveKeySchedule`, the protected flight (EncryptedExtensions,
  Certificate, CertificateVerify, Finished) with the transcript extended after
  each message, the application traffic secrets derived as soon as the server
  Finished is on the wire (RFC 8446 §7.1 — the client switches its read keys
  there), then the client `Finished` with a constant-time `verify_data`
  comparison. `Send`/`Recv`/`Shutdown`/`Close` mirror `TTLS13Client`; the
  sequence numbers of all four key sets are checked against a wrap
  (RFC 8446 §5.5) and post-handshake `KeyUpdate`/`NewSessionTicket` messages
  are refused loudly.
- Version selection: without a `supported_versions` offer of `0x0304` a
  caller-configured, caller-owned `TLS12Fallback: TTLS12Server` receives the
  replayed ClientHello (read once through a private recording/replay
  transport) and finishes the TLS 1.2 handshake with `SupportsTLS13` set, so
  the RFC 8446 §4.2.10 downgrade sentinel is written; `Send`/`Recv`/
  `Shutdown`/`Close` then delegate to it and `FallbackUsed` reports TLS 1.2.
  With no fallback the ClientHello is refused with a plaintext fatal
  `protocol_version` alert, never silently downgraded. HelloRetryRequest stays
  out of scope: a missing or unusable `key_share` after a 1.3 offer is a
  `handshake_failure`.
- Alerts follow the state's protection level — plaintext before the
  `ServerHello`, handshake keys until the server Finished, application keys
  afterwards — and only one fatal alert is ever written per connection.

## TLS 1.3 client

`tls.tls13` implements the client side of RFC 8446 on top of the transport and
record plumbing of `tls.tls12`:

- HKDF (RFC 5869) over HMAC-SHA256/384/512 and `HKDF-Expand-Label` with the
  `tls13 ` prefix; the full key schedule (early/derived/handshake/master
  secrets and the four handshake/application traffic secrets, aggregated in
  `TTLS13KeySchedule`).
- 1-RTT handshake: `ClientHello` with SNI, `supported_versions = 0x0304`,
  `supported_groups`, `signature_algorithms`, `key_share` and
  `psk_key_exchange_modes`; parsing of `ServerHello`,
  `EncryptedExtensions`, `Certificate` (TLS 1.3 format) and
  `CertificateVerify`; `Finished` with constant-time verify-data comparison.
- Key exchange `key_share` on X25519 (`tls.x25519`), P-256 and P-384
  (shared secret = X coordinate of the (EC)DHE point).
- Record layer 1.3: AEAD only (`TLS_AES_128_GCM_SHA256`,
  `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`),
  `nonce = iv XOR seq_num`, AAD = the record header, inner plaintext
  `content || content_type || 0^padding`; legacy `ChangeCipherSpec` records
  are ignored.
- `CertificateVerify` verification with the RFC 8446 §4.4.3 content string
  (`0x20 * 64 || context || 0x00 || Transcript-Hash`) for
  `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384` and
  `rsa_pss_rsae_sha256`; the chain reuses `tls.certstore`.
- High-level `TTLS13Client` (`Connect`/`Send`/`Recv`/`Shutdown`/`Close`,
  `HandshakeDone`, `CipherSuite`, `CertChain`, `PendingBytes`), still
  transport-agnostic through `ITLSTransport`.

Unsupported cases fail loudly with `ETLS13Error`: HelloRetryRequest is
detected via its sentinel random and rejected, 0-RTT/early data and PSK
resumption are not supported, and unknown suites, groups or signature
schemes are refused.

## Server socket listener

`tls.tlsserversocket` is the layer-4 server side (task 24, stage S4 of
[`plan-server.md`](plan-server.md)) and the only unit on the server side that
touches a socket: the layer-3 servers keep speaking through `ITLSTransport`, so a
handshake stays testable over paired memory streams. Four pieces:

- **Configuration.** `TTTLSServerConfig` holds the certificate chain in DER
  (leaf first, a managed array the record owns), exactly one private key object
  imported by `tls.privkey` (`RSAKey` or `ECKey`, **borrowed** — the config never
  frees it), an optional expected SNI `Host` (RFC 6066 host_name, `''` serves any
  host) and an advertised-only `ALPN` list (RFC 7301 protocol ids, advertised and
  never enforced, because neither layer-3 server emits an ALPN extension).
  `ServerConfigValidate` checks chain, key, host and ALPN before a socket is
  accepted, so a misconfigured endpoint never consumes a ClientHello it cannot
  answer; a credential problem is reported as `ETLSServerSocketError`, not as a
  layer-3 protocol error, because it is a deployment mistake the caller can fix.
- **Listener.** `TTLSTCPServerListener` subclasses FPC's `TInetServer` with no
  `TSocketHandler` attached — the TLS session owns the connection, not FPC's
  handler machinery. `Open` binds with `SO_REUSEADDR` (a restart on the same port
  does not fail on a lingering `TIME_WAIT`; the setter is a no-op on Windows) and
  listens with the inherited backlog, `AcceptConnection` waits for one connection
  and returns it as a `TSocketStream` the caller owns, and `Close` is terminal
  because `TSocketServer` owns the fd — a restart means a fresh instance, which
  `SO_REUSEADDR` lets bind the same port. `Accept` is overridden to do a plain
  `fpAccept` with an EINTR retry and report a failure as `ETLSServerSocketError`
  instead of `ESocketError`. IPv4 only, one connection per call; concurrency is a
  host concern.
- **Accepted-socket transport.** `TTLSServerSocketTransport` is the server-side
  twin of `tls.tlssocket.TTLSInetSocketTransport`: `fprecv`/`fpsend` on the file
  descriptor, bypassing `TSocketStream`'s buffered I/O and any handler, and
  `MSG_NOSIGNAL` on Unix so a broken pipe is an error return rather than a fatal
  `SIGPIPE`. Every read and write is preceded by a `select()` readiness wait
  bounded by `TimeoutMs` (`TLSServerSocketDefaultTimeoutMs = 10000`, `0` waits
  indefinitely), so neither a peer that stops sending nor one that stops reading
  can hang the accept loop; an expired wait is `TLSTransportError`, never a
  partial record. Sub-second values reach `select()` as `tv_sec`/`tv_usec`, so
  they are not subject to the whole-second rounding of `TInetSocket` connect
  timeouts noted in AGENTS.md. The stream is borrowed — the session frees it.
- **Session.** `TTLSServerSession` is one accepted connection. It takes ownership
  of the stream, adapts it, clones the configured key once per server (`TRSAKey`
  through `FromPrivate`, `TECPrivateKey` through a fresh curve plus a cloned key
  pair) and hands each clone over, because both layer-3 servers take ownership of
  the key they are given and are single-use; the config keeps its borrowed key, so
  one configuration can serve any number of connections. It installs credentials,
  wires `TTLS13Server.TLS12Fallback` to a `TTLS12Server` with `SupportsTLS13` set
  and runs `Accept`: version negotiation is the TLS 1.3 server's decision alone —
  the session never sniffs a ClientHello, and `SupportsTLS12 = False` makes the
  endpoint TLS 1.3-only, so a ClientHello without a `0x0304` offer gets a fatal
  `protocol_version` alert. `Send`/`Recv`/`Shutdown`/`Close` delegate to whichever
  server completed the handshake, and `NegotiatedVersion` (`snvTLS13`/`snvTLS12`),
  `CipherSuite`, `HandshakeDone` and `FallbackUsed` report the outcome. A refused
  handshake frees both servers (which releases the key clones, the ephemeral
  (EC)DHE pairs and every session secret), closes the socket and re-raises the
  original typed error unchanged; the alert the refusing server wrote stays the
  peer's only signal, and `Destroy` releases the same set without writing an
  alert, so a session dropped by an accept loop leaves no half-open socket and no
  key material behind.

`examples/https_server.pas` is the OpenSSL-free host for this unit: it loads a
certificate chain (PEM or DER) and a private key through `tls.privkey`, serves
`GET /` over a `TTLSServerSession`, and answers both `openssl s_client -tls1_3`
and `-tls1_2`. Keys enter the library only through `tls.privkey` and are never
serialized back out.

## HTTP server

`tls.httpcore` and `tls.httpserver` are the layer-4 HTTP pair (task 27, stage
S7 of [`plan-server.md`](plan-server.md)). The HTTP layer sits **on top of**
the TLS server socket, not beside it, and neither unit talks to a socket or a
file directly:

- `tls.httpcore` is the whole protocol: request parsing (request line, header
  block up to CRLFCRLF, body by `Content-Length`), the keep-alive rule,
  response serialization and the typed `EHTTPError` with explicit limits. Its
  I/O goes through its own `IHTTPByteTransport` (`Read`/`Write`, modelled on
  `ITLSTransport`), so the parser is testable over paired memory streams and
  knows nothing about TLS or sockets.
- `tls.httpserver` is the integration: it adapts a completed
  `TTLSServerSession` from `tls.tlsserversocket` to `IHTTPByteTransport`
  (`THTTPSessionTransport`), so every protocol byte travels on the encrypted
  channel, and it owns the only socket handling on the HTTP side —
  `TTLSTCPServerListener` accepts and `THTTPServer` runs the thread-per-
  connection accept loop. Protocol logic never lives here.

Deliberate simplifications, all failing loudly with `EHTTPError` rather than
misbehaving silently:

- **Bodies are `Content-Length` only.** Any `Transfer-Encoding` other than
  the no-op `identity` — including `chunked` — is rejected
  (`ecUnsupportedTransferEncoding`) before a body byte is read.
- **`CONNECT` is refused by the core** (`ecUnsupportedMethod`); unknown
  methods pass through to the handler, which answers 405.
- **`Upgrade` headers and `multipart/` bodies are rejected**
  (`ecUpgradeUnsupported` / `ecMultipartBody`), and **pipelined requests are
  refused** (`ecPipelining`) via the server-side read-ahead check.
- **No content coding** (gzip/deflate), **no cookie parsing, no URL
  decoding** (the target is kept verbatim) and no HTTP/2; HTTP/1.0 parses
  fine but needs an explicit `Connection: keep-alive` to stay open.
- ALPN remains advertised-only, exactly as in `tls.tlsserversocket`; the
  HTTP layer does not enforce a negotiated protocol.

## Data flow (HTTPS)

```
application HTTP client
        |  TStream / socket API
        v
tls.tlssocket  (TSSLSocketHandler-compatible handler)   [task 14]
        |  ITLSTransport
        v
tls.tls12 / tls.tls13  (record layer + handshake)       [task 12, 13]
        |
        +--> tls.certstore  (verify server chain)       [task 11]
        |      |
        |      +--> tls.roottable -> tls.roots (embedded roots, optional) [task 19]
        +--> tls.prf / HKDF, tls.aes / tls.chacha20 (keys, AEAD)
        +--> tls.ec / tls.rsa / tls.dh (key exchange)

tls.tls13  (HKDF + 1-RTT handshake)                    [task 13]
        |  reuses tls.tls12's ITLSTransport, record/handshake primitives
        |  and certificate chain
        +--> tls.x25519 / tls.ec (key_share)
        +--> tls.aes / tls.chacha20 (AEAD record protection)

tls.tls12server  (server half of the handshake)        [task 22]
        |  driven through ITLSTransport by tls.tlsserversocket [task 24]
        +--> tls.tls12 (records, handshake framing, AEAD,
        |               role-neutral ECDHE/DHE key objects)
        +--> tls.privkey -> tls.rsa / tls.ec (certificate key, SKE signature)
        +--> tls.prf (master secret and key block, EMS session hash)
        +--> tls.rand (server_random, ephemeral (EC)DHE pair)

tls.tls13server  (server half of the 1-RTT handshake)   [task 23]
        |  driven through ITLSTransport by tls.tlsserversocket [task 24]
        +--> tls.tls13 (HKDF key schedule, key_share helpers,
        |               record protection, CertificateVerify
        |               content and Finished helpers)
        +--> tls.tls12 (records, handshake framing, alerts,
        |               SNI acknowledgement, ECDSA-Sig-Value encoder)
        +--> tls.privkey -> tls.rsa / tls.ec (CertificateVerify signature)
        +--> tls.x25519 / tls.ec (server key_share, (EC)DHE secret)
        +--> tls.rand (ServerHello random, ephemeral key pair)
        +--> tls.tls12server (optional TLS 1.2 fallback, task 22)

tls.tlsserversocket  (listener + per-connection session)   [task 24]
        |  AcceptConnection -> TSocketStream -> TTLSServerSocketTransport
        |  (ITLSTransport); the session clones the configured key per server
        +--> ssockets (TInetServer: bind with SO_REUSEADDR, listen, accept)
        +--> tls.tls13server (TLS 1.3 handshake)
        |      +--> TLS12Fallback -> tls.tls12server (no 0x0304 offer)
        +--> tls.privkey -> tls.rsa / tls.ec (key cloned per connection)

tls.httpserver  (HTTPS endpoint: config, handler, thread-per-connection) [task 27]
        |  THTTPServer -> TTLSTCPServerListener (accepts; the only socket
        |  handling on the HTTP side) -> TTLSServerSession (TLS)
        |  THTTPSessionTransport = IHTTPByteTransport over the encrypted
        |  session, so httpcore never sees a socket
        +--> tls.httpcore (parse -> handler -> serialize, keep-alive loop)
        +--> tls.tlsserversocket (TTTLSServerConfig, session) [task 24]
```

`tls.tlsserversocket` (task 24) is the listener both server units were waiting
for. `tests/test_tls12server.pas` and `tests/test_tls13server.pas` still drive
`TTLS12Server.Accept`/`TTLS13Server.Accept` over paired in-memory transports
against the library's own clients, the `ServerKeyExchange` and
`CertificateVerify` signatures are checked by the client verifiers and, when the
CLI is available, by `openssl dgst` over the exported SubjectPublicKeyInfo
(`PublicKeyInfoDER`/`PublicKeyPEM` of the key the server signed with), and the
TLS 1.2 downgrade sentinel of the fallback path is read straight out of the
ServerHello bytes the server wrote.
`tests/test_tlsserversocket.pas` runs the same rounds over a real loopback
socket: `TTLSTCPServerListener` binds a port on 127.0.0.1, a worker thread
accepts one connection and runs `TTLSServerSession`, and the library's own
`TTLS13Client`/`TTLS12Client` over `TTLSInetSocketTransport` verifies the
presented chain against the fixture CA store; refused handshakes are checked on
the wire for the fatal alert and for a socket that ends, and one heap-traced
cycle of every path must leave the allocation count unchanged.

The `examples/https_client.pas` program exercises the TLS 1.2 path end to end
(via `tls.tlssocket`) and `examples/https_server.pas` serves a `GET /` over
`tls.tlsserversocket`, answering `openssl s_client -tls1_3` and `-tls1_2` (the
latter through the TLS 1.2 fallback); both are built by `make example`, and
`make check-no-openssl` fails if any library or example `uses` clause pulls in
the FPC OpenSSL bindings. `tls.tls13` is not yet wired into `tls.tlssocket`; it
is driven directly through `ITLSTransport` by `tests/test_tls13_e2e.pas` and
`tests/tools/tls13_client.pas`.

The tests that need a live TLS server (`test_tls12_e2e`, `test_tls13_e2e`,
`test_tlssocket`, `test_server_e2e`) share `tests/e2e_support.pas`: it
generates a throwaway CA and leaf certificate with the `openssl` CLI for the
run (`TE2EPki`, RSA or EC on P-256 or P-384) and provides a bounded connect,
so those tests need neither fixture key material nor an unbounded wait.
Besides the PEM pair a server starts with, `TE2EPki` exports the leaf as DER
(`leaf.der` — the exact bytes a `Certificate` message carries) and its public
key as a PEM SubjectPublicKeyInfo (`leaf.pub`), so a reference check reads what
the wire actually carried: `openssl verify -CAfile <ca.crt> leaf.der` checks
the chain the server presents, and `openssl dgst -sha256|-sha384 -verify
leaf.pub -signature <sig> <signed>` checks a `ServerKeyExchange` or
`CertificateVerify` signature against the key the client received. The same
pair is written for a certificate the library built itself, through
`WriteCertificateDer` and `WritePublicKeyPEM` over the `PublicKeyInfoDER` of
the key the server holds. `RunOpenSSLClient` drives `openssl s_client` against
the library server: it feeds stdin, closes it (`-no_ign_eof` makes the client
exit on that EOF), ignores SIGPIPE while writing, and kills the client once the
run exceeds its bound, so a client stuck on a server that never answers fails
with the output captured so far instead of hanging the run. `openssl` remains
the only external reference they use — as a server/interoperability partner and
as the independent verifier of handshake signatures and chains.
`test_tlsserversocket` runs its loopback rounds without the CLI: throwaway
self-signed certificates built by `e2e_support.BuildSelfSignedCertificate`,
plus the fixture leaf/CA pair from `make fixtures` for the chain-verification
rounds, which skip when the git-ignored fixture keys are absent.

## Conventions

- Units are named `tls.<area>.pas`; the `tls.` prefix avoids collisions with
  RTL/FCL units.
- Errors are typed (`EBNError`, `EASN1Error`, `EKeyImportError` (from
  `EASN1Error`), `EX509Error`, `ECertBundleError`, `TWinCertStoreError`,
  `ETLS12Error`, `ETLS13Error`, `ETLSServerSocketError`, …) and raised on
  malformed input rather than returning partial data.
- Server key material enters the library only through `tls.privkey` and is
  handed on as an object; it is never serialized to disk, logged or embedded.
- Secret-dependent comparisons are constant-time; secret material is never
  logged.
- Randomness for keys, nonces and IVs comes from `tls.rand` only.
