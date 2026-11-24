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
    tls12server, tls13server       (planned — tasks 22, 23)
[4] tls.tlssocket, examples        (use [3])
    tls.tlsserversocket            (planned — task 24)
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

The server units marked *planned* belong to milestone H
([`plan-server.md`](plan-server.md)) and do not exist yet; they will be added
by tasks 22–24 and documented here when they ship. They reuse the layer-3
record/handshake code and speak through the same `ITLSTransport`.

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
| `tls.tls12` | TLS 1.2 client: record layer, handshake, AEAD record protection, alerts, `ITLSTransport`, high-level `TTLS12Client`. | `tls.bn`, `tls.rand`, `tls.sha2`, `tls.hmac`, `tls.aes`, `tls.chacha20`, `tls.rsa`, `tls.ec`, `tls.dh`, `tls.prf`, `tls.x509`, `tls.certstore` |
| `tls.tls13` | TLS 1.3 client (RFC 8446): HKDF key schedule, AEAD-only record layer, 1-RTT handshake, `TTLS13Client`; HelloRetryRequest/0-RTT are rejected. | `tls.tls12`, `tls.sha2`, `tls.hmac`, `tls.rand`, `tls.bn`, `tls.ec`, `tls.x25519`, `tls.rsa`, `tls.x509`, `tls.certstore`, `tls.aes`, `tls.chacha20` |
| `tls.tlssocket` | FPC `sslsockets`-compatible socket handler (`TTLSSocketHandler`) and `ITLSTransport` adapter over a connected socket (`TTLSInetSocketTransport`); on Windows, `Connect` falls back to the system certificate store unless `DisableSystemStore` is set. | `tls.tls12`, `tls.certstore`, `ssockets`, `sslsockets`, `sslbase` |

## Transport abstraction

Protocol code never talks to a socket or a file directly. `tls.tls12` and
`tls.tls13` read and write through `ITLSTransport`:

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
  that the interop tests serve. They are test helpers, not library API.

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
```

The `examples/https_client.pas` program exercises the TLS 1.2 path end to end
(via `tls.tlssocket`) and `make check-no-openssl` fails if any library or
example `uses` clause pulls in the FPC OpenSSL bindings. `tls.tls13` is not yet
wired into `tls.tlssocket`; it is driven directly through `ITLSTransport` by
`tests/test_tls13_e2e.pas` and `tests/tools/tls13_client.pas`.

The tests that need a live TLS server (`test_tls12_e2e`, `test_tls13_e2e`,
`test_tlssocket`) share `tests/e2e_support.pas`: it generates a throwaway CA
and leaf certificate with the `openssl` CLI for the run and provides a
bounded connect, so those tests need neither fixture key material nor an
unbounded wait. `openssl` remains the only external reference they use, and
only as a server/interoperability partner.

## Conventions

- Units are named `tls.<area>.pas`; the `tls.` prefix avoids collisions with
  RTL/FCL units.
- Errors are typed (`EBNError`, `EASN1Error`, `EKeyImportError` (from
  `EASN1Error`), `EX509Error`, `ECertBundleError`, `TWinCertStoreError`,
  `ETLS12Error`, `ETLS13Error`, …) and raised on malformed input rather than
  returning partial data.
- Server key material enters the library only through `tls.privkey` and is
  handed on as an object; it is never serialized to disk, logged or embedded.
- Secret-dependent comparisons are constant-time; secret material is never
  logged.
- Randomness for keys, nonces and IVs comes from `tls.rand` only.
