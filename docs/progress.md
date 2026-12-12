# Progress notes

Implementation notes, verified vectors and FPC-specific pitfalls. This file is
updated together with the code so that future work does not have to rediscover
them.

## Status

| Milestone | Scope | State |
| --- | --- | --- |
| A | primitives: BN, CSPRNG, SHA-2/HMAC, AES, ChaCha20-Poly1305 | done |
| B | asymmetric crypto: RSA, EC (P-256/P-384), X25519, DH | done |
| C | certificates: ASN.1/DER, X.509, chain verification | done |
| D | TLS 1.2 client (record layer, handshake, AEAD suites) | done |
| E | integration: TLS socket layer, OpenSSL-free HTTPS client | done |
| F | TLS 1.3 client (RFC 8446, 1-RTT, HKDF, AEAD-only, X25519) | done |
| G | trust sources: Windows system store, embedded root bundle | done |
| H | TLS server: key import, TLS 1.2/1.3 server, listener, interop | done — stages S1 (`tls.privkey`, 2026-11-24), S2 (`tls.tls12server`, 2026-11-25), S3 (`tls.tls13server`, 2026-11-25), S4 (`tls.tlsserversocket`, 2026-11-25) and S5 (`tests/test_server_e2e.pas`, 2026-11-26) shipped; S6 (docs, task 26, 2026-12-01) closes the milestone (`docs/plan-server.md`) |

Test suite: `make test` → **620 tests, 0 errors, 0 failures** (FPC
3.2.2); `make check-no-openssl` → no OpenSSL unit references; `make leaktest`
→ `TCertVerifyTests`, `TPrivKeyTests`, `TTLS12ServerTests`,
`TTLS13ServerTests`, `TTLSServerSocketTests`, `TServerE2ETests`,
`THTTPCoreTests` and `THTTPServerTests` green with `0 unfreed memory blocks`
at exit. The five server suites total 143 tests (16 + 41 + 26 + 15 + 61);
the HTTP layer of task 27 adds 59 more (50 + 9). The end-to-end tests drive a real `openssl s_server`
and are skipped when the `openssl` CLI is unavailable; the server interop
rounds drive `openssl s_client` against the library server — `bin/https_server`
and the loopback listener of `tests/test_server_e2e.pas` — and skip the same
way; the network-required test to `example.com` only runs when
`TLS_TEST_NETWORK=1`.

## Merge: wip/subag-tls-transport into main (2026-10-16)

The submodule branch `deps/tls` (`wip/subag-tls-transport`, commit
"X25519, ciphertext record limit, pathlen fix; TLS 1.3 client") was merged
into `main` in the standalone clone (`../tls`). The two lines of work had
diverged from `f69dbfe`, so the merge kept the richer implementation of each
area and ported the rest:

- `tls.tls13.pas` from `main` (full 1-RTT client, `CertificateVerify`,
  record layer) plus X25519 key shares taken from the branch: the branch's
  `src/tls.x25519.pas` is now part of the library and `tls.tls13` uses it
  for `key_share` (X25519 is the first default group);
- `tests/test_x25519.pas` from the branch (RFC 7748 vectors);
- `TLS12DefaultSupportedGroups` and the certstore path-length constraint
  from the branch (advertise only implemented groups; count additional
  certificates, not the leaf);
- the ciphertext record limit (`TLSRecordMaxCiphertext` / `AMaxLength`) was
  already present on `main`;
- `tests/test_tls12.pas`, `tests/testrunner.lpr`, README/plan/architecture/
  progress docs merged by hand.

## Fix: EMSA-PSS emBits used the byte length instead of the modulus bits

`PSSEncode`/`PSSVerify` derived `emBits` as `emLen*8 - 1`, but RFC 8017
uses `emBits = modBits - 1` and `emLen = ceil(emBits/8)`. A 1024-bit RSA
key whose primes give a 1023-bit modulus is common (`p`, `q` both 512-bit),
and for it `emLen` is 128 while only 1022 bits are significant: the old
code cleared the top bit only, so EM could be >= n and a valid signature
occasionally failed to verify (about 8% of randomly generated keys).
`PSSEncode`/`PSSVerify` now take the modulus bit length; `SignPSS`/
`VerifyPSS` pass `N.BitLength`. Regression:
`tests/test_rsa.pas` → `TestPSSModBitsBoundary` asserts that with a 1023-bit
modulus the top two bits of EM are zero.

## Windows default certificate store (task 18)

On Windows the library now uses the system certificate store by default,
so a consumer does not have to point it at a PEM bundle. `crypt32.dll` is
a system API (not a crypto library), so this does not violate the "no
external crypto dependencies" rule; it is the only external call the
library makes on Windows — parsing and verification stay in pure Pascal.

- `tls.certstore` gains `LoadWindowsSystemStore: TCertStore` (Windows
  only). It opens the system `Root` and `CA` stores (`CertOpenStore` with
  `CERT_SYSTEM_STORE_CURRENT_USER` / `LOCAL_MACHINE`), enumerates every
  certificate (`CertEnumCertificatesInStore`), copies each certificate's
  DER bytes out of its context (`CertGetCertificateContextData`), parses
  them with `ParseCertificate` and adds the results via `AddOwnedCert`.
  Every context is freed and both stores are closed before returning; a
  store that cannot be opened raises the new typed error
  `TWinCertStoreError`, a malformed certificate raises `EASN1Error` (the
  partially filled store is dropped first).
- `TCertStore` now distinguishes owned from referenced certificates:
  `Add` keeps a reference only (the caller still owns the certificate),
  `AddOwnedCert` records the certificate in an internal owned list that
  `Destroy` frees. `LoadWindowsSystemStore` uses `AddOwnedCert`, so
  freeing the returned store releases everything it created.
- `TTLSSocketHandler.Connect` resolves the trust store in order: the
  `TrustStore` property, then a bundle from
  `CertificateData.CertCA.FileName`, then — on Windows only — the system
  store via `LoadWindowsSystemStore` unless the new `DisableSystemStore`
  field (default `False`) is set. The handler owns a store it loaded
  itself and frees it after the handshake; with verification requested
  and no store resolvable, `Connect` still returns `False`.
- `examples/https_client.pas` and `tests/tools/tls13_client.pas` load the
  Windows system store on Windows when no CA file is given (the caller
  owns and frees it); on other platforms the old "no CA bundle" error is
  kept.

Tests (skipped off-Windows via `{$ifdef windows}`): `test_certverify` →
`TestWinSystemStoreNonEmpty` (the loaded store is non-empty) and
`TestWinSystemStoreKnownRoot` (the long-lived "Baltimore CyberTrust Root"
is present); `test_tlssocket` → `TestWinSystemStoreFallback` (a connect to
the local `openssl s_server` with no explicit store fails with a chain
error — "issuer not found in store" — proving the fallback used the
system store, where the fixture CA is absent, instead of the strict "no
trust store" error) and `TestWinSystemStoreExampleDotCom` (a verified
connect to `example.com:443` with no explicit store; runs only when
`TLS_TEST_NETWORK=1`). `TestNoTrustStoreFails` sets
`DisableSystemStore := True` so it still asserts the strict no-store
failure on every platform.

## Embedded root certificates (task 19)

The Mozilla root program now ships inside the executable. A DER table of
trusted roots is embedded as an `RT_RCDATA` resource of `tls.roots`, read
lazily once per process, integrity-checked with SHA-256 and turned into a
`TCertStore` that `VerifyChain` accepts; the PEM snapshot in `certs/` stays the
source of truth in git. No external crypto dependency was added — base64, DER
parsing and SHA-256 were already here — and `fpcres` is needed only by the
generator, never at run time.

- `tls.certstore` gained the memory readers `LoadPEMFromMemory(text)` and
  `LoadBundleFromStream(stream)`; `LoadPEM` and `LoadBundle` are now thin file
  wrappers over them, so a bundle can come from a file, a resource or any
  `TStream`. Errors stay `EASN1Error`, and a bundle store owns its certificates
  (`AddOwnedCert`). The spec also listed `LoadBundleFromMemory`; it was not
  added — a string goes through `LoadBundleFromStream` with a `TStringStream`,
  and one bundle reader is enough.
- `TCertStore` lookups are indexed. `Add`/`AddOwnedCert` compute each
  certificate's lookup keys once — the canonical subject name (lower-case,
  blanks collapsed; the same `CanonicalSubjectName`/`subjectHash` normalisation)
  and its SKI as lower-case hex — and keep sorted order arrays, so
  `FindBySubject`/`FindBySKI` are binary searches that still return the
  certificate added first. Lookups never write, so a store shared between
  threads (the embedded roots) can be searched concurrently. `VerifyChain` and
  its `Reason` texts are untouched, and `test_tlssocket` passes unchanged.
- `tls.roottable` owns the format: a 48-byte header (`TLSROT`, version, flags,
  `count`, `snapshotDate` as Unix days, `dataSha256`), 34-byte records
  (`derOffset`, `derLength`, `subjectHash`, `skiPresent` + 20-byte SKI, trust
  bits `web`/`email`/`code`/`distrusted`) and then the DER blobs; `dataSha256`
  covers everything after the header. `DecodeRootTable` validates magic,
  version, flags, `count` bounds, every offset/length and the record area, and
  raises the new `ECertBundleError` on the first violated invariant;
  `CertStoreFromTable`/`BuildCertStore` skip `distrusted` entries — they never
  become trust anchors — and return a store that owns its certificates.
- `tools/rootsgen/rootsgen.lpr` reads `certs/roots.pem` with its own PEM
  splitter and base64 decoder, parses each certificate through `tls.x509`,
  derives the subject hash, the SKI and the trust byte, sorts records
  deterministically (`subjectHash`, then SHA-256 of the DER, then PEM order),
  writes `build/roots/roots.bin` and `build/roots/tlsroots.rc` and calls
  `fpcres` to produce `src/tlsroots.res`. It needs no openssl, python or
  network, and two runs on the same inputs are byte-identical.
- `tls.roots` is the only unit with `{$R tlsroots.res}` and the only one that
  names the resource (`TLSROOTS`, `RT_RCDATA`). Every read recomputes SHA-256
  over the payload and compares it with the header digest byte by byte, without
  an early exit; a mismatch raises `ECertBundleError` ("embedded roots are
  corrupted") instead of handing out a weaker store. `VerifyEmbeddedRootsSha256`
  exposes that check so the tests can feed it tampered and truncated bytes,
  which a resource linked into the executable does not allow. `EmbeddedRoots`
  is a lazily built, double-checked, thread-safe cache of the decoded table and
  of the store; `EmbeddedRootsDate` and
  `EmbeddedRootsIsStale(ANow, AMaxAgeDays = 365)` report the snapshot date and
  its age (a flag, not an error: a future date is never stale, a negative
  `AMaxAgeDays` is an `EArgumentOutOfRangeException`); `ReleaseEmbeddedRoots`
  drops both so that the next call rebuilds them. A failed attempt caches
  nothing, so the next call retries instead of seeing a half-built store.
- Pinned by the tests: 121 records — the 120 certificates of the certifi
  `2026.10.19` snapshot (`certs/roots.pem`, 238 856 bytes) plus the Russian
  Trusted Root CA merged from `certs/extra/` (task 20, below) — snapshot date
  `2026-10-22` (Unix days 20748), table 134 189 bytes, `dataSha256 =
  4fc1f93f8d8e384eeff60a3850e3b687f04922b8fa9330097b72bd157081eeb5`. ISRG Root
  X1 is present exactly once (published DER SHA-256 `96bcec…08c6`, SKI
  `79b459e6…f6e99b6e`) and `VerifyChain(EmbeddedRoots, ISRG Root X1)`
  succeeds; an RSA chain from `tests/fixtures` verifies only after its CA is
  added to a small table built from those fixtures, which exercises the reader
  and the store path end to end.
- New tests: `tests/test_roottable.pas` (`TRootTableTests`, 27 cases: the valid
  table, every broken header/record, the `distrusted` filter),
  `tests/test_roots.pas` (`TRootsTests`, 19 cases: pinned count/date/digest,
  record layout, ISRG Root X1, Russian Trusted Root CA, fixture chain,
  staleness, tampered/truncated table through `VerifyEmbeddedRootsSha256`,
  cache rebuild) and 13 memory-reader cases in `tests/test_certverify.pas`.
- `make roots` is the only step that needs `fpcres`, and it fails early with a
  message when the tool is missing. `build`, `test` and `leaktest` depend on
  `src/tlsroots.res` (through the runner, which links `tests/test_roots.pas`)
  and generate it on demand, so a fresh checkout needs no separate step. A
  host without `fpcres` can still build with `-dTLS_NO_EMBEDDED_ROOTS`; the
  resource tests then report a skip.

### Follow-up stages (tracked separately)

Task 19 was implemented and verified on the Windows x86_64 FPC 3.2.2 target
only. Two further stages are deliberately **not** part of this work and are
tracked as separate steps so the commit stays one task:

- **Linux FPC 3.2.2 verification run.** Rebuild the resource with the Linux
  `fpcres` and run `make roots`, `make test`, `make leaktest` and
  `make check-no-openssl` on a Linux x86_64 host. The unit-level expectation is
  that nothing changes: the compiler links `{$R tlsroots.res}` on every FPC
  target, `RT_RCDATA` comes from `System` there instead of `windows`, and
  `tls.rand` reads `/dev/urandom`. Two outcomes have to be checked rather than
  assumed: `src/tlsroots.res` produced by the Linux `fpcres` is byte-identical
  to the one produced on Windows, and the resource is readable at run time from
  an ELF executable. If either differs, this note gets the actual numbers.
- **Integration into the consuming `subag` project** (submodule `deps/tls`).
  Bump the submodule, make `EmbeddedRoots` the default trust source in the
  host's TLS setup, remove the "put ca-bundle.pem next to the program" message,
  and keep the documented order explicit store → embedded roots → OS store →
  explicit opt-out. That change lives in the host repository and is its own
  pull request, not a change to this library.

## Extra trust anchor: Russian Trusted Root CA (task 20)

The Mozilla/NSS snapshot in `certs/roots.pem` is not the whole trust
population a client needs, yet it has to stay a verbatim upstream copy. Roots
that are missing from it live in `certs/extra/`, one PEM per anchor, and are
merged into the *same* embedded table — `EmbeddedRoots` stays the single trust
source of the library, and `tls.roots` / `tls.roottable` were not touched.

- `tools/rootsgen` grew a repeatable `--extra PATH`. Every extra file is read
  through the same `LoadEntries` as the snapshot, so base64, DER length, X.509
  parsing and the trust/distrust bits are validated identically; a root that
  `certs/distrusted.txt` names is stored distrusted wherever it came from.
  Paths are collected in a dynamic array during argument parsing, so no
  allocation needs a special exit path.
- The origin file of every entry is tracked in a parallel array, and
  duplicates are detected by comparing the whole DER (`SameBytes`), not a
  digest. A certificate repeated in the snapshot, twice in one extra file or
  reached twice through `--extra` aborts the run with an `ERootsGenError`
  naming both files: no silent skip (which would make the record count depend
  on the inputs invisibly) and never two records for one anchor. A missing,
  unreadable or certificate-less extra file fails with its path.
- The merge only adds records; the existing sort by `subjectHash`, then DER
  digest, keeps the output deterministic.
- `Makefile`: `ROOTS_EXTRA := $(wildcard certs/extra/*.pem)` joins
  `ROOTS_INPUTS`, and `ROOTS_EXTRA_ARGS` splices one `--extra` pair per file
  into the `roots` and `check-roots` command lines, so adding, editing or
  deleting an extra PEM makes `src/tlsroots.res` look out of date. An empty or
  missing directory leaves the command line exactly as in task 19.
- `.gitignore` re-includes `certs/extra/*.pem` after the repository-wide
  `*.pem` rule, and `.gitattributes` marks them `-text`: they are byte-exact
  upstream downloads whose DER SHA-256 the tests pin, and a line-ending
  rewrite on checkout would break the build.
- `certs/extra/russian_trusted_root_ca.pem` is the published self-signed root
  (`C=RU`, `O=The Ministry of Digital Development and Communications`,
  `CN=Russian Trusted Root CA`, RSA 3072, `2022-03-01 .. 2032-02-27`,
  DER SHA-256 `d26d2d02…ca8ecf31`, SKI `e1d181e5…faac2c87`, `CA:TRUE`,
  `pathlen:4`), taken from
  <https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt> on
  2026-11-17. A `#` header records the provenance; `rootsgen` ignores `#`
  lines. The vendor's "Russian Trusted Sub CA" is deliberately **not**
  shipped: an intermediate is not a trust anchor, it arrives with the peer's
  `certificate_list`.

Pinned after the merge (the snapshot itself is unchanged):

| field | task 19 | task 20 |
| --- | --- | --- |
| `count` | 120 | 121 |
| DER payload | 128 549 bytes | 130 027 bytes |
| table (`build/roots/roots.bin`) | 132 677 bytes | 134 189 bytes |
| `dataSha256` | `391521bf…aad0dec` | `4fc1f93f8d8e384eeff60a3850e3b687f04922b8fa9330097b72bd157081eeb5` |
| `src/tlsroots.res` | 132 757 bytes | 134 269 bytes |
| SHA-256 of the resource | `61b206c9…b6e1a9aa` | `a6c517ca25a8740b8d01f676f39c87d972b214d1eae5f73ffdf40c1fcb8e0242` |

The snapshot date stays `2026-10-22` (Unix days 20748): an extra anchor is not
a snapshot refresh, and `EmbeddedRootsDate`/`EmbeddedRootsIsStale` keep
reporting the age of the Mozilla set.

`TRootsTests` now has **19** cases (the suite stood at 386 tests then). The new
`TestRussianTrustedRootCaIsPresent` asserts that the root is in the shipped
table exactly once by subject and exactly once by published fingerprint — so a
lost `--extra` input, a duplicated record and a replaced certificate each fail
with their own message — and that the embedded store resolves it by CN with
the published subject, SKI, `BasicConstraints` (`CA:TRUE`, `pathlen:4`) and
`notAfter`. Its `CountBySubject` helper parses every DER blob and compares
country, organisation and CN, so a look-alike issuer name is not counted.

Acceptance run for the change: `make check-roots` (regenerates the resource
from `certs/`, the extra PEM included, and reports it byte-identical),
`make test` (386 tests) and `make check-no-openssl` (no OpenSSL unit
reference). `make roots` run twice produces the same bytes, and a host without
`certs/extra/` behaves exactly as in task 19.

## Server private key import (task 21, stage S1 of milestone H)

`tls.privkey` is the only reader of private keys in the library: PEM or DER
bytes go in, a usable key object comes out, and the server units (tasks 22, 23)
receive keys only as objects — key material is never written back out, logged or
embedded in the executable.

- **Dispatch without reading key fields.** `SplitPEMKey` takes the first
  private-key block of a PEM text and decides the format by an exact header
  match (`RSA PRIVATE KEY` → PKCS#1, `PRIVATE KEY` → PKCS#8,
  `EC PRIVATE KEY` → SEC1), so `PRIVATE KEY` is never mistaken for
  `RSA PRIVATE KEY` or for `ENCRYPTED PRIVATE KEY`; certificate blocks and
  stray text outside the markers are ignored. `DetectDERKey` routes a bare DER
  blob by its shape: a version INTEGER followed by an INTEGER is PKCS#1, by an
  OCTET STRING is SEC1, by an AlgorithmIdentifier SEQUENCE is PKCS#8 whose
  algorithm OID says RSA or EC. Both return a `TKeyBlob` (format + DER).
- **The PEM splitter and base64 decoder stay local to the unit**, following the
  `tools/rootsgen` precedent: a layer-2 unit does not pull `tls.certstore` in
  for four header constants and a base64 decoder, and keeps its own byte-wise
  marker search (`PosEx` is not available) and strict RFC 4648 decoder.
- **Parsers.** `ParsePKCS1PrivateKey` (RFC 8016 A1.2.1) → `TRSAKey`;
  `ParsePKCS8PrivateKey` (RFC 5958 envelope: `id-rsaEncryption` or
  `id-ecPublicKey`, parameters NULL for RSA or a supported curve OID for EC)
  with `ParsePKCS8RSAPrivateKey` and `ParsePKCS8ECPrivateKey` layered on it;
  `ParseSEC1ECPrivateKey` (RFC 5915) → `TECKeypair` plus a freshly built
  `TECCurve`, wrapped by `TECPrivateKey`, which owns both halves and exposes
  `Sign`/`Verify` (ECDSA with the hash the curve selects) and
  `PublicPointBytes` (the uncompressed `0x04||X||Y` point a Certificate message
  carries).
- **Checked before any object exists:** version 0 (PKCS#1/PKCS#8) or 1 (SEC1);
  positively and minimally encoded INTEGERs; `e > 1`, `p, q > 1`, `p*q = n`,
  `d < n`, `dp = d mod (p-1)`, `dq = d mod (q-1)`, `c = q^-1 mod p`; an EC
  scalar of exactly the field size of the curve and in `[1, n-1]`; a public
  point on the curve equal to scalar·G, derived from the scalar when the
  structure carries none. The curve is the named OID when present, otherwise
  the one whose field size matches the scalar (32 bytes → P-256, 48 → P-384).
  RFC 5915 puts the public key in `[0]` and the parameters in `[1]`, openssl
  writes them the other way round, so the two optional elements are classified
  by what they hold rather than by their context tag.
- **Encrypted keys are refused, never decrypted:** the `ENCRYPTED PRIVATE KEY`
  header, the version-less `EncryptedPrivateKeyInfo` shape openssl writes and
  every PBES1/PBES2 algorithm OID raise `EKeyImportError`, which derives from
  `EASN1Error` so a caller may catch either. Truncated PEM/DER, a truncated
  inner key inside PKCS#8, an unknown algorithm OID, a wrong PKCS#8 version, a
  certificate fed as a key, an out-of-range EC scalar, a mismatched public
  point and unsupported explicit parameters or attributes are refused the same
  way, with nothing returned.
- `tls.rsa` grew `FromPrivate(n, e, d, p, q)` — clones all five components and
  rejects nil/zero values, `p*q <> n` and `d >= n` — and writable `D`/`P`/`Q`
  setters that clone the given value and release the previous one, so the
  caller keeps ownership of its own `TBN`s.
- `tls.asn1` grew `EKeyImportError` in its interface section and a DER node
  builder for the generation side: `TASN1Node.AddChild` (ownership-taking
  append, rejecting nil/self/already-owned children) plus
  `ASN1_BuildSequence/Set/Integer/IntegerOf/Boolean/NULL/OID/BitString/
  OctetString/PrintableString/UTF8String/UTCTime/ContextTag`, each
  minimal-encoded per X.690 §8.4/§12.5. The key parsers only read DER; the
  builders are used by the test-side certificate generator.
- **Test-side certificate generation** (the second commit of the task):
  `BuildSelfSignedCertificate`/`CertificatePEM` in `tests/e2e_support.pas`
  assemble a whole X.509 v3 certificate (TBS, SPKI, SKI/SAN/AKI/
  BasicConstraints/KeyUsage/EKU, random positive serial) with those builders
  and sign over exactly the TBSCertificate's own DER bytes — RSA with
  sha256WithRSAEncryption and PKCS#1 v1.5, EC with ecdsa-with-SHA256/384.
  `tests/tools/certgen.lpr` (`make certgen`) imports a key through
  `tls.privkey`, writes the PEM plus the TBSCertificate and signature bytes for
  the cross-checks, and self-verifies the result with `tls.x509`;
  `tests/fixtures/gen_certs.sh` calls it for six fixture certificates and fails
  when openssl disagrees about the published public key, the signature, the
  algorithm name or the extensions. Only PEM is written (`*.pem` is
  git-ignored): the serial is random, so a regenerated certificate is never
  byte-identical and must not be committed.
- **Fixtures.** `gen_certs.sh` now also emits RSA 2048 as PKCS#1 PEM/DER and
  PKCS#8 PEM/DER plus an encrypted PKCS#8, and EC P-256/P-384 as SEC1 PEM/DER
  and PKCS#8 PEM/DER (`srv_*.key`, git-ignored, rebuilt by `make fixtures`).
  The script itself asserts that every encoding of one key publishes the same
  modulus and public point, so the variants cannot drift apart from each other.
- **Tests** (`tests/test_privkey.pas`, `TPrivKeyTests`, 16 cases, registered in
  `tests/testrunner.lpr`): parsed values are compared with what the generator
  publishes rather than with our own encoder; the PKCS#1 and PKCS#8 encodings of
  one key must parse to identical material; signatures made with an imported key
  must pass `openssl dgst -verify` and openssl's signatures must pass our
  verifier (RSA PKCS#1 v1.5, RSA-PSS SHA-256 with a 32-byte salt, ECDSA on
  P-256 and P-384); four negative tests refuse ~120 crafted malformed inputs
  with `EKeyImportError`. `TestImportNoLeak` measures
  `GetFPCHeapStatus.CurrHeapUsed` around a full import cycle under
  `{$ifdef TLS_HEAPTRACE}`.
- **PKCS#1 v1.5 `DigestInfo` pinned against openssl.** `PKCS1v15Encode` now
  names its length arithmetic (`algLen` = OID TLV + NULL TLV, `innerLen` =
  AlgorithmIdentifier TLV, outer length = TLV totals of the children) instead of
  spelling the same numbers out inline; the encoded EM is byte-identical with
  `openssl dgst -sha256 -sign` on `tests/fixtures/srv_rsa_pkcs1.key` and matches
  RFC 8017 Appendix A.2.4 for MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512.

State of the acceptance checks:

- `make test` → **416 tests, 0 errors, 0 failures** (the suite grew by 16 in
  `TPrivKeyTests`, 12 DER-builder cases in `TASN1Tests` and 2 in `TRSATests`).
- `make check-no-openssl` → no OpenSSL unit reference.
- `make leaktest` runs `TCertVerifyTests`, `TPrivKeyTests` and (since task 22)
  `TTLS12ServerTests`, one invocation per suite, because `consoletestrunner`
  keeps only the last `--suite=` flag it is given (a comma-separated list works,
  repeated flags do not). All three pass with 0 failures, and the success paths
  are allocation-neutral: a standalone heap-traced run of every import path
  (PKCS#1 PEM/DER, PKCS#8 PEM/DER, SEC1 and PKCS#8 EC on both curves, with
  PKCS#1 v1.5 and ECDSA signatures) reports no unfreed block. The 12 unfreed
  blocks (976 bytes) this note used to list — traces ending in the
  malformed-input rejection helpers of `tests/test_privkey.pas` (`RejectPKCS1`,
  `RejectPKCS8RSA`, `RejectPKCS8EC`, `TestMalformedECKeyRejected`) — no longer
  appear: the suite now ends its heap-traced run with `0 unfreed memory
  blocks`.

## TLS 1.2 server core (task 22, stage S2 of milestone H)

`tls.tls12server` is the server half of the RFC 5246 handshake. Like the
clients it takes an `ITLSTransport` and nothing else — no socket, no file —
and it receives its key material only as objects from `tls.privkey`.
`TTLS12Server` runs the whole handshake in `Accept` and then mirrors
`TTLS12Client` with `Send`/`Recv`/`Shutdown`/`Close`. All of it is exercised by
`tests/test_tls12server.pas` (`TTLS12ServerTests`, 29 cases at this stage — 41
after task 25 added the DHE, P-384, AES-256-GCM and extension-negotiation
rounds) against the library's own client over paired in-memory transports.

- **What both roles share lives in `tls.tls12`.** The ephemeral key objects
  became role-neutral: `TTLS12ECDHEKey` and `TTLS12DHEKey` generate their own
  pair (DHE from the embedded ffdhe2048/ffdhe3072 groups through `tls.rand`),
  export `PublicPoint`/`KeyExchangeBody` and derive `PremasterSecret(peer)` for
  whichever side they are on; `TTLS12ECDHEClientKey`/`TTLS12DHEClientKey` stay
  as aliases, so the client code did not change. The other shared pieces are
  public now too: `TLSBufTriple` (the 3-byte length prefix `Certificate` needs),
  `EncodeTLSEmptyServerNameExtension` (the RFC 6066 §3 acknowledgement),
  `TLS12CipherSuiteKeyExchange` with `TTLS12AuthKind` (suite → key-exchange type
  + RSA/ECDSA authentication), `TLS12SignatureSchemeHashKind`, and
  `TLS12RSASignatureBytes` (a `TBN` signature left-padded to the modulus length,
  RFC 5246 §7.4.3).
- **Builders**, each validating before it encodes and raising `ETLS12Error`:
  `BuildTLS12ServerHelloBody` (version, 32-byte random, empty `session_id` from
  `BuildTLS12ServerEmptySessionID`, suite, null compression, 2-byte extension
  block), `BuildTLS12CertificateBody` (`certificate_list`, leaf first, 3-byte
  lengths), `BuildTLS12ECDHEServerKeyExchangeParams` (`ServerECDHParams` =
  `curve_type(3) || named_curve || ECPoint<1..2^8-1>`, the uncompressed point
  checked against the P-256/P-384 field size),
  `BuildTLS12DHEServerKeyExchangeParams` (`ServerDHParams` p/g/Ys with 2-byte
  lengths, redundant leading zeros rejected),
  `BuildTLS12ServerKeyExchangeBody` (`params || scheme || signature`),
  `BuildTLS12ServerHelloDoneBody` and `BuildTLS12ServerSecurityExtensions`.
- **Signing.** `SignTLS12ServerKeyExchangeRSA` hashes per the scheme
  (SHA-256/384/512), signs with `TRSAKey.SignPKCS1v15` and pads to the modulus
  length; `SignTLS12ServerKeyExchangeECDSA` requires a scheme that matches the
  key's curve, signs through `TECPrivateKey.Sign` (the curve's own hash) and
  DER-encodes the result with the local `EncodeTLS12ECDSASigValue` (minimal
  two's-complement INTEGERs, short and long length forms). Both sign the data
  `BuildTLS12ServerKeyExchangeSignedData` assembles —
  `client_random || server_random || params`.
- **Negotiation is server-preference driven and never widens the scope
  silently.** `SelectTLS12ServerCipherSuite` walks the server list, keeps only
  ECDHE/DHE + AES-GCM/ChaCha20-Poly1305 suites whose authentication the
  installed certificate can provide, skips signalling suites
  (`TLS_EMPTY_RENEGOTIATION_INFO_SCSV`, `TLS_FALLBACK_SCSV`), and refuses CBC,
  static-RSA and unknown suites with a typed error.
  `SelectTLS12ServerSignatureScheme` intersects the client's
  `signature_algorithms` with the server preferences for the key type (RSA
  PKCS#1 v1.5 SHA-256/384/512; ECDSA strictly on the key's curve); a
  ClientHello without that extension is a refusal.
  `SelectTLS12ServerKeyExchangeGroup` intersects `supported_groups` with the
  server order (P-256, P-384 for ECDHE; ffdhe2048, ffdhe3072 for DHE) and falls
  back to `TLS12ServerDefaultKeyExchangeGroup` only when the client sent no such
  extension. `NegotiateTLS12ServerSecurityExtensions` echoes `server_name`
  (validated; a well-formed list sets `ServerNameAcknowledged` and produces the
  empty acknowledgement), `extended_master_secret` and `renegotiation_info`
  exactly when offered, and rejects a non-empty renegotiation info.
- **Downgrade sentinel.** `TLS12DowngradeSentinel` is `DOWNGRD\x01`; with
  `SupportsTLS13` set, `BuildTLS12ServerHelloBody` overwrites the last 8 bytes of
  `server_random` (RFC 8446 §4.2.10), so a TLS 1.2 ServerHello from a
  dual-version deployment is recognisable to a client that offered TLS 1.3.
- **`Accept`** reads and validates the ClientHello (TLS 1.2 only, null
  compression required), negotiates, generates the ephemeral pair and
  `server_random`, signs the ServerKeyExchange and sends ServerHello,
  Certificate, ServerKeyExchange and ServerHelloDone. It then reads the
  ClientKeyExchange, derives the premaster secret (and frees the ephemeral pair
  right away), the master secret — through the RFC 7627 session hash when EMS
  was negotiated — and the RFC 5246 §6.3 key block, reads the client
  ChangeCipherSpec and Finished, compares `verify_data` in constant time and
  answers with its own ChangeCipherSpec and Finished.
- **Refusals are announced, not left half-open.** Any error inside `Accept`
  makes `SendFailureAlert` write a fatal `handshake_failure` alert in plaintext
  (the server ChangeCipherSpec has not been sent yet, RFC 5246 §7.2) and then
  drops the transcript, the negotiation results, the ephemeral key and the
  session keys before the original typed error propagates; `HandshakeDone` stays
  `False` and only a fresh `Accept` can start a session. The alert is
  best-effort, so a broken transport never replaces the real error.
- **Records after the handshake.** `Send` splits at `TLSRecordMaxPayload`
  (2^14) and advances the server sequence counter per record; `Recv` decrypts
  with the client key, buffers plaintext the caller did not consume yet, maps
  `close_notify` to end of stream (a later `Send` is a protocol violation),
  rejects unexpected post-handshake record types and reports a transport
  timeout or EOF as `0` without corrupting the sequence state. `Shutdown` sends
  a protected `close_notify` and then resets the connection; `Close` resets it
  without the alert. `ResetConnection` drops the transport reference but keeps
  the installed credentials.
- **Tests.** Every builder is parsed back with the client's own parsers; the
  ServerKeyExchange signatures pass `VerifyTLS12ServerKeyExchange` **and**
  independently `openssl dgst` (skipped when the CLI is missing) over signed
  data rebuilt straight from RFC 5246 §7.4.3 — not through the library's own
  signed-data helper. Four in-memory handshakes cover ECDHE-RSA and ECDHE-ECDSA
  with AES-GCM and ChaCha20-Poly1305, including a 2·2^14+137-byte payload (three
  records, so the nonce/sequence advance is checked). Negative cases cover an
  empty offer, CBC and static-RSA suites, signalling suites, a certificate of
  the wrong type, a missing `signature_algorithms`, a ClientHello truncated at
  record and at handshake level, a malformed ClientKeyExchange, an oversized
  record, and the alert-plus-no-session contract. The transports are a blocking
  pair (`TMemoryTLSTransport` plus `TEvent`) with `Accept` in a worker thread, so
  the two sides really interleave.
- **Leak check.** `TestHandshakeNoLeak` (under `{$ifdef TLS_HEAPTRACE}`) runs a
  full ECDHE-RSA session, a full ECDHE-ECDSA session and a refused `Accept`, and
  compares `GetFPCHeapStatus.CurrHeapUsed` around two measured passes against
  `LEAK_BOUND = 2048`. Writing it exposed a real bug in the test harness:
  freeing the memory transports while the endpoints still held their
  `ITLSTransport` interface made `fpc_intf_decr_ref` fault on the freed object
  and aborted the cycle. The helpers now hand the transport pair back, and the
  caller frees it after the client and the server.
- **`make check-no-openssl` inspected nothing before this task.** Its `awk`
  required whitespace after `uses`, while this repository puts `uses` alone on
  its own line, so no clause was ever scanned. The pattern is now
  `/^[ \t]*uses([ \t]|$)/` (86 clauses across `src/` and `examples/`), and the
  new unit stays within layers 0–3: `tls.bn`, `tls.ec`, `tls.rsa`,
  `tls.privkey`, `tls.hmac`, `tls.tls12`, plus `tls.prf` and `tls.rand` in the
  implementation. No OpenSSL unit is referenced.

State of the acceptance checks (Linux x86_64, FPC 3.2.2):

- `make test` → **447 tests, 0 errors, 0 failures**, including the 29 new
  `TTLS12ServerTests`.
- `make leaktest` → `TCertVerifyTests` (62), `TPrivKeyTests` (16) and
  `TTLS12ServerTests` (29) pass with 0 failures, and the exit dump reports
  `0 unfreed memory blocks`.
- `make check-no-openssl` → no OpenSSL unit reference.
- The four in-memory handshakes of the acceptance criterion pass, the
  ServerKeyExchange signature is accepted by both verifiers, and the boundary
  cases fail with a typed `ETLS12Error`, a `handshake_failure` alert and no
  session. The server derives its keys and `verify_data` through the same
  `tls.prf` helpers whose RFC 5246 vectors were pinned before this task, so the
  handshake is not checked against its own arithmetic. Loopback-socket and
  `openssl s_client` interop need the listener of stage S4 (task 24), so they
  are not part of this stage.

## TLS 1.3 server core (task 23, stage S3 of milestone H)

`tls.tls13server` is the server half of the RFC 8446 1-RTT handshake. Like the
other protocol units it takes an `ITLSTransport` and nothing else, and its key
material arrives as `tls.privkey` objects: `TTLS13Server.Accept` runs the whole
handshake and `Send`/`Recv`/`Shutdown`/`Close` mirror `TTLS13Client`. The
handshake is exercised by `tests/test_tls13server.pas`
(`TTLS13ServerTests`, 26 cases) against the library's own client over paired
in-memory transports.

- **Parsing the ClientHello.** `ParseTLS13ServerClientHello` validates every
  length of the body in wire order and keeps the raw extensions verbatim, so an
  extension this server does not understand survives for the caller instead of
  being dropped; SNI, `supported_versions`, `supported_groups`,
  `signature_algorithms` and `client_shares` are derived next to it. A
  duplicated extension, group or version is refused, and so is a truncated or
  over-long vector. `ParseTLS13ClientShares` accepts an empty `client_shares`
  syntactically — that is the HelloRetryRequest case, a selection problem, not
  a syntax one — but rejects a truncated entry, an empty `key_exchange` and a
  group offered twice. `CheckTLS13ServerClientHello` holds the requirements
  that only apply once TLS 1.3 was offered (legacy_version 0x0303, exactly one
  zero compression method, an extensions block at all) and runs only on the
  1.3 path, so a TLS 1.2 ClientHello reaches the fallback unjudged.
- **Builders.** `BuildTLS13ServerHelloBody`/`BuildTLS13ServerHello` echo
  `legacy_session_id` verbatim (RFC 8446, 4.1.3), fix `legacy_version` at
  0x0303 and the compression method at zero, carry exactly
  `supported_versions` (0x0304 only — any other value would contradict the
  handshake) and one `key_share`, and draw a random from `tls.rand` when the
  caller passes none. A random equal to the HelloRetryRequest sentinel is
  refused: a client would read the message as an HRR and stop.
  `EncodeTLS13ServerKeyShareExtension` checks the share against the wire size
  of its group (32/65/97 bytes) before it can be shipped in a flight that the
  peer would fail on later. `BuildTLS13ServerEncryptedExtensionsBody` emits the
  empty `server_name` acknowledgement through `tls.tls12`'s
  `EncodeTLSEmptyServerNameExtension`, and only when the ClientHello carried
  SNI. `BuildTLS13ServerCertificateBody` writes the RFC 8446, 4.4.2 format —
  empty `certificate_request_context`, 3-byte lengths, one empty extension
  vector per entry — and refuses an empty chain or certificate and every
  24-bit overflow. `BuildTLS13ServerCertificateVerifyBody` accepts only the
  three schemes this server can produce.
- **Signing.** `SignTLS13ServerCertificateVerify` signs the content built by
  `tls.tls13`'s `TLS13CertificateVerifyContent` with the server context
  string: RSA through `TRSAKey.SignPSS` (salt = hash length, i.e.
  `rsa_pss_rsae_sha256`) left-padded to the modulus, ECDSA through
  `TECPrivateKey.Sign` (the curve's own hash) DER-encoded by the
  `EncodeTLS12ECDSASigValue` that task 22 made public. A scheme that does not
  match the key type, or matches the type but not the curve, is refused
  instead of signing with the wrong hash.
- **Selection.** `TLS13ServerCipherSuites` prefers
  `TLS_AES_128_GCM_SHA256`, then `TLS_AES_256_GCM_SHA384`, then
  `TLS_CHACHA20_POLY1305_SHA256`; `TLS13ServerGroups` prefers X25519, then
  P-256, then P-384; `TLS13ServerSignatureSchemes` gives `rsa_pss_rsae_sha256`
  for an RSA key and the curve-bound ECDSA scheme for an EC one. Every
  selector narrows and never widens: an empty offer, pre-TLS 1.3/CBC/
  static-RSA/signalling suites, an unimplemented group and an offer without a
  share for a preferred group all raise `ETLS13Error` naming what was offered,
  and the caller turns that into a `handshake_failure` alert. A share for a
  group the client never listed in `supported_groups` is refused as well.
- **`Accept`.** Configuration is checked before the transport is touched, so a
  server without credentials never consumes a ClientHello. Then the ClientHello
  is read, TLS 1.3 is confirmed from `supported_versions`, PSK and 0-RTT
  offers are refused, suite/group/scheme are selected, the ephemeral pair is
  generated with `TLS13KeyShareGenerate`, the plaintext ServerHello is written
  and the handshake secrets come from `TLS13DeriveKeySchedule` (transcript
  CH..SH). The protected flight extends the transcript after every message:
  EncryptedExtensions, Certificate, CertificateVerify signed over
  `Transcript-Hash(ClientHello..Certificate)`, Finished over
  `Transcript-Hash(ClientHello..CertificateVerify)`. The client Finished is
  read under the client handshake keys with its transcript hash snapshotted
  before the message is added, and `verify_data` is compared in constant time.
- **Application keys are installed as soon as the server Finished is on the
  wire**, not after the client Finished. The client switches its read keys
  there (RFC 8446, 7.1), so an alert about a bad client Finished has to be
  encrypted with the application keys to be readable at all; the server still
  sends no application data before the client Finished was verified.
  `DeriveApplicationKeys` derives `c ap traffic`/`s ap traffic` through
  `tls.tls13` and resets both record counters to zero, because a new key set
  numbers its records from there (RFC 8446, 5.3).
- **Alerts follow the protection level of the connection state**: plaintext
  before the ServerHello, server handshake keys until the Finished is sent,
  application keys afterwards. Between "ServerHello written" and "handshake
  keys derived" no alert is possible — a plaintext one would land in a stream
  the peer already protects — so that narrow window stays silent. A fatal alert
  is written at most once per connection (RFC 8446, 6), and a failing alert
  write never replaces the error that aborted the handshake.
- **Version negotiation through a recording/replay transport.**
  `TTLS13ServerRecordingTransport` records every byte it reads until the
  ClientHello is complete, then stops recording and hands back a replay
  transport over the recorded bytes followed by the inner transport. Without a
  `0x0304` offer `UseTLS12Fallback` sets `TLS12Fallback.SupportsTLS13 := True`
  (so the RFC 8446, 4.2.10 `DOWNGRD\x01` sentinel is written),
  calls `Accept` on the caller-owned `TTLS12Server` and delegates
  `Send`/`Recv`/`Shutdown`/`Close` to it while `FallbackUsed` reports TLS 1.2.
  With no fallback the ClientHello is refused with a plaintext fatal
  `protocol_version` alert and `ETLS13Error`. A TLS 1.3 offer is never
  downgraded, and a missing or unusable `key_share` after it is a
  `handshake_failure`, never a fallback and never a second ClientHello.
- **Sequence numbers cannot wrap.** With no `KeyUpdate` (out of scope) there is
  no way to switch key sets, so a counter that would reach `High(QWord)` aborts
  the connection instead of reusing a nonce (RFC 8446, 5.5). The check is
  public as `CheckTLS13ServerRecordSequenceNumber` so the boundary is pinned by
  a test without driving 2^64 records through a connection; `Send`, `Recv`, the
  server flight, the client Finished and every alert go through it.
- **Records after the handshake.** `Send` splits at `TLSRecordMaxPayload` and
  protects each chunk with `TLS13ProtectRecordFragment` under the server
  application keys, keeping the ciphertext within `TLSRecordMaxCiphertext`.
  `Recv` unprotects with the client keys, buffers plaintext the caller did not
  consume yet (`PendingBytes`), validates and drops the legacy
  `change_cipher_spec` of Appendix D.4 without touching the sequence number,
  maps `close_notify` to end of stream, and reports a transport EOF or timeout
  as `0`. An unprotected alert after the handshake, a failed AEAD tag, an
  unknown outer/inner content type and any post-handshake handshake message are
  refused by `TLS13ServerRejectPostHandshakeHandshake`, which names
  `KeyUpdate`/`NewSessionTicket` explicitly (both are out of scope) and also
  rejects empty, truncated and unknown messages.
- **Tests.** Every builder is parsed back with the client's own parsers; the
  Finished body reproduces the published RFC 8448 client `verify_data` through
  the server builder and is accepted by the client's
  `TLS13CheckVerifyDataFromHash`; all
  nine suite × group handshakes run `TTLS13Client ↔ TTLS13Server` and then
  exchange application data and a protected `close_notify`;
  `TestCertificateVerifySignatureVerifiesWithOpenSSLDgst` rebuilds the signed
  content by hand and checks the signature with `openssl dgst` (RSA-PSS and
  both ECDSA schemes, skipped when the CLI is missing). Refusals cover the HRR
  conditions, unknown suites, malformed/unknown groups, missing signature
  schemes, malformed inner plaintext, a ClientHello truncated at record and at
  handshake level, an oversized record, a plaintext alert before the
  ClientHello, an unprotected alert and a client `close_notify` after it, the
  sequence-number boundary, and the TLS 1.2 fallback with its downgrade
  sentinel read straight out of the ServerHello random.
  `TestHandshakeNoLeak` runs an ECDSA and an RSA-PSS handshake, a TLS 1.2
  fallback session and a refused ClientHello under `{$ifdef TLS_HEAPTRACE}`
  within `LEAK_BOUND = 2048`.

State of the acceptance checks (Linux x86_64, FPC 3.2.2):

- `make test` → **473 tests, 0 errors, 0 failures**, including the 26 new
  `TTLS13ServerTests`.
- `make leaktest` → `TCertVerifyTests`, `TPrivKeyTests`, `TTLS12ServerTests`
  and `TTLS13ServerTests` pass with 0 failures and `0 unfreed memory blocks`.
- `make check-no-openssl` → no OpenSSL unit reference; the new unit stays in
  layers 0–3 (`tls.bn`, `tls.ec`, `tls.x25519`, `tls.rsa`, `tls.privkey`,
  `tls.sha2`, `tls.hmac`, `tls.rand`, `tls.x509`, `tls.tls12`, `tls.tls13`,
  `tls.tls12server`).
- Loopback-socket and `openssl s_client` interop need the listener of stage S4
  (task 24), so they are not part of this stage.

## Server socket listener (task 24, stage S4 of milestone H)

`tls.tlsserversocket` is layer 4: a listener, an accepted-socket transport and a
per-connection session. The layer-3 servers stay transport-agnostic — this unit
only adapts a socket to `ITLSTransport` and owns the connection lifecycle.

- **Configuration** (`TTTLSServerConfig`): a DER certificate chain (leaf first),
  exactly one private-key object (RSA or ECDSA, *borrowed* — the caller keeps it),
  an optional SNI `Host` and an `ALPN` list that is advertised but never enforced.
  `ServerConfigValidate` refuses an empty chain, an empty certificate, a key that
  cannot sign for the chain, an RSA key below 2048 bits, a malformed host or ALPN
  entry and a configuration without a key, all through the typed
  `ETLSServerSocketError`. The library reads no configuration files of its own;
  the example loads the chain through `tls.x509` and the key through `tls.privkey`.
- **Listener** (`TTLSTCPServerListener`, a `TInetServer` subclass with no
  application handler — the TLS session, not FPC's handler machinery, owns the
  connection): `Bind` sets `SO_REUSEADDR` before binding so a restart on the same
  port does not hit `TIME_WAIT`; `Accept` is overridden to retry on `EINTR` and to
  raise `ETLSServerSocketError` rather than `ESocketError`; `AcceptConnection`
  publishes the protected `GetConnection` as a `TSocketStream`. `Close` is
  terminal (`TSocketServer` owns the fd), so a reopened listener is a new
  instance.
- **Accepted-socket transport** (`TTLSServerSocketTransport`): talks to the fd
  with `fprecv`/`fpsend` (`MSG_NOSIGNAL` on Unix) and waits for read or write
  readiness in `select()` bounded by `TimeoutMs` — default
  `TLSServerSocketDefaultTimeoutMs = 10000`, `0` waits indefinitely, a negative
  value is refused. `EINTR` restarts the wait, and sub-second timeouts are passed
  as `tv_sec`/`tv_usec`, so the whole-second rounding of `TInetSocket` (see
  `AGENTS.md`) does not apply here.
- **Session** (`TTLSServerSession`, single-use per connection): owns the accepted
  `TSocketStream`, clones the configured key once per connection
  (`CloneRSACertificateKey`/`CloneECDSACertificateKey`) because both layer-3
  servers take ownership of the key they are given, installs credentials, wires
  `TTLS13Server.TLS12Fallback` to a `TTLS12Server` with `SupportsTLS13` set (so the
  RFC 8446, 4.2.10 `DOWNGRD\x01` sentinel is written), and runs `Accept`. Version
  negotiation stays inside the TLS 1.3 server — the session never sniffs
  ClientHellos. `NegotiatedVersion`, `CipherSuite`, `HandshakeDone` and
  `FallbackUsed` report the result; `Send`/`Recv`/`Shutdown`/`Close` delegate to
  whichever server answered, and `Destroy` frees both clones while leaving the
  borrowed key alone.
- **Failure paths**: `Accept` builds the transport before taking ownership of the
  stream and wraps setup plus handshake in one `try`; `ReleaseSession` releases
  each step through a guarded helper (`ServerReleaseObject`) so a failure in one
  step cannot skip the next — the socket is always closed and the routine never
  raises — and the original typed error is re-raised unchanged, so exactly one
  alert reaches the peer (the layer-3 server already sent it).
- **Example** (`examples/https_server.pas`, built by `make example` alongside
  `https_client`): positional `<certfile> <keyfile> [port] [path]` plus
  `--bind/--host/--alpn/--tls13-only/--once/--timeout`. The chain comes from PEM
  (leaf first, local RFC 4648 base64 decoder, every certificate parsed by
  `ParseCertificate`) or a single DER certificate; the key through `tls.privkey`
  (PKCS#1/PKCS#8/SEC1, PEM or DER, encrypted keys refused). One single-threaded
  accept loop; each round answers a fixed GET with `HTTP/1.0 200 OK` whose body
  reports protocol, cipher and fallback.

Verified (Linux x86_64, FPC 3.2.2):

- `openssl s_client` against `bin/https_server`: TLS 1.3 (`TLS_AES_128_GCM_SHA256`)
  and the TLS 1.2 fallback (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
  `TLS_ECDHE_ECDSA_…` for the ECDSA fixture) both answer `GET /` with a 200;
  `--tls13-only` sends a fatal `protocol_version` alert (number 70) to a `-tls1_2`
  client and the same listener keeps serving the next TLS 1.3 request. These
  checks are skipped when the `openssl` CLI is unavailable.
- `tests/test_tlsserversocket.pas` (`TTLSServerSocketTests`, 15 cases) drives real
  127.0.0.1 rounds: TLS 1.3 and TLS 1.2-fallback handshakes with the library's own
  clients over `TTLSInetSocketTransport` (RSA and ECDSA), fixture chains (leaf +
  issuer) verified against a store holding only the CA and rejected when the CA is
  absent, six refused-handshake rounds that read the fatal alert straight off the
  socket (`protocol_version`, `handshake_failure` from the fallback rejecting a
  CBC/static-RSA offer and from a TLS 1.3 signature-scheme mismatch) and assert
  EOF or reset plus a surviving listener, and `TestServerSessionNoLeak` over the
  whole set under `{$ifdef TLS_HEAPTRACE}`.
- `make test` → **488 tests, 0 errors, 0 failures**; `make leaktest` gained
  `TTLSServerSocketTests` and reports `0 unfreed memory blocks` for all five
  suites; `make check-no-openssl` → no OpenSSL unit reference.

The first `make leaktest` run reported 42 unfreed blocks (1392 bytes) in the new
suite, and the cause was in the tests, not the library:
`TECPrivateKey.Create(CurveP256, GenerateKeyPair(CurveP256))` builds a fresh
`TECCurve` per call and the key owns only the one it is handed, so the curve
created for `GenerateKeyPair` leaked. The helpers now build one curve object and
pass it to both the key pair and the key.

## Server interop and end-to-end tests (task 25, stage S5 of milestone H)

`tests/test_server_e2e.pas` (`TServerE2ETests`, 61 cases) proves the server
against an independent reference rather than against itself: every supported
suite and group runs `openssl s_client` against the library listener
(`-tls1_2` and `-tls1_3`, RSA and ECDSA server keys, SNI and EMS read out of
`-tlsextdebug` output), the library's own client drives loopback rounds with
100 kB of chunked application data in both directions plus a clean
`close_notify` and a bare `Close` with no alert, and the certificates and the
`ServerKeyExchange` signatures the server produces are checked by
`openssl verify` and `openssl dgst` — including refusal cases (`verify` against
a foreign CA, against the wrong EKU, and a tampered signed data rejected by
`dgst -verify`). `tests/test_tls12server.pas` grew by 12 cases (DHE-RSA on
ffdhe2048/ffdhe3072, ECDHE on P-384, AES-256-GCM, and the SNI/EMS/
renegotiation negotiation rounds), so `TTLS12ServerTests` stands at 41 and the
four server suites total 143 tests.

- **`TE2EPki` now exports what a reference needs.** The leaf is written as DER
  (`LeafDerPath` — the exact bytes a `Certificate` message carries, through the
  new `WriteCertificateDer`, since `openssl verify` reads DER as well as PEM)
  and its public key as PEM (`PublicKeyPath`, built by the new
  `PublicKeyInfoDER`/`PublicKeyPEM` from the SPKI the client received), so
  `openssl verify -CAfile <ca.crt> <leaf.der>` checks the chain the server
  presents and `openssl dgst -verify <leaf.pub> -signature <sig> <signed>`
  checks a handshake signature against the key the peer actually got.
- **`RunOpenSSLClient` bounds every `s_client` round.** `openssl s_client`
  keeps the connection open reading stdin until it gets EOF, so the helper
  writes the request in chunks, closes the stdin pipe and passes `-no_ign_eof`
  — the client exits on that EOF instead of waiting forever. `ATimeoutMs`
  bounds the whole run: on expiry the child is `Terminate`d and `TimedOut` is
  set with the output captured so far, so a client stuck on a server that never
  answers fails rather than hanging the runner. It returns `False` when the CLI
  is missing (the caller `Ignore`s the round with `OpenSSLSkipMessage`, printed
  beside every ignored test name), and raises when openssl is present but
  cannot be started — a broken setup is never reported as a skip.
- **Two `TProcess` details that would otherwise hang or kill the run.** The
  default pipe buffer is 1024 bytes, so a request larger than it blocks our
  write until `s_client` reads it, and a blocked write cannot be cut short by
  the timeout — the child is waiting for us, not the reverse — hence the stdin
  pipe is sized to `ClientStdinPipeSize = 65536` (`PipeBufferSize`) to hold a
  whole request. Writing to a pipe nobody reads raises `SIGPIPE`, whose default
  action terminates the test process, so `WriteStdin` installs `SIG_IGN` with
  `FPSigaction` around the write on Unix and restores the previous handler; a
  client that died surfaces as a short write and a timeout, not as a dead
  runner.
- **Leak check and the leak it found.** `TestServerE2ECycleIsHeapNeutral` runs
  handshakes, the bulk rounds, `Shutdown` and `Close` paths and a refused
  handshake under `{$ifdef TLS_HEAPTRACE}` within `LEAK_BOUND = 2048`, reading
  `GetFPCHeapStatus.CurrHeapUsed` instead of `DumpHeap`. The first run reported
  80 unfreed blocks (5560 bytes); bisecting by round group pointed at
  `MakeGeneratedCredential`, which created a `TE2EPki` and never freed it — 8
  blocks per PKI (the object plus its seven path strings), and the temporary
  directory surviving for the whole suite. `Pki.Free` now sits in the `finally`
  of the credential builder: a loopback round needs nothing from that directory
  (the key and the certificate bytes are in memory), so releasing the PKI also
  deletes it, while the imported key stays with the caller until
  `FreeCredential`.
- **Reading heaptrc traces needs `-O-1 -gl`.** The runner built with the
  default `-O2` names every trace by an address: inlining and register
  allocation drop the unit and procedure names heaptrc would otherwise print.
  A bisect run therefore rebuilds `bin/testrunner_leak` with
  `-O-1 -gl -gh -dTLS_HEAPTRACE` into `build/` (git-ignored, never committed),
  and the suite is re-verified with the normal flags afterwards — both builds
  end with `0 unfreed memory blocks` (291 458 709 allocated = freed under
  `-O-1`, 290 416 753 under `-O2`).
- **`True heap size` in the heaptrc dump is not a criterion.** The E2E dump
  prints `True heap size : 18446744073706242048` — heaptrc's counter wrapped
  below zero (−3 309 568) on this suite, while the other five suites print
  sane megabyte-scale values. The criterion is the block line: allocated and
  freed counts equal and `0 unfreed memory blocks : 0`. The wrapped number is
  cosmetic (it comes from the multi-megabyte churn of record and big-integer
  buffers being returned to the OS) and must not be read as a leak.

State of the acceptance checks (Linux x86_64, FPC 3.2.2):

- `make test` → **561 tests, 0 errors, 0 failures**, including the 61 new
  `TServerE2ETests` and the 12 added `TTLS12ServerTests` cases.
- `make leaktest` gained `TServerE2ETests` (six suites, one invocation each —
  `consoletestrunner` keeps only the last `--suite=` flag): `TCertVerifyTests`
  (62), `TPrivKeyTests` (16), `TTLS12ServerTests` (41), `TTLS13ServerTests`
  (26), `TTLSServerSocketTests` (15) and `TServerE2ETests` (61) all pass with 0
  failures and `0 unfreed memory blocks`. Like the other server suites, the
  E2E suite takes about 12 minutes under heaptrc.
- `make check-no-openssl` → no OpenSSL unit reference; the new file is test
  code in `tests/`, outside the `src/` + `examples/*.pas` scan.
- Every `openssl s_client`, `verify` and `dgst` round is skipped with an
  explicit message when the CLI is unavailable; none was deleted or weakened to
  get green.

## Milestone H — TLS server (done, 2026-12-01)

Milestone H (`docs/plan-server.md`, tasks 21–26) is shipped. The server reuses
the client's primitives and record/handshake plumbing and adds four units plus
one test suite:

- **Shipped units.** `tls.privkey` (layer 2, task 21, 2026-11-24) — PEM, PKCS#1,
  PKCS#8 and SEC1 readers, the only entry point for server key material;
  `tls.tls12server` (layer 3, task 22, 2026-11-25) — the RFC 5246 server core,
  with the `DOWNGRD\x01` downgrade sentinel when the deployment supports 1.3;
  `tls.tls13server` (layer 3, task 23, 2026-11-25) — the RFC 8446 1-RTT server
  core and its TLS 1.2 fallback; `tls.tlsserversocket` (layer 4, task 24,
  2026-11-25) — listener, accepted-socket transport and per-connection session,
  demonstrated by `examples/https_server.pas`; `tests/test_server_e2e.pas`
  (task 25, 2026-11-26) — interop against an independent reference. Task 26
  (2026-12-01) is the documentation completion: README, `docs/architecture.md`,
  `docs/plan.md`, `docs/plan-server.md` and this file.
- **Tests.** 16 `TPrivKeyTests`, 41 `TTLS12ServerTests` (29 from task 22 plus 12
  from task 25), 26 `TTLS13ServerTests`, 15 `TTLSServerSocketTests` and 61
  `TServerE2ETests` — 143 server tests out of the 561 in the suite.
- **Independent references.** Handshake signatures are checked by
  `openssl dgst -verify` against the public key the peer actually received
  (`ServerKeyExchange` for TLS 1.2, `CertificateVerify` for TLS 1.3), the chain
  the server presents by `openssl verify` against the fixture CA, and the whole
  handshake by `openssl s_client` (`-tls1_2` and `-tls1_3`, RSA and ECDSA server
  keys, SNI and EMS read out of `-tlsextdebug`). Nothing is asserted against our
  own output alone; every such round is skipped with an explicit message when
  the CLI is unavailable, and none was deleted or weakened.
- **`make leaktest`.** Six suites — `TCertVerifyTests` (62), `TPrivKeyTests`
  (16), `TTLS12ServerTests` (41), `TTLS13ServerTests` (26),
  `TTLSServerSocketTests` (15) and `TServerE2ETests` (61), one invocation each —
  pass with 0 failures and `0 unfreed memory blocks`; a completed handshake and
  a refused one leave the heap allocation-neutral.
- **Limitations (out of scope, refused loudly).** Renegotiation, TLS 1.0/1.1,
  CBC and static-RSA suites, PSK resumption, 0-RTT/early data,
  `NewSessionTicket`, `KeyUpdate`, HelloRetryRequest, mutual TLS (client
  certificates), ALPN enforcement and OCSP stapling are not implemented. The
  server sends an empty `session_id`, advertises ALPN without enforcing it,
  refuses encrypted private keys instead of decrypting them, and the listener
  serves one connection at a time in a single-threaded loop. Unsupported suites,
  groups, schemes and versions raise a typed error and a fatal alert — never a
  silent misbehaviour.

## HTTP server layer (task 27, stage S7)

`tls.httpcore` and `tls.httpserver` (layer 4, 2026-12-11) put HTTP/1.1 on top
of the TLS server stack shipped in tasks 24–25: a transport-independent
request/response core plus the HTTPS integration that wires it to
`tls.tlsserversocket`. The scope is the deliberately minimal one documented
in `docs/plan-server.md` (S7 narrowing): `Content-Length`-framed requests
only, library-built responses, keep-alive — everything else is refused
loudly, never silently.

- **`tls.httpcore` never touches a socket or a file.** I/O goes through the
  abstract `IHTTPByteTransport` (`Read`/`Write`, semantics per
  `ITLSTransport` in `tls.tls12`), so the parser is testable over paired
  memory streams; `THTTPStreamTransport` adapts a `TStream` for tests. The
  unit uses only `Classes` and `SysUtils`. It parses the request line and
  the header block up to CRLFCRLF (`ParseRequestLine`/`ParseHeaderBlock`;
  case-insensitive header-name lookup, OWS trimmed, obs-fold refused), reads
  the body by `Content-Length` (`ParseRequest`/`ProcessRequest`; a clean EOF
  before the first byte on a keep-alive connection is a normal close, not an
  error) and serializes responses with guaranteed framing (`Content-Length`
  for a body, `Connection: close` for a bodyless one without
  `Content-Length`). Every limit is explicit and enforced before use —
  `HTTPMaxHeaderCount` (100), `HTTPMaxLineBytes`/`HTTPMaxHeaderValueBytes`/
  `HTTPMaxURIBytes` (8192), `HTTPMaxHeaderBlockBytes` (64 KiB) and
  `HTTPMaxBodyBytes` (16 MiB) — and every failure raises the typed
  `EHTTPError` (16 `THTTPErrorKind` codes); the output record is left
  cleared on error, never partially filled. The policy refusals happen
  before any body byte is read: a `Transfer-Encoding` other than the no-op
  `identity` raises `ecUnsupportedTransferEncoding`, an `Upgrade` header
  `ecUpgradeUnsupported`, a `multipart/` `Content-Type` `ecMultipartBody`,
  and `CONNECT` `ecUnsupportedMethod`; pipelining is caught by
  `CheckNotPipelined` from the server-side transport's read-ahead count.
  Keep-alive is a protocol fact decided by `DecideKeepAlive` (HTTP/1.1
  defaults to it, HTTP/1.0 needs an explicit header), not by the handler.
- **`tls.httpserver` is the only place on the HTTP side that touches a
  socket.** `THTTPServerConfig` binds a `TTTLSServerConfig` (chain, borrowed
  key, SNI host, advertised-only ALPN — unchanged rules from task 24) with
  `BindHost`/`Port` and a per-connection `TimeoutMs`;
  `HTTPServerConfigValidate` validates the TLS half through
  `ServerConfigValidate` (its `ETLSServerSocketError` passes through) and
  the HTTP half with the new `EHTTPServerError`. The handler is the
  interface `IHTTPHandler` (preferred; a raising `EHTTPError` is answered
  with the matching error response), with `THTTPHandlerFunc` + `HTTPHandler`
  as a procedural convenience (plain procedure — FPC 3.2.2 has no anonymous
  methods). `ServeHTTPConnection` serves one accepted connection end to end
  (`THTTPSessionTransport` adapts a completed `TTLSServerSession` to
  `IHTTPByteTransport`, so the whole core runs on the encrypted channel):
  handshake, the parse → handle → respond loop for as long as the request
  wants keep-alive, a refused request answered with 4xx/5xx and
  `Connection: close`, and the session freed in a `finally` so no socket,
  key clone or ephemeral pair outlives the connection. `THTTPConnectionThread`
  serves one connection per thread and `THTTPServer` runs the
  thread-per-connection accept loop with an idempotent `Stop` that joins
  every worker before returning.
- **The example was migrated.** `examples/https_server.pas` no longer runs
  its own accept loop or reads requests by hand: it builds a
  `THTTPServer` around a demo `IHTTPHandler` (GET answers with a status
  body, anything else with 405) and serves real HTTPS traffic through the
  new layer; a smoke run against `openssl s_client` answered 200 on GET and
  a closed-with-error response on the refused forms.
- **Tests.** `tests/test_httpcore.pas` (`THTTPCoreTests`, 50 cases) runs the
  whole core in memory over `TStringStream` + `THTTPStreamTransport`: parse
  correctness, every limit at its boundary, the chunked/Upgrade/multipart/
  pipelining/CONNECT refusals, keep-alive and close decisions and response
  round-trips. `tests/test_httpserver.pas` (`THTTPServerTests`, 9 cases)
  drives a live loopback server (throwaway certificate from
  `tests/e2e_support.pas`, the library's own TLS client) through GET, POST,
  keep-alive reuse, refused requests and the threaded server's start/stop.
  Both suites are registered in `tests/testrunner.lpr` and added to the
  `make leaktest` list.
- **The leak check paid for itself.** The first heaptraced run of the new
  code reported unfreed blocks: `ParseRequest` cleaned its managed output
  record with `FillChar`, which skips the finalizers of the managed strings
  and byte arrays, so every parse error path leaked. All cleanup paths now
  finalize properly, and `THTTPCoreTests`/`THTTPServerTests` pass under
  `make leaktest` with `0 unfreed memory blocks`.

Not supported, by design (spec 27 / S7 narrowing, each refused loudly):
chunked transfer-encoding, multipart bodies, request pipelining, CONNECT and
upgrade (including WebSocket) — all raise a typed `EHTTPError` (answered with
4xx/5xx and `Connection: close` on a live connection). There is also no
gzip/deflate, no cookie parsing and no URL decoding: the request target is
kept verbatim.

State of the acceptance checks (Windows x86_64, FPC 3.2.2):

- `make test` → **620 tests, 0 errors, 0 failures** (the suite grew by the 50
  `THTTPCoreTests` and 9 `THTTPServerTests`).
- `make leaktest` now runs eight suites, the two new ones included, all with
  0 failures and `0 unfreed memory blocks`.
- `make check-no-openssl` → no OpenSSL unit reference in the new units; the
  HTTP layer needs nothing but the RTL and `tls.tlsserversocket`.
- The `openssl s_client` interop round against the migrated example passes
  where the CLI is available and is skipped with an explicit message where it
  is not; none of these checks was deleted or weakened to get green.

## Compiler diagnostics cleanup (2026-12-12)

All Hint/Warning/Note diagnostics that FPC 3.2.2 emits for the `src/tls.*`
units are eliminated. The input was the `tls.*` portion of `messages.txt`
(the `tls.*` lines reproduced by a full rebuild with the Makefile flags plus
`-vhtw`; note that FPC 3.2.2 prints Hints only with `-vh`, so the original
log was incomplete without it). The policy — no blanket pragmas and no
public-signature changes:

- **Explicit non-allocating initialization** is the main tool:
  `Result := nil;`, `X := nil;`, `Result := '';`, `X := 0;`,
  `fd_count := 0;` at declaration points, including the hot paths
  (`tls.sha2`, `tls.chacha20`, `tls.aes`) where plain stores cost nothing and
  allocation-free behaviour is preserved. `SetLength(X, 0)` was checked and
  does *not* silence the FPC warning, only direct assignment does.
- **`UInt64($...)` wrappers** for the 16-digit hex round constants in
  `tls.sha2` (bit-identical values, silences "range check error while
  evaluating constants").
- **`const P: PByte` instead of open array** in the inlined `LoadLE32` of
  `tls.chacha20` — FPC 3.2.2 inlines pointer parameters but not open arrays,
  so the hot-path inline survives ("open array not yet supported inside
  inline"); callers pass `@Key[0]`/`@Nonce[0]` after length validation.
- **Pointed no-op references** for parameters kept for API compatibility
  (`if Oid <> '' then ;` in `PSSEncode`/`PSSVerify`, `if Key <> nil then ;`
  in `GcmSetup`) instead of touching published signatures; the one genuinely
  unused local (`n` in `AESCBC*NoPad`) was deleted.
- **Targeted fixes elsewhere**: `{$A-}` rewritten as plain text inside the
  block comment of `tls.rsa` ("Comment level 2 found"); the `AnsiString` →
  `UnicodeString` implicit-conversion warnings in `tls.sha2` resolved by an
  ANSI-friendly overload in the `*Str` helpers; unused units dropped from the
  `uses` of `tls.tls13server` (`tls.x25519`, `tls.sha2`, `tls.x509` — nothing
  from them was referenced) and `tls.tlsserversocket` (`tls.x509`); the
  non-portable pointer→ordinal hint in `tls.rand` removed via a `Pointer`
  local + `Move` (any explicit cast still triggers the hint on FPC 3.2.2).

Files touched (22 units + one test): `tls.aes`, `tls.asn1`, `tls.bn`,
`tls.certstore`, `tls.chacha20`, `tls.ec`, `tls.hmac`, `tls.httpcore`,
`tls.httpserver`, `tls.prf`, `tls.privkey`, `tls.rand`, `tls.rsa`,
`tls.sha2`, `tls.tls12`, `tls.tls12server`, `tls.tls13`, `tls.tls13server`,
`tls.tlsserversocket`, `tls.tlssocket`, `tls.x25519`, `tls.x509`, plus
`tests/test_server_e2e.pas`.

Scope note: the `subag.*` lines of `messages.txt` (118 diagnostics across
`tlsclient`, `gui`, `image`, `screen`, `blender`, `planner` and others) are
**out of scope** — those units do not live in this repository; they belong to
the consuming project, which owns its own diagnostics.

Verification: a full clean rebuild of all 25 `src/tls*.pas` units with
`-O2 -gl -Fusrc -vhtw` reports **0 Error / 0 Warning / 0 Hint / 0 Note**;
`make test` → 620 tests, 0 errors, 0 failures; `make leaktest` → all suites
green with `0 unfreed memory blocks`; `make check-no-openssl` → no OpenSSL
unit references. No diagnostic was silenced to get green — every one was
fixed at the source.

## Verified vectors

- **BN:** multiplication/division/ModInverse/ModPow checked against Python
  (`pow(a, e, m)`) and known values (`3^413 mod 97`, `2^128`, 2048-bit
  ModPow under a few seconds).
- **SHA-2 / HMAC:** FIPS 180-4 and RFC 4231 vectors; incremental equals
  one-shot on arbitrary chunks.
- **AES:** NIST SP 800-38A (ECB/CBC) and SP 800-38D (GCM) vectors; GCM tag
  rejects a tampered tag or AAD.
- **ChaCha20-Poly1305:** RFC 8439 test vectors; AEAD round-trip and tamper
  rejection.
- **RSA:** NIST CAVP RSADP (SP 800-56B) and RSASP1 (FIPS 186-4) vectors;
  PKCS#1 v1.5 and PSS sign/verify round-trips.
- **EC:** NIST/RFC 6090 vectors for P-256/P-384; ECDH shared secrets and
  ECDSA verify/tamper.
- **X25519:** RFC 7748 §5.2 raw vectors and the 1,000-iteration test, §6.1
  Diffie–Hellman (both public keys and the shared secret); bit-255 masking,
  low-order points (u = 0, 1, p−1) and differential testing against a Python
  reference over random and edge-case inputs.
- **DH:** RFC 3526/5114 groups; symmetric shared secret.
- **ASN.1/X.509:** hand-crafted DER vectors (INTEGER, OID, time, string,
  context/application tags, truncation/indefinite-length errors) plus real
  certificates; parsing of subject/issuer, validity, SPKI, SAN, basic
  constraints.
- **Certificates:** chain verification, expired/mismatch/non-CA cases, host
  matching (exact, wildcard, case-insensitive).
- **Private keys:** PKCS#1, PKCS#8 and SEC1 keys in PEM and DER compared with
  what the generator publishes — `openssl rsa -modulus`, `openssl rsa/ec -pubout`
  (the SPKI parsed with `tls.asn1`) and the `rsa/ec -text` hex blocks for `d`,
  `p`, `q` and the EC scalar — and the encodings of one key agreeing with each
  other. RSA PKCS#1 v1.5 and RSA-PSS signatures and ECDSA P-256/P-384
  signatures are cross-checked both ways with `openssl dgst -sign`/`-verify`,
  tampered signatures and cross-curve signatures refused; encrypted PKCS#8 and
  ~120 crafted malformed inputs are refused with `EKeyImportError`.
- **TLS 1.2:** record-layer limits and error paths, handshake flight
  assembly, CCS, Finished/VerifyData (constant-time), alerts; end-to-end
  handshake + HTTP exchange with `openssl s_server` for
  `ECDHE-RSA-AES128-GCM-SHA256` and `ECDHE-ECDSA-AES128-GCM-SHA256`.
  The high-level `TTLS12Client` orchestrates the handshake and the
  application-data exchange over `ITLSTransport`.
- **Socket layer:** `tls.tlssocket` drives a real `TInetSocket`; tests cover
  verified connect (RSA/ECDSA), unknown-CA and host-mismatch rejection, the
  strict no-trust-store error, verification-disabled mode, clean encrypted
  `close_notify`, and a 100 kB multi-record response read in 512-byte chunks.
  On Windows the default system-store fallback is exercised by a
  local-server chain-error test and a network test against `example.com`
  (`TLS_TEST_NETWORK=1`).
- **TLS 1.3:** HKDF-Extract/Expand against RFC 5869 A.1–A.3 (SHA-256) plus
  independent SHA-384 vectors; `HkdfLabel` serialization and
  `HKDF-Expand-Label` against python3/`openssl kdf` references. The complete
  SHA-256 key schedule (early, derived, handshake, c/s handshake, master and
  the four traffic secrets) matches the RFC 8448 §3 trace and the RFC 8448
  PSK early secret; SHA-384 was checked against the same independent
  reference. Record layer: `nonce = iv XOR seq_num`, AAD and
  inner-plaintext round-trips (including padding and malformed cases), the
  RFC 8448 AES-128-GCM client-Finished and application-data vectors, and
  published vectors for all three suites. Handshake parsers are covered for
  valid input and for explicit rejection (HelloRetryRequest sentinel random,
  unknown/TLS 1.2 cipher suite, malformed bodies, bad `CertificateVerify`).
  End-to-end handshake + HTTP GET against `openssl s_server -tls1_3` for
  `TLS_AES_128_GCM_SHA256` over P-256 with RSA and ECDSA certificates, for
  `TLS_AES_256_GCM_SHA384` over P-384 and for `TLS_CHACHA20_POLY1305_SHA256`.
  The key_share group is X25519, secp256r1 or secp384r1, selected by the
  server from the offered list.

## Design notes

- `tls.bn` represents `TBN` as an array of 64-bit words, little-endian by
  word, normalised (no leading zero words). `TSignedBN` (sign + magnitude)
  exists only for the extended Euclidean algorithm.
- TBN methods return **new** objects that the caller owns; the arithmetic
  helpers (`Modulo`, `ModAdd`, `ModSub`, `ModMul`, `ModPow`, `ModInverse`,
  `Divide`, `ToString`) free their temporary intermediates. The EC point
  operations free the abandoned intermediates when a result is reassigned.
  This keeps a full handshake allocation-neutral (see the heaptrc notes).
- The CSPRNG is an HMAC-DRBG over SHA-256; the entropy source is
  `/dev/urandom` on Unix and `BCryptGenRandom` on Windows.
- `tls.x25519` is independent of `tls.bn`: it uses five 51-bit limbs
  (radix 2^51) and a Montgomery ladder whose conditional swap is arithmetic,
  so the ladder does not branch on scalar bits. `FeMul` folds the carry out
  of limb 9 as `361 * carry` (2^510 = 19^2 mod p); without this fold,
  representatives such as `p + 256` give wrong results in low-order-point
  paths.
- `tls.tls12` is transport-agnostic (`ITLSTransport`); the protocol code
  never touches a socket. Tests use an in-memory `TTLSStreamTransport`.
- Only AEAD cipher suites are supported; CBC and static-RSA suites are
  recognised by name but rejected with a clear error
  (`TLS12CipherSuiteSupported`/`TLS12CheckCipherSuiteSupported`).
- Certificate `Reason` strings use stable English keywords
  (`expired`, `issuer`, `nil`, …) that the tests assert on.
- `tls.tlssocket` deliberately reads/writes the socket's file descriptor
  with `fprecv`/`fpsend` instead of `TSocketStream.Read/Write`: the socket
  owns the handler, so going through the stream would recurse into the TLS
  handler. The handler defaults to `VerifyPeerCert = True`; the trust store
  is resolved from `TrustStore`, then `CertificateData.CertCA.FileName`,
  then — on Windows — the system store (Root + CA) via
  `LoadWindowsSystemStore` unless `DisableSystemStore` is set; if no store
  can be resolved, `Connect` fails instead of silently accepting the
  certificate.
- After the handshake, alerts (including `close_notify`) are AEAD-protected;
  `TTLS12Client.Recv` decrypts them before decoding, so a normal close is
  reported as EOF (0) rather than as a receive error (-1).
- TLS 1.3 lives in `tls.tls13` on the same layer as `tls.tls12` and reuses
  its `ITLSTransport`, the SNI extension encoder and `TTLS12CertChain` /
  `TCertStore` for verification. HKDF and every 1.3-only derivation stay in
  `tls.tls13`; `tls.prf` remains strictly TLS 1.2. Like the 1.2 client,
  `TTLS13Client` never touches a socket, so it is testable in memory.
- The 1.3 record layer is AEAD-only: `nonce = iv XOR (zero-padded big-endian
  sequence number)` and the AAD is the five-byte record header; the inner
  plaintext is `content || content_type || 0^padding`. Legacy
  `ChangeCipherSpec` records and post-handshake `NewSessionTicket` are
  ignored; `KeyUpdate` is rejected.
- HelloRetryRequest is detected by the RFC 8446 §4.1.3 sentinel random and
  rejected with an explicit `ETLS13Error` (no silent second ClientHello).
  0-RTT/PSK resumption and client certificates are not implemented.
  `key_share` offers X25519, P-256 and P-384; X25519 (`tls.x25519`) is the
  first preference.
- `tls.tls13` must not reuse `TLSAEADFixedIvLength` (which returns 4 for
  TLS 1.2 AES-GCM) for the traffic keys: TLS 1.3 always uses a 12-byte IV
  and puts the real content type inside the AEAD plaintext.
- `ETLS13Error` derives from `ETLS12Error`, so callers may keep catching the
  TLS 1.2 type; every unsupported or malformed input raises it instead of a
  bare `Exception`.
- `tls.roottable` is bytes-in/structure-out — no file, resource or OS call —
  and `tls.certstore` stays bundle-format agnostic; the embedded table is
  reached only through `tls.roots`, the single unit with a `{$R}`. That keeps
  the byte-level format testable in memory (`TRootTableTests` builds tables by
  hand) and lets `tools/rootsgen` link the same units without pulling in the
  resource it produces (the Makefile filters `tls.roots` out of its
  dependencies).
- The documented trust-source order is explicit `TrustStore` → embedded roots →
  OS store → explicit opt-out (`DisableSystemStore`). Only the first and the
  Windows store are wired into `TTLSSocketHandler` today; using
  `EmbeddedRoots` as its fallback is a separate host-side step, so a consumer
  that wants the bundle passes `EmbeddedRoots` as the `TrustStore` (and must
  not free it).

## FPC 3.2.2 pitfalls

- `+` is not overloaded for `TBytes` — use a helper such as
  `ASN1_BytesConcat` (`tls.tls13` carries its own local `BytesConcat`).
- There is no `System.HexToBytes`; the tests carry a local hex decoder.
- A class property named `Length` shadows the global `Length()` inside that
  class — name such properties differently (`DataLength`).
- `PosEx` is not always available — use a local character search where
  needed.
- Units are compiled into `build/`; never commit `*.o`/`*.ppu` build output.
- With `TProcess`, reading a `poUsePipes` child's output to EOF does not
  guarantee that it has been reaped: `ExitStatus` can still be -1. Call
  `WaitOnExit` before reading it (`tools/rootsgen` starts `fpcres` this way).
- A `{$...}` directive nested inside a `{}` comment produces a "Comment
  level 2" warning but is accepted; keep such combinations balanced.
- A `raise;` statement directly in an `except` block followed by a
  `finally` clause is not parsed; nest the `try/except` inside an outer
  `try/finally` (used in `LoadWindowsSystemStore`).
- `{$R file.res}` in a unit is a hard compile-time dependency: a missing
  `.res` is a fatal error ("Can't open resource file"), not a link error, and
  FPC looks for it next to the unit, not in the search path of the *including*
  project. Hence `src/tlsroots.res` is a committed file of the repository: a
  consumer that only puts `src/` on its unit path builds without `make roots`,
  and `check-roots-file` in the Makefile turns a missing file into a readable
  message. `-dTLS_NO_EMBEDDED_ROOTS` drops the `{$R}` altogether and makes
  every embedded roots call raise `ECertBundleError`.
- `RT_RCDATA` is not defined by `SysUtils`: it comes from `System` on some
  targets and from `windows` on Windows — `uses Classes, SysUtils {$ifdef
  windows}, Windows {$endif}` compiles both ways.
- `TResourceStream.Create(HInstance, 'TLSROOTS', RT_RCDATA)` is how a named
  `{$R}` entry is read: `RT_RCDATA` is a `PChar`-typed resource type, the
  name is the string from the `.rc`, and no `MakeIntResource`/numeric id is
  involved. A missing entry is an `EResNotFound` at run time (hence the typed
  `ECertBundleError` wrapper), a missing `.res` a compile error.
- heaptrc's `DumpHeap` walks freed blocks too and faults under FPC 3.2.2 once
  the memory manager has released a page back to the OS; for a heap-growth
  check read `GetFPCHeapStatus.CurrHeapUsed` instead (see
  `TestWinSystemStoreNoLeak`).
- `TProcess` pipes are 1024 bytes by default: a write larger than that blocks
  until the child reads it, and a blocked write cannot be cut short by a
  timeout because the child is waiting for us. Set `PipeBufferSize` to the
  payload size (`RunOpenSSLClient` uses 65536 for `openssl s_client` stdin).
  A write into a pipe whose reader has exited raises `SIGPIPE`, whose default
  action kills the process — install `SIG_IGN` with `FPSigaction` around the
  write on Unix (`baseunix`) and restore the previous handler.
- heaptrc's dump line `True heap size` can wrap below zero on a suite that
  hands multi-megabyte buffers back to the OS (`18446744073706242048` is
  −3 309 568); the leak criterion is the allocated/freed block line, not that
  counter. Traces are readable only when the binary is built with `-O-1 -gl`:
  `-O2` inlines away the unit and procedure names heaptrc prints.

## How to rebuild test data

```bash
make test       # build tests and run them
make fixtures   # regenerate tests/fixtures (needs openssl + python3)
make roots      # regenerate src/tlsroots.res from certs/ (needs fpcres)
make check-roots # verify the committed src/tlsroots.res still matches certs/
```

`make fixtures` needs the OpenSSL 3.5.9 sources in `./OpenSSL/` for the eight
`openssl_*.der` vectors; without them that step is skipped and the committed
vectors are kept. See [`openssl-reference.md`](openssl-reference.md).

`make roots` is deterministic and is needed only when the snapshot in `certs/`
changes. `src/tlsroots.res` is **committed**: `{$R tlsroots.res}` is resolved
by the compiler next to `src/tls.roots.pas`, so a checkout on another host, or
a consuming project that only adds `src/` to its unit path, builds without
running `make` — the reason the file cannot stay a local artefact. `.gitignore`
re-includes it after the global `*.res` rule and `.gitattributes` marks it
`-text`, so a checkout cannot corrupt its bytes; the test targets only check
that it is present (`check-roots-file`). After a snapshot refresh run
`make roots` **and** commit the new resource, `certs/` and the constants pinned
in `tests/test_roots.pas` (certificate count, snapshot date, `dataSha256`)
together — `make check-roots` compares the committed file with a fresh
generation and fails when they have drifted apart.

The end-to-end tests (TLS 1.2, TLS 1.3 and the socket handler) do **not**
read the git-ignored `*.key` files any more: `tests/e2e_support.pas`
(`TE2EPki`) generates a throwaway CA and leaf certificate for the run with
the `openssl` CLI into a private temporary directory and removes it again, so
the tests depend on nothing but openssl itself. When openssl is missing the
tests are skipped; when it is present but the server cannot be set up they
fail with the reason instead of hanging, and every connect is bounded
(`ConnectLocal`, `TInetSocket.Create(..., connectTimeout, ...)`).

The `*.key` files of `make fixtures` are only needed to regenerate the two
reference signatures in `test_tls13.TestCertificateVerifySignatures`
(`EC_SIG`, `RSA_SIG`), as the comment above that test describes; those tests
verify the pinned signatures with the *committed* certificates' public keys,
so no key file is needed to run them.

## Resource-leak audit (2026-10-19)

The library was audited for leaked heap objects (with the test runner built
with `-gh`, so `heap dump by heaptrc` at the end of a run names every block
that was never freed) and for leaked OS resources (file handles, library
handles, `crypt32` certificate contexts and stores).

Heap tracing is opt-in: `make test` builds the runner without it, while
`make leaktest` builds `bin/testrunner_leak` with `-gh -dTLS_HEAPTRACE` and
runs the certificate-verification suite. Tracing a whole run costs too much —
heaptrc hooks every allocation, and the EC and certificate suites then take
minutes instead of seconds — so only the leak checks pay for it. The second
reason used to be the dump itself; the next paragraph explains why that is no
longer the case.

`TestWinSystemStoreNoLeak` used to dump the whole heap; heaptrc walks every
block it has ever handed out, freed ones included, and dereferences their
headers, so under FPC 3.2.2 it faults once the memory manager has returned a
freed page to the OS (the EC suite allocates multi-megabyte buffers, and the
system store alone allocates for 158 certificates). The walk also took about
12 minutes with a full Windows root store. The test now compares
`GetFPCHeapStatus.CurrHeapUsed` before and after repeated
`LoadWindowsSystemStore` calls: the counter is a number, safe to read at any
time, and the check takes milliseconds.

Resource handles. `LoadWindowsSystemStore` closes both system stores on every
path, `LoadPEM`/`LoadBundle` free their `TStringList`, `tls.rand` frees the
`bcrypt.dll` handle (and the `/dev/urandom` stream on Unix) and its global
`TCriticalSection`. No handle leak was found.

`CERT_CONTEXT` handling was worse than a leak: `EnumWinStore` called
`CertEnumCertificatesInStore(hStore, ctx)` to fetch the next context and then
read `ctx^.pbCertEncoded` and finally called `CertFreeCertificateContext(ctx)`.
The enumerator *frees* the context passed to it as `pPrevCertContext`, so the
DER bytes were read from freed memory and every context was freed twice. That
corrupted the heap: on Windows the three system-store tests (and therefore the
whole certificate-verification suite, and `make test`) ended with exit code
`0xC0000374` (`STATUS_HEAP_CORRUPTION`) even though the assertions passed.
`EnumWinStore` now copies the DER bytes while the context is still valid and
lets the enumerator release each context; the only context it frees itself is
the one still held when an exception aborts the loop.

Heap objects. These leaks were found and fixed:

- `tls.x509`: `ParseCertificate`, `ParseName` and `ParseSPKI` returned an
  object only on success but had no handler for the error path, so a
  malformed certificate leaked a `TX509Cert` (with everything already parsed
  into it); `GetBasicConstraints` and the version field called
  `BNToLongInt(ReadInteger(...))`, which drops the `TBN` that `ReadInteger`
  creates — two objects (40 bytes) per parsed certificate. The new
  `ReadIntegerAsLongInt` releases that temporary.
- `tls.asn1`: `ParseDER` leaked the parsed tree when trailing bytes made it
  reject the input.
- `tls.certstore`: `LoadBundle` added the certificates it parsed with `Add`
  (reference only), so freeing the returned store kept every certificate
  alive; it now uses `AddOwnedCert` and releases both the store and the
  certificates parsed so far when the bundle is malformed. `Clear` now
  frees the owned certificates as its documentation always claimed.
- `tls.bn`: `NotBits` leaked the three temporaries of its chained expression.
- `tls.dh`: `Generate` and `ValidatePeerPubFull` leaked the `2`/`1`
  constants they built inline and every value they overwrote (`Priv`, `Q`).
- `tls.rsa`: `IsPrime` never freed `n-1`, `d`, `a`, `x` and `tmp` (on any
  path, including every Miller–Rabin round), `Generate` leaked each rejected
  candidate and the `p-1`/`q-1` factors, `SignPKCS1v15`/`SignPSS` leaked the
  encoded message, and `FromPublicBytes` leaked the two `TBN` it passed to
  `FromPublic`.
- `tls.ec`: `CurveP256`/`CurveP384` leaked the two coordinate `TBN` handed to
  `TECPoint.CreateFromXY` (which clones them) on every call, `PointNeg`
  leaked its `0` constant, and `ECDSASign` leaked the half-built signature
  when it raised.

Verification: the X.509 and certificate-verification suites now report
`0 unfreed memory blocks`, and the EC, TLS 1.2, TLS 1.3 and socket suites no
longer report any block allocated inside `src/`. The system-store tests
(`TestWinSystemStoreNonEmpty`, `TestWinSystemStoreKnownRoot`,
`TestWinSystemStoreNoLeak`), individually and inside the whole
`TCertVerifyTests` suite, now exit with status 0 instead of `0xC0000374`.
`TestWinSystemStoreNoLeak` needs heaptrc, so it only measures under
`make leaktest`; in the normal run it is compiled without tracing and passes
without doing anything.

Known remaining leaks are all in test code, which builds `TBN`/`TECPoint`
objects inline in assertions and never frees them: `tests/test_bn.pas`
(`TestSmallArithmetic`, `TestModInverseKnown`, `TestDivideProperty`,
`TestModInverseProperty`, `TestModPowLaws`, `TestFermat61`,
`TestPerformance2048`), `tests/test_rsa.pas` (the RSADP/RSASP1/PSS vector
tests, `TestGenerateAndRoundTrip`, `TestPKCS1v15EncodeDecode`),
`tests/test_dh.pas` (`TestSymmetrySmallPrime`) and `tests/test_asn1.pas`.
They are one-shot allocations in short-lived test processes, so they do not
affect the library; cleaning them up is a follow-up task. The test helpers
that were cheap to fix were fixed: `test_rand` (`TestRandomBitsRange`,
`TestRandomBitsWithTBN`), `test_ec` (the new `PointFromHex` helper,
`TestScalarMulSmall`, `TestECDSATampered`), `test_rsa` (`TestIsPrime` builds
its candidates through a helper that frees them) and `test_certverify`
(`MakeStore` hands the certificate to the store with `AddOwnedCert` instead
of leaking it).
