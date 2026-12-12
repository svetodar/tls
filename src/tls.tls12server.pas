{ SPDX-License-Identifier: Apache-2.0 }
unit tls.tls12server;

{TLS 1.2 server (RFC 5246) for task 22
  (docs/tasks/22-tls12-server.md), stage S2 of docs/plan-server.md.

  Milestone H. Layer 3: builds on the TLS 1.2 client unit `tls.tls12`
  (record layer, handshake framing, AEAD, ECDHE/DHE key objects) and on
  `tls.prf` / `tls.privkey` for key derivation and certificate keys.

  Scope: the server side of a TLS 1.2 handshake over the abstract
  `ITLSTransport` — no socket or file access here (the listener lives in
  layer 4). AEAD cipher suites only (AES-GCM, ChaCha20-Poly1305) with
  ECDHE/DHE key exchange and RSA/ECDSA authentication; CBC suites and
  static-RSA key exchange are rejected with a `handshake_failure` alert.

  Implemented so far: the ServerHello body, the Certificate body with
  3-byte lengths, the ServerKeyExchange body for ECDHE named_curve and
  for DHE (ServerDHParams) with its signature and signed-data helpers, the
  RSA PKCS#1 v1.5 signature of the signed data (id-sha256/384/512 DigestInfo,
  left-padded to the modulus length), the ECDSA signature of the signed data
  (TECPrivateKey.Sign over the curve's hash, DER-encoded as ECDSA-Sig-Value),
  ServerHelloDone, the cipher suite selection that walks the server
  preference list and never selects CBC, static-RSA or unknown suites, the
  signature scheme selection that intersects the server preference list
  with the client's signature_algorithms extension and with the certificate
  key type/curve, the named group selection that intersects the server
  preference order (P-256/P-384 for ECDHE, ffdhe2048/ffdhe3072 for DHE) with
  the client's supported_groups extension and falls back to the server's
  default group when the client sent no such extension, the
  server_name / extended_master_secret / renegotiation_info negotiation,
  which echoes each extension exactly when the client offered it, the empty
  session_id of a non-resumable full handshake, and the RFC 8446 4.2.10
  downgrade sentinel, which a deployment that also serves TLS 1.3 writes into
  the last 8 bytes of server_random (RFC 5246,
  7.4.1.3/7.4.2/7.4.3/7.4.5/7.4.1.2/7.4.1.4.1/8.1; RFC 4492, 5.4;
  RFC 8422, 5.1.1; RFC 7919, 4; RFC 8017, 8.2; RFC 3279, 2.2.3;
  RFC 7627, 5.2; RFC 5746, 3.4/3.6; RFC 6066, 3; RFC 8446, 4.2.10) and
  TTLS12Server itself, whose construction and credential ownership
  (certificate chain copy, RSA/ECDSA key taken over and freed) are in place.

  Accept reads and validates the ClientHello (TLS 1.2 only, null
  compression required), negotiates the suite, the named group, the
  signature scheme and the security extensions from the client's offer,
  generates the ephemeral (EC)DHE pair from tls.rand, derives server_random
  (with the downgrade sentinel when SupportsTLS13 is set) and sends the first
  server flight — ServerHello, Certificate, ServerKeyExchange and
  ServerHelloDone — with the transcript accumulated for Finished.

  It then reads the ClientKeyExchange, derives the premaster secret, the
  master secret (through the RFC 7627 session hash when
  extended_master_secret was negotiated) and the RFC 5246 6.3 key block,
  frees the ephemeral private key, reads the client ChangeCipherSpec and the
  encrypted Finished, verifies the client verify_data in constant time, and
  answers with the server ChangeCipherSpec and Finished.

  A refused handshake is not left half-open: before the abandoned session is
  dropped, Accept sends the peer a fatal handshake_failure alert in plaintext
  (the server ChangeCipherSpec has not been sent yet, RFC 5246, 7.2) and lets
  the original typed error propagate. The alert is best-effort, so a peer that
  has already gone away cannot mask the real failure.

  After the handshake, Send protects application data with the server write
  key and the server record sequence counter (splitting it into records of at
  most 2^14 plaintext bytes), and Recv decrypts client records with the client
  write key and the client record counter, buffering plaintext a record
  carried beyond the caller's request. A close_notify alert, a transport EOF
  and a read timeout all end the stream with a 0 return instead of an error;
  a fatal alert, a failed AEAD authentication or an unexpected record type
  after the handshake raises a typed error.

  The session ends through Shutdown or Close. Shutdown sends a close_notify
  alert that is protected like application data (server write key, fixed IV and
  the current server record sequence number, RFC 5246, 6.2.3), so a peer that
  decrypted the channel sees a well-formed closure; Close drops the connection
  without one. Both release the session: the master secret, both write keys and
  fixed IVs, the record counters and any plaintext still buffered for the
  caller are dropped, the transport reference is cleared and the object becomes
  reusable only through a new Accept. }

{$mode objfpc}{$H+}

interface

uses
  SysUtils, tls.bn, tls.ec, tls.rsa, tls.privkey, tls.hmac, tls.tls12;

type
  {Fields of a ServerHello body (RFC 5246, 7.4.1.3).

    Version = 0 selects TLS 1.2, an empty ServerRandom asks the builder for
    a fresh 32-byte value from tls.rand, and an empty SessionID produces an
    empty session_id (no resumption in stage S2). Extensions are encoded as
    the usual 2-byte-prefixed block and omitted entirely when the array is
    empty.

    SupportsTLS13 tells the builder that this deployment also serves TLS 1.3.
    Because the handshake then negotiates TLS 1.2 from a potentially higher
    version, the last 8 bytes of server_random are replaced by the RFC 8446,
    4.2.10 downgrade marker (see ApplyTLS12DowngradeSentinel), whether the
    random was generated here or supplied explicitly. A TLS 1.2-only
    deployment leaves this False and keeps the full random.}
  TTLS12ServerHelloOptions = record
    Version: Word;
    ServerRandom: TBytes;
    SessionID: TBytes;
    CipherSuite: TTLSCipherSuite;
    CompressionMethod: Byte;
    Extensions: TTLSExtensions;
    SupportsTLS13: Boolean;
  end;

{Default ServerHello options for a negotiated cipher suite: TLS 1.2, a
  generated random, an empty session id, null compression, no extensions and
  a TLS 1.2-only deployment (no downgrade sentinel).}
function DefaultTLS12ServerHelloOptions(
  ACipherSuite: TTLSCipherSuite): TTLS12ServerHelloOptions;

const
  {The RFC 8446, 4.2.10 downgrade marker that a TLS 1.3-capable server writes
    into the last 8 bytes of ServerHello.random when it negotiates TLS 1.2:
    "DOWNGRD" followed by 0x01. It lets a client that offered TLS 1.3 detect
    that the connection was downgraded. The 0x00 variant (negotiated TLS 1.1
    or lower) is never used here: this implementation does not speak those
    versions.}
  TLS12DowngradeSentinel: array[0..7] of Byte = (
    $44, $4F, $57, $4E, $47, $52, $44, $01);

{Copies AServerRandom and replaces its last 8 bytes with
  TLS12DowngradeSentinel (RFC 8446, 4.2.10). Used by the ServerHello builder
  when TTLS12ServerHelloOptions.SupportsTLS13 is set, and exposed so a caller
  that assembles the random itself (or a test) can apply the same marker.

  A random that is not TLSClientRandomLen (32) bytes raises ETLS12Error: the
  marker cannot be placed without a full random.}
function ApplyTLS12DowngradeSentinel(const AServerRandom: TBytes): TBytes;

{Builds the ServerHello body (RFC 5246, 7.4.1.3):
    server_version(2) || random(32) || session_id(1+n) || cipher_suite(2) ||
    compression_method(1) || [extensions].

  A non-TLS-1.2 version, a random that is not 32 bytes, a session id longer
  than 32 bytes, an unsupported cipher suite (CBC, static-RSA, unknown) and
  a non-null compression method raise ETLS12Error. When SupportsTLS13 is set,
  the last 8 bytes of the random carry the RFC 8446, 4.2.10 downgrade
  sentinel.}
function BuildTLS12ServerHelloBody(
  const AOptions: TTLS12ServerHelloOptions): TBytes;

{Builds the full ServerHello handshake message (header || body).}
function BuildTLS12ServerHello(
  const AOptions: TTLS12ServerHelloOptions): TBytes;

{The session_id a stage-S2 server puts in its ServerHello: always empty
  (RFC 5246, 7.4.1.3).

  This stage implements no session cache and no resumption, and RFC 5246,
  7.4.1.3 lets a server answer a full handshake with an empty session_id,
  which tells the client that the session cannot be resumed. The function
  also documents the policy in one named place: it returns nil, and
  TTLS12ServerHelloOptions.SessionID is left empty for it. Serving the
  client's session_id back without a cache would pretend to resume a session
  that does not exist, so the value is independent of the ClientHello.}
function BuildTLS12ServerEmptySessionID: TBytes;

{Builds the Certificate body (RFC 5246, 7.4.2):
    certificate_list(3+n): ASN.1Cert<1..2^24-1> repeated from leaf to root.

  An empty chain (anonymous/PSK servers are out of scope), an empty
  certificate, or a chain longer than 2^24-1 bytes raise ETLS12Error.}
function BuildTLS12CertificateBody(
  const ACertificates: TTLSCertificateEntries): TBytes;

{Builds the full Certificate handshake message (header || body).}
function BuildTLS12Certificate(
  const ACertificates: TTLSCertificateEntries): TBytes;

{ --- ServerKeyExchange (RFC 5246, 7.4.3; RFC 4492, 5.4) -------------- }

type
  {Fields of a ServerKeyExchange body: the algorithm-specific parameters
    (ServerECDHParams for ECDHE or ServerDHParams for DHE), the
    SignatureAndHashAlgorithm (RFC 5246, 7.4.1.4.1) and the signature over
    client_random || server_random || Params (see
    BuildTLS12ServerKeyExchangeSignedData).}
  TTLS12ServerKeyExchangeOptions = record
    Params: TBytes;
    SignatureScheme: TTLSSignatureScheme;
    Signature: TBytes;
  end;

{Builds ServerECDHParams for a named curve (RFC 4492, 5.4):
    curve_type(1) = named_curve || named_curve(2) || ECPoint<1..2^8-1>.

  The point must be in the uncompressed SEC 1 form 0x04 || X || Y and match
  the curve field size (P-256: 65 bytes, P-384: 97 bytes). An unsupported
  group, a malformed point or a point of the wrong size raise ETLS12Error.}
function BuildTLS12ECDHEServerKeyExchangeParams(ANamedGroup: TTLSNamedGroup;
  const APublicPoint: TBytes): TBytes;

{Builds ServerDHParams for an FFDHE key exchange (RFC 5246, 7.4.3):
    dh_p<1..2^16-1> || dh_g<1..2^16-1> || dh_Ys<1..2^16-1>.

  dh_p and dh_g are transmitted in minimal big-endian form (no leading zero
  byte); dh_Ys may carry leading zero padding up to the length of dh_p, as
  OpenSSL does. An empty field, a field longer than 65535 bytes, a dh_p
  shorter than two bytes, or a redundant leading zero byte in dh_p/dh_g
  raise ETLS12Error.}
function BuildTLS12DHEServerKeyExchangeParams(const APrime, AGenerator,
  APublicValue: TBytes): TBytes; overload;

{Same for an initialised ephemeral DHE key pair: dh_p and dh_g come from the
  key's parameters (padded group primes are already minimal) and dh_Ys from
  its public value. A nil key raises ETLS12Error.}
function BuildTLS12DHEServerKeyExchangeParams(
  const AKey: TTLS12DHEKey): TBytes; overload;

{Builds the ServerKeyExchange body (RFC 5246, 7.4.3):
    ServerECDHParams<1..2^8-1> || SignatureAndHashAlgorithm(2) ||
    signature<1..2^16-1>.

  Empty parameters, an unsupported signature scheme, an empty signature and
  a signature longer than 65535 bytes raise ETLS12Error.}
function BuildTLS12ServerKeyExchangeBody(
  const AOptions: TTLS12ServerKeyExchangeOptions): TBytes;

{Builds the full ServerKeyExchange handshake message (header || body).}
function BuildTLS12ServerKeyExchange(
  const AOptions: TTLS12ServerKeyExchangeOptions): TBytes;

{Data the server signs for ServerKeyExchange:
  client_random(32) || server_random(32) || Params (RFC 5246, 7.4.3).
  A random that is not 32 bytes raises ETLS12Error.}
function BuildTLS12ServerKeyExchangeSignedData(const AClientRandom,
  AServerRandom, AParams: TBytes): TBytes;

{Signs ServerKeyExchange data with an RSA private key using PKCS#1 v1.5
  (RFC 5246, 7.4.1.4.1 and 7.4.3): the data is hashed with the hash of
  AScheme, signed with TRSAKey.SignPKCS1v15 and returned in wire form —
  big-endian, left-padded with zero bytes to the modulus length, because TLS
  carries an RSA signature as an opaque vector the size of the modulus.

  Only rsa_pkcs1_sha256/384/512 are accepted: the rsa_pss_* schemes are not
  TLS 1.2 ServerKeyExchange schemes and the ECDSA schemes belong to the ECDSA
  signer. An empty data buffer, a nil key, a key without a public part, an
  unsupported scheme, or a signature that does not fit the modulus raise
  ETLS12Error.}
function SignTLS12ServerKeyExchangeRSA(const AKey: TRSAKey;
  const ASignedData: TBytes; AScheme: TTLSSignatureScheme): TBytes;

{Same, over client_random || server_random || Params: builds the signed data
  with BuildTLS12ServerKeyExchangeSignedData and signs it. A random that is
  not 32 bytes raises ETLS12Error.}
function BuildTLS12ServerKeyExchangeRSASignature(const AKey: TRSAKey;
  const AClientRandom, AServerRandom, AParams: TBytes;
  AScheme: TTLSSignatureScheme): TBytes;

{ --- ECDSA ServerKeyExchange signature (RFC 4492, 5.4; RFC 3279) --- }

{Encodes an ECDSA signature as a DER ECDSA-Sig-Value (RFC 3279, 2.2.3;
  SEC 1, C.5), a SEQUENCE of r INTEGER, s INTEGER — the form every TLS peer
  expects in ServerKeyExchange (RFC 4492, 5.4) and the one
  tls.certstore.VerifyECDSASignature parses.

  Each INTEGER is minimal two's-complement DER (X.690, 8.3): big-endian with
  no redundant leading zero bytes, and one 0x00 byte prepended when the top
  bit of the first byte is set, so the value stays positive. The values are
  the ECDSA signature components, which are in [1, n-1]; a nil or zero
  component raises ETLS12Error.}
function EncodeTLS12ECDSASigValue(const AR, ASValue: TBN): TBytes;

{Encodes an ECDSA signature object (as returned by ECDSASign and
  TECPrivateKey.Sign) with EncodeTLS12ECDSASigValue. A nil signature raises
  ETLS12Error.}
function EncodeTLS12ECDSASignature(const ASignature: TECDsaSig): TBytes;

{Signs ServerKeyExchange data with an ECDSA private key (RFC 4492, 5.4): the
  data is signed with TECPrivateKey.Sign, which hashes it with the curve's own
  hash and returns the (r, s) pair, and the DER ECDSA-Sig-Value encoder turns
  that pair into the wire form.

  Only schemes whose hash matches the key's curve are accepted:
  ecdsa_secp256r1_sha256 with P-256 and ecdsa_secp384r1_sha384 with P-384
  (TECPrivateKey supports exactly those two curves). The RSA schemes belong to
  the RSA signer; rsa_pss_* and ed25519 are not TLS 1.2 ServerKeyExchange
  schemes. A nil key, an empty data buffer, a non-ECDSA or unsupported scheme,
  or a scheme/curve hash mismatch raise ETLS12Error.}
function SignTLS12ServerKeyExchangeECDSA(const AKey: TECPrivateKey;
  const ASignedData: TBytes; AScheme: TTLSSignatureScheme): TBytes;

{Same, over client_random || server_random || Params: builds the signed data
  with BuildTLS12ServerKeyExchangeSignedData and signs it. A random that is
  not 32 bytes raises ETLS12Error.}
function BuildTLS12ServerKeyExchangeECDSASignature(const AKey: TECPrivateKey;
  const AClientRandom, AServerRandom, AParams: TBytes;
  AScheme: TTLSSignatureScheme): TBytes;

{ --- Cipher suite selection (RFC 5246, 7.4.1.2 and 8.1) -------------- }

type
  {Server-side cipher suite preferences.

    Preferences lists the suites this deployment is willing to negotiate in
    descending server preference order; an empty list means
    TLS12DefaultCipherSuites. Unknown, CBC and static-RSA entries are skipped
    by the selector, so a misconfigured preference list can never make the
    server accept a suite the implementation cannot complete.

    RequiredAuthKind ties the choice to the server certificate: akUnknown
    accepts either authentication type, while akRSA/akECDSA restrict the
    selection to suites whose ServerKeyExchange that certificate can sign.}
  TTLS12ServerSuiteOptions = record
    Preferences: TTLSCipherSuites;
    RequiredAuthKind: TTLS12AuthKind;
  end;

  {Result of SelectTLS12ServerCipherSuite: the negotiated suite, its key
    exchange and authentication types, and the position of the chosen suite
    in the client's offer (for diagnostics and tests).}
  TTLS12ServerSuiteChoice = record
    CipherSuite: TTLSCipherSuite;
    KeyExchange: TTLSKeyExchangeAlgorithm;
    AuthKind: TTLS12AuthKind;
    ClientIndex: Integer;
  end;

{Default preferences: TLS12DefaultCipherSuites in their own order, with any
  certificate authentication type accepted.}
function DefaultTLS12ServerSuiteOptions: TTLS12ServerSuiteOptions;

{Selects one cipher suite from the client's offer (RFC 5246, 7.4.1.2: the
  client supplies the set, the server picks from it).

  The selector walks the server preference list and takes the first suite
  that is (a) supported by this implementation — ephemeral ECDHE/DHE with
  AEAD AES-GCM or ChaCha20-Poly1305, (b) actually offered by the client and
  (c) compatible with AOptions.RequiredAuthKind. CBC suites, static-RSA (key
  transport) suites and unknown identifiers — including the signalling values
  TLS_EMPTY_RENEGOTIATION_INFO_SCSV and TLS_FALLBACK_SCSV — are never
  selected.

  An empty offer, an invalid RequiredAuthKind, or an offer with no suite the
  server can complete raise ETLS12Error, and the message distinguishes an
  offer that is entirely CBC/static-RSA from one that is merely authenticated
  with the wrong certificate type; the caller turns that into a
  handshake_failure alert.}
function SelectTLS12ServerCipherSuite(const AOffered: TTLSCipherSuites;
  const AOptions: TTLS12ServerSuiteOptions): TTLS12ServerSuiteChoice;

{ --- Signature scheme selection (RFC 5246, 7.4.1.4.1) --------------- }

{Server preference order of the signature schemes usable with a given
  certificate authentication type.

  RSA: rsa_pkcs1_sha256, rsa_pkcs1_sha384, rsa_pkcs1_sha512 (SHA-256 first:
  it is the cheapest scheme with an adequate security level and the one
  OpenSSL prefers). ECDSA: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
  ecdsa_secp521r1_sha512, although SelectTLS12ServerSignatureScheme accepts
  only the scheme whose curve matches the key (TECPrivateKey supports P-256
  and P-384). The rsa_pss_* and ed25519 schemes are never listed: this
  implementation does not use them for a TLS 1.2 ServerKeyExchange
  signature.

  akUnknown raises ETLS12Error: a scheme cannot be chosen without knowing
  which certificate key will sign it.}
function TLS12ServerSignatureSchemes(
  AAuthKind: TTLS12AuthKind): TTLSSignatureSchemes;

{Selects the signature scheme for ServerKeyExchange (RFC 5246, 7.4.3)
  from the client's signature_algorithms extension, for an RSA key.

  Like the cipher suite selector, this follows server preference order over
  the client's set: the first scheme of TLS12ServerSignatureSchemes(akRSA)
  that the client offered wins. Only rsa_pkcs1_sha256/384/512 are eligible;
  a client that offers nothing but rsa_pss_* or ed25519 is refused instead
  of silently using an unimplemented scheme.

  An empty AClientSchemes means the client sent no signature_algorithms
  extension. TLS 1.2 then implies SHA-1 (RFC 5246, 7.4.1.4.1), which this
  implementation cannot sign with, so that case raises ETLS12Error as well.

  A nil key, a key without a public part (its modulus is needed for the
  wire signature) and an offer without a usable RSA scheme raise
  ETLS12Error.}
function SelectTLS12ServerSignatureScheme(const AKey: TRSAKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme; overload;

{Selects the signature scheme for ServerKeyExchange for an ECDSA key.

  TECPrivateKey.Sign hashes with the curve's own hash, and RFC 5246,
  7.4.1.4.1 ties the scheme to the curve: P-256 only pairs with
  ecdsa_secp256r1_sha256, P-384 only with ecdsa_secp384r1_sha384. The
  selector therefore has no freedom of preference — it returns that single
  scheme when the client offered it and raises ETLS12Error otherwise,
  including when the client offered no signature_algorithms extension (the
  implied SHA-1 default is not implemented) and when the key's curve is not
  one of the supported P-256/P-384 curves. A nil key raises ETLS12Error.}
function SelectTLS12ServerSignatureScheme(const AKey: TECPrivateKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme; overload;

{ --- Named group selection (RFC 4492, 5.1; RFC 8422, 5.1.1; RFC 7919) --- }

{Server preference order of the named groups usable for a key exchange
  algorithm.

  ECDHE: secp256r1 (P-256), then secp384r1 (P-384) — exactly the curves
  TTLS12ECDHEKey implements, with P-256 first because it is the cheaper group
  with an adequate security level. DHE: ffdhe2048, then ffdhe3072 — the two
  MODP primes tls.dh carries, so TTLS12DHEKey can build the ServerDHParams
  for them. The order is also what TLS12ServerDefaultKeyExchangeGroup falls
  back to when the client sends no supported_groups extension.

  keaRSA (static-RSA key transport) and keaUnknown raise ETLS12Error: those
  exchanges have no group to negotiate.}
function TLS12ServerKeyExchangeGroups(
  AKeyExchange: TTLSKeyExchangeAlgorithm): TTLSNamedGroups;

{The group this server uses when the client sends no supported_groups
  extension: the first entry of TLS12ServerKeyExchangeGroups.

  RFC 8422, 5.1.1 and RFC 7919, 4 leave that case open — the client accepts
  any group the server supports — so the server's own preference order
  decides: secp256r1 for ECDHE, ffdhe2048 for DHE. An invalid key exchange
  algorithm raises ETLS12Error.}
function TLS12ServerDefaultKeyExchangeGroup(
  AKeyExchange: TTLSKeyExchangeAlgorithm): TTLSNamedGroup;

{Selects the named group for the negotiated key exchange (RFC 8422, 5.1.1;
  RFC 7919, 4) from the client's supported_groups extension.

  AKeyExchange is the key exchange of the suite chosen by
  SelectTLS12ServerCipherSuite: keaECDHE picks a curve, keaDHE picks an FFDHE
  group. Like the other selectors this follows server preference order over
  the client's set — the first group of TLS12ServerKeyExchangeGroups that the
  client offered wins, and groups the implementation cannot complete (x25519,
  x448, secp521r1, ffdhe4096, ...) are skipped even when the preference list
  names them, so a misconfigured list can never produce a group the server
  cannot use.

  An empty AClientGroups means the client sent no supported_groups extension;
  the handshake then proceeds with TLS12ServerDefaultKeyExchangeGroup. A
  non-empty offer that shares no usable group with this server raises
  ETLS12Error instead of silently falling back: RFC 8422, 5.1.1 forbids
  selecting a group the client did not list, and the caller turns that into a
  handshake_failure alert. keaRSA/keaUnknown raise ETLS12Error as well.}
function SelectTLS12ServerKeyExchangeGroup(
  AKeyExchange: TTLSKeyExchangeAlgorithm;
  const AClientGroups: TTLSNamedGroups): TTLSNamedGroup; overload;

{Same, with an explicit server preference list (in descending order).

  An empty APreferences means the default list of
  TLS12ServerKeyExchangeGroups. Entries that this implementation cannot use
  for AKeyExchange are skipped rather than rejected, so a preference list
  shared between ECDHE and DHE (for example TLS12DefaultSupportedGroups) is
  safe to pass.}
function SelectTLS12ServerKeyExchangeGroup(
  AKeyExchange: TTLSKeyExchangeAlgorithm;
  const AClientGroups: TTLSNamedGroups;
  const APreferences: TTLSNamedGroups): TTLSNamedGroup; overload;

{ --- Extension negotiation: SNI, EMS (RFC 7627), RI (RFC 5746) ------ }

type
  {Extensions negotiated for the ServerHello of one handshake.

    ServerNameAcknowledged is set when the client sent a well-formed
    server_name extension naming a host: the server then echoes the empty
    server_name extension of RFC 6066, 3, which tells the client that its
    SNI was understood. Stage S2 has no virtual-host routing, so every valid
    host name is acknowledged the same way.

    ExtendedMasterSecret is set when the client offered extension 23: the
    server echoes it and later derives the master secret from the session
    hash (RFC 7627, 5.2). RenegotiationInfo is set when the client signalled
    support for secure renegotiation — either with the renegotiation_info
    extension or with TLS_EMPTY_RENEGOTIATION_INFO_SCSV — and the server then
    echoes an empty renegotiation_info extension (RFC 5746, 3.4/3.6), which
    also proves to the client that the server understood the signal.}
  TTLS12ServerExtensionNegotiation = record
    ServerNameAcknowledged: Boolean;
    ExtendedMasterSecret: Boolean;
    RenegotiationInfo: Boolean;
  end;

{Neutral negotiation result: no extension is used.}
function DefaultTLS12ServerExtensionNegotiation:
  TTLS12ServerExtensionNegotiation;

{Decides the ServerHello extensions from a parsed ClientHello.

  The extensions are echoed exactly when the client offered them:
    - server_name (RFC 6066, 3): a syntactically valid ServerNameList that
      carries a host_name is acknowledged with the empty server_name
      extension;
    - extended_master_secret (RFC 7627, 5.2): a client that offered it must
      see the empty extension back, otherwise it has to abort the handshake
      (RFC 7627, 5.3);
    - renegotiation_info (RFC 5746, 3.4/3.6): the server answers both the
      extension and the TLS_EMPTY_RENEGOTIATION_INFO_SCSV signalling cipher
      suite with an empty renegotiated_connection vector.

  Malformed input is refused with ETLS12Error, never echoed: a server_name
  extension without its 2-byte ServerNameList length, with a length that
  does not match the data, with an empty list, with a truncated or empty
  ServerName entry, or with more than one host_name entry; an
  extended_master_secret whose extension_data is not empty; and a
  renegotiation_info without its 1-byte length prefix or with a length that
  does not match the data. Because renegotiation is out of scope for this
  implementation, a non-empty renegotiated_connection is refused as well:
  that is a client trying to renegotiate in a fresh handshake (RFC 5746,
  3.4 requires a no_renegotiation alert there; the caller turns the error
  into an alert).}
function NegotiateTLS12ServerSecurityExtensions(
  const AClientHello: TTLSClientHello): TTLS12ServerExtensionNegotiation;

{Builds the ServerHello extension list for a negotiation result: the empty
  server_name extension first, then the empty extended_master_secret
  extension, then the empty renegotiation_info extension — the same order
  in which the client's ClientHello builder emits them (RFC 6066, 3;
  RFC 7627, 5.2; RFC 5746, 3.2). Unset flags contribute nothing, so a
  ServerHello without these extensions has an empty list.}
function BuildTLS12ServerSecurityExtensions(
  const ANegotiation: TTLS12ServerExtensionNegotiation): TTLSExtensions;

{ --- ServerHelloDone (RFC 5246, 7.4.5) ------------------------------- }

{Empty server_hello_done body. The message carries no fields, so this
  builder returns an empty buffer; it exists so a server flight can be
  assembled from named parts.}
function BuildTLS12ServerHelloDoneBody: TBytes;

{Builds the full ServerHelloDone handshake message:
  handshake_type(1) = 14 || length(3) = 0.}
function BuildTLS12ServerHelloDone: TBytes;

{ --- TTLS12Server ---------------------------------------------------- }

type
  {TLS 1.2 server (RFC 5246), the server counterpart of TTLS12Client: runs
    the handshake over ITLSTransport as the server side and then exchanges
    application data over the encrypted channel.

    Configuration is a certificate chain plus exactly one private key, set
    before Accept: SetRSACredentials for RSA (PKCS#1 v1.5) authentication,
    SetECDSACredentials for ECDSA. The library never reads a key from a file
    or writes one anywhere: the caller imports it (tls.privkey) and hands the
    object over. The server takes ownership of that object and frees it in
    Destroy or when another credential set replaces it, so the caller must not
    free it afterwards. The certificate chain is copied (leaf first), so the
    caller keeps ownership of its own buffers.

    The object is single-use: one Accept() per instance. Only ECDHE/DHE key
    exchange with AEAD cipher suites is served; CBC and static-RSA offers are
    rejected with a handshake_failure alert.}
  TTLS12Server = class
  private
    FTransport: ITLSTransport;
    FBuffer: TTLSHandshakeBuffer;
    FCertificates: TTLSCertificateEntries;
    FRSAKey: TRSAKey;
    FECKey: TECPrivateKey;
    FConnected: Boolean;
    FHandshakeDone: Boolean;
    FCipherSuite: TTLSCipherSuite;
    {Whether this deployment also serves TLS 1.3; see the property.}
    FSupportsTLS13: Boolean;
    {Handshake state carried from the first server flight to the second:
      both randoms enter the master secret and the key block, the key
      exchange type tells the ClientKeyExchange parser which field to expect,
      the EMS flag selects the master-secret derivation, and the ephemeral
      key object derives the premaster secret from the client's share. The
      key objects are owned by the server and freed when the handshake ends.}
    FClientRandom: TBytes;
    FServerRandom: TBytes;
    FExtendedMasterSecret: Boolean;
    FKeyExchange: TTLSKeyExchangeAlgorithm;
    FECDHEKey: TTLS12ECDHEKey;
    FDHEKey: TTLS12DHEKey;
    {Session keys of the handshake: the PRF hash and AEAD mode of the
      negotiated suite, the master secret, both AEAD write keys with their
      fixed IVs, and the record sequence counters. The client keys protect the
      records the server reads and the server keys the records it writes; both
      counters start at zero once the peer's ChangeCipherSpec is read
      (RFC 5246, 6.2.3/6.3). Released by ReleaseSessionKeys.}
    FAEADMode: TTLSAEADMode;
    FHashKind: THashKind;
    FMasterSecret: TBytes;
    FClientWriteKey: TBytes;
    FServerWriteKey: TBytes;
    FClientWriteIV: TBytes;
    FServerWriteIV: TBytes;
    FClientSeq: QWord;
    FServerSeq: QWord;
    {Plaintext already decrypted from the latest client application-data
      record but not yet handed to the caller, and the read position in it:
      Recv returns at most ACount bytes per call, while one record may carry
      up to 2^14 bytes. Cleared when the buffer drains and by
      ReleaseSessionKeys.}
    FRecvBuf: TBytes;
    FRecvPos: Integer;
    {Whether the client already sent close_notify. Recv reports that closure as
      end of stream, and a Send afterwards is a protocol violation rather than
      data the peer would ignore. Reset by ResetConnection.}
    FPeerClosed: Boolean;
    function GetHandshakeDone: Boolean;
    function GetCipherSuite: TTLSCipherSuite;
    function GetCertificateCount: Integer;
    function GetHasRSACredentials: Boolean;
    function GetHasECDSACredentials: Boolean;
    {Drops the chain and frees the key object the server owns. Used by the
      credential setters and by Destroy; the fields are nil/short afterwards,
      so a second call is harmless.}
    procedure ReleaseCredentials;
    {Frees the ephemeral (EC)DHE key pair of the current handshake. A second
      call is harmless; the fields are nil afterwards.}
    procedure ReleaseEphemeralKeys;
    {Drops the master secret, the write keys and the sequence counters of the
      current session. A second call is harmless.}
    procedure ReleaseSessionKeys;
    {Ends the current session: everything ReleaseSessionKeys drops, plus the
      ephemeral (EC)DHE pair, the handshake transcript, the negotiated
      handshake parameters, the pending-plaintext cursor, the peer-closed flag
      and the transport reference. The object counts as closed afterwards
      (HandshakeDone is False) and stays usable only through a fresh Accept.
      A second call is harmless, and the credentials installed before the
      handshake survive.}
    procedure ResetConnection;
    {Tells the peer why the handshake ends when Accept refuses it: writes the
      fatal handshake_failure alert (RFC 5246, 7.2). Accept only fails before
      the server ChangeCipherSpec is sent, so the alert travels in plaintext.
      Best-effort: a failed write never replaces the error that aborted the
      handshake.}
    procedure SendFailureAlert(ATransport: ITLSTransport);
    {Reads the ClientHello, negotiates the suite, group, signature scheme and
      security extensions, derives the server random (with the RFC 8446,
      4.2.10 downgrade marker when SupportsTLS13 is set) and sends the first
      server flight — ServerHello, Certificate, ServerKeyExchange and
      ServerHelloDone. The negotiated parameters stay in the fields for the
      second half of Accept.}
    procedure ReadClientHelloAndSendServerFlight;
    {Reads the client's ClientKeyExchange, derives the premaster secret (then
      frees the ephemeral pair), the master secret and the AEAD key block,
      reads the client ChangeCipherSpec and the encrypted Finished, checks the
      client verify_data in constant time and sends the server
      ChangeCipherSpec and Finished (RFC 5246, 7.1/7.4.7/7.4.9/8.1).}
    procedure ReadClientKeyExchangeAndCompleteHandshake;
  public
    constructor Create;
    destructor Destroy; override;

    {Installs an RSA certificate chain (DER, leaf first) and the matching RSA
      private key, used for PKCS#1 v1.5 ServerKeyExchange signatures and, on
      the static-RSA path, for ClientKeyExchange decryption (out of scope
      here). The chain is copied and AKey becomes owned by the server. An
      ECDSA key installed earlier is freed and replaced.
      Errors — ETLS12Error: an empty chain, an empty certificate, a nil key,
      a key without a modulus or without a private exponent. Nothing is taken
      over when the call raises.}
    procedure SetRSACredentials(const ACertificates: TTLSCertificateEntries;
      const AKey: TRSAKey);

    {Installs an ECDSA certificate chain (DER, leaf first) and the matching
      EC private key (P-256 or P-384), used for ServerKeyExchange signatures.
      The chain is copied and AKey becomes owned by the server. An RSA key
      installed earlier is freed and replaced.
      Errors — ETLS12Error: an empty chain, an empty certificate, a nil key.}
    procedure SetECDSACredentials(const ACertificates: TTLSCertificateEntries;
      const AKey: TECPrivateKey);

    {Drops the certificate chain and frees the key object the server owns.}
    procedure ClearCredentials;

    {Runs the server side of the TLS 1.2 handshake over ATransport.

      The ClientHello is parsed and negotiated: one AEAD suite with ephemeral
      (EC)DHE key exchange that the configured certificate can authenticate,
      one named group from the client's supported_groups, the signature
      scheme for ServerKeyExchange from the client's signature_algorithms,
      and the server_name / extended_master_secret / renegotiation_info
      extensions. The server then sends the first flight — ServerHello,
      Certificate, ServerKeyExchange and ServerHelloDone — reads the client's
      ClientKeyExchange, ChangeCipherSpec and Finished (the client verify_data
      is compared in constant time), and answers with its own
      ChangeCipherSpec and Finished. HandshakeDone reports the completed
      handshake.

      Errors — ETLS12Error: a transport that was already accepted, a nil
      transport, no installed credentials, a first message that is not a
      ClientHello, a version other than TLS 1.2, an offer without null
      compression, a suite/group/signature scheme the server cannot complete
      with this certificate, a malformed extension, or an empty certificate
      chain, a ClientKeyExchange that does not match the negotiated key
      exchange, a ClientKeyExchange with an invalid public share, a missing
      ChangeCipherSpec, or a client Finished that does not decrypt or whose
      verify_data does not match. A refusal is announced to the peer with a
      fatal handshake_failure alert (RFC 5246, 7.2), written in plaintext
      because the server ChangeCipherSpec has not been sent yet; the alert is
      best-effort, so a broken transport does not replace the original error.
      Nothing is half-open after an error: FConnected stays False, the
      transcript and the negotiation results are discarded, and the ephemeral
      key and the session keys of the failed handshake are freed.}
    procedure Accept(ATransport: ITLSTransport);

    {Encrypts and sends AData as application data (RFC 5246, 6.2.3/6.2.1).

      The data is split into records of at most TLSRecordMaxPayload (2^14)
      plaintext bytes; each record is protected with the server write key, the
      fixed IV of the negotiated AEAD suite and the current server record
      sequence number, which is advanced once per record. An empty AData sends
      nothing. The transport is written through the abstract interface, so a
      timeout or a closed connection surfaces as an ETLS12Error from the record
      layer rather than as a socket error; the session is unusable after a
      failed write and the caller is expected to Close it.

      Errors — ETLS12Error: called before Accept completed the handshake (or
      after the session was closed), after the peer sent close_notify — the
      write side is closed at that point and data would be discarded
      (RFC 5246, 7.2.1) — or the transport refused the write (timeout, closed
      connection).}
    procedure Send(const AData: TBytes);

    {Reads at most ACount bytes of application data into ABuffer and returns
      how many bytes were copied (0 when ACount <= 0).

      Records are decrypted with the client write key, the fixed IV of the
      negotiated AEAD suite and the client record sequence number, which is
      advanced once per record. Plaintext left over from a record that carried
      more than ACount bytes is kept for the next call, so the byte stream is
      delivered unchanged.

      A return value of 0 means end of stream: either the peer sent a
      close_notify alert (normal closure) or the transport reached EOF or timed
      out (Read returned 0 or TLSTransportError). A timeout is therefore
      reported as "nothing more to read" instead of raising, exactly like a
      closed connection, and the session state is left untouched so a caller
      may retry or close. After a close_notify every later call returns 0
      without touching the transport, and Send refuses to write.

      Errors — ETLS12Error: called before Accept completed the handshake (or
      after the session was closed), a data or alert record that fails AEAD
      authentication, a fatal alert from the client (the alert description is
      part of the message), and any record that is not application data or an
      alert after the handshake — a late ChangeCipherSpec, a handshake message
      or an unknown content type.}
    function Recv(var ABuffer; ACount: LongInt): LongInt;

    {Copy of the configured certificate chain (leaf first); empty when no
      credentials are set.}
    function CertificateChain: TTLSCertificateEntries;

    {Length of the configured certificate chain.}
    property CertificateCount: Integer read GetCertificateCount;

    {Sends the close_notify alert and closes the session (RFC 5246, 7.2.1).

      After a completed handshake the alert is protected like application data:
      it is encrypted with the server write key, the fixed IV of the negotiated
      AEAD suite and the current server record sequence number, so the peer sees
      a well-formed closure instead of a truncated stream. When the handshake
      never completed, there is no write state to protect the alert with and
      none is sent; the connection is simply dropped.

      The session is released either way — the master secret, both write keys
      and fixed IVs, the record counters, the leftover plaintext, the transcript
      and the ephemeral key pair — so a second Shutdown, or a Close afterwards,
      does nothing. The release runs even when the transport refuses the alert,
      which keeps the object free of secrets; that transport error is then
      re-raised as an ETLS12Error so the caller learns the peer was not told.

      Errors — ETLS12Error: the transport refused the close_notify write
      (timeout, closed connection).}
    procedure Shutdown;

    {Closes the session without sending close_notify, releasing exactly what
      Shutdown releases. Use it when the peer has already gone away or the
      channel is considered compromised (RFC 5246, 7.2.1); a call on an
      already closed object is harmless.}
    procedure Close;

    {Whether an RSA key is installed.}
    property HasRSACredentials: Boolean read GetHasRSACredentials;
    {Whether an ECDSA key is installed.}
    property HasECDSACredentials: Boolean read GetHasECDSACredentials;
    {Whether the handshake has completed (valid after Accept).}
    property HandshakeDone: Boolean read GetHandshakeDone;
    {Negotiated cipher suite (valid after Accept).}
    property CipherSuite: TTLSCipherSuite read GetCipherSuite;
    {Whether this deployment also serves TLS 1.3. When set, Accept marks the
      fallback to TLS 1.2 in the last 8 bytes of server_random with the
      RFC 8446, 4.2.10 downgrade sentinel (DOWNGRD\x01) and signs that marked
      value in ServerKeyExchange. A TLS 1.2-only deployment leaves it False
      and keeps the full random.}
    property SupportsTLS13: Boolean read FSupportsTLS13 write FSupportsTLS13;
  end;

implementation

uses
  tls.rand, tls.prf;

{ --- Byte assembly helpers (big-endian), local to the server builders --- }

function TLS12SBufBytes(const A, B: TBytes): TBytes;
var
  LA, LB: Integer;
begin
  Result := nil;
  LA := Length(A);
  LB := Length(B);
  SetLength(Result, LA + LB);
  if LA > 0 then
    Move(A[0], Result[0], LA);
  if LB > 0 then
    Move(B[0], Result[LA], LB);
end;

function TLS12SBufByte(const A: TBytes; AValue: Byte): TBytes;
var
  LA: Integer;
begin
  Result := nil;
  LA := Length(A);
  SetLength(Result, LA + 1);
  if LA > 0 then
    Move(A[0], Result[0], LA);
  Result[LA] := AValue;
end;

function TLS12SBufWord(const A: TBytes; AValue: Word): TBytes;
begin
  Result := TLS12SBufByte(A, Byte((AValue shr 8) and $FF));
  Result := TLS12SBufByte(Result, Byte(AValue and $FF));
end;

{ --- ServerHello (RFC 5246, 7.4.1.3) --------------------------------- }

function DefaultTLS12ServerHelloOptions(
  ACipherSuite: TTLSCipherSuite): TTLS12ServerHelloOptions;
begin
  Result.Version := TLS12Version;
  Result.ServerRandom := nil;
  Result.SessionID := nil;
  Result.CipherSuite := ACipherSuite;
  Result.CompressionMethod := 0;
  Result.Extensions := nil;
  Result.SupportsTLS13 := False;
end;

function ApplyTLS12DowngradeSentinel(const AServerRandom: TBytes): TBytes;
var
  I, Offset, L: Integer;
begin
  L := Length(AServerRandom);
  if L <> TLSClientRandomLen then
    raise ETLS12Error.CreateFmt(
      'TLS ServerHello: random %d bytes (need %d) for the downgrade sentinel',
      [L, TLSClientRandomLen]);
  Result := Copy(AServerRandom, 0, L);
  Offset := L - Length(TLS12DowngradeSentinel);
  for I := 0 to High(TLS12DowngradeSentinel) do
    Result[Offset + I] := TLS12DowngradeSentinel[I];
end;

function BuildTLS12ServerHelloBody(
  const AOptions: TTLS12ServerHelloOptions): TBytes;
var
  Version: Word;
  SrvRandom, SessionID, ExtBytes: TBytes;
begin
  Version := AOptions.Version;
  if Version = 0 then
    Version := TLS12Version
  else if Version <> TLS12Version then
    raise ETLS12Error.CreateFmt(
      'TLS ServerHello: unsupported version 0x%.4x (only TLS 1.2)',
      [Version]);
  SrvRandom := AOptions.ServerRandom;
  if Length(SrvRandom) = 0 then
    RandomBytes(SrvRandom, TLSClientRandomLen)
  else if Length(SrvRandom) <> TLSClientRandomLen then
    raise ETLS12Error.CreateFmt(
      'TLS ServerHello: random %d bytes (need %d)',
      [Length(SrvRandom), TLSClientRandomLen]);
  {RFC 8446, 4.2.10: a deployment that also serves TLS 1.3 marks the
    fallback to TLS 1.2 in the last 8 bytes of server_random. Applied after
    the length check, so an explicit random is marked too.}
  if AOptions.SupportsTLS13 then
    SrvRandom := ApplyTLS12DowngradeSentinel(SrvRandom);
  SessionID := AOptions.SessionID;
  if Length(SessionID) > TLSMaxSessionIDLen then
    raise ETLS12Error.CreateFmt(
      'TLS ServerHello: session_id %d bytes (maximum %d)',
      [Length(SessionID), TLSMaxSessionIDLen]);
  {Rejects CBC, static-RSA and unknown suites with a precise message.}
  TLS12CheckCipherSuiteSupported(AOptions.CipherSuite);
  if AOptions.CompressionMethod <> 0 then
    raise ETLS12Error.CreateFmt(
      'TLS ServerHello: compression_method %d is not supported (only null)',
      [AOptions.CompressionMethod]);
  { Body: version || random || session_id || cipher_suite ||
    compression_method || [extensions]. }
  Result := TLS12SBufWord(nil, Version);
  Result := TLS12SBufBytes(Result, SrvRandom);
  Result := TLS12SBufByte(Result, Length(SessionID));
  Result := TLS12SBufBytes(Result, SessionID);
  Result := TLS12SBufWord(Result, AOptions.CipherSuite);
  Result := TLS12SBufByte(Result, AOptions.CompressionMethod);
  if Length(AOptions.Extensions) > 0 then
  begin
    ExtBytes := EncodeTLSExtensions(AOptions.Extensions);
    Result := TLS12SBufBytes(Result, ExtBytes);
  end;
end;

function BuildTLS12ServerHello(
  const AOptions: TTLS12ServerHelloOptions): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htServerHello,
    BuildTLS12ServerHelloBody(AOptions));
end;

function BuildTLS12ServerEmptySessionID: TBytes;
begin
  { RFC 5246, 7.4.1.3: an empty session_id marks a full handshake whose
    session is not cached. No resumption in stage S2, so no identifier. }
  Result := nil;
end;

{ --- Certificate (RFC 5246, 7.4.2) --------------------------------- }

function BuildTLS12CertificateBody(
  const ACertificates: TTLSCertificateEntries): TBytes;
var
  Chain, CertData: TBytes;
  I: Integer;
begin
  {No anonymous/PSK suites in scope: the server always presents a chain.}
  if Length(ACertificates) = 0 then
    raise ETLS12Error.Create(
      'TLS Certificate: empty certificate list');
  Chain := nil;
  for I := 0 to High(ACertificates) do
  begin
    CertData := ACertificates[I].Data;
    if Length(CertData) = 0 then
      raise ETLS12Error.CreateFmt(
        'TLS Certificate: certificate %d is empty', [I]);
    if Length(CertData) > TLSMaxCertificateListLen then
      raise ETLS12Error.CreateFmt(
        'TLS Certificate: certificate %d is %d bytes (maximum %d)',
        [I, Length(CertData), TLSMaxCertificateListLen]);
    { opaque ASN.1Cert<1..2^24-1>: 3-byte length || DER bytes. }
    Chain := TLSBufTriple(Chain, LongWord(Length(CertData)));
    Chain := TLS12SBufBytes(Chain, CertData);
  end;
  { The whole list is prefixed with its 3-byte length; TLSBufTriple
    raises ETLS12Error if it does not fit into 24 bits. }
  Result := TLSBufTriple(nil, LongWord(Length(Chain)));
  Result := TLS12SBufBytes(Result, Chain);
end;

function BuildTLS12Certificate(
  const ACertificates: TTLSCertificateEntries): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htCertificate,
    BuildTLS12CertificateBody(ACertificates));
end;

{ --- ServerKeyExchange (RFC 5246, 7.4.3; RFC 4492, 5.4) ------------- }

function BuildTLS12ECDHEServerKeyExchangeParams(ANamedGroup: TTLSNamedGroup;
  const APublicPoint: TBytes): TBytes;
var
  FieldSize: Integer;
begin
  if not TTLS12ECDHEKey.IsSupportedGroup(ANamedGroup) then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: unsupported named_curve 0x%.4x ' +
      '(only secp256r1/secp384r1)', [ANamedGroup]);
  FieldSize := TTLS12ECDHEKey.FieldSize(ANamedGroup);
  { ECPoint opaque<1..2^8-1> in SEC 1 uncompressed form: 0x04 || X || Y. }
  if Length(APublicPoint) <> 1 + 2 * FieldSize then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: ECPoint %d bytes (need %d for curve 0x%.4x)',
      [Length(APublicPoint), 1 + 2 * FieldSize, ANamedGroup]);
  if APublicPoint[0] <> 4 then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: ECPoint form 0x%.2x is not uncompressed (0x04)',
      [APublicPoint[0]]);
  { ServerECDHParams (RFC 4492, 5.4):
    curve_type(1) || named_curve(2) || ECPoint<1..2^8-1>. }
  Result := TLS12SBufByte(nil, TLSNamedCurveTypeNamedCurve);
  Result := TLS12SBufWord(Result, ANamedGroup);
  Result := TLS12SBufByte(Result, Byte(Length(APublicPoint)));
  Result := TLS12SBufBytes(Result, APublicPoint);
end;

function TLS12SDHField(const AName: string; const AValue: TBytes;
  AAllowLeadingZero: Boolean): TBytes;
begin
  if Length(AValue) = 0 then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: empty %s', [AName]);
  if Length(AValue) > $FFFF then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: %s is %d bytes (maximum 65535)',
      [AName, Length(AValue)]);
  { A leading zero byte would be a sign/width artefact, not a big-endian
    value; dh_Ys is allowed to be zero-padded to the length of dh_p. }
  if (not AAllowLeadingZero) and (AValue[0] = 0) then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: %s has a redundant leading zero byte', [AName]);
  { opaque<1..2^16-1>: 2-byte length || value. }
  Result := TLS12SBufWord(nil, Word(Length(AValue)));
  Result := TLS12SBufBytes(Result, AValue);
end;

function BuildTLS12DHEServerKeyExchangeParams(const APrime, AGenerator,
  APublicValue: TBytes): TBytes;
begin
  { A one-byte dh_p is not a usable modulus; the length check also rejects
    an empty prime with the same message. }
  if Length(APrime) < 2 then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: dh_p is %d bytes (need at least 2)',
      [Length(APrime)]);
  { ServerDHParams (RFC 5246, 7.4.3):
    dh_p<1..2^16-1> || dh_g<1..2^16-1> || dh_Ys<1..2^16-1>. }
  Result := TLS12SDHField('dh_p', APrime, False);
  Result := TLS12SBufBytes(Result, TLS12SDHField('dh_g', AGenerator, False));
  Result := TLS12SBufBytes(Result, TLS12SDHField('dh_Ys', APublicValue, True));
end;

function BuildTLS12DHEServerKeyExchangeParams(
  const AKey: TTLS12DHEKey): TBytes;
begin
  if AKey = nil then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: DHE key is nil');
  { Prime/Generator/PublicKey raise ETLS12Error on an uninitialised key. }
  Result := BuildTLS12DHEServerKeyExchangeParams(AKey.Prime, AKey.Generator,
    AKey.PublicKey);
end;

function BuildTLS12ServerKeyExchangeBody(
  const AOptions: TTLS12ServerKeyExchangeOptions): TBytes;
var
  Sig: TBytes;
begin
  { The parameters (ServerECDHParams / ServerDHParams) are built by the
    algorithm-specific helper above or by the DHE builder. }
  if Length(AOptions.Params) = 0 then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: empty key exchange parameters');
  { RSA PKCS#1 v1.5 SHA-256/384/512 and ECDSA P-256/P-384/P-521 only. }
  if not TLS12SignatureSchemeSupported(AOptions.SignatureScheme) then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: unsupported signature scheme 0x%.4x',
      [AOptions.SignatureScheme]);
  Sig := AOptions.Signature;
  { A real signature is never empty; requiring it keeps a broken signer from
    producing a message the peer would merely fail to verify. }
  if Length(Sig) = 0 then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: empty signature');
  if Length(Sig) > $FFFF then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: signature %d bytes (maximum 65535)',
      [Length(Sig)]);
  { params || SignatureAndHashAlgorithm(2) || signature<1..2^16-1>. }
  Result := AOptions.Params;
  Result := TLS12SBufWord(Result, AOptions.SignatureScheme);
  Result := TLS12SBufWord(Result, Word(Length(Sig)));
  Result := TLS12SBufBytes(Result, Sig);
end;

function BuildTLS12ServerKeyExchange(
  const AOptions: TTLS12ServerKeyExchangeOptions): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htServerKeyExchange,
    BuildTLS12ServerKeyExchangeBody(AOptions));
end;

function BuildTLS12ServerKeyExchangeSignedData(const AClientRandom,
  AServerRandom, AParams: TBytes): TBytes;
begin
  { The signature covers both randoms and the parameters exactly as they
    appear on the wire (RFC 5246, 7.4.3). }
  if Length(AClientRandom) <> TLSClientRandomLen then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: client_random %d bytes (need %d)',
      [Length(AClientRandom), TLSClientRandomLen]);
  if Length(AServerRandom) <> TLSClientRandomLen then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: server_random %d bytes (need %d)',
      [Length(AServerRandom), TLSClientRandomLen]);
  Result := TLS12SBufBytes(AClientRandom, AServerRandom);
  Result := TLS12SBufBytes(Result, AParams);
end;

{ --- RSA PKCS#1 v1.5 ServerKeyExchange signature (RFC 5246, 7.4.3) --- }

function SignTLS12ServerKeyExchangeRSA(const AKey: TRSAKey;
  const ASignedData: TBytes; AScheme: TTLSSignatureScheme): TBytes;
var
  Oid, HashName: string;
  Digest: TBytes;
  Signature: TBN;
  ModulusLen: Integer;
begin
  if AKey = nil then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: RSA private key is nil');
  if Length(ASignedData) = 0 then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: empty data to sign');
  { Only the RSA PKCS#1 v1.5 schemes sign a TLS 1.2 ServerKeyExchange
    (RFC 5246, 7.4.1.4.1): rsa_pss_* postdates TLS 1.2 and the ECDSA schemes
    are signed with the EC key. TLS12SignatureSchemeSupported rejects
    everything except rsa_pkcs1_* and ecdsa_*, key algorithm 1 pins RSA. }
  if (TLS12SignatureSchemeKeyAlgorithm(AScheme) <> 1) or
     (not TLS12SignatureSchemeSupported(AScheme)) then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: signature scheme %s is not RSA PKCS#1 v1.5',
      [TLS12SignatureSchemeName(AScheme)]);
  { SignPKCS1v15 needs the public half (n, e) to size the encoded message. }
  if (AKey.N = nil) or (AKey.E = nil) then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: the RSA key has no public part');

  { The DigestInfo names the hash algorithm (id-sha256/384/512): that is what
    OpenSSL and every other TLS peer expect inside a PKCS#1 v1.5 signature. }
  Oid := TLS12SignatureSchemeDigestOID(AScheme);
  HashName := TLS12SignatureSchemeName(AScheme);
  try
    Digest := TLS12TranscriptHash(TLS12SignatureSchemeHashKind(AScheme),
      ASignedData);
    ModulusLen := (AKey.N.BitLength + 7) div 8;
    Signature := AKey.SignPKCS1v15(Digest, Oid);
    try
      { A TLS RSA signature is an opaque vector the size of the modulus:
        TLS12RSASignatureBytes left-pads it with zero bytes. }
      Result := TLS12RSASignatureBytes(Signature, ModulusLen);
    finally
      Signature.Free;
    end;
  except
    on E: ETLS12Error do
      raise;
    on E: Exception do
      raise ETLS12Error.CreateFmt(
        'TLS ServerKeyExchange: RSA PKCS#1 v1.5 signing with %s failed: %s',
        [HashName, E.Message]);
  end;
end;

function BuildTLS12ServerKeyExchangeRSASignature(const AKey: TRSAKey;
  const AClientRandom, AServerRandom, AParams: TBytes;
  AScheme: TTLSSignatureScheme): TBytes;
begin
  { BuildTLS12ServerKeyExchangeSignedData validates both randoms. }
  Result := SignTLS12ServerKeyExchangeRSA(AKey,
    BuildTLS12ServerKeyExchangeSignedData(AClientRandom, AServerRandom,
      AParams), AScheme);
end;

{ --- ECDSA ServerKeyExchange signature (RFC 4492, 5.4) --------------- }

{ The curve a TLS 1.2 ECDSA signature scheme is defined for (RFC 5246,
  7.4.1.4.1; RFC 8446, B.4). TECPrivateKey hashes with the curve's own hash
  (P-256 -> SHA-256, P-384 -> SHA-384), so a scheme that names another curve
  would silently sign with the wrong digest: the two are paired here and a
  mismatch is rejected instead. }
function TLS12SECDSASchemeCurve(AScheme: TTLSSignatureScheme): string;
begin
  case AScheme of
    TLSSigECDSA_Secp256r1_SHA256: Result := 'P-256';
    TLSSigECDSA_Secp384r1_SHA384: Result := 'P-384';
    TLSSigECDSA_Secp521r1_SHA512: Result := 'P-521';
  else
    Result := '';
  end;
end;

function SignTLS12ServerKeyExchangeECDSA(const AKey: TECPrivateKey;
  const ASignedData: TBytes; AScheme: TTLSSignatureScheme): TBytes;
var
  CurveName: string;
  Signature: TECDsaSig;
begin
  if AKey = nil then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: ECDSA private key is nil');
  if Length(ASignedData) = 0 then
    raise ETLS12Error.Create(
      'TLS ServerKeyExchange: empty data to sign');
  CurveName := TLS12SECDSASchemeCurve(AScheme);
  if CurveName = '' then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: signature scheme %s is not ECDSA',
      [TLS12SignatureSchemeName(AScheme)]);
  { The signer picks the hash from the curve, not from the scheme, so the
    two must agree: ecdsa_secp256r1_sha256 with P-256 and
    ecdsa_secp384r1_sha384 with P-384 (RFC 5246, 7.4.1.4.1). }
  if AKey.CurveName <> CurveName then
    raise ETLS12Error.CreateFmt(
      'TLS ServerKeyExchange: signature scheme %s needs curve %s, the key is %s',
      [TLS12SignatureSchemeName(AScheme), CurveName, AKey.CurveName]);
  try
    { TECPrivateKey.Sign hashes ASignedData with the curve's hash and returns
      (r, s); EncodeTLS12ECDSASignature turns it into the DER ECDSA-Sig-Value
      the wire carries (RFC 4492, 5.4; RFC 3279, 2.2.3). }
    Signature := AKey.Sign(ASignedData);
    try
      Result := EncodeTLS12ECDSASignature(Signature);
    finally
      Signature.Free;
    end;
  except
    on E: ETLS12Error do
      raise;
    on E: Exception do
      raise ETLS12Error.CreateFmt(
        'TLS ServerKeyExchange: ECDSA signing with %s failed: %s',
        [CurveName, E.Message]);
  end;
end;

function BuildTLS12ServerKeyExchangeECDSASignature(const AKey: TECPrivateKey;
  const AClientRandom, AServerRandom, AParams: TBytes;
  AScheme: TTLSSignatureScheme): TBytes;
begin
  { BuildTLS12ServerKeyExchangeSignedData validates both randoms. }
  Result := SignTLS12ServerKeyExchangeECDSA(AKey,
    BuildTLS12ServerKeyExchangeSignedData(AClientRandom, AServerRandom,
      AParams), AScheme);
end;

{ --- DER ECDSA-Sig-Value (RFC 3279, 2.2.3) -------------------------- }

{ DER length octets (X.690, 8.1.3): the short form below 128, otherwise the
  long form 0x80|n followed by n big-endian length bytes. An ECDSA-Sig-Value
  is a few dozen bytes, so one or two length bytes suffice; anything longer is
  rejected instead of being encoded with a silently truncated length. }
function TLS12SDERLength(ALen: Integer): TBytes;
begin
  Result := nil;
  if ALen < 0 then
    raise ETLS12Error.CreateFmt(
      'TLS ECDSA-Sig-Value: negative length %d', [ALen]);
  if ALen < $80 then
  begin
    SetLength(Result, 1);
    Result[0] := Byte(ALen);
  end
  else if ALen <= $FF then
  begin
    SetLength(Result, 2);
    Result[0] := $81;
    Result[1] := Byte(ALen);
  end
  else if ALen <= $FFFF then
  begin
    SetLength(Result, 3);
    Result[0] := $82;
    Result[1] := Byte(ALen shr 8);
    Result[2] := Byte(ALen and $FF);
  end
  else
    raise ETLS12Error.CreateFmt(
      'TLS ECDSA-Sig-Value: %d content bytes are too long for DER', [ALen]);
end;

{ One DER TLV: identifier octet, length octets, content. Only the universal
  tags used here are encoded, so the identifier stays a single octet
  (SEQUENCE 0x30, INTEGER 0x02). }
function TLS12SDERTagged(ATag: Byte; const AContent: TBytes): TBytes;
begin
  Result := TLS12SBufByte(nil, ATag);
  Result := TLS12SBufBytes(Result, TLS12SDERLength(Length(AContent)));
  Result := TLS12SBufBytes(Result, AContent);
end;

{ One ECDSA component as a DER INTEGER (X.690, 8.3): the minimal big-endian
  unsigned bytes, prefixed with 0x00 when the top bit of the first byte is set
  (two's complement would otherwise make a positive value negative). Zero and
  nil are rejected: an ECDSA component lies in [1, n-1], so a zero r or s
  marks a broken signer rather than a signature. }
function TLS12SDERInteger(const AName: string; const AValue: TBN): TBytes;
var
  Content: TBytes;
begin
  if AValue = nil then
    raise ETLS12Error.CreateFmt(
      'TLS ECDSA-Sig-Value: %s is nil', [AName]);
  if AValue.IsZero then
    raise ETLS12Error.CreateFmt(
      'TLS ECDSA-Sig-Value: %s is zero', [AName]);
  Content := AValue.ToBytes(True);
  { Minimal encodings never start with a redundant zero byte (ToBytes drops
    leading zero words), so only the sign bit needs a pad byte. }
  if (Content[0] and $80) <> 0 then
    Content := TLS12SBufBytes(TLS12SBufByte(nil, 0), Content);
  Result := TLS12SDERTagged($02, Content);
end;

function EncodeTLS12ECDSASigValue(const AR, ASValue: TBN): TBytes;
var
  Body: TBytes;
begin
  { ECDSA-Sig-Value is a SEQUENCE of two INTEGERs, r then s (RFC 3279,
    2.2.3; SEC 1, C.5). }
  Body := TLS12SBufBytes(TLS12SDERInteger('r', AR),
    TLS12SDERInteger('s', ASValue));
  Result := TLS12SDERTagged($30, Body);
end;

function EncodeTLS12ECDSASignature(const ASignature: TECDsaSig): TBytes;
begin
  if ASignature = nil then
    raise ETLS12Error.Create('TLS ECDSA signature is nil');
  Result := EncodeTLS12ECDSASigValue(ASignature.R, ASignature.S);
end;

{ --- Cipher suite selection (RFC 5246, 7.4.1.2, 8.1) ----------------- }

function TLS12SAuthKindName(AAuthKind: TTLS12AuthKind): string;
begin
  case AAuthKind of
    akUnknown: Result := 'any certificate type';
    akRSA: Result := 'RSA';
    akECDSA: Result := 'ECDSA';
  else
    Result := 'unknown';
  end;
end;

{Index of the first occurrence of ASuite in ASuites, or -1. The first
  occurrence is reported so ClientIndex points at the position a real server
  would quote in diagnostics even if the client repeats a suite.}
function TLS12SSuiteIndex(const ASuites: TTLSCipherSuites;
  ASuite: TTLSCipherSuite): Integer;
var
  i: Integer;
begin
  Result := -1;
  for i := 0 to High(ASuites) do
    if ASuites[i] = ASuite then
    begin
      Result := i;
      Exit;
    end;
end;

function DefaultTLS12ServerSuiteOptions: TTLS12ServerSuiteOptions;
begin
  Result.Preferences := nil;          {empty — TLS12DefaultCipherSuites}
  Result.RequiredAuthKind := akUnknown;
end;

function SelectTLS12ServerCipherSuite(const AOffered: TTLSCipherSuites;
  const AOptions: TTLS12ServerSuiteOptions): TTLS12ServerSuiteChoice;
var
  Preferences: TTLSCipherSuites;
  i, ClientIndex, SupportedOffered, PrefMismatch, AuthMismatch: Integer;
  KeyExchange: TTLSKeyExchangeAlgorithm;
  AuthKind: TTLS12AuthKind;
begin
  Result.CipherSuite := 0;
  Result.KeyExchange := keaUnknown;
  Result.AuthKind := akUnknown;
  Result.ClientIndex := -1;
  if Length(AOffered) = 0 then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the client offered no cipher suites');
  case AOptions.RequiredAuthKind of
    akUnknown, akRSA, akECDSA:
      ;
  else
    raise ETLS12Error.Create(
      'TLS 1.2 server: the required certificate authentication kind is invalid');
  end;
  Preferences := AOptions.Preferences;
  if Length(Preferences) = 0 then
    Preferences := TLS12DefaultCipherSuites;
  { Server preference order, as RFC 5246, 7.4.1.2 allows: the offer is only
    the set of suites the client accepts, the server picks from it. }
  for i := 0 to High(Preferences) do
  begin
    { The CBC/static-RSA filter: TLS12CipherSuiteSupported accepts only
      ephemeral ECDHE/DHE + AEAD suites, so a preference entry naming a CBC or
      static-RSA suite (or an unknown/Signalling suite value) is skipped here
      and can never reach the ServerHello. }
    if not TLS12CipherSuiteSupported(Preferences[i]) then
      Continue;
    ClientIndex := TLS12SSuiteIndex(AOffered, Preferences[i]);
    if ClientIndex < 0 then
      Continue;
    TLS12CipherSuiteKeyExchange(Preferences[i], KeyExchange, AuthKind);
    if (AOptions.RequiredAuthKind <> akUnknown) and
       (AuthKind <> AOptions.RequiredAuthKind) then
      Continue;
    Result.CipherSuite := Preferences[i];
    Result.KeyExchange := KeyExchange;
    Result.AuthKind := AuthKind;
    Result.ClientIndex := ClientIndex;
    Exit;
  end;
  { Nothing matched: report why, so the server can log a precise reason and
    still answer with a single handshake_failure alert. Every supported
    offered suite was skipped for exactly one of two reasons: it is not in
    the server preference list, or its certificate authentication type does
    not match the server certificate. }
  SupportedOffered := 0;
  PrefMismatch := 0;
  AuthMismatch := 0;
  for i := 0 to High(AOffered) do
  begin
    if not TLS12CipherSuiteSupported(AOffered[i]) then
      Continue;
    Inc(SupportedOffered);
    if TLS12SSuiteIndex(Preferences, AOffered[i]) < 0 then
    begin
      Inc(PrefMismatch);
      Continue;
    end;
    if AOptions.RequiredAuthKind <> akUnknown then
    begin
      TLS12CipherSuiteKeyExchange(AOffered[i], KeyExchange, AuthKind);
      if AuthKind <> AOptions.RequiredAuthKind then
        Inc(AuthMismatch);
    end;
  end;
  if (SupportedOffered > 0) and (AOptions.RequiredAuthKind = akUnknown) then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: no mutually acceptable cipher suite: %d supported ' +
      'offered suite(s) are not enabled by the server cipher suite ' +
      'preferences', [SupportedOffered]);
  if (AuthMismatch > 0) and (AuthMismatch = SupportedOffered) then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: no mutually acceptable cipher suite: all %d supported ' +
      'offered suite(s) use the other authentication type than the server ' +
      'certificate (%s)', [SupportedOffered,
      TLS12SAuthKindName(AOptions.RequiredAuthKind)]);
  if SupportedOffered > 0 then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: no mutually acceptable cipher suite: of %d supported ' +
      'offered suite(s), %d are not enabled by the server cipher suite ' +
      'preferences and %d use the other authentication type than the server ' +
      'certificate (%s)', [SupportedOffered, PrefMismatch, AuthMismatch,
      TLS12SAuthKindName(AOptions.RequiredAuthKind)]);
  raise ETLS12Error.CreateFmt(
    'TLS 1.2 server: no supported cipher suite in the client offer ' +
    '(%d suite(s) offered): only ephemeral ECDHE/DHE with AEAD ' +
    '(AES-GCM/ChaCha20-Poly1305) is implemented; CBC and static-RSA ' +
    '(key transport) suites are refused', [Length(AOffered)]);
end;

{ --- Signature scheme selection (RFC 5246, 7.4.1.4.1) --------------- }

function TLS12ServerSignatureSchemes(
  AAuthKind: TTLS12AuthKind): TTLSSignatureSchemes;
const
  RSASchemes: array[0..2] of TTLSSignatureScheme = (
    TLSSigRSA_PKCS1_SHA256, TLSSigRSA_PKCS1_SHA384,
    TLSSigRSA_PKCS1_SHA512);
  ECDSASchemes: array[0..2] of TTLSSignatureScheme = (
    TLSSigECDSA_Secp256r1_SHA256, TLSSigECDSA_Secp384r1_SHA384,
    TLSSigECDSA_Secp521r1_SHA512);
var
  i: Integer;
begin
  Result := nil;
  case AAuthKind of
    akRSA:
      begin
        SetLength(Result, Length(RSASchemes));
        for i := 0 to High(RSASchemes) do
          Result[i] := RSASchemes[i];
      end;
    akECDSA:
      begin
        SetLength(Result, Length(ECDSASchemes));
        for i := 0 to High(ECDSASchemes) do
          Result[i] := ECDSASchemes[i];
      end;
  else
    raise ETLS12Error.Create(
      'TLS 1.2 server: signature scheme selection needs a certificate ' +
      'authentication type (RSA or ECDSA)');
  end;
end;

{The one ECDSA scheme that matches a key curve: TECPrivateKey.Sign uses the
  curve's own hash, and RFC 5246, 7.4.1.4.1 pairs P-256 with SHA-256 and
  P-384 with SHA-384. Returns 0 for any other curve name.}
function TLS12SSchemeForCurve(const ACurveName: string): TTLSSignatureScheme;
begin
  if ACurveName = 'P-256' then
    Result := TLSSigECDSA_Secp256r1_SHA256
  else if ACurveName = 'P-384' then
    Result := TLSSigECDSA_Secp384r1_SHA384
  else if ACurveName = 'P-521' then
    Result := TLSSigECDSA_Secp521r1_SHA512
  else
    Result := 0;
end;

function TLS12SSchemeOffered(const AClientSchemes: TTLSSignatureSchemes;
  AScheme: TTLSSignatureScheme): Boolean;
var
  i: Integer;
begin
  for i := 0 to High(AClientSchemes) do
    if AClientSchemes[i] = AScheme then
      Exit(True);
  Result := False;
end;

{An empty signature_algorithms extension means TLS 1.2's implied SHA-1
  default (RFC 5246, 7.4.1.4.1), which this implementation cannot sign with.
  Both selectors report it with the same message.}
function SelectTLS12ServerSignatureScheme(const AKey: TRSAKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme;
var
  Preferences: TTLSSignatureSchemes;
  i: Integer;
begin
  if AKey = nil then
    raise ETLS12Error.Create(
      'TLS 1.2 server: RSA private key is nil');
  if AKey.N = nil then
    raise ETLS12Error.Create(
      'TLS 1.2 server: RSA private key has no public part, so its modulus ' +
      'length for the ServerKeyExchange signature is unknown');
  if Length(AClientSchemes) = 0 then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the client offered no signature algorithms; without ' +
      'the signature_algorithms extension TLS 1.2 implies SHA-1, which is ' +
      'not implemented');
  Preferences := TLS12ServerSignatureSchemes(akRSA);
  for i := 0 to High(Preferences) do
    if TLS12SSchemeOffered(AClientSchemes, Preferences[i]) then
      Exit(Preferences[i]);
  raise ETLS12Error.CreateFmt(
    'TLS 1.2 server: no mutually acceptable RSA signature scheme: the ' +
    'client offered %d algorithm(s), none of rsa_pkcs1_sha256, ' +
    'rsa_pkcs1_sha384 or rsa_pkcs1_sha512 is among them',
    [Length(AClientSchemes)]);
end;

function SelectTLS12ServerSignatureScheme(const AKey: TECPrivateKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme;
var
  CurveName: string;
begin
  if AKey = nil then
    raise ETLS12Error.Create(
      'TLS 1.2 server: ECDSA private key is nil');
  CurveName := AKey.CurveName;
  Result := TLS12SSchemeForCurve(CurveName);
  if Result = 0 then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: ECDSA key curve "%s" has no usable TLS 1.2 ' +
      'signature scheme (only P-256 and P-384 are supported)', [CurveName]);
  if Length(AClientSchemes) = 0 then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the client offered no signature algorithms; without ' +
      'the signature_algorithms extension TLS 1.2 implies SHA-1, which is ' +
      'not implemented');
  if not TLS12SSchemeOffered(AClientSchemes, Result) then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: the client did not offer %s, the only signature ' +
      'scheme usable with a %s ECDSA key',
      [TLS12SignatureSchemeName(Result), CurveName]);
end;

{ --- Named group selection (RFC 4492, 5.1; RFC 8422, 5.1.1; RFC 7919) --- }

{Readable name of a named group for diagnostics. Unknown identifiers keep
  their numeric value so an unexpected offer is still debuggable.}
function TLS12SGroupName(AGroup: TTLSNamedGroup): string;
begin
  case AGroup of
    TLSNamedGroupSecp256r1: Result := 'secp256r1 (P-256)';
    TLSNamedGroupSecp384r1: Result := 'secp384r1 (P-384)';
    TLSNamedGroupSecp521r1: Result := 'secp521r1 (P-521)';
    TLSNamedGroupX25519: Result := 'x25519';
    TLSNamedGroupX448: Result := 'x448';
    TLSNamedGroupFFDHE2048: Result := 'ffdhe2048';
    TLSNamedGroupFFDHE3072: Result := 'ffdhe3072';
    TLSNamedGroupFFDHE4096: Result := 'ffdhe4096';
    TLSNamedGroupFFDHE6144: Result := 'ffdhe6144';
    TLSNamedGroupFFDHE8192: Result := 'ffdhe8192';
  else
    Result := Format('group 0x%.4X', [AGroup]);
  end;
end;

function TLS12SKeyExchangeName(AKeyExchange: TTLSKeyExchangeAlgorithm): string;
begin
  case AKeyExchange of
    keaECDHE: Result := 'ECDHE';
    keaDHE: Result := 'DHE';
    keaRSA: Result := 'static-RSA';
  else
    Result := 'unknown';
  end;
end;

{Only ephemeral key exchange negotiates a group: static-RSA (key transport)
  encrypts the premaster secret to the certificate key instead.}
procedure TLS12SCheckKeyExchange(AKeyExchange: TTLSKeyExchangeAlgorithm);
begin
  case AKeyExchange of
    keaECDHE, keaDHE:
      ;
  else
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: %s key exchange has no named group to negotiate ' +
      '(only ephemeral ECDHE and DHE do)',
      [TLS12SKeyExchangeName(AKeyExchange)]);
  end;
end;

{Whether this implementation can complete a key exchange in AGroup: the
  curves of TTLS12ECDHEKey for ECDHE, the built-in MODP primes of
  TTLS12DHEKey for DHE. Everything else (x25519, x448, secp521r1, ffdhe4096,
  ...) is skipped, so a preference list can never name a group the server
  would then fail on.}
function TLS12SGroupUsable(AKeyExchange: TTLSKeyExchangeAlgorithm;
  AGroup: TTLSNamedGroup): Boolean;
begin
  case AKeyExchange of
    keaECDHE: Result := TTLS12ECDHEKey.IsSupportedGroup(AGroup);
    keaDHE: Result := TTLS12DHEKey.IsSupportedGroup(AGroup);
  else
    Result := False;
  end;
end;

function TLS12SGroupListNames(const AGroups: TTLSNamedGroups): string;
var
  i: Integer;
begin
  Result := '';
  for i := 0 to High(AGroups) do
  begin
    if i > 0 then
      Result := Result + ', ';
    Result := Result + TLS12SGroupName(AGroups[i]);
  end;
end;

function TLS12ServerKeyExchangeGroups(
  AKeyExchange: TTLSKeyExchangeAlgorithm): TTLSNamedGroups;
const
  ECDHEGroups: array[0..1] of TTLSNamedGroup = (
    TLSNamedGroupSecp256r1, TLSNamedGroupSecp384r1);
  DHEGroups: array[0..1] of TTLSNamedGroup = (
    TLSNamedGroupFFDHE2048, TLSNamedGroupFFDHE3072);
var
  i: Integer;
begin
  Result := nil;
  TLS12SCheckKeyExchange(AKeyExchange);
  if AKeyExchange = keaECDHE then
  begin
    SetLength(Result, Length(ECDHEGroups));
    for i := 0 to High(ECDHEGroups) do
      Result[i] := ECDHEGroups[i];
  end
  else
  begin
    SetLength(Result, Length(DHEGroups));
    for i := 0 to High(DHEGroups) do
      Result[i] := DHEGroups[i];
  end;
end;

function TLS12ServerDefaultKeyExchangeGroup(
  AKeyExchange: TTLSKeyExchangeAlgorithm): TTLSNamedGroup;
var
  Groups: TTLSNamedGroups;
begin
  Groups := TLS12ServerKeyExchangeGroups(AKeyExchange);
  if Length(Groups) = 0 then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: no group is implemented for %s key exchange',
      [TLS12SKeyExchangeName(AKeyExchange)]);
  Result := Groups[0];
end;

function SelectTLS12ServerKeyExchangeGroup(
  AKeyExchange: TTLSKeyExchangeAlgorithm;
  const AClientGroups: TTLSNamedGroups): TTLSNamedGroup;
begin
  Result := SelectTLS12ServerKeyExchangeGroup(AKeyExchange, AClientGroups, nil);
end;

function SelectTLS12ServerKeyExchangeGroup(
  AKeyExchange: TTLSKeyExchangeAlgorithm;
  const AClientGroups: TTLSNamedGroups;
  const APreferences: TTLSNamedGroups): TTLSNamedGroup;
var
  Preferences, Usable: TTLSNamedGroups;
  i, j, UsableCount: Integer;
begin
  TLS12SCheckKeyExchange(AKeyExchange);
  Preferences := APreferences;
  if Length(Preferences) = 0 then
    Preferences := TLS12ServerKeyExchangeGroups(AKeyExchange);
  { The groups this server can actually complete for this key exchange, in
    server preference order; the diagnostics quote the same list. }
  Usable := nil;
  SetLength(Usable, Length(Preferences));
  UsableCount := 0;
  for i := 0 to High(Preferences) do
    if TLS12SGroupUsable(AKeyExchange, Preferences[i]) then
    begin
      Usable[UsableCount] := Preferences[i];
      Inc(UsableCount);
    end;
  SetLength(Usable, UsableCount);
  if Length(AClientGroups) = 0 then
  begin
    { No supported_groups extension: RFC 8422, 5.1.1 and RFC 7919, 4 let the
      server use any group it supports, so the top of its own preference
      order applies. }
    if UsableCount = 0 then
      raise ETLS12Error.CreateFmt(
        'TLS 1.2 server: the server group preferences contain no group ' +
        'usable for %s key exchange, so there is no default group for a ' +
        'client without a supported_groups extension',
        [TLS12SKeyExchangeName(AKeyExchange)]);
    Exit(Usable[0]);
  end;
  { Server preference order over the client's set, as with the cipher suite
    selector: the offer is only the set of groups the client accepts. }
  for i := 0 to High(Usable) do
    for j := 0 to High(AClientGroups) do
      if AClientGroups[j] = Usable[i] then
        Exit(Usable[i]);
  { RFC 8422, 5.1.1: with a supported_groups extension present the server
    must pick from it, so falling back to the default would be a protocol
    violation — refuse instead. }
  raise ETLS12Error.CreateFmt(
    'TLS 1.2 server: no mutually acceptable named group for %s key ' +
    'exchange: the client offered %d group(s) (%s), and none of the groups ' +
    'usable for %s key exchange (%s) is among them',
    [TLS12SKeyExchangeName(AKeyExchange), Length(AClientGroups),
     TLS12SGroupListNames(AClientGroups),
     TLS12SKeyExchangeName(AKeyExchange), TLS12SGroupListNames(Usable)]);
end;

{ --- Extension negotiation: SNI, EMS (RFC 7627), RI (RFC 5746) ------ }

{Validates the client's server_name extension and reports whether it carries
  a host name that the server has to acknowledge (RFC 6066, 3).

  extension_data is a ServerNameList: server_name_list<1..2^16-1>, where each
  entry is name_type(1) || host_name<1..2^16-1>. The parser in tls.tls12 only
  extracts the first host_name and silently ignores a malformed list, so this
  helper re-walks the raw extension: a length that does not match, an empty
  list, a truncated entry, an empty name and a second host_name all raise
  ETLS12Error. Other name types are structurally validated and then ignored;
  when the list names no host, there is nothing to acknowledge and the result
  stays False.}
function TLS12SServerNameAcknowledged(
  const AClientHello: TTLSClientHello): Boolean;
var
  Ext: TTLSExtension;
  Data: TBytes;
  ListLen, NameLen, NameType, Pos: Integer;
  HostNameSeen: Boolean;
begin
  Result := False;
  if not FindTLSExtension(AClientHello.Extensions, TLSExtServerName, Ext) then
    Exit;
  Data := Ext.Data;
  if Length(Data) < 2 then
    raise ETLS12Error.Create(
      'TLS 1.2 server: server_name extension carries no ' +
      'ServerNameList length');
  ListLen := (Integer(Data[0]) shl 8) or Integer(Data[1]);
  if ListLen = 0 then
    raise ETLS12Error.Create(
      'TLS 1.2 server: server_name extension carries an empty ServerNameList');
  if ListLen <> Length(Data) - 2 then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: server_name declares %d byte(s) of ServerNameList, ' +
      'but carries %d',
      [ListLen, Length(Data) - 2]);
  HostNameSeen := False;
  Pos := 2;
  while Pos < Length(Data) do
  begin
    if Length(Data) - Pos < 3 then
      raise ETLS12Error.Create(
        'TLS 1.2 server: truncated ServerName entry in server_name');
    NameType := Data[Pos];
    NameLen := (Integer(Data[Pos + 1]) shl 8) or Integer(Data[Pos + 2]);
    Inc(Pos, 3);
    if NameLen = 0 then
      raise ETLS12Error.Create(
        'TLS 1.2 server: empty ServerName in server_name');
    if Length(Data) - Pos < NameLen then
      raise ETLS12Error.CreateFmt(
        'TLS 1.2 server: ServerName entry declares %d byte(s), but ' +
        'server_name carries %d',
        [NameLen, Length(Data) - Pos]);
    if NameType = TLSServerNameTypeHostName then
    begin
      { RFC 6066, 3: a client must not send the same name_type twice. }
      if HostNameSeen then
        raise ETLS12Error.Create(
          'TLS 1.2 server: server_name carries more than one host_name');
      HostNameSeen := True;
    end;
    Inc(Pos, NameLen);
  end;
  Result := HostNameSeen;
end;

function DefaultTLS12ServerExtensionNegotiation:
  TTLS12ServerExtensionNegotiation;
begin
  Result.ServerNameAcknowledged := False;
  Result.ExtendedMasterSecret := False;
  Result.RenegotiationInfo := False;
end;

function NegotiateTLS12ServerSecurityExtensions(
  const AClientHello: TTLSClientHello): TTLS12ServerExtensionNegotiation;
var
  Ext: TTLSExtension;
  ExtLen: Integer;
begin
  Result := DefaultTLS12ServerExtensionNegotiation;

  { server_name (RFC 6066, 3): no virtual-host routing in stage S2, so a
    well-formed host name is acknowledged with the empty extension. }
  Result.ServerNameAcknowledged :=
    TLS12SServerNameAcknowledged(AClientHello);

  { extended_master_secret: echo exactly when offered, and only in the empty
    form RFC 7627 defines; a non-empty extension_data is malformed input. }
  Result.ExtendedMasterSecret :=
    FindTLSExtension(AClientHello.Extensions, TLSExtExtendedMasterSecret, Ext);
  if Result.ExtendedMasterSecret and (Length(Ext.Data) > 0) then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: the extended_master_secret extension carries %d ' +
      'byte(s) of data; RFC 7627 defines extension_data as empty',
      [Length(Ext.Data)]);

  { renegotiation_info (RFC 5746, 3.2): the server answers with an empty
    renegotiated_connection in a fresh handshake, whether the client
    signalled through the extension (3.4) or through the signalling cipher
    suite (3.6). }
  if FindTLSExtension(AClientHello.Extensions, TLSExtRenegotiationInfo, Ext)
  then
  begin
    if Length(Ext.Data) < 1 then
      raise ETLS12Error.Create(
        'TLS 1.2 server: renegotiation_info extension has no ' +
        'renegotiated_connection length byte');
    ExtLen := Ext.Data[0];
    if ExtLen <> Length(Ext.Data) - 1 then
      raise ETLS12Error.CreateFmt(
        'TLS 1.2 server: renegotiation_info declares %d byte(s) of ' +
        'renegotiated_connection, but carries %d',
        [ExtLen, Length(Ext.Data) - 1]);
    { Renegotiation is out of scope, so anything but the empty vector is a
      renegotiation attempt: RFC 5746, 3.4 requires a no_renegotiation alert,
      which the caller produces from this error. }
    if ExtLen > 0 then
      raise ETLS12Error.CreateFmt(
        'TLS 1.2 server: the client sent %d byte(s) of non-empty ' +
        'renegotiated_connection in a fresh handshake; renegotiation is not ' +
        'supported (RFC 5746, 3.4 requires a no_renegotiation alert)',
        [ExtLen]);
    Result.RenegotiationInfo := True;
  end
  else
    { TLS_EMPTY_RENEGOTIATION_INFO_SCSV is the pre-extension signal
      (RFC 5746, 3.6): the server must echo the empty extension as well. }
    Result.RenegotiationInfo := AClientHello.EmptyRenegotiationInfoSCSV;
end;

function BuildTLS12ServerSecurityExtensions(
  const ANegotiation: TTLS12ServerExtensionNegotiation): TTLSExtensions;
var
  n: Integer;
begin
  Result := nil;
  n := 0;
  if ANegotiation.ServerNameAcknowledged then
  begin
    SetLength(Result, n + 1);
    Result[n] := EncodeTLSEmptyServerNameExtension;
    Inc(n);
  end;
  if ANegotiation.ExtendedMasterSecret then
  begin
    SetLength(Result, n + 1);
    Result[n] := EncodeTLSExtendedMasterSecretExtension;
    Inc(n);
  end;
  if ANegotiation.RenegotiationInfo then
  begin
    SetLength(Result, n + 1);
    Result[n] := EncodeTLSRenegotiationInfoExtension(nil);
    Inc(n);
  end;
end;

{ --- ServerHelloDone (RFC 5246, 7.4.5) ------------------------------- }

function BuildTLS12ServerHelloDoneBody: TBytes;
begin
  { server_hello_done is a zero-length struct: it has no fields at all. }
  Result := nil;
end;

function BuildTLS12ServerHelloDone: TBytes;
begin
  { handshake_type(1) = 14 || length(3) = 0 || no body. }
  Result := EncodeTLSHandshakeMessage(htServerHelloDone,
    BuildTLS12ServerHelloDoneBody);
end;

{ --- TTLS12Server: construction and credentials ----------------------- }

{Copy of a certificate chain, so that the caller keeps ownership of its own
  buffers and cannot change the server configuration afterwards through the
  array it passed in. TBytes are reference-counted; each certificate is
  copied out of the shared buffer.}
function TLS12SCopyCertificateChain(
  const ACertificates: TTLSCertificateEntries): TTLSCertificateEntries;
var
  i: Integer;
begin
  Result := nil;
  SetLength(Result, Length(ACertificates));
  for i := 0 to High(ACertificates) do
    Result[i].Data := Copy(ACertificates[i].Data);
end;

{An anonymous server is out of scope (PSK and plain key transport are not
  implemented), so the chain must carry at least the leaf certificate and no
  entry may be empty: an empty ASN.1Cert would fail the Certificate message
  builder later, and finding that here keeps the configuration error at the
  point where the caller can fix it.}
procedure TLS12SCheckCertificateChain(
  const ACertificates: TTLSCertificateEntries);
var
  i: Integer;
begin
  if Length(ACertificates) = 0 then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the server certificate chain is empty');
  for i := 0 to High(ACertificates) do
    if Length(ACertificates[i].Data) = 0 then
      raise ETLS12Error.CreateFmt(
        'TLS 1.2 server: certificate %d of the server chain is empty', [i]);
end;

{The server signs ServerKeyExchange with this key, so it must carry the
  private exponent: a public-only TRSAKey (for example one built by
  TRSAKey.FromPublic) would fail only in the middle of the handshake.}
procedure TLS12SCheckRSAPrivateKey(const AKey: TRSAKey);
begin
  if AKey = nil then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the RSA private key is nil');
  if (AKey.N = nil) or AKey.N.IsZero then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the RSA private key has no modulus');
  if (AKey.D = nil) or AKey.D.IsZero then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the RSA key has no private exponent; a public-only ' +
      'key cannot sign ServerKeyExchange');
end;

procedure TLS12SCheckECPrivateKey(const AKey: TECPrivateKey);
begin
  if AKey = nil then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the ECDSA private key is nil');
  if AKey.PrivateKey = nil then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the ECDSA private key has no private scalar');
end;

constructor TTLS12Server.Create;
begin
  inherited Create;
  FTransport := nil;
  FBuffer := TTLSHandshakeBuffer.Create;
  FCertificates := nil;
  FRSAKey := nil;
  FECKey := nil;
  FConnected := False;
  FHandshakeDone := False;
  FCipherSuite := 0;
  FSupportsTLS13 := False;
  FClientRandom := nil;
  FServerRandom := nil;
  FExtendedMasterSecret := False;
  FKeyExchange := keaUnknown;
  FECDHEKey := nil;
  FDHEKey := nil;
  FRecvBuf := nil;
  FRecvPos := 0;
  FPeerClosed := False;
end;

destructor TTLS12Server.Destroy;
begin
  ReleaseCredentials;
  ReleaseEphemeralKeys;
  {An object destroyed in the middle of a session must not keep the master
    secret and the write keys alive until the allocator reuses the block.}
  ReleaseSessionKeys;
  if FBuffer <> nil then
    FreeAndNil(FBuffer);
  inherited Destroy;
end;
procedure TTLS12Server.ReleaseCredentials;
begin
  {The chain is a managed dynamic array of records holding managed TBytes:
    dropping the reference frees the buffers. The key objects are owned by the
    server and must be freed explicitly.}
  FCertificates := nil;
  if FRSAKey <> nil then
    FreeAndNil(FRSAKey);
  if FECKey <> nil then
    FreeAndNil(FECKey);
end;

procedure TTLS12Server.SetRSACredentials(
  const ACertificates: TTLSCertificateEntries; const AKey: TRSAKey);
begin
  {Every check runs before anything is taken over or freed: a rejected call
    leaves the previous credentials intact and AKey owned by the caller.}
  TLS12SCheckCertificateChain(ACertificates);
  TLS12SCheckRSAPrivateKey(AKey);

  if FECKey <> nil then
    FreeAndNil(FECKey);
  {A key can be installed again with a new chain; freeing it first would
    leave a dangling pointer, so only a different object replaces it.}
  if FRSAKey <> AKey then
  begin
    if FRSAKey <> nil then
      FRSAKey.Free;
    FRSAKey := AKey;
  end;
  FCertificates := TLS12SCopyCertificateChain(ACertificates);
end;

procedure TTLS12Server.SetECDSACredentials(
  const ACertificates: TTLSCertificateEntries; const AKey: TECPrivateKey);
begin
  TLS12SCheckCertificateChain(ACertificates);
  TLS12SCheckECPrivateKey(AKey);

  if FRSAKey <> nil then
    FreeAndNil(FRSAKey);
  if FECKey <> AKey then
  begin
    if FECKey <> nil then
      FECKey.Free;
    FECKey := AKey;
  end;
  FCertificates := TLS12SCopyCertificateChain(ACertificates);
end;

procedure TTLS12Server.ClearCredentials;
begin
  ReleaseCredentials;
end;

function TTLS12Server.CertificateChain: TTLSCertificateEntries;
begin
  Result := TLS12SCopyCertificateChain(FCertificates);
end;

function TTLS12Server.GetCertificateCount: Integer;
begin
  Result := Length(FCertificates);
end;

function TTLS12Server.GetHasRSACredentials: Boolean;
begin
  Result := FRSAKey <> nil;
end;

function TTLS12Server.GetHasECDSACredentials: Boolean;
begin
  Result := FECKey <> nil;
end;

function TTLS12Server.GetHandshakeDone: Boolean;
begin
  Result := FHandshakeDone;
end;

function TTLS12Server.GetCipherSuite: TTLSCipherSuite;
begin
  Result := FCipherSuite;
end;

{ --- TTLS12Server: Accept, first server flight ------------------------ }

procedure TTLS12Server.ReleaseEphemeralKeys;
begin
  {The ephemeral pair is per handshake and never leaves the process: the
    server only sends the public share, so freeing it as soon as the
    premaster secret exists keeps the private scalar alive no longer than
    necessary.}
  if FECDHEKey <> nil then
    FreeAndNil(FECDHEKey);
  if FDHEKey <> nil then
    FreeAndNil(FDHEKey);
end;

procedure TTLS12Server.SendFailureAlert(ATransport: ITLSTransport);
begin
  {A fatal alert is the last record of the connection (RFC 5246, 7.2). Accept
    only fails before the server ChangeCipherSpec is written, so the write
    state of the server is still the null cipher and the alert goes out in
    plaintext with the TLS 1.2 record version. The call is best-effort on
    purpose: the peer may already have closed the connection, and a transport
    error here must not replace the handshake error the caller has to see.}
  try
    WriteTLS12Alert(ATransport, alFatal, adHandshakeFailure);
  except
    {Nothing to add: the original exception propagates from Accept.}
  end;
end;

procedure TTLS12Server.Accept(ATransport: ITLSTransport);
begin
  {Every check runs before the transport is touched, so a misconfigured
    server never consumes a ClientHello it cannot answer.}
  if FConnected then
    raise ETLS12Error.Create(
      'TLS 1.2 server: Accept called on a connection that is already open');
  if ATransport = nil then
    raise ETLS12Error.Create('TLS 1.2 server: transport is nil');
  if (FRSAKey = nil) and (FECKey = nil) then
    raise ETLS12Error.Create(
      'TLS 1.2 server: no credentials installed; ' +
      'call SetRSACredentials or SetECDSACredentials before Accept');

  FTransport := ATransport;
  FConnected := True;
  FHandshakeDone := False;
  FBuffer.Clear;
  FClientRandom := nil;
  FServerRandom := nil;
  FExtendedMasterSecret := False;
  FKeyExchange := keaUnknown;
  FCipherSuite := 0;
  FPeerClosed := False;
  ReleaseEphemeralKeys;
  ReleaseSessionKeys;
  try
    ReadClientHelloAndSendServerFlight;
    ReadClientKeyExchangeAndCompleteHandshake;
    FHandshakeDone := True;
  except
    {A refusal is announced rather than silently dropped: the peer receives a
      fatal handshake_failure alert (RFC 5246, 7.2) before the state of the
      abandoned handshake is released. No half-open session remains: the
      object is closed, the transcript and the negotiation results are
      discarded, the ephemeral key and the session keys are freed, and the
      original error propagates unchanged.}
    SendFailureAlert(ATransport);
    FConnected := False;
    FHandshakeDone := False;
    FCipherSuite := 0;
    FKeyExchange := keaUnknown;
    FClientRandom := nil;
    FServerRandom := nil;
    FExtendedMasterSecret := False;
    FBuffer.Clear;
    ReleaseEphemeralKeys;
    ReleaseSessionKeys;
    raise;
  end;
end;

procedure TTLS12Server.ReadClientHelloAndSendServerFlight;
var
  Msg: TTLSHandshakeMessage;
  Hello: TTLSClientHello;
  Negotiation: TTLS12ServerExtensionNegotiation;
  HelloOptions: TTLS12ServerHelloOptions;
  SuiteOptions: TTLS12ServerSuiteOptions;
  SuiteChoice: TTLS12ServerSuiteChoice;
  SKEOptions: TTLS12ServerKeyExchangeOptions;
  Messages: TTLSHandshakeMessages;
  Params, Signature, RawRandom: TBytes;
  Group: TTLSNamedGroup;
  SignatureScheme: TTLSSignatureScheme;
  I: Integer;
  NullCompression: Boolean;
begin
  { --- ClientHello (RFC 5246, 7.4.1.2) --- }
  Msg := ReadTLSHandshakeMessage(FTransport, FBuffer);
  if Msg.MsgType <> htClientHello then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: expected ClientHello, got %s',
      [TLSHandshakeTypeName(Msg.MsgType)]);
  Hello := ParseTLS12ClientHello(Msg.Body);
  {This implementation speaks TLS 1.2 only: there is no version negotiation
    and no TLS 1.0/1.1 record/handshake path to fall back to.}
  if Hello.Version <> TLS12Version then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: ClientHello version 0x%.4x is not TLS 1.2',
      [Hello.Version]);
  {Only null compression is implemented (RFC 5246, 6.2.2), so the client
    must have offered it.}
  NullCompression := False;
  for I := 0 to High(Hello.CompressionMethods) do
    if Hello.CompressionMethods[I] = 0 then
      NullCompression := True;
  if not NullCompression then
    raise ETLS12Error.Create(
      'TLS 1.2 server: the client offered no null compression method');

  { --- Negotiation: suite, extensions, group, signature scheme --- }
  {The certificate dictates which suites can be completed: an RSA key signs
    the ServerKeyExchange of the ECDHE/DHE-RSA suites, an ECDSA key the
    ECDHE-ECDSA ones.}
  SuiteOptions := DefaultTLS12ServerSuiteOptions;
  if FRSAKey <> nil then
    SuiteOptions.RequiredAuthKind := akRSA
  else
    SuiteOptions.RequiredAuthKind := akECDSA;
  SuiteChoice := SelectTLS12ServerCipherSuite(
    Hello.CipherSuites, SuiteOptions);
  FCipherSuite := SuiteChoice.CipherSuite;
  FKeyExchange := SuiteChoice.KeyExchange;

  {server_name, extended_master_secret and renegotiation_info are echoed
    exactly when the client offered them; a malformed extension is refused
    here rather than echoed.}
  Negotiation := NegotiateTLS12ServerSecurityExtensions(Hello);
  FExtendedMasterSecret := Negotiation.ExtendedMasterSecret;

  Group := SelectTLS12ServerKeyExchangeGroup(
    FKeyExchange, Hello.SupportedGroups);

  { --- Ephemeral (EC)DHE key and ServerKeyExchange parameters --- }
  case FKeyExchange of
    keaECDHE:
      begin
        FECDHEKey := TTLS12ECDHEKey.Create(Group);
        Params := BuildTLS12ECDHEServerKeyExchangeParams(
          Group, FECDHEKey.PublicPoint);
      end;
    keaDHE:
      begin
        FDHEKey := TTLS12DHEKey.Create(Group);
        Params := BuildTLS12DHEServerKeyExchangeParams(FDHEKey);
      end;
  else
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: key exchange %d cannot be served',
      [Ord(FKeyExchange)]);
  end;

  { --- server_random, including the downgrade sentinel --- }
  FClientRandom := Hello.ClientRandom;
  RandomBytes(RawRandom, TLSClientRandomLen);
  {RFC 8446, 4.2.10: a deployment that also serves TLS 1.3 marks the fallback
    in the last 8 bytes. The marked value is what the client sees in
    ServerHello and therefore what the ServerKeyExchange signature must
    cover, so it is applied here and the builder is not asked to apply it a
    second time.}
  if FSupportsTLS13 then
    FServerRandom := ApplyTLS12DowngradeSentinel(RawRandom)
  else
    FServerRandom := RawRandom;

  { --- ServerKeyExchange signature over client_random || server_random ||
    Params (RFC 5246, 7.4.3) --- }
  if FRSAKey <> nil then
  begin
    SignatureScheme := SelectTLS12ServerSignatureScheme(
      FRSAKey, Hello.SignatureAlgorithms);
    Signature := BuildTLS12ServerKeyExchangeRSASignature(
      FRSAKey, FClientRandom, FServerRandom, Params, SignatureScheme);
  end
  else
  begin
    SignatureScheme := SelectTLS12ServerSignatureScheme(
      FECKey, Hello.SignatureAlgorithms);
    Signature := BuildTLS12ServerKeyExchangeECDSASignature(
      FECKey, FClientRandom, FServerRandom, Params, SignatureScheme);
  end;

  { --- First server flight: ServerHello, Certificate, ServerKeyExchange,
    ServerHelloDone (RFC 5246, 7.4) --- }
  HelloOptions := DefaultTLS12ServerHelloOptions(FCipherSuite);
  HelloOptions.ServerRandom := FServerRandom;
  {Full handshake, no resumption in stage S2.}
  HelloOptions.SessionID := BuildTLS12ServerEmptySessionID;
  HelloOptions.CompressionMethod := 0;
  HelloOptions.Extensions :=
    BuildTLS12ServerSecurityExtensions(Negotiation);

  SKEOptions.Params := Params;
  SKEOptions.SignatureScheme := SignatureScheme;
  SKEOptions.Signature := Signature;

  Messages := nil;
  SetLength(Messages, 4);
  Messages[0].MsgType := htServerHello;
  Messages[0].Body := BuildTLS12ServerHelloBody(HelloOptions);
  Messages[1].MsgType := htCertificate;
  Messages[1].Body := BuildTLS12CertificateBody(FCertificates);
  Messages[2].MsgType := htServerKeyExchange;
  Messages[2].Body := BuildTLS12ServerKeyExchangeBody(SKEOptions);
  Messages[3].MsgType := htServerHelloDone;
  Messages[3].Body := BuildTLS12ServerHelloDoneBody;

  WriteTLSHandshakeFlight(FTransport, Messages);
  {Sent messages join the transcript too: the client/server Finished hashes
    cover the whole handshake, not only the received part.}
  for I := 0 to High(Messages) do
    FBuffer.AppendTranscript(Messages[I]);
end;

{ --- TTLS12Server: Accept, second half ------------------------------- }

procedure TTLS12Server.ReleaseSessionKeys;
begin
  {Secret material never outlives the session it belongs to: dropping the
    master secret and the write keys here is what Close/Shutdown and a failed
    Accept do. The decrypted-but-undelivered application data goes with them,
    and a fresh handshake starts with an empty receive buffer.}
  FMasterSecret := nil;
  FClientWriteKey := nil;
  FServerWriteKey := nil;
  FClientWriteIV := nil;
  FServerWriteIV := nil;
  FClientSeq := 0;
  FServerSeq := 0;
  FRecvBuf := nil;
  FRecvPos := 0;
end;

{ --- TTLS12Server: closing the session -------------------------------- }

procedure TTLS12Server.ResetConnection;
begin
  {Everything that belongs to one connection is dropped here: the transport
    reference, the open/handshake flags, the handshake transcript and its
    negotiated parameters, the ephemeral key pair and the session keys with
    their counters and buffered plaintext. Only the configuration (certificate
    chain, private key, SupportsTLS13) survives, so a closed object is inert
    but a following Accept would start from a clean state. Calling it twice is
    harmless, which is what makes Shutdown, Close and Destroy compose.}
  FTransport := nil;
  FConnected := False;
  FHandshakeDone := False;
  FPeerClosed := False;
  FClientRandom := nil;
  FServerRandom := nil;
  FExtendedMasterSecret := False;
  FKeyExchange := keaUnknown;
  FBuffer.Clear;
  ReleaseEphemeralKeys;
  ReleaseSessionKeys;
end;

procedure TTLS12Server.Shutdown;
var
  Frag: TBytes;
begin
  if not FConnected then
    Exit;
  try
    {RFC 5246, 7.2.1: the closing party announces the end of the write side.
      Once the handshake completed the alert is an ordinary protected record —
      same server write key, fixed IV and record sequence number as
      application data (RFC 5246, 6.2.3) — so the peer can authenticate it.
      Without a completed handshake there is no write state and no TLS stream
      to close, so nothing is sent.}
    if FHandshakeDone then
    begin
      Frag := TLSAEADEncryptFragment(FAEADMode, FServerWriteKey,
        FServerWriteIV, FServerSeq, ctAlert, TLS12Version,
        EncodeTLSAlert(alWarning, adCloseNotify));
      {Protected records are limited by the ciphertext size, not by the
        plaintext one (RFC 5246, 6.2.3).}
      WriteTLSRecord(FTransport, ctAlert, Frag, TLS12Version,
        TLSRecordMaxCiphertext);
    end;
  finally
    {The session is released even when the alert could not be written: secrets
      never outlive their connection, and the write error still reaches the
      caller after the cleanup.}
    ResetConnection;
  end;
end;

procedure TTLS12Server.Close;
begin
  {Silent closure: the peer is gone or the channel is not trusted enough to
    say goodbye on it. The state release is the same as Shutdown's.}
  ResetConnection;
end;

procedure TTLS12Server.ReadClientKeyExchangeAndCompleteHandshake;
var
  Msg, Fin: TTLSHandshakeMessage;
  PublicShare, Premaster, SessionHash, ClientVD, ServerVD: TBytes;
  FinMsg, Frag, Plain: TBytes;
  KB: TTLS12KeyBlock;
  Rec: TTLSRecord;
begin
  { --- ClientKeyExchange (RFC 5246, 7.4.7) --- }
  Msg := ReadTLSHandshakeMessage(FTransport, FBuffer);
  if Msg.MsgType <> htClientKeyExchange then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: expected ClientKeyExchange, got %s',
      [TLSHandshakeTypeName(Msg.MsgType)]);
  {Reading the message already appended its exact body to the transcript
    (TryTakeMessage records every extracted message), so the EMS session hash
    and the Finished hashes cover the ClientKeyExchange.}
  if not ParseTLS12ClientKeyExchange(Msg.Body, FKeyExchange, PublicShare) then
    raise ETLS12Error.Create(
      'TLS 1.2 server: malformed ClientKeyExchange');

  { --- Premaster secret from the client's share --- }
  case FKeyExchange of
    keaECDHE:
      begin
        if FECDHEKey = nil then
          raise ETLS12Error.Create(
            'TLS 1.2 server: no ephemeral ECDHE key for ClientKeyExchange');
        Premaster := FECDHEKey.PremasterSecret(PublicShare);
      end;
    keaDHE:
      begin
        if FDHEKey = nil then
          raise ETLS12Error.Create(
            'TLS 1.2 server: no ephemeral DHE key for ClientKeyExchange');
        Premaster := FDHEKey.PremasterSecret(PublicShare);
      end;
  else
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: key exchange %d cannot be completed',
      [Ord(FKeyExchange)]);
  end;
  if Length(Premaster) = 0 then
    raise ETLS12Error.Create('TLS 1.2 server: empty premaster secret');
  {The ephemeral pair belongs to this handshake only: once the premaster
    secret exists the private share is no longer needed (forward secrecy).}
  ReleaseEphemeralKeys;

  { --- Master secret and AEAD key block (RFC 5246, 8.1/6.3) --- }
  FAEADMode := TLS12CipherSuiteAEADMode(FCipherSuite);
  FHashKind := TLS12CipherSuiteHashKind(FCipherSuite);
  {RFC 7627, 5.2: with extended_master_secret the master secret is derived
    from the session hash (all handshake messages up to and including the
    ClientKeyExchange), otherwise from the two randoms.}
  if FExtendedMasterSecret then
  begin
    SessionHash := TLS12TranscriptHash(FHashKind, FBuffer.Transcript);
    FMasterSecret := TLS12ExtendedMasterSecret(
      FHashKind, Premaster, SessionHash);
  end
  else
    FMasterSecret := TLS12MasterSecret(
      FHashKind, Premaster, FClientRandom, FServerRandom);
  {RFC 5246, 6.3: AEAD suites have no MAC keys, so only the client/server
    write keys and fixed IVs are taken from the key block.}
  KB := TLS12KeyBlock(FHashKind, FMasterSecret, FServerRandom, FClientRandom,
    0, TLSAEADKeyLength(FAEADMode), TLSAEADFixedIvLength(FAEADMode));
  FClientWriteKey := KB.ClientWriteKey;
  FServerWriteKey := KB.ServerWriteKey;
  FClientWriteIV := KB.ClientWriteIV;
  FServerWriteIV := KB.ServerWriteIV;
  FClientSeq := 0;
  FServerSeq := 0;

  { --- Client ChangeCipherSpec (RFC 5246, 7.1) --- }
  {Nothing may follow the ClientKeyExchange in plaintext: the next client
    message travels under the new cipher spec, which takes effect right after
    the ChangeCipherSpec.}
  if FBuffer.PendingBytes > 0 then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: %d unexpected handshake bytes before ChangeCipherSpec',
      [FBuffer.PendingBytes]);
  ReadTLS12ChangeCipherSpec(FTransport);

  { --- Client Finished, protected with the client write key (RFC 5246,
    6.2.3/7.4.9) --- }
  Rec := ReadTLSRecord(FTransport);
  if Rec.ContentType <> ctHandshake then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: expected handshake record after client CCS, got ' +
      'type %d', [Ord(Rec.ContentType)]);
  if not TLSAEADDecryptFragment(FAEADMode, FClientWriteKey, FClientWriteIV,
    FClientSeq, Rec.ContentType, Rec.Version, Rec.Fragment, Plain) then
    raise ETLS12Error.Create(
      'TLS 1.2 server: failed to decrypt client Finished');
  Inc(FClientSeq);
  Fin := DecodeTLSHandshakeMessage(Plain);
  if Fin.MsgType <> htFinished then
    raise ETLS12Error.CreateFmt(
      'TLS 1.2 server: expected Finished, got %s',
      [TLSHandshakeTypeName(Fin.MsgType)]);
  ClientVD := ParseTLS12FinishedBody(Fin.Body);
  {The client verify_data covers the transcript up to but excluding the
    client Finished, so the expected value is computed before that message
    joins the transcript; the comparison itself is constant-time.}
  if not TLS12VerifyFinished(FHashKind, FMasterSecret,
    TLSFinishedLabelClient, FBuffer.Transcript, ClientVD) then
    raise ETLS12Error.Create('TLS 1.2 server: client VerifyData mismatch');
  FBuffer.AppendTranscript(Fin);

  { --- Server ChangeCipherSpec + Finished (RFC 5246, 7.1/7.4.9) --- }
  {The server verify_data covers everything the client Finished covered plus
    the client Finished itself.}
  ServerVD := TLS12VerifyData(FHashKind, FMasterSecret,
    TLSFinishedLabelServer, FBuffer.Transcript);
  FinMsg := BuildTLS12Finished(ServerVD);
  WriteTLS12ChangeCipherSpec(FTransport);
  Frag := TLSAEADEncryptFragment(FAEADMode, FServerWriteKey, FServerWriteIV,
    FServerSeq, ctHandshake, TLS12Version, FinMsg);
  {The Finished fragment is protected, so the ciphertext limit applies.}
  WriteTLSRecord(FTransport, ctHandshake, Frag, TLS12Version,
    TLSRecordMaxCiphertext);
  Inc(FServerSeq);
end;

{ --- TTLS12Server: application data (RFC 5246, 6.2) ------------------- }

procedure TTLS12Server.Send(const AData: TBytes);
var
  Offset, Total, Chunk: Integer;
  Part, Frag: TBytes;
begin
  if not FHandshakeDone then
    raise ETLS12Error.Create(
      'TLS 1.2 server: Send before handshake complete');
  {The client closed its write side: sending now would produce data the peer
    has committed to discarding (RFC 5246, 7.2.1). Report it instead of
    pretending the bytes were delivered.}
  if FPeerClosed then
    raise ETLS12Error.Create(
      'TLS 1.2 server: Send after the client sent close_notify');
  Total := Length(AData);
  if Total = 0 then
    Exit;
  {A record carries at most 2^14 plaintext bytes (RFC 5246, 6.2.1), so a
    larger write becomes several records, each protected on its own (6.2.3).}
  Offset := 0;
  Part := nil;
  while Offset < Total do
  begin
    Chunk := Total - Offset;
    if Chunk > TLSRecordMaxPayload then
      Chunk := TLSRecordMaxPayload;
    SetLength(Part, Chunk);
    Move(AData[Offset], Part[0], Chunk);
    {Outgoing records use the server write key and the server record sequence
      number; the counter only advances after the record was written, and a
      transport timeout propagates as an ETLS12Error instead of a partially
      counted record.}
    Frag := TLSAEADEncryptFragment(FAEADMode, FServerWriteKey, FServerWriteIV,
      FServerSeq, ctApplicationData, TLS12Version, Part);
    {A full 2^14-byte fragment grows by the AEAD overhead, so the record is
      measured against the ciphertext limit (RFC 5246, 6.2.3).}
    WriteTLSRecord(FTransport, ctApplicationData, Frag, TLS12Version,
      TLSRecordMaxCiphertext);
    Inc(FServerSeq);
    Inc(Offset, Chunk);
  end;
end;

function TTLS12Server.Recv(var ABuffer; ACount: LongInt): LongInt;
var
  Rec: TTLSRecord;
  Plain: TBytes;
  Alert: TTLSAlert;
  Avail, ToCopy: LongInt;
begin
  if not FHandshakeDone then
    raise ETLS12Error.Create(
      'TLS 1.2 server: Recv before handshake complete');
  if ACount <= 0 then
    Exit(0);
  {The closure is remembered, so a caller that keeps polling after close_notify
    sees a stable end of stream instead of blocking on a transcript that will
    never grow again.}
  if FPeerClosed then
    Exit(0);

  Result := 0;
  while True do
  begin
    {Plaintext of an earlier record may still be pending when the caller asks
      for fewer bytes than that record carried.}
    Avail := Length(FRecvBuf) - FRecvPos;
    if Avail > 0 then
    begin
      ToCopy := Avail;
      if ToCopy > ACount then
        ToCopy := ACount;
      Move(FRecvBuf[FRecvPos], ABuffer, ToCopy);
      Inc(FRecvPos, ToCopy);
      if FRecvPos >= Length(FRecvBuf) then
      begin
        FRecvBuf := nil;
        FRecvPos := 0;
      end;
      Exit(ToCopy);
    end;

    {The transport blocks until a record arrives, reaches EOF or times out. A
      timeout (TLSTransportError) or a closed connection is reported as end of
      stream: returning 0 keeps a polling caller from seeing a protocol error
      where nothing was actually corrupted, and the sequence counter is not
      touched because no record was consumed.}
    try
      Rec := ReadTLSRecord(FTransport);
    except
      on E: ETLS12Error do
        Exit(0);
    end;

    case Rec.ContentType of
      ctApplicationData:
        begin
          if not TLSAEADDecryptFragment(FAEADMode, FClientWriteKey,
            FClientWriteIV, FClientSeq, Rec.ContentType, Rec.Version,
            Rec.Fragment, Plain) then
            raise ETLS12Error.Create(
              'TLS 1.2 server: failed to decrypt client application data');
          Inc(FClientSeq);
          if Length(Plain) = 0 then
            Continue;
          {Keep whatever the caller does not take now for the next call.}
          if Length(FRecvBuf) = 0 then
          begin
            FRecvBuf := Plain;
            FRecvPos := 0;
          end
          else
          begin
            SetLength(FRecvBuf, Length(FRecvBuf) + Length(Plain));
            Move(Plain[0], FRecvBuf[Length(FRecvBuf) - Length(Plain)],
              Length(Plain));
          end;
          Avail := Length(FRecvBuf) - FRecvPos;
          ToCopy := Avail;
          if ToCopy > ACount then
            ToCopy := ACount;
          Move(FRecvBuf[FRecvPos], ABuffer, ToCopy);
          Inc(FRecvPos, ToCopy);
          if FRecvPos >= Length(FRecvBuf) then
          begin
            FRecvBuf := nil;
            FRecvPos := 0;
          end;
          Exit(ToCopy);
        end;
      ctAlert:
        begin
          {After the handshake alerts are protected like application data
            (RFC 5246, 6.2.3), so the fragment is decrypted before decoding.}
          if not TLSAEADDecryptFragment(FAEADMode, FClientWriteKey,
            FClientWriteIV, FClientSeq, Rec.ContentType, Rec.Version,
            Rec.Fragment, Plain) then
            raise ETLS12Error.Create(
              'TLS 1.2 server: failed to decrypt client alert');
          Inc(FClientSeq);
          Alert := DecodeTLSAlert(Plain);
          {close_notify ends the byte stream without an error; the caller sees
            the same 0 as for a transport EOF (RFC 5246, 7.2.1). The closure is
            recorded so later calls return 0 at once and Send refuses.}
          if Alert.Description = adCloseNotify then
          begin
            FPeerClosed := True;
            Exit(0);
          end;
          if TLS12AlertIsFatal(Alert) then
            raise ETLS12Error.CreateFmt(
              'TLS 1.2 server: fatal alert from client: %s',
              [TLSAlertDescriptionName(Alert.Description)]);
          {A warning alert that is not close_notify carries no data: keep
            reading.}
          Continue;
        end;
      ctChangeCipherSpec:
        raise ETLS12Error.Create(
          'TLS 1.2 server: unexpected ChangeCipherSpec after handshake');
      ctHandshake:
        raise ETLS12Error.Create(
          'TLS 1.2 server: unexpected handshake message after handshake');
    else
      raise ETLS12Error.CreateFmt(
        'TLS 1.2 server: unexpected record type %d after handshake',
        [Ord(Rec.ContentType)]);
    end;
  end;
end;

end.
