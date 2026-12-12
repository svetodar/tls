{ SPDX-License-Identifier: Apache-2.0 }
unit tls.tls13server;

{TLS 1.3 server (RFC 8446) for task 23
  (docs/tasks/23-tls13-server.md), stage S3 of docs/plan-server.md.

  Milestone H. Layer 3: builds on the TLS 1.3 client unit `tls.tls13`
  (HKDF key schedule, key_share, record protection, CertificateVerify and
  Finished helpers), on `tls.tls12` (ITLSTransport, record layer, handshake
  framing, AEAD and the shared X.509 helpers) and on `tls.privkey` for the
  server certificate keys.

  Scope: the server side of the 1-RTT TLS 1.3 handshake over the abstract
  `ITLSTransport` — no socket or file access here (the listener lives in
  layer 4). AEAD only: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and
  TLS_CHACHA20_POLY1305_SHA256, over the X25519, P-256 and P-384 groups.
  HelloRetryRequest, PSK resumption, 0-RTT/early data, post-handshake
  KeyUpdate/NewSessionTicket and client certificates are out of scope and
  must be rejected loudly rather than silently ignored.

  Version negotiation: `Accept` parses the ClientHello and selects TLS 1.3
  when supported_versions offers 0x0304. Without that offer the caller can
  supply a `TLS12Fallback` server that receives the recorded ClientHello
  and completes the TLS 1.2 handshake (task 22); with no fallback the
  ClientHello is refused with a fatal `protocol_version` alert.

  This unit is filled in by the subsequent steps of task 23: the
  ServerHello/EncryptedExtensions/Certificate/CertificateVerify/Finished
  builders, the suite/group/signature-scheme selectors and TTLS13Server
  itself (Accept/Send/Recv/Shutdown/Close). }

{$mode objfpc}{$H+}

interface

uses
  SysUtils, tls.bn, tls.ec, tls.rsa, tls.privkey,
  tls.hmac, tls.rand, tls.tls12, tls.tls13,
  tls.tls12server;

{--- ClientHello (RFC 8446, 4.1.2) --------------------------------------- }

type
  { Versions offered in the ClientHello supported_versions extension
    (RFC 8446, 4.2.1), kept in wire order. }
  TTLS13ProtocolVersions = array of Word;

  { A ClientHello as received and parsed by the server (RFC 8446, 4.1.2):

      ProtocolVersion legacy_version = 0x0303;
      Random random;
      opaque legacy_session_id<0..32>;
      CipherSuite cipher_suites<2..2^16-2>;
      opaque legacy_compression_methods<1..2^8-1>;
      Extension extensions<8..2^16-1>;

    Extensions are kept verbatim, so extensions that this server does not
    understand stay visible to the caller instead of being dropped. The
    derived fields are the ones the TLS 1.3 server needs for version
    negotiation and for building its flight.

    LegacyVersion and LegacyCompressionMethods are recorded but not
    checked here: a ClientHello without a TLS 1.3 offer goes to the TLS 1.2
    fallback (task 22), which does its own version checks, so the TLS 1.3
    specific requirements (legacy_version 0x0303, a single zero compression
    method) are enforced by CheckTLS13ServerClientHello, which only runs on
    the TLS 1.3 path. Grammar violations — truncation, a length prefix that
    does not match, a duplicated extension — are rejected with ETLS13Error
    straight away. }
  TTLS13ServerClientHello = record
    LegacyVersion: Word;                    { raw client_version }
    Random: TBytes;                         { 32 bytes }
    LegacySessionID: TBytes;                { 0..32 bytes }
    CipherSuites: TTLSCipherSuites;         { offered suites, wire order }
    LegacyCompressionMethods: TBytes;       { raw vector, 1..255 bytes }
    Extensions: TTLSExtensions;             { possibly nil, raw data }
    ServerName: string;                     { SNI host_name, '' when absent }
    SupportedVersions: TTLS13ProtocolVersions; { empty when the ext is absent }
    OffersTLS13: Boolean;                   { supported_versions has 0x0304 }
    SupportedGroups: TTLSNamedGroups;       { empty when the ext is absent }
    SignatureSchemes: TTLSSignatureSchemes; { empty when the ext is absent }
    HasKeyShare: Boolean;                   { key_share extension present }
    KeyShares: TTLS13KeyShareEntries;       { client_shares, wire order }
    HasPreSharedKey: Boolean;               { pre_shared_key present (PSK is
                                              out of scope, see Accept) }
    HasEarlyData: Boolean;                  { early_data present (0-RTT is
                                              out of scope, see Accept) }
  end;

{ Parses the payload of a ClientHello key_share extension (RFC 8446,
  4.2.8):

      KeyShareEntry client_shares<0..2^16-1>;

  Raises ETLS13Error when the two-byte vector length is missing or does not
  match the bytes that follow, when an entry is truncated, has an empty
  key_exchange, or declares a group that an earlier entry already offered
  (RFC 8446, 4.2.8: a client MUST NOT offer a group twice). The group
  values themselves are not restricted here: an unsupported group is a
  selection problem, not a syntax one. An empty client_shares vector is
  legal on the wire (a client may ask the server to choose the group, which
  would take a HelloRetryRequest — not supported, see the unit comment). }
function ParseTLS13ClientShares(const AData: TBytes): TTLS13KeyShareEntries;

{ Extracts client_shares from a raw ClientHello extension list. Returns
  False when the key_share extension is absent (AKeyShares is nil then);
  a malformed extension raises ETLS13Error through
  ParseTLS13ClientShares. }
function TLS13ServerClientShares(const AExtensions: TTLSExtensions;
  out AKeyShares: TTLS13KeyShareEntries): Boolean;

{ Parses the payload of a ClientHello supported_versions extension
  (RFC 8446, 4.2.1):

      ProtocolVersion versions<2..254>;

  Raises ETLS13Error when the one-byte vector length is missing or does not
  match the bytes that follow, when the vector is shorter than two bytes,
  is not a whole number of versions, or repeats a version. }
function ParseTLS13ProtocolVersions(const AData: TBytes): TTLS13ProtocolVersions;

{ Parses the ClientHello body (the handshake header is not included) and
  derives the fields the server needs. Raises ETLS13Error for any grammar
  violation; see TTLS13ServerClientHello for what is deliberately left to
  version/suite selection. }
function ParseTLS13ServerClientHello(
  const AData: TBytes): TTLS13ServerClientHello;

{ Parses a handshake message, requiring it to be a ClientHello
  (htClientHello) with a well-formed body. }
function ParseTLS13ServerClientHelloMessage(
  const AMsg: TTLSHandshakeMessage): TTLS13ServerClientHello;

{--- Negotiation: cipher suite, group, signature scheme ------------------ }

type
  { The certificate key algorithm configured on the server. It decides
    which CertificateVerify signature schemes are usable: an RSA key signs
    with RSA-PSS/SHA-256 only (RFC 8446, 4.2.3 forbids rsa_pkcs1_* in
    CertificateVerify, and RSA-PSS with SHA-256 is the only RSA signature
    this implementation produces), an EC key with the scheme that names its
    own curve. }
  TTLS13ServerKeyAlgorithm = (tkaRSA, tkaECDSA);

{--- Cipher suite (RFC 8446, 4.1.3 and B.4) ------------------------------ }

{ Server preference order of the TLS 1.3 cipher suites this server can
  complete: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
  TLS_CHACHA20_POLY1305_SHA256. AES-128-GCM comes first because it is the
  cheapest suite with an adequate security level and the one RFC 8446,
  9.2 requires every implementation to support; ChaCha20-Poly1305 is last
  because it only wins on hosts without AES hardware. }
function TLS13ServerCipherSuites: TTLSCipherSuites;

{ Selects one cipher suite from the client's offer (RFC 8446, 4.1.3: the
  client supplies the set, the server picks from it).

  The selector walks TLS13ServerCipherSuites and returns the first suite
  the client actually offered, so an offer containing all three resolves
  to TLS_AES_128_GCM_SHA256 whatever the client's own order was. Anything
  outside the three AEAD suites of RFC 8446, B.4 — every pre-TLS 1.3
  suite, CBC and static-RSA suites, and the signalling values
  TLS_EMPTY_RENEGOTIATION_INFO_SCSV/TLS_FALLBACK_SCSV — is never selected,
  whatever its position in the offer.

  An empty offer and an offer without a single mutually supported suite
  raise ETLS13Error; the message lists the offered suites by wire name
  (hex for unknown values) so the refusal is actionable. The caller turns
  that error into a handshake_failure alert. }
function SelectTLS13ServerCipherSuite(
  const AOffered: TTLSCipherSuites): TTLSCipherSuite;

{--- Named group and client key_share (RFC 8446, 4.2.7, 4.2.8) ---------- }

{ Server preference order of the named groups this server can use for
  (EC)DHE: X25519, secp256r1, secp384r1 — exactly the groups
  tls.tls13's TLS13GroupSupported/TLS13KeyShareGenerate implement. X25519
  comes first because it is the cheapest group with an adequate security
  level; the NIST curves follow for clients without it. }
function TLS13ServerGroups: TTLSNamedGroups;

{ Checks the ClientHello requirements that only apply once the client has
  offered TLS 1.3 in supported_versions, and that the parser therefore
  cannot enforce (a lower-version ClientHello has to reach the TLS 1.2
  fallback unharmed):

    - legacy_version must be 0x0303 (RFC 8446, 4.1.2: TLS 1.3 clients keep
      the legacy field at 0x0303 and negotiate the real version in
      supported_versions);
    - legacy_compression_methods must be exactly one method, zero
      (RFC 8446, 4.1.2);
    - the extensions block must be present at all: supported_versions,
      supported_groups, signature_algorithms and key_share all live there.

  Raises ETLS13Error on any violation. Whether supported_versions is
  present is the caller's version decision, and the presence and content
  of the individual extensions is the business of the selectors below and
  of Accept. }
procedure CheckTLS13ServerClientHello(
  const AClientHello: TTLS13ServerClientHello);

{ Selects the client KeyShareEntry the server answers with, i.e. the
  (EC)DHE group of the handshake (RFC 8446, 4.2.8).

  The whole client_shares vector is validated before anything is selected:

    - key_share must be present and carry at least one entry. A missing
      or empty client_shares is exactly the HelloRetryRequest case, which
      is out of scope, so it raises ETLS13Error instead of continuing
      silently;
    - every share must name a group that the client's supported_groups
      extension lists, when that extension is present (RFC 8446, 4.2.8: a
      client MUST NOT offer a share for a group it did not announce);
    - every share for a group this server implements must already have the
      wire shape of that group: 32 bytes of X25519, a 65-byte uncompressed
      P-256 point, a 97-byte uncompressed P-384 point. The point itself is
      validated when the shared secret is computed (TLS13KeyShareSecret),
      which is the only place that can reject an off-curve or low-order
      value.

  Selection then follows APreferredGroups: the first group of that list
  for which the client sent a share wins. A group in APreferredGroups that
  this implementation cannot generate a key pair for is a configuration
  error and raises ETLS13Error before any selection; shares for groups the
  server does not implement are skipped instead, because a client is free
  to offer more than one server supports.

  Raises ETLS13Error when no preferred group has a client share: that is
  the HelloRetryRequest case, and the message names the groups of both
  sides. }
function SelectTLS13ServerKeyShare(
  const AClientHello: TTLS13ServerClientHello;
  const APreferredGroups: TTLSNamedGroups): TTLS13KeyShareEntry; overload;

{ Same with the server preference order TLS13ServerGroups. }
function SelectTLS13ServerKeyShare(
  const AClientHello: TTLS13ServerClientHello): TTLS13KeyShareEntry; overload;

{--- Signature scheme (RFC 8446, 4.2.3, 4.4.3) -------------------------- }

{ Server preference order of the CertificateVerify signature schemes
  usable with a certificate key algorithm.

  tkaRSA: rsa_pss_rsae_sha256 only — the RSA-PSS-SHA256 signature
  TRSAKey.SignPSS produces, and the only RSA scheme RFC 8446, 4.2.3
  permits in CertificateVerify.

  tkaECDSA: ecdsa_secp256r1_sha256, then ecdsa_secp384r1_sha384 — the two
  curves TECPrivateKey implements, P-256 first as the cheaper one.

  This is a preference list only: which scheme actually wins also depends
  on the key's curve (an ECDSA scheme is tied to the curve) and on what
  the client offered — see the selectors below. }
function TLS13ServerSignatureSchemes(
  AKeyAlgorithm: TTLS13ServerKeyAlgorithm): TTLSSignatureSchemes;

{ Selects the CertificateVerify signature scheme for an RSA server key
  from the client's signature_algorithms extension (RFC 8446, 4.2.3).

  TLS 1.3 makes signature_algorithms mandatory and keeps rsa_pkcs1_* out
  of CertificateVerify, so the only acceptable answer is
  rsa_pss_rsae_sha256. rsa_pss_pss_*, Ed25519, ECDSA and the legacy
  PKCS#1 v1.5 schemes are refused here rather than negotiated and left
  unsigned later.

  A nil key, a key without modulus or private exponent (it cannot sign)
  and a client offer without rsa_pss_rsae_sha256 — including the empty
  offer of a ClientHello without signature_algorithms — raise ETLS13Error.
  The message names what the client did offer. }
function SelectTLS13ServerSignatureScheme(const AKey: TRSAKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme; overload;

{ Selects the CertificateVerify signature scheme for an EC server key.

  TECPrivateKey.Sign hashes with the curve's own hash and RFC 8446, 4.4.3
  ties an ECDSA scheme to the curve: P-256 only pairs with
  ecdsa_secp256r1_sha256, P-384 only with ecdsa_secp384r1_sha384. The
  selector therefore has no freedom of preference — it returns that single
  scheme when the client offered it.

  A nil key, a key without private scalar, a key on another curve, an
  empty signature_algorithms extension and an offer without the key's
  scheme all raise ETLS13Error. }
function SelectTLS13ServerSignatureScheme(const AKey: TECPrivateKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme; overload;

{--- ServerHello builder (RFC 8446, 4.1.3) ------------------------------- }

const
  { Random of a ServerHello (RFC 8446, 4.1.3): 32 bytes. Every value is a
    valid random except the HelloRetryRequest sentinel, which the builder
    below never emits. }
  TLS13ServerRandomLen = 32;

type
  { Everything the server puts into a ServerHello:

      ProtocolVersion legacy_version = 0x0303;
      Random random;
      opaque legacy_session_id_echo<0..32>;
      CipherSuite cipher_suite;
      uint8 legacy_compression_method = 0;
      Extension extensions<6..2^16-1>;

    LegacySessionID is echoed verbatim from the ClientHello: RFC 8446,
    4.1.3 requires the echo, and the D.4 compatibility mode depends on it.
    An empty client value echoes an empty field. Random may be nil, in
    which case the builder draws 32 fresh bytes from tls.rand.

    CipherSuite and KeyShare carry the two selections of the handshake —
    the suite from SelectTLS13ServerCipherSuite and, for the group chosen
    by SelectTLS13ServerKeyShare, the public half of the ephemeral key pair
    generated with TLS13KeyShareGenerate.

    legacy_version, the single zero legacy_compression_method and the
    extension list are deliberately not caller-settable: they are fixed or
    derived from the other fields, so exposing them could only produce a
    message no TLS 1.3 peer accepts. }
  TTLS13ServerHelloParams = record
    LegacySessionID: TBytes;        { echo of the ClientHello, 0..32 bytes }
    Random: TBytes;                 { nil — 32 fresh random bytes }
    CipherSuite: TTLSCipherSuite;   { a TLS 1.3 AEAD suite (RFC 8446, B.4) }
    KeyShare: TTLS13KeyShareEntry;  { group + server_share key_exchange }
  end;

{ supported_versions (RFC 8446, 4.2.1) as it appears in a ServerHello: the
  selected version on its own, without the client-side list length:

      ProtocolVersion selected_version;

  serialized as two big-endian bytes. Only TLS 1.3 (0x0304) can be selected:
  a ClientHello without a TLS 1.3 offer goes to the TLS 1.2 fallback instead
  of being answered with a ServerHello, so any other value would contradict
  the handshake and raises ETLS13Error. }
function EncodeTLS13ServerSupportedVersionsExtension(
  ASelectedVersion: Word): TTLSExtension;

{ key_share (RFC 8446, 4.2.8) as it appears in a ServerHello: exactly one
  server_share entry.

  Raises ETLS13Error when the group is not one this server implements, and
  when key_exchange does not have the wire size of that group (32 bytes for
  x25519, 65 for an uncompressed P-256 point, 97 for P-384) — a mismatched
  share would otherwise be rejected by the peer only after the whole flight
  had been sent. }
function EncodeTLS13ServerKeyShareExtension(
  const AEntry: TTLS13KeyShareEntry): TTLSExtension;

{ Extension list of a ServerHello: supported_versions (selecting 0x0304)
  followed by key_share, the only two extensions a 1-RTT (EC)DHE
  ServerHello carries here. pre_shared_key and early_data are never
  emitted: PSK resumption and 0-RTT are out of scope, and a client reads
  either of them as accepted resumption. }
function BuildTLS13ServerHelloExtensions(
  const AParams: TTLS13ServerHelloParams): TTLSExtensions;

{ ServerHello body (RFC 8446, 4.1.3) without the handshake header.

  Validates the parameters before anything is encoded: a random of the
  wrong length or the HelloRetryRequest sentinel (RFC 8446, 4.1.3 — a
  client would read the message as an HRR and stop), a legacy_session_id
  longer than 32 bytes, and a cipher suite outside the three AEAD suites of
  RFC 8446, B.4 all raise ETLS13Error. A nil Random is replaced with 32
  fresh bytes from tls.rand. }
function BuildTLS13ServerHelloBody(
  const AParams: TTLS13ServerHelloParams): TBytes;

{ Complete ServerHello handshake message: header (htServerHello) plus body,
  ready to be written as a plaintext handshake record. }
function BuildTLS13ServerHello(
  const AParams: TTLS13ServerHelloParams): TBytes;

{--- EncryptedExtensions builder (RFC 8446, 4.3.1) ----------------------- }

type
  { Everything the server puts into an EncryptedExtensions:

      Extension extensions<0..2^16-1>;

    AcknowledgeServerName requests the empty server_name extension that
    confirms the SNI the client sent (RFC 6066, 3; RFC 8446, 4.2 lists
    server_name as a ClientHello/EncryptedExtensions extension). It must
    only be set when the ClientHello actually carried server_name, which
    Accept knows from TTLS13ServerClientHello.ServerName: acknowledging a
    name the client never offered is a handshake error.

    Nothing else is emitted. ALPN, max_fragment_length and the remaining
    EncryptedExtensions extensions are out of scope, and acknowledging a
    capability the client did not offer (PSK resumption, 0-RTT, an HRR
    cookie) would be a protocol violation. }
  TTLS13ServerEncryptedExtensionsParams = record
    AcknowledgeServerName: Boolean; { ClientHello carried server_name }
  end;

{ Extension list of an EncryptedExtensions: the empty server_name
  acknowledgement when AcknowledgeServerName is set, otherwise empty.

  RFC 8446, 4.3.1 restricts the message to extensions the client offered
  and to those defined for it; server_name is the only one this server ever
  sends, and it is sent empty (RFC 6066, 3). }
function BuildTLS13ServerEncryptedExtensionsList(
  const AParams: TTLS13ServerEncryptedExtensionsParams): TTLSExtensions;

{ EncryptedExtensions body (RFC 8446, 4.3.1) without the handshake header.
  The two-byte extension-list length prefix is always present, so the body
  of a message without extensions is exactly `00 00`. }
function BuildTLS13ServerEncryptedExtensionsBody(
  const AParams: TTLS13ServerEncryptedExtensionsParams): TBytes;

{ Complete EncryptedExtensions handshake message: header
  (htEncryptedExtensions) plus body, ready to be protected with the server
  handshake traffic keys as a handshake record. }
function BuildTLS13ServerEncryptedExtensions(
  const AParams: TTLS13ServerEncryptedExtensionsParams): TBytes;

{--- Certificate builder (RFC 8446, 4.4.2) -------------------------------- }

{ Builds the body of the server Certificate message (RFC 8446, 4.4.2):

      opaque certificate_request_context<0..2^8-1>;
      CertificateEntry certificate_list<0..2^24-1>;

      struct CertificateEntry
          opaque cert_data<1..2^24-1>;
          Extension extensions<0..2^16-1>;
      end;

  Entries are written from the leaf (index 0) to the root, in the same order
  as the TLS 1.2 certificate_list (RFC 5246, 7.4.2), so the configured chain
  can be handed over unchanged. certificate_request_context is always empty:
  a server only sends this message in response to a ClientHello, never in
  response to a CertificateRequest (client certificates are out of scope).

  Every entry's extension vector is emitted empty. OCSP stapling and
  signed_certificate_timestamp are out of scope (AGENTS.md), and RFC 8446,
  4.4.2 only allows entry extensions that the client asked for, so there is
  nothing legitimate to put there.

  An empty chain, an empty certificate, a certificate or certificate_list
  longer than their 3-byte wire limit, or a body that would not fit the
  24-bit handshake length raises ETLS13Error. }
function BuildTLS13ServerCertificateBody(
  const ACertificates: TTLSCertificateEntries): TBytes;

{ Complete Certificate handshake message: header (htCertificate) plus body,
  ready to be protected with the server handshake traffic keys as a handshake
  record. }
function BuildTLS13ServerCertificate(
  const ACertificates: TTLSCertificateEntries): TBytes;
{--- CertificateVerify signing (RFC 8446, 4.4.3) -------------------------- }

{ Signs the CertificateVerify content AContent with an RSA private key and
  returns the signature in wire form.

  AContent is exactly what TLS13CertificateVerifyContent builds (the 64
  spaces, the context string, the separator and
  Transcript-Hash(Handshake Context, Certificate)); this function hashes it
  with SHA-256 and applies RSASSA-PSS (RFC 8017, 8.1) with a salt as long as
  the hash, which is what rsa_pss_rsae_sha256 means (RFC 8446, 4.2.3). The
  result is left-padded to the modulus length: TLS carries an RSA signature
  as an opaque vector the size of the key (RFC 8446, 4.4.3).

  Only rsa_pss_rsae_sha256 is accepted. Every other scheme — the legacy
  rsa_pkcs1_* used by TLS 1.2, rsa_pss_pss_*, ECDSA, Ed25519 — raises
  ETLS13Error instead of producing a signature the client would reject, and
  so do a nil key, a key without modulus or private exponent (it cannot
  sign) and empty content. Signing failures of the primitive are reported as
  ETLS13Error as well, so the caller never has to catch an exception type
  from a lower layer. }
function SignTLS13ServerCertificateVerify(const AKey: TRSAKey;
  const AContent: TBytes; AScheme: TTLSSignatureScheme): TBytes; overload;

{ Signs the CertificateVerify content AContent with an EC private key and
  returns the DER ECDSA-Sig-Value (RFC 8446, 4.4.3; RFC 3279, 2.2.3).

  TECPrivateKey.Sign hashes AContent with the curve's own hash (SHA-256 on
  P-256, SHA-384 on P-384), and RFC 8446, 4.4.3 ties the ECDSA schemes to
  those exact curves, so AScheme must be ecdsa_secp256r1_sha256 for a P-256
  key and ecdsa_secp384r1_sha384 for a P-384 key. A different scheme would
  silently sign with the wrong hash, so it raises ETLS13Error; the same holds
  for a nil key, a key without private scalar, a key on another curve and
  empty content. }
function SignTLS13ServerCertificateVerify(const AKey: TECPrivateKey;
  const AContent: TBytes; AScheme: TTLSSignatureScheme): TBytes; overload;

{--- CertificateVerify builder (RFC 8446, 4.4.3) ------------------------- }

{ Builds the CertificateVerify body (RFC 8446, 4.4.3):

      SignatureScheme algorithm;
      opaque signature<0..2^16-1>;

  ASignature is the wire form produced by SignTLS13ServerCertificateVerify:
  a modulus-sized RSA-PSS value for rsa_pss_rsae_sha256, a DER
  ECDSA-Sig-Value for the two ECDSA schemes.

  Only the three schemes this server can produce are accepted
  (ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, rsa_pss_rsae_sha256),
  because a body naming any other scheme would be rejected by every TLS 1.3
  peer. An empty signature and one longer than the 2-byte vector limit raise
  ETLS13Error. }
function BuildTLS13ServerCertificateVerifyBody(AScheme: TTLSSignatureScheme;
  const ASignature: TBytes): TBytes;

{ Complete CertificateVerify handshake message: header
  (htCertificateVerify) plus body, ready to be protected with the server
  handshake traffic keys as a handshake record. }
function BuildTLS13ServerCertificateVerify(AScheme: TTLSSignatureScheme;
  const ASignature: TBytes): TBytes; overload;

{ Signs the CertificateVerify content for ATranscriptHash and returns the
  complete CertificateVerify message.

  ATranscriptHash is already Transcript-Hash(Handshake Context,
  Certificate) — the negotiated cipher suite's hash over
  ClientHello..Certificate — and the signed content is built by
  TLS13CertificateVerifyContent with the
  TLS13ContextStringServerCertificateVerify context string (RFC 8446,
  4.4.3). The signature comes from the matching
  SignTLS13ServerCertificateVerify overload, so all its scheme/key checks
  apply here too. }
function BuildTLS13ServerCertificateVerify(const AKey: TRSAKey;
  const ATranscriptHash: TBytes;
  AScheme: TTLSSignatureScheme): TBytes; overload;
function BuildTLS13ServerCertificateVerify(const AKey: TECPrivateKey;
  const ATranscriptHash: TBytes;
  AScheme: TTLSSignatureScheme): TBytes; overload;

{--- Finished builder (RFC 8446, 4.4.4) --------------------------------- }

{ Builds the Finished body the server sends last in its flight (RFC 8446,
  4.4.4):

      verify_data = HMAC(finished_key,
                         Transcript-Hash(Handshake Context, Certificate*,
                                         CertificateVerify*))

  AServerHandshakeTrafficSecret is this connection's
  server_handshake_traffic_secret (HashLen bytes, derived from the
  negotiated cipher suite) and ATranscriptHash is already
  Transcript-Hash(ClientHello..CertificateVerify) — the transcript the
  server Finished covers, with the Finished itself excluded. The result is
  the raw HashLen-byte verify_data, which is exactly the Finished body.

  Only SHA-256 and SHA-384 are accepted: those are the hashes of the three
  TLS 1.3 cipher suites this server offers (RFC 8446, B.4), so any other
  schedule would produce verify_data no peer can check. A transcript hash
  whose length does not match AHash raises ETLS13Error as well, and the
  traffic-secret length is validated by TLS13VerifyDataFromHash. }
function BuildTLS13ServerFinishedBody(AHash: THashKind;
  const AServerHandshakeTrafficSecret, ATranscriptHash: TBytes): TBytes;

{ Complete Finished handshake message: header (htFinished) plus body, ready
  to be protected with the server handshake traffic keys as a handshake
  record. }
function BuildTLS13ServerFinished(AHash: THashKind;
  const AServerHandshakeTrafficSecret, ATranscriptHash: TBytes): TBytes;

{--- Record sequence numbers (RFC 8446, 5.5) ----------------------------- }

{ Checks that ASeq can still be used for the next record of its key set
  (RFC 8446, 5.5): a 64-bit record sequence number increments with every
  record and MUST NOT wrap. This server has no KeyUpdate (out of scope), so
  it cannot switch to a fresh key set before the wrap and has to abort while
  the last record is still unwritten. TLS13Server uses the highest QWord as
  the reserved value, so the check refuses ASeq once it reaches High(QWord);
  every smaller value is still usable.

  AKeySet names the key set in the error ('client handshake',
  'server application', …), which is what makes a refused counter
  actionable. Raises ETLS13Error when the counter is exhausted. Exposed
  next to the builders so the boundary can be pinned by a test without
  driving 2^64 records through a connection. }
procedure CheckTLS13ServerRecordSequenceNumber(ASeq: QWord;
  const AKeySet: string);

{--- TTLS13Server -------------------------------------------------------- }

type
  { TLS 1.3 server (RFC 8446), the server counterpart of TTLS13Client: runs
    the 1-RTT handshake over ITLSTransport as the server side and then
    exchanges application data over the encrypted channel.

    Configuration is a certificate chain plus exactly one private key, set
    before Accept: SetRSACredentials for an rsa_pss_rsae_sha256 signature,
    SetECDSACredentials for ecdsa_secp256r1_sha256/ecdsa_secp384r1_sha384.
    The library never reads a key from a file or writes one anywhere: the
    caller imports it (tls.privkey) and hands the object over. The server
    takes ownership of that object and frees it in Destroy or when another
    credential set replaces it, so the caller must not free it afterwards.
    The certificate chain is copied (leaf first), so the caller keeps
    ownership of its own buffers.

    The object is single-use: one Accept() per instance. Only the three AEAD
    cipher suites of RFC 8446, B.4 over the X25519/P-256/P-384 groups are
    served; PSK resumption, 0-RTT, HelloRetryRequest, client certificates and
    post-handshake KeyUpdate/NewSessionTicket are out of scope and are
    rejected loudly. }
  TTLS13Server = class
  private
    {Configured credentials. The chain is owned through the managed dynamic
      array, the key objects are owned outright; ReleaseCredentials drops
      all three.}
    FCertificates: TTLSCertificateEntries;
    FRSAKey: TRSAKey;
    FECKey: TECPrivateKey;
    {Handshake state. The transport is borrowed from the caller, the
      handshake buffer owns the bytes of the messages received so far and
      its transcript (header||body of every message in order) is the one
      the key schedule and the Finished are computed over.}
    FTransport: ITLSTransport;
    FBuffer: TTLSHandshakeBuffer;
    FConnected: Boolean;
    FHandshakeDone: Boolean;
    FStarted: Boolean;
    {Version negotiation (RFC 8446, 4.2.1): the caller-configured, caller-owned
      TLS 1.2 server that finishes the handshake when the ClientHello does not
      offer 0x0304, and whether this connection took that path. The fallback
      object is borrowed, never freed by this unit, so one private-key object
      stays with each server.}
    FTLS12Fallback: TTLS12Server;
    FFallbackUsed: Boolean;
    {Negotiated parameters: the suite and the handshake hash it selects, the
      parsed ClientHello (SNI, extensions and client shares), the group the
      server answered with, its ephemeral key pair and the CertificateVerify
      scheme. The ephemeral pair is freed by ReleaseEphemeralKey.}
    FCipherSuite: TTLSCipherSuite;
    FHashKind: THashKind;
    FClientHello: TTLS13ServerClientHello;
    FGroup: TTLSNamedGroup;
    FEphemeral: TTLS13KeyShare;
    FSignatureScheme: TTLSSignatureScheme;
    {Key schedule (RFC 8446, 7.1) and the four record key sets. The
      handshake secrets protect the server flight and the client Finished;
      the application secrets take over once the handshake completes.}
    FHandshakeSecret: TBytes;
    FMasterSecret: TBytes;
    FClientHandshakeTrafficSecret: TBytes;
    FServerHandshakeTrafficSecret: TBytes;
    FClientApplicationTrafficSecret: TBytes;
    FServerApplicationTrafficSecret: TBytes;
    FClientHandshakeKeys: TTLS13RecordKeys;
    FServerHandshakeKeys: TTLS13RecordKeys;
    FClientApplicationKeys: TTLS13RecordKeys;
    FServerApplicationKeys: TTLS13RecordKeys;
    {One record counter per key set (RFC 8446, 5.3); both start at zero when
      a key set is installed. CheckRecordSequenceNumber keeps an incremented
      counter from ever wrapping (RFC 8446, 5.5).}
    FClientSeq: QWord;
    FServerSeq: QWord;
    {Plaintext already decrypted from the latest client application-data
      record but not yet handed to the caller, and the read position in it.}
    FRecvBuf: TBytes;
    FRecvPos: Integer;
    {Whether the client already sent close_notify.}
    FPeerClosed: Boolean;
    {Whether the plaintext ServerHello is already on the wire. From that
      point on the peer expects every further record to be protected
      (RFC 8446, 5), so a failure between the ServerHello and the derivation
      of the handshake keys has no safe alert path and must not emit a
      plaintext alert into an encrypted stream.}
    FServerHelloSent: Boolean;
    {Whether a fatal alert was already written for this connection. A fatal
      alert closes the connection (RFC 8446, 6), so a second one would only
      confuse the peer; this keeps the refusal path idempotent.}
    FFatalAlertSent: Boolean;
    {Ownership bookkeeping for the read-only credential properties.}
    function GetCertificateCount: Integer;
    function GetHasRSACredentials: Boolean;
    function GetHasECDSACredentials: Boolean;
    {The connection-level read-only properties: handshake completion, the
      two negotiated selections, and the plaintext still buffered from the
      last client record.}
    function GetHandshakeDone: Boolean;
    function GetCipherSuite: TTLSCipherSuite;
    function GetNegotiatedGroup: TTLSNamedGroup;
    function GetSignatureScheme: TTLSSignatureScheme;
    function GetPendingBytes: LongInt;
    {Refuses a record whose sequence number would be the last one of its key
      set (RFC 8446, 5.5): a 64-bit sequence number must never wrap, and this
      server has no KeyUpdate to switch to a fresh key set, so the connection
      has to fail instead of reusing a nonce. AKeySet names the key set in
      the error ('client handshake', 'server application', …).}
    procedure CheckRecordSequenceNumber(ASeq: QWord; const AKeySet: string);
    {Drops everything that belongs to one connection — the transport
      reference, both completion flags, the parsed ClientHello, the
      transcript, the ephemeral key pair and the whole key schedule with its
      counters and buffered plaintext — while keeping the configured
      credentials. Calling it twice is harmless, which is what makes
      Shutdown, Close and Destroy compose.}
    procedure ResetConnection;
    {Drops the chain and frees the key object the server owns. Used by the
      credential setters and by Destroy; the fields are nil/short afterwards,
      so a second call is harmless.}
    procedure ReleaseCredentials;
    {Frees the ephemeral (EC)DHE key pair of the current handshake. A second
      call is harmless.}
    procedure ReleaseEphemeralKey;
    {Drops every secret and record key set of the current session. A second
      call is harmless.}
    procedure ReleaseSecrets;
    {Writes one alert record at the protection level of the current state:
      plaintext before the ServerHello, protected with the server application
      keys once the server Finished is on the wire (the client switches its
      read keys there, RFC 8446, 7.1) and with the server handshake keys
      before that (RFC 8446, 5: after a key change every record — alerts
      included — is protected). A protected alert consumes one server sequence
      number of the key set it uses (RFC 8446, 5.3) and is limited by the
      ciphertext record size. A no-op while the ServerHello is on the wire but
      its handshake keys are not derived yet, because neither a plaintext nor a
      protected alert would be readable there. Transport failures are the
      caller's to handle.}
    procedure WriteAlert(ALevel: TTLSAlertLevel;
      ADescription: TTLSAlertDescription);
    {Writes a fatal alert at the protection level WriteAlert picks — plaintext
      during version negotiation, protected once the handshake keys or the
      application keys exist. Best-effort and one-shot: a second fatal alert is
      never written (RFC 8446, 6) and a failed write never replaces the error
      that aborted the connection.}
    procedure SendFailureAlert(ADescription: TTLSAlertDescription);
    {Reads one plaintext record into the handshake buffer, handling the
      legacy change_cipher_spec of Appendix D.4 and reporting a peer alert
      as an ETLS13Error.}
    procedure ReadPlaintextHandshakeRecord;
    {Next plaintext handshake message; reads records until one is complete.}
    function NextPlaintextHandshakeMessage: TTLSHandshakeMessage;
    {Reads and parses the first ClientHello (RFC 8446, 4.1.2) and reports
      whether its supported_versions extension offers TLS 1.3 (0x0304). The
      bytes are consumed through the recording transport wrapper installed by
      Accept, so the TLS 1.2 fallback can replay them verbatim.}
    function ReadClientHello: Boolean;
    {Hands the recorded ClientHello to the caller-configured TLS 1.2 server,
      which then finishes the handshake on the same transport (RFC 8446,
      4.2.1/4.2.10). Without a fallback the ClientHello is refused with a
      plaintext fatal protocol_version alert and ETLS13Error.}
    procedure UseTLS12Fallback;
    {Negotiates the suite, group and signature scheme, answers with the
      plaintext ServerHello and derives the handshake traffic secrets
      (RFC 8446, 4.1.3/4.2.8/7.1). The ClientHello has been parsed already.}
    procedure NegotiateAndSendServerHello;
    {Protects AMessage — one complete handshake message — as a TLS 1.3
      handshake record under the server handshake keys, writes it and
      consumes one sequence number of that key set (RFC 8446, 5.2/5.3).}
    procedure WriteProtectedHandshake(const AMessage: TBytes);
    {Wraps AType||ABody as a handshake message, appends it to the transcript
      and sends it with WriteProtectedHandshake. The transcript must hold
      every handshake message in order, the ones this side sends included:
      the Finished and both application traffic secrets are computed over
      it.}
    procedure SendProtectedHandshakeMessage(AType: TTLSHandshakeType;
      const ABody: TBytes);
    {Sends EncryptedExtensions, Certificate, CertificateVerify and Finished
      under the server handshake keys (RFC 8446, 4.3.1/4.4.2/4.4.3/4.4.4),
      extending the transcript after every message: CertificateVerify is
      signed over Transcript-Hash(ClientHello..Certificate) and Finished is
      computed over Transcript-Hash(ClientHello..CertificateVerify). Once the
      Finished is on the wire the application traffic secrets are derived from
      the transcript through it (RFC 8446, 7.1).}
    procedure SendServerFlight;
    {Reads one protected handshake record from the client under the client
      handshake keys: checks the outer type, unprotects the fragment with
      the current client sequence number (advancing it on success), decodes
      the inner plaintext and appends handshake bytes to the buffer. A bare
      compatibility change_cipher_spec is dropped, a peer alert is reported
      as an ETLS13Error, and a bad AEAD tag aborts the handshake
      (RFC 8446, 5.2/5.3, Appendix D.4).}
    procedure ReadProtectedHandshakeRecord;
    {Next protected handshake message; reads records until one is complete.}
    function NextProtectedHandshakeMessage: TTLSHandshakeMessage;
    {Reads the client Finished, the last message under the handshake keys
      (RFC 8446, 4.4.4). Its verify_data covers the transcript through the
      server Finished, so the transcript hash is snapshotted before the
      message is taken; the recomputed verify_data is then compared with
      the received one in constant time, because it is secret-dependent.
      The message enters the transcript only once it has been read. The
      application keys were already derived and installed after the server
      Finished, so a refusal here can still be reported with a protected
      alert the client can decrypt.}
    procedure ReadClientFinished;
    {Derives the application traffic secrets and their record keys from the
      master secret and the transcript hash through the server Finished
      (RFC 8446, 7.1: "c ap traffic"/"s ap traffic"), then resets both
      sequence numbers, because every new key set starts at zero
      (RFC 8446, 5.3). Runs as soon as the server Finished is on the wire:
      the client switches its read keys at that point, so an alert about a
      failed client Finished must already be protected with the application
      keys. No application data is sent before the client Finished has been
      verified (RFC 8446, 4.4.4).}
    procedure DeriveApplicationKeys(const ATranscriptHash: TBytes);
  public
    constructor Create;
    destructor Destroy; override;

    {Installs an RSA certificate chain (DER, leaf first) and the matching RSA
      private key, used for the rsa_pss_rsae_sha256 CertificateVerify
      signature (RFC 8446, 4.4.3). The chain is copied and AKey becomes owned
      by the server. An ECDSA key installed earlier is freed and replaced.

      Every requirement is checked before anything is taken over, so a
      rejected call leaves the previous credentials intact and AKey owned by
      the caller.

      Errors — ETLS13Error: an empty chain, an empty certificate, a nil key,
      a key without modulus or without private exponent (it cannot sign), or
      a modulus too short for an RSASSA-PSS encoding with SHA-256 and a
      32-byte salt (RFC 8017, 9.1.1). }
    procedure SetRSACredentials(const ACertificates: TTLSCertificateEntries;
      const AKey: TRSAKey);

    {Installs an ECDSA certificate chain (DER, leaf first) and the matching
      EC private key (P-256 or P-384), used for the
      ecdsa_secp256r1_sha256/ecdsa_secp384r1_sha384 CertificateVerify
      signature (RFC 8446, 4.4.3). The chain is copied and AKey becomes owned
      by the server. An RSA key installed earlier is freed and replaced.

      The same all-checks-before-ownership rule as SetRSACredentials applies.

      Errors — ETLS13Error: an empty chain, an empty certificate, a nil key,
      a key without private scalar, or a key on a curve without a TLS 1.3
      signature scheme (only P-256 and P-384 are supported). }
    procedure SetECDSACredentials(const ACertificates: TTLSCertificateEntries;
      const AKey: TECPrivateKey);

    {Drops the certificate chain and frees the key object the server owns, so
      a later Accept refuses with "no credentials".}
    procedure ClearCredentials;
    {Runs the server side of a TLS 1.2/TLS 1.3 handshake over ATransport:
      reads the ClientHello and negotiates the version first (RFC 8446,
      4.2.1). A supported_versions offer of 0x0304 selects TLS 1.3 — suite,
      group and CertificateVerify scheme, a plaintext ServerHello, the
      handshake traffic secrets and the protected flight that follows — and is
      never downgraded. Without 0x0304 the recorded ClientHello is replayed to
      the configured TLS12Fallback, which completes the TLS 1.2 handshake, or
      the connection is refused with a fatal protocol_version alert.

      The object is single-use: a second Accept raises ETLS13Error. All
      configuration checks that do not depend on the version run before the
      transport is touched, so a misconfigured server never consumes a
      ClientHello it cannot answer.

      Errors — ETLS13Error: no credentials, a malformed ClientHello, a
      ClientHello without a usable key_share (the HelloRetryRequest case),
      PSK/0-RTT, a TLS 1.2-only ClientHello without a configured fallback, or
      any protocol, cryptographic or verification failure of the TLS 1.3
      handshake. On the fallback path an ETLS12Error from the TLS 1.2 server
      propagates unchanged.}
    procedure Accept(ATransport: ITLSTransport);
    {Encrypts and sends AData as TLS 1.3 application data (RFC 8446, 5.2).

      The data is split into records of at most TLSRecordMaxPayload (2^14)
      plaintext bytes. Each chunk becomes an inner plaintext of type
      application_data, is protected with the server application traffic keys
      and the current server record sequence number, and leaves as a record
      whose outer type is always application_data. The sequence number
      advances once per record (RFC 8446, 5.3). An empty AData sends nothing.

      Errors — ETLS13Error: called before Accept completed the handshake or
      after the client sent close_notify (the write side is closed at that
      point and data would be discarded, RFC 8446, 6), the server application
      record sequence number is exhausted (RFC 8446, 5.5: a wrap is forbidden
      and a KeyUpdate is out of scope), or the transport refused the write
      (timeout, closed connection), which surfaces through the shared record
      layer.}
    procedure Send(const AData: TBytes);

    {Reads at most ACount bytes of application data into ABuffer and returns
      how many bytes were copied (0 when ACount <= 0).

      Records are unprotected with the client application traffic keys and the
      current client record sequence number, which advances once per
      authenticated record. The inner plaintext must be application data or an
      alert; plaintext left over from a record that carried more than ACount
      bytes is kept for the next call, so the byte stream is delivered
      unchanged.

      A return value of 0 means end of stream: the client sent close_notify
      (normal closure) or the transport reached EOF or timed out (Read failed
      with a transport error). A timeout is therefore reported as "nothing
      more to read" instead of raising, and the session state is left
      untouched so the caller may retry or close. After close_notify every
      later call returns 0 without touching the transport, and Send refuses to
      write.

      A legacy change_cipher_spec record is validated and dropped without
      touching the sequence number (RFC 8446, 5, Appendix D.4). An
      unprotected alert after the handshake, a record that fails AEAD
      authentication, a fatal alert (the description is part of the message),
      a post-handshake handshake message (KeyUpdate/NewSessionTicket are out
      of scope) or any unknown outer/inner content type raise ETLS13Error.

      Errors — ETLS13Error: called before Accept completed the handshake, the
      client application record sequence number is exhausted (RFC 8446, 5.5:
      a wrap is forbidden and a KeyUpdate is out of scope), or any of the
      protocol violations listed above.}
    function Recv(var ABuffer; ACount: LongInt): LongInt;


    {Sends close_notify — an encrypted warning alert (RFC 8446, 6) — and then
      releases the session.

      close_notify is protected with the server application traffic keys and
      the current server sequence number, exactly like application data
      (RFC 8446, 5.2/5.3); a peer that reads this connection can therefore
      authenticate it as a well-formed closure instead of a truncated stream.
      Without a completed handshake there is no application write state and
      no TLS stream to close, so no alert is sent and the connection is
      simply dropped.

      The session is released either way — the key schedule and all record
      key sets, the sequence counters, the leftover client plaintext, the
      transcript, the parsed ClientHello and the ephemeral key pair — so a
      second Shutdown, or a Close afterwards, does nothing. The release runs
      even when the transport refuses the alert, which keeps the object free
      of secrets; that transport error (an ETLS12Error from the shared
      record layer) is then re-raised so the caller learns the peer was not
      told.}
    procedure Shutdown;

    {Closes the session without sending close_notify, releasing exactly what
      Shutdown releases. Use it when the peer has already gone away or the
      channel is considered compromised (RFC 8446, 6); a call on an already
      closed object is harmless.}
    procedure Close;

    {Whether the handshake has completed (valid after Accept): the client
      Finished was verified and the application traffic keys are in use.}
    property HandshakeDone: Boolean read GetHandshakeDone;
    {Negotiated cipher suite (valid after Accept).}
    property CipherSuite: TTLSCipherSuite read GetCipherSuite;
    {Named group of the (EC)DHE key exchange the server answered with (valid
      after Accept): X25519, secp256r1 or secp384r1. Read-only, so tests and
      diagnostics can tell which of the client's shares won.}
    property NegotiatedGroup: TTLSNamedGroup read GetNegotiatedGroup;
    {CertificateVerify signature scheme of this handshake (valid after
      Accept): rsa_pss_rsae_sha256 for an RSA credential,
      ecdsa_secp256r1_sha256/ecdsa_secp384r1_sha384 for an EC one.}
    property SignatureScheme: TTLSSignatureScheme read GetSignatureScheme;
    {Number of decrypted application-data bytes still buffered inside the
      server (the client wrote a record larger than the last Recv asked
      for). Mirrors TTLS13Client.PendingBytes.}
    property PendingBytes: LongInt read GetPendingBytes;

    {Caller-owned TLS 1.2 server used when the ClientHello does not offer
      TLS 1.3 (RFC 8446, 4.2.1). It must be configured with its own
      credentials before Accept, because this unit never reads, writes or
      transfers private keys; Accept sets its SupportsTLS13 to True so the
      RFC 8446, 4.2.10 downgrade sentinel is written, replays the recorded
      ClientHello to it and then delegates Send/Recv/Shutdown/Close. Leave it
      nil for a TLS 1.3-only deployment. The object is not owned and is never
      freed here.}
    property TLS12Fallback: TTLS12Server read FTLS12Fallback write FTLS12Fallback;
    {Whether this connection was negotiated down to TLS 1.2 through
      TLS12Fallback. False for a TLS 1.3 handshake, for a refused connection
      and before Accept.}
    property FallbackUsed: Boolean read FFallbackUsed;

    {Copy of the configured certificate chain (leaf first); empty when no
      credentials are set.}
    function CertificateChain: TTLSCertificateEntries;

    {Length of the configured certificate chain.}
    property CertificateCount: Integer read GetCertificateCount;

    {Whether an RSA key is installed.}
    property HasRSACredentials: Boolean read GetHasRSACredentials;
    {Whether an ECDSA key is installed.}
    property HasECDSACredentials: Boolean read GetHasECDSACredentials;
  end;


implementation

uses
  Classes;

{--- Recording/replay transport (version negotiation) --------------------- }

type
  { Transport wrapper that records every byte read from the connection until
    the version decision is made. The ClientHello read by the TLS 1.3 path is
    what the TLS 1.2 fallback has to see, so Accept installs this wrapper
    around the caller's transport and then either stops recording (TLS 1.3
    path — the bytes are not needed any more and must not accumulate for the
    life of the connection) or hands the recorded prefix to a replay
    transport. Writes pass through unchanged; BytesAvailable reports the inner
    transport, because the wrapper never buffers data ahead of the reader. }
  TTLS13ServerRecordingTransport = class(TInterfacedObject, ITLSTransport)
  private
    FInner: ITLSTransport;
    FRecorded: TBytes;
    FRecording: Boolean;
  public
    constructor Create(AInner: ITLSTransport);
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    function BytesAvailable: LongInt;
    { Stops recording and drops what has been recorded. }
    procedure StopRecording;
    { Creates a transport that first returns the recorded prefix byte for byte
      and then reads from the same inner transport. Recording stops here, so
      the prefix is moved into the replay transport. }
    function ReplayTransport: ITLSTransport;
  end;

  { Transport that replays the bytes already consumed from the wire before it
    reads further from the wrapped transport. The TLS 1.2 server sees exactly
    the byte stream it would have received directly. }
  TTLS13ServerReplayTransport = class(TInterfacedObject, ITLSTransport)
  private
    FInner: ITLSTransport;
    FReplay: TBytes;
    FPos: Integer;
  public
    constructor Create(AInner: ITLSTransport; const AReplay: TBytes);
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    function BytesAvailable: LongInt;
  end;

constructor TTLS13ServerRecordingTransport.Create(AInner: ITLSTransport);
begin
  inherited Create;
  FInner := AInner;
  FRecording := True;
end;

function TTLS13ServerRecordingTransport.Read(var ABuffer;
  ACount: LongInt): LongInt;
var
  Old: Integer;
begin
  Result := FInner.Read(ABuffer, ACount);
  if FRecording and (Result > 0) then
  begin
    Old := Length(FRecorded);
    SetLength(FRecorded, Old + Result);
    Move(ABuffer, FRecorded[Old], Result);
  end;
end;

function TTLS13ServerRecordingTransport.Write(const ABuffer;
  ACount: LongInt): LongInt;
begin
  Result := FInner.Write(ABuffer, ACount);
end;

function TTLS13ServerRecordingTransport.BytesAvailable: LongInt;
begin
  Result := FInner.BytesAvailable;
end;

procedure TTLS13ServerRecordingTransport.StopRecording;
begin
  FRecording := False;
  FRecorded := nil;
end;

function TTLS13ServerRecordingTransport.ReplayTransport: ITLSTransport;
var
  Replay: TBytes;
begin
  Replay := FRecorded;
  StopRecording;
  Result := TTLS13ServerReplayTransport.Create(FInner, Replay);
end;

constructor TTLS13ServerReplayTransport.Create(AInner: ITLSTransport;
  const AReplay: TBytes);
begin
  inherited Create;
  FInner := AInner;
  FReplay := AReplay;
  FPos := 0;
end;

function TTLS13ServerReplayTransport.Read(var ABuffer;
  ACount: LongInt): LongInt;
var
  Left: Integer;
begin
  if ACount <= 0 then
    Exit(0);
  Left := Length(FReplay) - FPos;
  if Left > 0 then
  begin
    Result := ACount;
    if Result > Left then
      Result := Left;
    Move(FReplay[FPos], ABuffer, Result);
    Inc(FPos, Result);
    Exit;
  end;
  Result := FInner.Read(ABuffer, ACount);
end;

function TTLS13ServerReplayTransport.Write(const ABuffer;
  ACount: LongInt): LongInt;
begin
  Result := FInner.Write(ABuffer, ACount);
end;

function TTLS13ServerReplayTransport.BytesAvailable: LongInt;
begin
  Result := (Length(FReplay) - FPos) + FInner.BytesAvailable;
end;

{ Local TLS 1.3 cipher-suite name used in error messages. Not exported: the
  TLS 1.2 helper `TLSCipherSuiteName` only knows the pre-1.3 suites, and the
  server must report the offered 0x13xx value verbatim (RFC 8446, B.4) even
  when it is unsupported. Unknown values keep their wire number in hex so the
  diagnostic stays actionable. }
function TLS13ServerCipherSuiteName(ASuite: TTLSCipherSuite): string;
begin
  case ASuite of
    TLS13CipherAES128GCMSHA256: Result := 'TLS_AES_128_GCM_SHA256';
    TLS13CipherAES256GCMSHA384: Result := 'TLS_AES_256_GCM_SHA384';
    TLS13CipherChaCha20Poly1305SHA256:
      Result := 'TLS_CHACHA20_POLY1305_SHA256';
  else
    Result := Format('unknown cipher suite 0x%.4x', [ASuite]);
  end;
end;

{--- ClientHello parsing (RFC 8446, 4.1.2) ------------------------------- }

type
  { `uint16 length || uint16 values` payload as decoded by
    TLS13ServerDecodeWordVector. An internal stepping stone only:
    supported_groups and signature_algorithms each have their own named
    dynamic array type. }
  TTLS13ServerWordVector = array of Word;

function TLS13ServerReadWordAt(const AData: TBytes; AOffset: Integer): Word;
begin
  Result := (Word(AData[AOffset]) shl 8) or Word(AData[AOffset + 1]);
end;

function ParseTLS13ClientShares(const AData: TBytes): TTLS13KeyShareEntries;
var
  Pos, Total, EntryLen, j: Integer;
  Entry: TTLS13KeyShareEntry;
begin
  Result := nil;
  if Length(AData) < 2 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: key_share: truncated client_shares length');
  Total := Integer(TLS13ServerReadWordAt(AData, 0));
  if Total <> Length(AData) - 2 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: key_share: declared %d bytes of client_shares, '
      + 'available %d', [Total, Length(AData) - 2]);
  Pos := 2;
  while Pos < Length(AData) do
  begin
    if Pos + 4 > Length(AData) then
      raise ETLS13Error.Create(
        'TLS 1.3 ClientHello: key_share: truncated KeyShareEntry header');
    EntryLen := Integer(TLS13ServerReadWordAt(AData, Pos + 2));
    if Pos + 4 + EntryLen > Length(AData) then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 ClientHello: key_share: KeyShareEntry with %d bytes of '
        + 'key_exchange runs past client_shares', [EntryLen]);
    { TLS13ParseKeyShareEntry checks the group field, requires a non-empty
      key_exchange and rejects a declared length that does not match. }
    Entry := TLS13ParseKeyShareEntry(Copy(AData, Pos, 4 + EntryLen));
    for j := 0 to High(Result) do
      if Result[j].Group = Entry.Group then
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 ClientHello: key_share: group %d offered more than once',
          [Entry.Group]);
    SetLength(Result, Length(Result) + 1);
    Result[High(Result)] := Entry;
    Inc(Pos, 4 + EntryLen);
  end;
end;

function TLS13ServerClientShares(const AExtensions: TTLSExtensions;
  out AKeyShares: TTLS13KeyShareEntries): Boolean;
var
  Ext: TTLSExtension;
begin
  AKeyShares := nil;
  Result := FindTLSExtension(AExtensions, TLS13ExtKeyShare, Ext);
  if Result then
    AKeyShares := ParseTLS13ClientShares(Ext.Data);
end;

function ParseTLS13ProtocolVersions(
  const AData: TBytes): TTLS13ProtocolVersions;
var
  Total, i, j: Integer;
begin
  Result := nil;
  if Length(AData) < 1 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: supported_versions: missing list length');
  Total := Integer(AData[0]);
  if Total < 2 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: supported_versions: list of %d bytes '
      + '(minimum 2)', [Total]);
  if Total mod 2 <> 0 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: supported_versions: list length %d is not a '
      + 'multiple of 2', [Total]);
  if Total <> Length(AData) - 1 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: supported_versions: declared %d bytes, '
      + 'available %d', [Total, Length(AData) - 1]);
  SetLength(Result, Total div 2);
  for i := 0 to High(Result) do
  begin
    Result[i] := TLS13ServerReadWordAt(AData, 1 + i * 2);
    for j := 0 to i - 1 do
      if Result[i] = Result[j] then
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 ClientHello: supported_versions: version 0x%.4x offered '
          + 'more than once', [Result[i]]);
  end;
end;

{ Decodes a `uint16 length || uint16 values` extension payload (RFC 8446,
  4.2.3, 4.2.7). AContext is the extension name used in error messages. }
function TLS13ServerDecodeWordVector(const AData: TBytes;
  const AContext: string): TTLS13ServerWordVector;
var
  Total, i: Integer;
begin
  Result := nil;
  if Length(AData) < 2 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: %s: truncated vector length', [AContext]);
  Total := Integer(TLS13ServerReadWordAt(AData, 0));
  if (Total < 2) or (Total mod 2 <> 0) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: %s: invalid vector length %d',
      [AContext, Total]);
  if Total <> Length(AData) - 2 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: %s: declared %d bytes, available %d',
      [AContext, Total, Length(AData) - 2]);
  SetLength(Result, Total div 2);
  for i := 0 to High(Result) do
    Result[i] := TLS13ServerReadWordAt(AData, 2 + i * 2);
end;

{ server_name payload (RFC 6066, 3):

    ServerName server_name_list<1..2^16-1>;
    one entry: NameType name_type; opaque host_name<1..2^16-1>;

  Only host_name is used by this server; entries of other name types are
  skipped as RFC 6066 requires. A malformed list, an empty host_name or a
  second host_name is rejected. }
function TLS13ServerParseServerName(const AData: TBytes): string;
var
  Total, Pos, NameLen, i: Integer;
  NameType: Byte;
begin
  Result := '';
  if Length(AData) < 2 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: server_name: truncated list length');
  Total := Integer(TLS13ServerReadWordAt(AData, 0));
  if Total <> Length(AData) - 2 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: server_name: declared %d bytes, available %d',
      [Total, Length(AData) - 2]);
  if Total = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: server_name: empty ServerNameList');
  Pos := 2;
  while Pos < Length(AData) do
  begin
    if Pos + 3 > Length(AData) then
      raise ETLS13Error.Create(
        'TLS 1.3 ClientHello: server_name: truncated entry header');
    NameType := AData[Pos];
    NameLen := Integer(TLS13ServerReadWordAt(AData, Pos + 1));
    Inc(Pos, 3);
    if NameLen < 1 then
      raise ETLS13Error.Create(
        'TLS 1.3 ClientHello: server_name: empty host_name');
    if Pos + NameLen > Length(AData) then
      raise ETLS13Error.Create(
        'TLS 1.3 ClientHello: server_name: truncated host_name');
    if NameType = TLSServerNameTypeHostName then
    begin
      if Result <> '' then
        raise ETLS13Error.Create(
          'TLS 1.3 ClientHello: server_name: more than one host_name');
      SetLength(Result, NameLen);
      for i := 0 to NameLen - 1 do
        Result[i + 1] := AnsiChar(AData[Pos + i]);
    end;
    Inc(Pos, NameLen);
  end;
end;

{ RFC 8446, 4.2 forbids a peer from sending the same extension twice. }
procedure TLS13ServerCheckNoDuplicateExtensions(
  const AExtensions: TTLSExtensions);
var
  i, j: Integer;
begin
  for i := 0 to High(AExtensions) do
    for j := 0 to i - 1 do
      if AExtensions[i].ExtType = AExtensions[j].ExtType then
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 ClientHello: duplicate extension type %d',
          [AExtensions[i].ExtType]);
end;

function ParseTLS13ServerClientHelloInternal(
  const AData: TBytes): TTLS13ServerClientHello;
var
  Pos, SessLen, SuiteLen, CompLen, ExtLen, i: Integer;
  Ext: TTLSExtension;
begin
  Result.LegacyVersion := 0;
  Result.Random := nil;
  Result.LegacySessionID := nil;
  Result.CipherSuites := nil;
  Result.LegacyCompressionMethods := nil;
  Result.Extensions := nil;
  Result.ServerName := '';
  Result.SupportedVersions := nil;
  Result.OffersTLS13 := False;
  Result.SupportedGroups := nil;
  Result.SignatureSchemes := nil;
  Result.HasKeyShare := False;
  Result.KeyShares := nil;
  Result.HasPreSharedKey := False;
  Result.HasEarlyData := False;

  Pos := 0;
  { legacy_version: recorded verbatim, see TTLS13ServerClientHello. }
  if Length(AData) < Pos + 2 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: truncated legacy_version');
  Result.LegacyVersion := TLS13ServerReadWordAt(AData, Pos);
  Inc(Pos, 2);
  { random }
  if Length(AData) < Pos + TLSClientRandomLen then
    raise ETLS13Error.Create('TLS 1.3 ClientHello: truncated random');
  Result.Random := Copy(AData, Pos, TLSClientRandomLen);
  Inc(Pos, TLSClientRandomLen);
  { legacy_session_id<0..32> }
  if Length(AData) < Pos + 1 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: truncated legacy_session_id');
  SessLen := AData[Pos];
  Inc(Pos);
  if SessLen > TLSMaxSessionIDLen then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: legacy_session_id %d bytes (maximum %d)',
      [SessLen, TLSMaxSessionIDLen]);
  if Length(AData) < Pos + SessLen then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: truncated legacy_session_id');
  Result.LegacySessionID := Copy(AData, Pos, SessLen);
  Inc(Pos, SessLen);
  { cipher_suites<2..2^16-2> }
  if Length(AData) < Pos + 2 then
    raise ETLS13Error.Create('TLS 1.3 ClientHello: truncated cipher_suites');
  SuiteLen := Integer(TLS13ServerReadWordAt(AData, Pos));
  Inc(Pos, 2);
  if (SuiteLen < 2) or (SuiteLen mod 2 <> 0) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ClientHello: invalid cipher_suites length %d', [SuiteLen]);
  if Length(AData) < Pos + SuiteLen then
    raise ETLS13Error.Create('TLS 1.3 ClientHello: truncated cipher_suites');
  SetLength(Result.CipherSuites, SuiteLen div 2);
  for i := 0 to High(Result.CipherSuites) do
    Result.CipherSuites[i] := TLS13ServerReadWordAt(AData, Pos + i * 2);
  Inc(Pos, SuiteLen);
  { legacy_compression_methods<1..2^8-1> }
  if Length(AData) < Pos + 1 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: truncated legacy_compression_methods');
  CompLen := AData[Pos];
  Inc(Pos);
  if CompLen < 1 then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: empty legacy_compression_methods');
  if Length(AData) < Pos + CompLen then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: truncated legacy_compression_methods');
  Result.LegacyCompressionMethods := Copy(AData, Pos, CompLen);
  Inc(Pos, CompLen);
  { extensions<8..2^16-1>. The TLS 1.3 grammar requires a non-empty block,
    but a ClientHello from a pre-1.3 client may carry none at all and that
    case has to reach the TLS 1.2 fallback, so an absent block is not an
    error here; version selection enforces the minimum. }
  if Pos < Length(AData) then
  begin
    if Length(AData) < Pos + 2 then
      raise ETLS13Error.Create('TLS 1.3 ClientHello: truncated extensions');
    ExtLen := Integer(TLS13ServerReadWordAt(AData, Pos));
    if ExtLen <> Length(AData) - Pos - 2 then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 ClientHello: extensions declare %d bytes, available %d',
        [ExtLen, Length(AData) - Pos - 2]);
    Result.Extensions := DecodeTLSExtensions(Copy(AData, Pos, 2 + ExtLen));
    TLS13ServerCheckNoDuplicateExtensions(Result.Extensions);
  end;

  { --- derived fields --- }
  if FindTLSExtension(Result.Extensions, TLS13ExtServerName, Ext) then
    Result.ServerName := TLS13ServerParseServerName(Ext.Data);

  if FindTLSExtension(Result.Extensions, TLS13ExtSupportedVersions, Ext) then
  begin
    Result.SupportedVersions := ParseTLS13ProtocolVersions(Ext.Data);
    for i := 0 to High(Result.SupportedVersions) do
      if Result.SupportedVersions[i] = TLS13Version then
        Result.OffersTLS13 := True;
  end;

  if FindTLSExtension(Result.Extensions, TLS13ExtSupportedGroups, Ext) then
    Result.SupportedGroups :=
      TLS13ServerDecodeWordVector(Ext.Data, 'supported_groups');

  if FindTLSExtension(Result.Extensions, TLS13ExtSignatureAlgorithms, Ext) then
    Result.SignatureSchemes :=
      TLS13ServerDecodeWordVector(Ext.Data, 'signature_algorithms');

  Result.HasKeyShare :=
    TLS13ServerClientShares(Result.Extensions, Result.KeyShares);

  { PSK resumption and 0-RTT are out of scope: the flags let Accept reject
    such an offer with a typed error before any key material is derived.
    pre_shared_key is still grammar-checked here because RFC 8446, 4.2.11
    requires it to be the last extension of a ClientHello. }
  Result.HasPreSharedKey :=
    FindTLSExtension(Result.Extensions, TLS13ExtPreSharedKey, Ext);
  if Result.HasPreSharedKey and
     (Result.Extensions[High(Result.Extensions)].ExtType <>
      TLS13ExtPreSharedKey) then
    raise ETLS13Error.Create(
      'TLS 1.3 ClientHello: pre_shared_key is not the last extension');
  Result.HasEarlyData :=
    FindTLSExtension(Result.Extensions, TLS13ExtEarlyData, Ext);
end;

function ParseTLS13ServerClientHello(
  const AData: TBytes): TTLS13ServerClientHello;
begin
  try
    Result := ParseTLS13ServerClientHelloInternal(AData);
  except
    { DecodeTLSExtensions and a few tls.tls13 helpers still raise their
      ETLS12Error base class; the caller of this parser only has to handle
      ETLS13Error, so a plain ETLS12Error is re-raised as one. }
    on E: ETLS13Error do
      raise;
    on E: ETLS12Error do
      raise ETLS13Error.Create('TLS 1.3 ClientHello: ' + E.Message);
  end;
end;

function ParseTLS13ServerClientHelloMessage(
  const AMsg: TTLSHandshakeMessage): TTLS13ServerClientHello;
begin
  if AMsg.MsgType <> htClientHello then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3: expected a ClientHello, got handshake message %d',
      [Ord(AMsg.MsgType)]);
  Result := ParseTLS13ServerClientHello(AMsg.Body);
end;

{--- Negotiation (RFC 8446, 4.1.3, 4.2.3, 4.2.7, 4.2.8) ----------------- }

{ Readable name of a named group for diagnostics. Unknown identifiers keep
  their wire value in hex so the message stays actionable. }
function TLS13ServerGroupName(AGroup: TTLSNamedGroup): string;
begin
  case AGroup of
    TLS13GroupX25519: Result := 'x25519';
    TLS13GroupSecp256r1: Result := 'secp256r1';
    TLS13GroupSecp384r1: Result := 'secp384r1';
  else
    Result := Format('group 0x%.4x', [AGroup]);
  end;
end;

function TLS13ServerGroupInList(const AGroups: TTLSNamedGroups;
  AGroup: TTLSNamedGroup): Boolean;
var
  i: Integer;
begin
  for i := 0 to High(AGroups) do
    if AGroups[i] = AGroup then
      Exit(True);
  Result := False;
end;

{ Comma-separated group list for error messages; an empty list is spelled
  out instead of rendering as an empty string. }
function TLS13ServerGroupList(const AGroups: TTLSNamedGroups): string;
var
  i: Integer;
begin
  Result := '';
  for i := 0 to High(AGroups) do
  begin
    if Result <> '' then
      Result := Result + ', ';
    Result := Result + TLS13ServerGroupName(AGroups[i]);
  end;
  if Result = '' then
    Result := 'an empty list';
end;

{ Group list of a client_shares vector, for error messages. }
function TLS13ServerShareGroupList(
  const AShares: TTLS13KeyShareEntries): string;
var
  Groups: TTLSNamedGroups;
  i: Integer;
begin
  Groups := nil;
  SetLength(Groups, Length(AShares));
  for i := 0 to High(AShares) do
    Groups[i] := AShares[i].Group;
  Result := TLS13ServerGroupList(Groups);
end;

{ Comma-separated cipher-suite list for error messages. }
function TLS13ServerSuiteList(const ASuites: TTLSCipherSuites): string;
var
  i: Integer;
begin
  Result := '';
  for i := 0 to High(ASuites) do
  begin
    if Result <> '' then
      Result := Result + ', ';
    Result := Result + TLS13ServerCipherSuiteName(ASuites[i]);
  end;
  if Result = '' then
    Result := 'an empty list';
end;

{ Comma-separated signature-scheme list for error messages. }
function TLS13ServerSchemeList(const ASchemes: TTLSSignatureSchemes): string;
var
  i: Integer;
begin
  Result := '';
  for i := 0 to High(ASchemes) do
  begin
    if Result <> '' then
      Result := Result + ', ';
    Result := Result + TLS12SignatureSchemeName(ASchemes[i]);
  end;
  if Result = '' then
    Result := 'an empty list';
end;

function TLS13ServerSchemeInList(const ASchemes: TTLSSignatureSchemes;
  AScheme: TTLSSignatureScheme): Boolean;
var
  i: Integer;
begin
  for i := 0 to High(ASchemes) do
    if ASchemes[i] = AScheme then
      Exit(True);
  Result := False;
end;

{ Key exchange wire size of a group this server implements: the 32-byte
  X25519 u-coordinate, or an uncompressed SEC 1 point (0x04 || X || Y) of
  65 bytes on P-256 and 97 bytes on P-384. Returns 0 for a group without a
  key pair here, whose wire size this server has no reason to police. }
function TLS13ServerKeyExchangeWireSize(AGroup: TTLSNamedGroup): Integer;
begin
  case AGroup of
    TLS13GroupX25519: Result := 32;
    TLS13GroupSecp256r1: Result := 1 + 2 * 32;
    TLS13GroupSecp384r1: Result := 1 + 2 * 48;
  else
    Result := 0;
  end;
end;

function TLS13ServerCipherSuites: TTLSCipherSuites;
begin
  Result := nil;
  SetLength(Result, 3);
  Result[0] := TLS13CipherAES128GCMSHA256;
  Result[1] := TLS13CipherAES256GCMSHA384;
  Result[2] := TLS13CipherChaCha20Poly1305SHA256;
end;

function SelectTLS13ServerCipherSuite(
  const AOffered: TTLSCipherSuites): TTLSCipherSuite;
var
  Preferences: TTLSCipherSuites;
  i, j: Integer;
begin
  if Length(AOffered) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello offers no cipher suites');
  Preferences := TLS13ServerCipherSuites;
  for i := 0 to High(Preferences) do
    for j := 0 to High(AOffered) do
      if AOffered[j] = Preferences[i] then
        Exit(Preferences[i]);
  { Every supported suite is in Preferences, so reaching this point means the
    offer holds nothing but suites this server cannot complete. }
  raise ETLS13Error.CreateFmt(
    'TLS 1.3 server: no mutually acceptable cipher suite: the client '
    + 'offered %s; this server implements only TLS_AES_128_GCM_SHA256, '
    + 'TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256',
    [TLS13ServerSuiteList(AOffered)]);
end;

function TLS13ServerGroups: TTLSNamedGroups;
begin
  Result := nil;
  SetLength(Result, 3);
  Result[0] := TLS13GroupX25519;
  Result[1] := TLS13GroupSecp256r1;
  Result[2] := TLS13GroupSecp384r1;
end;

procedure CheckTLS13ServerClientHello(
  const AClientHello: TTLS13ServerClientHello);
begin
  if AClientHello.LegacyVersion <> TLS13LegacyVersion then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: the ClientHello legacy_version is 0x%.4x, a TLS 1.3 '
      + 'client sends 0x%.4x (RFC 8446, 4.1.2)',
      [AClientHello.LegacyVersion, TLS13LegacyVersion]);
  if (Length(AClientHello.LegacyCompressionMethods) <> 1) or
     (AClientHello.LegacyCompressionMethods[0] <> 0) then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello legacy_compression_methods must be '
      + 'exactly the single method null (RFC 8446, 4.1.2)');
  if Length(AClientHello.Extensions) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello carries no extensions block; TLS 1.3 '
      + 'needs supported_versions, supported_groups, signature_algorithms '
      + 'and key_share there (RFC 8446, 4.1.2)');
end;

function SelectTLS13ServerKeyShare(
  const AClientHello: TTLS13ServerClientHello;
  const APreferredGroups: TTLSNamedGroups): TTLS13KeyShareEntry;
var
  i, j, Expected: Integer;
begin
  if Length(APreferredGroups) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: no supported group is configured');
  { Validate the configuration before touching the client's offer: a group
    this implementation cannot generate a key pair for can never be
    selected, and silently skipping it would hide a server misconfiguration
    behind a handshake_failure from the client's side. }
  for i := 0 to High(APreferredGroups) do
    if not TLS13GroupSupported(APreferredGroups[i]) then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 server: %s is configured for this server but not '
        + 'implemented (only x25519, secp256r1 and secp384r1 are)',
        [TLS13ServerGroupName(APreferredGroups[i])]);

  if not AClientHello.HasKeyShare then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello carries no key_share extension; '
      + 'choosing a group would take a HelloRetryRequest, which is not '
      + 'supported');
  if Length(AClientHello.KeyShares) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello has an empty key_share '
      + 'client_shares list; answering it would take a HelloRetryRequest, '
      + 'which is not supported');

  { RFC 8446, 4.2.8: a client MUST NOT offer a share for a group it did not
    announce. When supported_groups is absent the client has not restricted
    the server beyond the groups it sent shares for, so no check applies. }
  if Length(AClientHello.SupportedGroups) > 0 then
    for i := 0 to High(AClientHello.KeyShares) do
      if not TLS13ServerGroupInList(AClientHello.SupportedGroups,
        AClientHello.KeyShares[i].Group) then
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 server: the ClientHello offers a key_share for %s, which '
          + 'its supported_groups extension does not list (RFC 8446, 4.2.8)',
          [TLS13ServerGroupName(AClientHello.KeyShares[i].Group)]);

  { Wire shape of every share for a group this server implements. The point
    itself is validated by TLS13KeyShareSecret when the shared secret is
    computed — a curve point cannot prove subgroup membership on its own. }
  for i := 0 to High(AClientHello.KeyShares) do
  begin
    Expected := TLS13ServerKeyExchangeWireSize(AClientHello.KeyShares[i].Group);
    if Expected = 0 then
      Continue;
    if Length(AClientHello.KeyShares[i].KeyExchange) <> Expected then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 server: the key_share for %s carries %d bytes, %s needs %d',
        [TLS13ServerGroupName(AClientHello.KeyShares[i].Group),
         Length(AClientHello.KeyShares[i].KeyExchange),
         TLS13ServerGroupName(AClientHello.KeyShares[i].Group), Expected]);
    if (AClientHello.KeyShares[i].Group <> TLS13GroupX25519) and
       (AClientHello.KeyShares[i].KeyExchange[0] <> $04) then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 server: the key_share for %s is not an uncompressed point',
        [TLS13ServerGroupName(AClientHello.KeyShares[i].Group)]);
  end;

  for i := 0 to High(APreferredGroups) do
    for j := 0 to High(AClientHello.KeyShares) do
      if AClientHello.KeyShares[j].Group = APreferredGroups[i] then
        Exit(AClientHello.KeyShares[j]);

  raise ETLS13Error.CreateFmt(
    'TLS 1.3 server: no mutually acceptable key_share: the client sent '
    + 'shares for %s, this server supports %s; selecting another group '
    + 'would take a HelloRetryRequest, which is not supported',
    [TLS13ServerShareGroupList(AClientHello.KeyShares),
     TLS13ServerGroupList(APreferredGroups)]);
end;

function SelectTLS13ServerKeyShare(
  const AClientHello: TTLS13ServerClientHello): TTLS13KeyShareEntry;
begin
  Result := SelectTLS13ServerKeyShare(AClientHello, TLS13ServerGroups);
end;

function TLS13ServerSignatureSchemes(
  AKeyAlgorithm: TTLS13ServerKeyAlgorithm): TTLSSignatureSchemes;
begin
  Result := nil;
  case AKeyAlgorithm of
    tkaRSA:
      begin
        SetLength(Result, 1);
        Result[0] := TLSSigRSA_PSS_RSAE_SHA256;
      end;
    tkaECDSA:
      begin
        SetLength(Result, 2);
        Result[0] := TLSSigECDSA_Secp256r1_SHA256;
        Result[1] := TLSSigECDSA_Secp384r1_SHA384;
      end;
  end;
end;

{ The one ECDSA scheme that matches a key curve. TECPrivateKey.Sign hashes
  with the curve's own hash, and RFC 8446, 4.4.3 pairs P-256 with SHA-256 and
  P-384 with SHA-384. Returns 0 for any other curve name. }
function TLS13ServerECSchemeForCurve(
  const ACurveName: string): TTLSSignatureScheme;
begin
  if ACurveName = 'P-256' then
    Result := TLSSigECDSA_Secp256r1_SHA256
  else if ACurveName = 'P-384' then
    Result := TLSSigECDSA_Secp384r1_SHA384
  else
    Result := 0;
end;

function SelectTLS13ServerSignatureScheme(const AKey: TRSAKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme;
begin
  if AKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the RSA private key is nil');
  if (AKey.N = nil) or AKey.N.IsZero then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the RSA private key has no modulus');
  if (AKey.D = nil) or AKey.D.IsZero then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the RSA key has no private exponent; a public-only '
      + 'key cannot sign CertificateVerify');
  if Length(AClientSchemes) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello carries no signature_algorithms '
      + 'extension; TLS 1.3 requires it (RFC 8446, 4.2.3)');
  Result := TLSSigRSA_PSS_RSAE_SHA256;
  if not TLS13ServerSchemeInList(AClientSchemes, Result) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: the client did not offer rsa_pss_rsae_sha256, the only '
      + 'signature scheme usable with an RSA key in CertificateVerify '
      + '(RFC 8446, 4.2.3); it offered %s',
      [TLS13ServerSchemeList(AClientSchemes)]);
end;

function SelectTLS13ServerSignatureScheme(const AKey: TECPrivateKey;
  const AClientSchemes: TTLSSignatureSchemes): TTLSSignatureScheme;
var
  CurveName: string;
begin
  if AKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ECDSA private key is nil');
  if AKey.PrivateKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ECDSA private key has no private scalar');
  CurveName := AKey.CurveName;
  Result := TLS13ServerECSchemeForCurve(CurveName);
  if Result = 0 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: ECDSA key curve "%s" has no usable TLS 1.3 signature '
      + 'scheme (only P-256 and P-384 are supported)', [CurveName]);
  if Length(AClientSchemes) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello carries no signature_algorithms '
      + 'extension; TLS 1.3 requires it (RFC 8446, 4.2.3)');
  if not TLS13ServerSchemeInList(AClientSchemes, Result) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: the client did not offer %s, the only signature '
      + 'scheme usable with a %s ECDSA key; it offered %s',
      [TLS12SignatureSchemeName(Result), CurveName,
       TLS13ServerSchemeList(AClientSchemes)]);
end;
{--- CertificateVerify signing (RFC 8446, 4.4.3) -------------------------- }

function SignTLS13ServerCertificateVerify(const AKey: TRSAKey;
  const AContent: TBytes; AScheme: TTLSSignatureScheme): TBytes;
var
  Digest: TBytes;
  Signature: TBN;
  ModulusLen: Integer;
begin
  if AKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: the RSA private key is nil');
  { rsa_pss_rsae_sha256 is the only RSA scheme CertificateVerify allows
    (RFC 8446, 4.2.3); signing the content with PKCS#1 v1.5 or another hash
    would produce a message every 1.3 peer rejects. }
  if AScheme <> TLSSigRSA_PSS_RSAE_SHA256 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 CertificateVerify: signature scheme %s cannot be produced '
      + 'with an RSA key; only rsa_pss_rsae_sha256 is permitted '
      + '(RFC 8446, 4.2.3)', [TLS12SignatureSchemeName(AScheme)]);
  if Length(AContent) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: empty content to sign');
  { SignPSS needs the private exponent and sizes the encoded message from
    the modulus; a public-only key cannot sign. }
  if (AKey.N = nil) or AKey.N.IsZero then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: the RSA private key has no modulus');
  if (AKey.D = nil) or AKey.D.IsZero then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: the RSA key has no private exponent; a '
      + 'public-only key cannot sign CertificateVerify');
  try
    { SignPSS takes the digest: SHA-256 of the CertificateVerify content,
      with the default salt length equal to the hash length (32). }
    Digest := TLS12TranscriptHash(hkSHA256, AContent);
    ModulusLen := (AKey.N.BitLength + 7) div 8;
    Signature := AKey.SignPSS(Digest);
    try
      { The wire carries an opaque modulus-sized vector (RFC 8446, 4.4.3),
        so a signature whose top bytes are zero is left-padded. }
      Result := TLS12RSASignatureBytes(Signature, ModulusLen);
    finally
      Signature.Free;
    end;
  except
    on E: ETLS13Error do
      raise;
    on E: Exception do
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 CertificateVerify: rsa_pss_rsae_sha256 signing failed: %s',
        [E.Message]);
  end;
end;

function SignTLS13ServerCertificateVerify(const AKey: TECPrivateKey;
  const AContent: TBytes; AScheme: TTLSSignatureScheme): TBytes;
var
  KeyScheme: TTLSSignatureScheme;
  Signature: TECDsaSig;
begin
  if AKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: the ECDSA private key is nil');
  if AKey.PrivateKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: the ECDSA private key has no private '
      + 'scalar');
  if Length(AContent) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: empty content to sign');
  { TECPrivateKey.Sign hashes with the curve's own hash, so signing is only
    correct when the scheme names that curve (RFC 8446, 4.4.3). }
  KeyScheme := TLS13ServerECSchemeForCurve(AKey.CurveName);
  if KeyScheme = 0 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 CertificateVerify: ECDSA key curve "%s" has no usable TLS 1.3 '
      + 'signature scheme (only P-256 and P-384 are supported)',
      [AKey.CurveName]);
  if AScheme <> KeyScheme then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 CertificateVerify: signature scheme %s does not match a %s '
      + 'ECDSA key; it needs %s (RFC 8446, 4.4.3)',
      [TLS12SignatureSchemeName(AScheme), AKey.CurveName,
       TLS12SignatureSchemeName(KeyScheme)]);
  try
    Signature := AKey.Sign(AContent);
    try
      { DER ECDSA-Sig-Value (RFC 3279, 2.2.3) is what CertificateVerify
        carries for the two ECDSA schemes (RFC 8446, 4.4.3). }
      Result := EncodeTLS12ECDSASignature(Signature);
    finally
      Signature.Free;
    end;
  except
    on E: ETLS13Error do
      raise;
    on E: Exception do
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 CertificateVerify: ECDSA signing with %s failed: %s',
        [AKey.CurveName, E.Message]);
  end;
end;


{--- ServerHello builder (RFC 8446, 4.1.3) ------------------------------- }

{ Byte-buffer helpers for the flight builders. tls.tls12 exports only
  TLSBufTriple, and the TLS 1.3 bare helpers (TLS13Buf*) are private to
  tls.tls13, so the server keeps its own append-only encoders. }
function TLS13ServerBufBytes(const A, B: TBytes): TBytes;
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

function TLS13ServerBufByte(const A: TBytes; B: Byte): TBytes;
var
  LA: Integer;
begin
  Result := nil;
  LA := Length(A);
  SetLength(Result, LA + 1);
  if LA > 0 then
    Move(A[0], Result[0], LA);
  Result[LA] := B;
end;

function TLS13ServerBufWord(const A: TBytes; W: Word): TBytes;
begin
  Result := TLS13ServerBufByte(A, Byte((W shr 8) and $FF));
  Result := TLS13ServerBufByte(Result, Byte(W and $FF));
end;

function EncodeTLS13ServerSupportedVersionsExtension(
  ASelectedVersion: Word): TTLSExtension;
begin
  { ServerHello carries the bare ProtocolVersion, not the client-side
    versions list (RFC 8446, 4.2.1). }
  if ASelectedVersion <> TLS13Version then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ServerHello: supported_versions selected 0x%.4x, but this '
      + 'server only completes TLS 1.3 (0x0304); lower versions belong to '
      + 'the TLS 1.2 fallback', [ASelectedVersion]);
  Result.ExtType := TLS13ExtSupportedVersions;
  Result.Data := TLS13ServerBufWord(nil, ASelectedVersion);
end;

function EncodeTLS13ServerKeyShareExtension(
  const AEntry: TTLS13KeyShareEntry): TTLSExtension;
var
  Expected: Integer;
begin
  if not TLS13GroupSupported(AEntry.Group) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ServerHello: key_share group %s is not implemented '
      + '(only x25519, secp256r1 and secp384r1)',
      [TLS13ServerGroupName(AEntry.Group)]);
  Expected := TLS13ServerKeyExchangeWireSize(AEntry.Group);
  if Length(AEntry.KeyExchange) <> Expected then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ServerHello: key_share for %s is %d bytes, expected %d',
      [TLS13ServerGroupName(AEntry.Group), Length(AEntry.KeyExchange),
       Expected]);
  Result.ExtType := TLS13ExtKeyShare;
  { server_share is a single KeyShareEntry: group || uint16 length ||
    key_exchange (RFC 8446, 4.2.8.1). }
  Result.Data := TLS13EncodeKeyShareEntry(AEntry.Group, AEntry.KeyExchange);
end;

function BuildTLS13ServerHelloExtensions(
  const AParams: TTLS13ServerHelloParams): TTLSExtensions;
begin
  Result := nil;
  { RFC 8446, 4.1.3 lists exactly these two for a (EC)DHE server hello
    without PSK; the order is the one used by the RFC's own examples. }
  SetLength(Result, 2);
  Result[0] := EncodeTLS13ServerSupportedVersionsExtension(TLS13Version);
  Result[1] := EncodeTLS13ServerKeyShareExtension(AParams.KeyShare);
end;

function BuildTLS13ServerHelloBody(
  const AParams: TTLS13ServerHelloParams): TBytes;
var
  Rand, SessionID, ExtBytes: TBytes;
begin
  { Random random: 32 bytes (RFC 8446, 4.1.3). A nil value means "fresh
    random"; a pinned one is accepted for reproducible tests. The
    HelloRetryRequest sentinel is refused either way — a client reads it as
    an HRR and abandons the handshake, which is never what a plain
    ServerHello should cause. }
  Rand := AParams.Random;
  if Length(Rand) = 0 then
  begin
    repeat
      RandomBytes(Rand, TLS13ServerRandomLen);
    until not TLS13IsHelloRetryRequest(Rand);
  end
  else if Length(Rand) <> TLS13ServerRandomLen then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ServerHello: random is %d bytes (need %d)',
      [Length(Rand), TLS13ServerRandomLen])
  else if TLS13IsHelloRetryRequest(Rand) then
    raise ETLS13Error.Create(
      'TLS 1.3 ServerHello: the HelloRetryRequest sentinel random cannot be '
      + 'used for an ordinary ServerHello (RFC 8446, 4.1.3)');

  { legacy_session_id_echo: the client's legacy_session_id echoed verbatim
    (RFC 8446, 4.1.3), which also keeps compatibility mode working (D.4).
    An empty client value stays an empty field. }
  SessionID := AParams.LegacySessionID;
  if Length(SessionID) > TLS13CompatSessionIDLen then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ServerHello: legacy_session_id_echo is %d bytes (maximum %d)',
      [Length(SessionID), TLS13CompatSessionIDLen]);

  { cipher_suite: the suite selected from the client's offer, which must be
    one of the three AEAD suites this server completes (RFC 8446, B.4). }
  if not TLS13CipherSuiteSupported(AParams.CipherSuite) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 ServerHello: cipher suite 0x%.4x is not a supported TLS 1.3 '
      + 'AEAD suite', [AParams.CipherSuite]);

  { Body: legacy_version || random || legacy_session_id_echo ||
    cipher_suite || legacy_compression_method || extensions
    (RFC 8446, 4.1.3). }
  Result := TLS13ServerBufWord(nil, TLS13LegacyVersion);
  Result := TLS13ServerBufBytes(Result, Rand);
  Result := TLS13ServerBufByte(Result, Length(SessionID));
  Result := TLS13ServerBufBytes(Result, SessionID);
  Result := TLS13ServerBufWord(Result, AParams.CipherSuite);
  { legacy_compression_method: a single null byte, the only value TLS 1.3
    allows; the field does not negotiate anything (RFC 8446, 4.1.3). }
  Result := TLS13ServerBufByte(Result, 0);
  ExtBytes := EncodeTLSExtensions(BuildTLS13ServerHelloExtensions(AParams));
  Result := TLS13ServerBufBytes(Result, ExtBytes);
end;

function BuildTLS13ServerHello(
  const AParams: TTLS13ServerHelloParams): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htServerHello,
    BuildTLS13ServerHelloBody(AParams));
end;

{--- EncryptedExtensions builder (RFC 8446, 4.3.1) ----------------------- }

function BuildTLS13ServerEncryptedExtensionsList(
  const AParams: TTLS13ServerEncryptedExtensionsParams): TTLSExtensions;
begin
  Result := nil;
  if AParams.AcknowledgeServerName then
  begin
    { RFC 6066, 3: the server's acknowledgement is the server_name
      extension with an empty ServerNameList. tls.tls12 already encodes
      exactly that for the TLS 1.2 ServerHello; the extension is
      role-neutral, so it is reused instead of re-implemented. }
    SetLength(Result, 1);
    Result[0] := EncodeTLSEmptyServerNameExtension;
  end;
end;

function BuildTLS13ServerEncryptedExtensionsBody(
  const AParams: TTLS13ServerEncryptedExtensionsParams): TBytes;
begin
  { Extension extensions<0..2^16-1> (RFC 8446, 4.3.1): EncodeTLSExtensions
    writes the two-byte vector length even for an empty list, which is the
    legal `00 00` body of a message that acknowledges nothing. }
  Result := EncodeTLSExtensions(
    BuildTLS13ServerEncryptedExtensionsList(AParams));
end;

function BuildTLS13ServerEncryptedExtensions(
  const AParams: TTLS13ServerEncryptedExtensionsParams): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htEncryptedExtensions,
    BuildTLS13ServerEncryptedExtensionsBody(AParams));
end;


{--- Certificate builder (RFC 8446, 4.4.2) -------------------------------- }

function BuildTLS13ServerCertificateBody(
  const ACertificates: TTLSCertificateEntries): TBytes;
var
  I: LongInt;
  Entries, CertData: TBytes;
begin
  { A 1-RTT server always authenticates with a certificate (RFC 8446, 4.4.2;
    anonymous PSK resumption is out of scope), so an empty chain is a
    configuration error, not an empty certificate_list on the wire. }
  if Length(ACertificates) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 Certificate: the server certificate chain is empty');
  if Length(ACertificates) > High(Byte) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 Certificate: the server certificate chain has %d entries '
      + '(maximum %d)', [Length(ACertificates), High(Byte)]);

  Entries := nil;
  for I := 0 to High(ACertificates) do
  begin
    CertData := ACertificates[I].Data;
    if Length(CertData) = 0 then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 Certificate: certificate %d of the server chain is empty',
        [I]);
    if Length(CertData) > TLSMaxCertificateListLen then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 Certificate: certificate %d is %d bytes (maximum %d)',
        [I, Length(CertData), TLSMaxCertificateListLen]);
    { cert_data(3 + n) || extensions(2 + n), with an empty extension vector
      (see the interface comment). The list itself is bounded by its own
      3-byte length, which the total below also has to respect. }
    if Length(Entries) + 3 + Length(CertData) + 2 > TLSMaxCertificateListLen then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 Certificate: certificate_list would exceed %d bytes at '
        + 'entry %d', [TLSMaxCertificateListLen, I]);
    Entries := TLSBufTriple(Entries, LongWord(Length(CertData)));
    Entries := TLS13ServerBufBytes(Entries, CertData);
    Entries := TLS13ServerBufWord(Entries, 0);
  end;

  { certificate_request_context<0..2^8-1> || certificate_list<0..2^24-1>.
    The context is empty: the server never answers a CertificateRequest
    (client certificates are out of scope). }
  if Length(Entries) > TLSHandshakeMaxLength - 4 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 Certificate: certificate_list is %d bytes, largest body of a '
      + 'Certificate handshake message is %d',
      [Length(Entries), TLSHandshakeMaxLength]);
  Result := TLS13ServerBufByte(nil, 0);
  Result := TLSBufTriple(Result, LongWord(Length(Entries)));
  Result := TLS13ServerBufBytes(Result, Entries);
end;

function BuildTLS13ServerCertificate(
  const ACertificates: TTLSCertificateEntries): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htCertificate,
    BuildTLS13ServerCertificateBody(ACertificates));
end;

{--- CertificateVerify builder (RFC 8446, 4.4.3) ------------------------- }

function BuildTLS13ServerCertificateVerifyBody(AScheme: TTLSSignatureScheme;
  const ASignature: TBytes): TBytes;
begin
  { RFC 8446, 4.2.3: CertificateVerify names a scheme the client offered in
    signature_algorithms; the three below are the ones this server signs
    with, so a body naming anything else is refused here rather than sent
    for the peer to reject. }
  if not TLS13SignatureSchemeSupported(AScheme) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 CertificateVerify: signature scheme %s cannot appear in a '
      + 'TLS 1.3 CertificateVerify (only ecdsa_secp256r1_sha256, '
      + 'ecdsa_secp384r1_sha384 and rsa_pss_rsae_sha256 are supported)',
      [TLS12SignatureSchemeName(AScheme)]);
  if Length(ASignature) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 CertificateVerify: empty signature');
  if Length(ASignature) > High(Word) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 CertificateVerify: signature is %d bytes (maximum %d)',
      [Length(ASignature), High(Word)]);
  { algorithm(2) || signature<0..2^16-1> (RFC 8446, 4.4.3). }
  Result := TLS13ServerBufWord(nil, AScheme);
  Result := TLS13ServerBufWord(Result, Word(Length(ASignature)));
  Result := TLS13ServerBufBytes(Result, ASignature);
end;

function BuildTLS13ServerCertificateVerify(AScheme: TTLSSignatureScheme;
  const ASignature: TBytes): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htCertificateVerify,
    BuildTLS13ServerCertificateVerifyBody(AScheme, ASignature));
end;

function BuildTLS13ServerCertificateVerify(const AKey: TRSAKey;
  const ATranscriptHash: TBytes; AScheme: TTLSSignatureScheme): TBytes;
var
  Content, Signature: TBytes;
begin
  { RFC 8446, 4.4.3: the signed content binds the server role via the
    "TLS 1.3, server CertificateVerify" context string to
    Transcript-Hash(Handshake Context, Certificate). }
  Content := TLS13CertificateVerifyContent(
    TLS13ContextStringServerCertificateVerify, ATranscriptHash);
  Signature := SignTLS13ServerCertificateVerify(AKey, Content, AScheme);
  Result := BuildTLS13ServerCertificateVerify(AScheme, Signature);
end;

function BuildTLS13ServerCertificateVerify(const AKey: TECPrivateKey;
  const ATranscriptHash: TBytes; AScheme: TTLSSignatureScheme): TBytes;
var
  Content, Signature: TBytes;
begin
  { Same server-role content as the RSA overload; the EC key's curve selects
    the hash inside SignTLS13ServerCertificateVerify. }
  Content := TLS13CertificateVerifyContent(
    TLS13ContextStringServerCertificateVerify, ATranscriptHash);
  Signature := SignTLS13ServerCertificateVerify(AKey, Content, AScheme);
  Result := BuildTLS13ServerCertificateVerify(AScheme, Signature);
end;

{--- Finished builder (RFC 8446, 4.4.4) --------------------------------- }

function BuildTLS13ServerFinishedBody(AHash: THashKind;
  const AServerHandshakeTrafficSecret, ATranscriptHash: TBytes): TBytes;
begin
  { RFC 8446, B.4: every TLS 1.3 cipher suite is SHA-256 or SHA-384 based,
    so a SHA-512 schedule (or any future hash kind) cannot be negotiated
    and must not silently produce a Finished no peer can verify. }
  if not (AHash in [hkSHA256, hkSHA384]) then
    raise ETLS13Error.Create(
      'TLS 1.3 server Finished: only SHA-256 and SHA-384 are defined');
  { The transcript hash of a HashLen key schedule is exactly HashLen bytes;
    a different length means the caller mixed transcripts or schedules. }
  if Length(ATranscriptHash) <> TLS13HashLen(AHash) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server Finished: transcript hash is %d bytes, expected %d',
      [Length(ATranscriptHash), TLS13HashLen(AHash)]);
  { verify_data = HMAC(finished_key, Transcript-Hash(...)); the finished
    key itself is derived from the traffic secret by
    TLS13VerifyDataFromHash, which also validates the secret length. }
  Result := TLS13VerifyDataFromHash(AHash, AServerHandshakeTrafficSecret,
    ATranscriptHash);
end;

function BuildTLS13ServerFinished(AHash: THashKind;
  const AServerHandshakeTrafficSecret, ATranscriptHash: TBytes): TBytes;
begin
  Result := EncodeTLSHandshakeMessage(htFinished,
    BuildTLS13ServerFinishedBody(AHash, AServerHandshakeTrafficSecret,
      ATranscriptHash));
end;

{--- TTLS13Server: construction and credentials ------------------------- }

{Copy of a certificate chain, so that the caller keeps ownership of its own
  buffers and cannot change the server configuration afterwards through the
  array it passed in. TBytes are reference-counted; each certificate is
  copied out of the shared buffer.}
function TLS13ServerCopyCertificateChain(
  const ACertificates: TTLSCertificateEntries): TTLSCertificateEntries;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Length(ACertificates));
  for I := 0 to High(ACertificates) do
    Result[I].Data := Copy(ACertificates[I].Data);
end;

{An anonymous server is out of scope (PSK and plain key transport are not
  implemented), so the chain must carry at least the leaf certificate and no
  entry may be empty: an empty cert_data would fail the TLS 1.3 Certificate
  builder later, and finding that here keeps the configuration error at the
  point where the caller can fix it.}
procedure TLS13ServerCheckCertificateChain(
  const ACertificates: TTLSCertificateEntries);
var
  I: Integer;
begin
  if Length(ACertificates) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the server certificate chain is empty');
  for I := 0 to High(ACertificates) do
    if Length(ACertificates[I].Data) = 0 then
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 server: certificate %d of the server chain is empty', [I]);
end;

{The server signs CertificateVerify with this key, so it must carry the
  private exponent: a public-only TRSAKey (for example one built by
  TRSAKey.FromPublic) would fail only in the middle of the handshake. The
  modulus must also be long enough for the RSASSA-PSS encoding of
  rsa_pss_rsae_sha256 (RFC 8446, 4.2.3): RFC 8017, 9.1.1 requires
  emLen >= hLen + sLen + 2, i.e. 66 bytes for SHA-256 with a 32-byte salt
  and emBits = modBits - 1. A shorter key cannot produce that signature, so
  it is refused here instead of on the wire.}
procedure TLS13ServerCheckRSAPrivateKey(const AKey: TRSAKey);
var
  EMLen: Integer;
begin
  if AKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the RSA private key is nil');
  if (AKey.N = nil) or AKey.N.IsZero then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the RSA private key has no modulus');
  if (AKey.D = nil) or AKey.D.IsZero then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the RSA key has no private exponent; a public-only '
      + 'key cannot sign CertificateVerify');
  EMLen := (AKey.N.BitLength - 1 + 7) div 8;
  if EMLen < 66 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: the RSA key is %d bits; rsa_pss_rsae_sha256 needs a '
      + 'modulus long enough for a 66-byte PSS encoding (RFC 8017, 9.1.1)',
      [AKey.N.BitLength]);
end;

{An EC key is only usable when its curve has a TLS 1.3 signature scheme
  (RFC 8446, 4.4.3): P-256 pairs with ecdsa_secp256r1_sha256 and P-384 with
  ecdsa_secp384r1_sha384. A curve without one could never sign a
  CertificateVerify, so it is rejected at configuration time.}
procedure TLS13ServerCheckECPrivateKey(const AKey: TECPrivateKey);
begin
  if AKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ECDSA private key is nil');
  if AKey.PrivateKey = nil then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ECDSA private key has no private scalar');
  if TLS13ServerECSchemeForCurve(AKey.CurveName) = 0 then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: ECDSA key curve "%s" has no usable TLS 1.3 signature '
      + 'scheme (only P-256 and P-384 are supported)', [AKey.CurveName]);
end;

constructor TTLS13Server.Create;
begin
  inherited Create;
  FCertificates := nil;
  FRSAKey := nil;
  FECKey := nil;
  FBuffer := TTLSHandshakeBuffer.Create;
  FTransport := nil;
  FConnected := False;
  FHandshakeDone := False;
  FStarted := False;
  FPeerClosed := False;
  FServerHelloSent := False;
  FFatalAlertSent := False;
  FClientHello := Default(TTLS13ServerClientHello);
  FEphemeral := Default(TTLS13KeyShare);
end;

destructor TTLS13Server.Destroy;
begin
  ReleaseEphemeralKey;
  ReleaseSecrets;
  FreeAndNil(FBuffer);
  ReleaseCredentials;
  inherited Destroy;
end;

procedure TTLS13Server.ReleaseCredentials;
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

procedure TTLS13Server.SetRSACredentials(
  const ACertificates: TTLSCertificateEntries; const AKey: TRSAKey);
begin
  {Every check runs before anything is taken over or freed: a rejected call
    leaves the previous credentials intact and AKey owned by the caller.}
  TLS13ServerCheckCertificateChain(ACertificates);
  TLS13ServerCheckRSAPrivateKey(AKey);

  {Only one key can authenticate the handshake, so a previously installed
    ECDSA key is dropped as soon as the chain replaces it.}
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
  FCertificates := TLS13ServerCopyCertificateChain(ACertificates);
end;

procedure TTLS13Server.SetECDSACredentials(
  const ACertificates: TTLSCertificateEntries; const AKey: TECPrivateKey);
begin
  TLS13ServerCheckCertificateChain(ACertificates);
  TLS13ServerCheckECPrivateKey(AKey);

  if FRSAKey <> nil then
    FreeAndNil(FRSAKey);
  if FECKey <> AKey then
  begin
    if FECKey <> nil then
      FECKey.Free;
    FECKey := AKey;
  end;
  FCertificates := TLS13ServerCopyCertificateChain(ACertificates);
end;

procedure TTLS13Server.ClearCredentials;
begin
  ReleaseCredentials;
end;

function TTLS13Server.CertificateChain: TTLSCertificateEntries;
begin
  {A copy, so the caller cannot change the server's configuration by
    modifying the array it receives.}
  Result := TLS13ServerCopyCertificateChain(FCertificates);
end;

function TTLS13Server.GetCertificateCount: Integer;
begin
  Result := Length(FCertificates);
end;

function TTLS13Server.GetHasRSACredentials: Boolean;
begin
  Result := FRSAKey <> nil;
end;

function TTLS13Server.GetHasECDSACredentials: Boolean;
begin
  Result := FECKey <> nil;
end;

{The connection-level read-only properties. Before Accept, or after
  Shutdown/Close, they report the zero/default values: the handshake flag is
  False, the negotiated suite and group may be 0 and the remaining plaintext
  is empty. Tests and diagnostics therefore read them only after a successful
  handshake, when they name what was actually negotiated on the wire.}
function TTLS13Server.GetHandshakeDone: Boolean;
begin
  {A fallback connection completed its handshake in the TLS 1.2 server, so the
    completion flag lives there.}
  if FFallbackUsed then
    Exit(FTLS12Fallback.HandshakeDone);
  Result := FHandshakeDone;
end;

function TTLS13Server.GetCipherSuite: TTLSCipherSuite;
begin
  if FFallbackUsed then
    Exit(FTLS12Fallback.CipherSuite);
  Result := FCipherSuite;
end;

function TTLS13Server.GetNegotiatedGroup: TTLSNamedGroup;
begin
  Result := FGroup;
end;

function TTLS13Server.GetSignatureScheme: TTLSSignatureScheme;
begin
  Result := FSignatureScheme;
end;

function TTLS13Server.GetPendingBytes: LongInt;
begin
  {Recv keeps the tail of a record the caller did not take; the same
    arithmetic as TTLS13Client.PendingBytes, clamped so a stale position can
    never look like pending data. A fallback connection buffers its plaintext
    inside the TLS 1.2 server, which does not expose that counter, so this
    reports only the TLS 1.3 buffer.}
  Result := Length(FRecvBuf) - FRecvPos;
  if Result < 0 then
    Result := 0;
end;

procedure CheckTLS13ServerRecordSequenceNumber(ASeq: QWord;
  const AKeySet: string);
begin
  {RFC 8446, 5.5: a record sequence number is 64 bits, increments with every
    record of its key set and MUST NOT wrap. This server has no KeyUpdate
    (out of scope), so it cannot rekey before the wrap and must abort while
    the last record is still unwritten. Reserving High(QWord) — the highest
    sequence number the counter can hold — makes every increment of the
    counters safe and guarantees that a nonce is never reused.}
  if ASeq >= High(QWord) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: %s record sequence number exhausted (RFC 8446, 5.5); '
      + 'a KeyUpdate would be required, which is out of scope', [AKeySet]);
end;

procedure TTLS13Server.CheckRecordSequenceNumber(ASeq: QWord;
  const AKeySet: string);
begin
  CheckTLS13ServerRecordSequenceNumber(ASeq, AKeySet);
end;

{--- TTLS13Server: session teardown ------------------------------------ }

procedure TTLS13Server.ResetConnection;
begin
  {Everything that belongs to one connection is dropped here: the borrowed
    transport reference, both completion flags, the parsed ClientHello and
    its client shares, the transcript, the ephemeral key pair, the whole key
    schedule with its record keys and counters, and the leftover plaintext.
    Only the configuration — the certificate chain and the private key —
    survives, so a closed object stays inert. Calling it twice is harmless,
    which is what makes Shutdown, Close and Destroy compose.}
  FTransport := nil;
  FConnected := False;
  FHandshakeDone := False;
  FPeerClosed := False;
  FServerHelloSent := False;
  FFatalAlertSent := False;
  FClientHello := Default(TTLS13ServerClientHello);
  FRecvBuf := nil;
  FRecvPos := 0;
  FBuffer.Clear;
  ReleaseEphemeralKey;
  ReleaseSecrets;
end;

procedure TTLS13Server.Shutdown;
begin
  if not FConnected then
    Exit;
  {A fallback connection was negotiated and is protected by the TLS 1.2
    server, which also owns its close_notify and record counters.}
  if FFallbackUsed then
  begin
    try
      FTLS12Fallback.Shutdown;
    finally
      ResetConnection;
    end;
    Exit;
  end;
  try
    {RFC 8446, 6: the closing party announces the end of the write side.
      Once the handshake completed, close_notify is an ordinary protected
      record — inner content type alert under the server application traffic
      keys, with the current server sequence number (RFC 8446, 5.2/5.3) — so
      the peer can authenticate it; WriteAlert owns that framing. Without a
      completed handshake there is no application write state and no TLS
      stream to close, so nothing is sent. A fatal alert already sent for this
      connection (RFC 8446, 6 terminates it) rules the goodbye out.}
    if FHandshakeDone and not FFatalAlertSent then
      WriteAlert(alWarning, adCloseNotify);
  finally
    {The session is released even when the alert could not be written: secrets
      never outlive their connection, and a write error (an ETLS12Error from
      the shared record layer) still reaches the caller after the cleanup.}
    ResetConnection;
  end;
end;

procedure TTLS13Server.Close;
begin
  {Silent closure: the peer is gone or the channel is not trusted enough to
    say goodbye on it. The state release is the same as Shutdown's; a fallback
    connection is closed by the TLS 1.2 server that owns its state.}
  try
    if FFallbackUsed then
      FTLS12Fallback.Close;
  finally
    ResetConnection;
  end;
end;

{--- TTLS13Server: handshake ------------------------------------------- }

procedure TTLS13Server.ReleaseEphemeralKey;
begin
  {TLS13KeyShareFree releases the private scalar (a TBN) and resets the
    record; a second call is harmless.}
  TLS13KeyShareFree(FEphemeral);
end;

procedure TTLS13Server.ReleaseSecrets;
begin
  FHandshakeSecret := nil;
  FMasterSecret := nil;
  FClientHandshakeTrafficSecret := nil;
  FServerHandshakeTrafficSecret := nil;
  FClientApplicationTrafficSecret := nil;
  FServerApplicationTrafficSecret := nil;
  FClientHandshakeKeys.Key := nil;
  FClientHandshakeKeys.IV := nil;
  FServerHandshakeKeys.Key := nil;
  FServerHandshakeKeys.IV := nil;
  FClientApplicationKeys.Key := nil;
  FClientApplicationKeys.IV := nil;
  FServerApplicationKeys.Key := nil;
  FServerApplicationKeys.IV := nil;
  FClientSeq := 0;
  FServerSeq := 0;
end;

procedure TTLS13Server.WriteAlert(ALevel: TTLSAlertLevel;
  ADescription: TTLSAlertDescription);
var
  Alert, Inner, Fragment: TBytes;
  Keys: TTLS13RecordKeys;
  KeySet: string;
begin
  Alert := EncodeTLSAlert(ALevel, ADescription);
  {The protection level follows the traffic keys in use, not the alert itself:
    RFC 8446, 5 protects every record after the ServerHello and RFC 8446, 6
    keeps alerts inside that record layer. The application keys are installed
    as soon as the server Finished is on the wire and win from then on, because
    that is when the client switches its read keys (RFC 8446, 7.1); the
    handshake keys cover the flight that precedes the Finished; before both the
    connection is still plaintext.}
  if Length(FServerApplicationKeys.Key) > 0 then
  begin
    Keys := FServerApplicationKeys;
    KeySet := 'server application';
  end
  else if Length(FServerHandshakeKeys.Key) > 0 then
  begin
    Keys := FServerHandshakeKeys;
    KeySet := 'server handshake';
  end
  else
  begin
    {No keys yet: the alert goes out in a plaintext alert record. If the
      ServerHello already left, however, the peer reads every further record
      as protected (RFC 8446, 5), so a plaintext alert would only turn the
      original failure into a decode error on the other side.}
    if FServerHelloSent then
      Exit;
    WriteTLSRecord(FTransport, ctAlert, Alert, TLS13RecordLegacyVersion);
    Exit;
  end;
  {The alert is one more record of its key set, so it takes the next sequence
    number (RFC 8446, 5.3) — checked first so the counter can never wrap.}
  CheckRecordSequenceNumber(FServerSeq, KeySet);
  Inner := TLS13EncodeInnerPlaintext(TLS13ContentAlert, Alert);
  Fragment := TLS13ProtectRecordFragment(FCipherSuite, Keys.Key, Keys.IV,
    FServerSeq, Inner);
  WriteTLSRecord(FTransport, ctApplicationData, Fragment,
    TLS13RecordLegacyVersion, TLSRecordMaxCiphertext);
  Inc(FServerSeq);
end;

procedure TTLS13Server.SendFailureAlert(ADescription: TTLSAlertDescription);
begin
  if FTransport = nil then
    Exit;
  {RFC 8446, 6: a fatal alert terminates the connection, so a second one (for
    example protocol_version followed by handshake_failure) must not follow.}
  if FFatalAlertSent then
    Exit;
  FFatalAlertSent := True;
  try
    WriteAlert(alFatal, ADescription);
  except
    {Swallowed on purpose: the original handshake error is the one the caller
      must see.}
  end;
end;

procedure TTLS13Server.ReadPlaintextHandshakeRecord;
var
  Rec: TTLSRecord;
  Alert: TTLSAlert;
begin
  Rec := ReadTLSRecord(FTransport);
  case Ord(Rec.ContentType) of
    TLS13ContentChangeCipherSpec:
      {RFC 8446, 5 allows a compatibility change_cipher_spec only after the
        first ClientHello. The ClientHello is still incomplete here, so any
        CCS seen at this point is a protocol violation, not a middlebox
        compatibility record.}
      raise ETLS13Error.Create(
        'TLS 1.3 server: unexpected change_cipher_spec before the '
        + 'ClientHello (RFC 8446, 5)');
    TLS13ContentHandshake:
      FBuffer.Append(Rec.Fragment);
    TLS13ContentAlert:
      begin
        Alert := DecodeTLSAlert(Rec.Fragment);
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 server: the client aborted the handshake with a %s alert '
          + '(%s)', [TLSAlertLevelName(Alert.Level),
          TLSAlertDescriptionName(Alert.Description)]);
      end;
  else
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: unexpected record type %d during the handshake',
      [Ord(Rec.ContentType)]);
  end;
end;

function TTLS13Server.NextPlaintextHandshakeMessage: TTLSHandshakeMessage;
begin
  while not FBuffer.HasCompleteMessage do
    ReadPlaintextHandshakeRecord;
  Result := FBuffer.TakeMessage;
end;

function TTLS13Server.ReadClientHello: Boolean;
var
  Msg: TTLSHandshakeMessage;
begin
  {--- ClientHello (RFC 8446, 4.1.2) -----------------------------------}
  Msg := NextPlaintextHandshakeMessage;
  if Msg.MsgType <> htClientHello then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: expected ClientHello, got %s',
      [TLSHandshakeTypeName(Msg.MsgType)]);
  FClientHello := ParseTLS13ServerClientHelloMessage(Msg);
  {Version negotiation is decided from supported_versions alone: a present
    0x0304 selects TLS 1.3, whatever else the client offers.}
  Result := FClientHello.OffersTLS13;
end;

procedure TTLS13Server.UseTLS12Fallback;
var
  Recorder: TTLS13ServerRecordingTransport;
begin
  if FTLS12Fallback = nil then
  begin
    {RFC 8446, 4.2.1: without a 0x0304 offer there is no TLS 1.3 version to
      select, and answering with a version the client did not offer is
      forbidden. The alert is plaintext because no handshake keys exist yet.}
    SendFailureAlert(adProtocolVersion);
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello does not offer TLS 1.3 in '
      + 'supported_versions and no TLS 1.2 fallback is configured');
  end;
  {The fallback must see exactly the bytes already consumed for the
    ClientHello, so the recording wrapper turns them into a replay transport
    over the same wire and stops recording.}
  Recorder := FTransport as TTLS13ServerRecordingTransport;
  FTransport := Recorder.ReplayTransport;
  {RFC 8446, 4.2.1/4.2.10: a server that also supports TLS 1.3 marks the
    negotiated downgrade in server_random with DOWNGRD\x01.}
  FTLS12Fallback.SupportsTLS13 := True;
  FFallbackUsed := True;
  FTLS12Fallback.Accept(FTransport);
  FHandshakeDone := FTLS12Fallback.HandshakeDone;
end;

procedure TTLS13Server.NegotiateAndSendServerHello;
var
  ClientShare: TTLS13KeyShareEntry;
  DHE, HelloBody, ServerHelloMsg: TBytes;
  Params: TTLS13ServerHelloParams;
begin

  {The 1.3-only ClientHello requirements (legacy_version 0x0303, one null
    compression method, an extensions block) that the parser leaves to
    version selection.}
  CheckTLS13ServerClientHello(FClientHello);

  {PSK resumption and 0-RTT change the handshake shape; neither is
    implemented, so an offer is rejected before any key material exists.}
  if FClientHello.HasPreSharedKey then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello offers pre_shared_key (PSK '
      + 'resumption), which is not supported');
  if FClientHello.HasEarlyData then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the ClientHello offers early_data (0-RTT), which is '
      + 'not supported');

  {--- Negotiation ------------------------------------------------------}
  FCipherSuite := SelectTLS13ServerCipherSuite(FClientHello.CipherSuites);
  FHashKind := TLS13CipherSuiteHashKind(FCipherSuite);
  ClientShare := SelectTLS13ServerKeyShare(FClientHello);
  FGroup := ClientShare.Group;
  if FRSAKey <> nil then
    FSignatureScheme := SelectTLS13ServerSignatureScheme(FRSAKey,
      FClientHello.SignatureSchemes)
  else
    FSignatureScheme := SelectTLS13ServerSignatureScheme(FECKey,
      FClientHello.SignatureSchemes);

  {--- Ephemeral (EC)DHE key and shared secret (RFC 8446, 4.2.8, 7.4) ---}
  try
    FEphemeral := TLS13KeyShareGenerate(FGroup);
    DHE := TLS13KeyShareSecret(FEphemeral, ClientShare.KeyExchange);
  except
    on E: ETLS13Error do
      raise;
    on E: Exception do
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 server: cannot compute the (EC)DHE shared secret: %s',
        [E.Message]);
  end;

  {--- ServerHello: the one plaintext handshake message of this role ---}
  Params.LegacySessionID := FClientHello.LegacySessionID;
  Params.Random := nil; {32 fresh bytes from tls.rand}
  Params.CipherSuite := FCipherSuite;
  Params.KeyShare.Group := FEphemeral.Group;
  Params.KeyShare.KeyExchange := FEphemeral.PublicKey;
  HelloBody := BuildTLS13ServerHelloBody(Params);
  ServerHelloMsg := EncodeTLSHandshakeMessage(htServerHello, HelloBody);
  WriteTLSRecord(FTransport, ctHandshake, ServerHelloMsg,
    TLS13RecordLegacyVersion);
  {From this point on the peer expects protected records (RFC 8446, 5), so
    WriteAlert refuses to emit a plaintext alert if the key schedule below
    fails.}
  FServerHelloSent := True;
  FBuffer.AppendTranscript(htServerHello, HelloBody);

  {--- Key schedule up to the handshake traffic secrets (RFC 8446, 7.1).
    The transcript through ServerHello is what both handshake secrets are
    derived from; the master secret is kept for the application secrets
    once the server Finished enters the transcript.}
  FHandshakeSecret := TLS13HandshakeSecret(FHashKind,
    TLS13EarlySecret(FHashKind, nil), DHE);
  FClientHandshakeTrafficSecret := TLS13ClientHandshakeTrafficSecret(
    FHashKind, FHandshakeSecret, FBuffer.Transcript);
  FServerHandshakeTrafficSecret := TLS13ServerHandshakeTrafficSecret(
    FHashKind, FHandshakeSecret, FBuffer.Transcript);
  FMasterSecret := TLS13MasterSecret(FHashKind, FHandshakeSecret);
  FClientHandshakeKeys := TLS13DeriveRecordKeys(FHashKind, FCipherSuite,
    FClientHandshakeTrafficSecret);
  FServerHandshakeKeys := TLS13DeriveRecordKeys(FHashKind, FCipherSuite,
    FServerHandshakeTrafficSecret);
  {Every key set starts its own sequence number at zero (RFC 8446, 5.3);
    the ServerHello itself is plaintext and does not consume one.}
  FClientSeq := 0;
  FServerSeq := 0;
end;

procedure TTLS13Server.WriteProtectedHandshake(const AMessage: TBytes);
var
  Inner, Fragment: TBytes;
begin
  {Every record of the flight goes out under the handshake keys derived in
    NegotiateAndSendServerHello; without them there is no nonce and no
    key, so this is a programming error, not a peer error.}
  if Length(FServerHandshakeKeys.Key) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: cannot protect a record before the handshake keys '
      + 'are derived');
  {RFC 8446, 5.2: a protected record always has application_data as its
    outer type; the real content type travels in the inner plaintext. No
    padding is added — none is required and it would only enlarge the
    flight.}
  Inner := TLS13EncodeInnerPlaintext(TLS13ContentHandshake, AMessage);
  CheckRecordSequenceNumber(FServerSeq, 'server handshake');
  Fragment := TLS13ProtectRecordFragment(FCipherSuite,
    FServerHandshakeKeys.Key, FServerHandshakeKeys.IV, FServerSeq, Inner);
  {RFC 8446, 5.3: the sequence number of the write key set advances with
    every record, protected handshake records included.}
  Inc(FServerSeq);
  WriteTLSRecord(FTransport, ctApplicationData, Fragment,
    TLS13RecordLegacyVersion);
end;

procedure TTLS13Server.SendProtectedHandshakeMessage(AType: TTLSHandshakeType;
  const ABody: TBytes);
var
  Msg: TBytes;
begin
  Msg := EncodeTLSHandshakeMessage(AType, ABody);
  {The transcript is the verbatim header||body of every message, so the same
    body that is framed is the one appended. Appending first keeps the
    transcript consistent with the bytes on the wire; a write that fails
    aborts the handshake, so a half-updated transcript is never used.}
  FBuffer.AppendTranscript(AType, ABody);
  WriteProtectedHandshake(Msg);
end;

procedure TTLS13Server.SendServerFlight;
var
  EEParams: TTLS13ServerEncryptedExtensionsParams;
  EEBody, CertBody: TBytes;
  CertVerifyContent, Signature, CertVerifyBody: TBytes;
  TranscriptHash, FinishedBody: TBytes;
begin
  {Accept already refused a server without credentials, and the keys exist
    once the ServerHello is on the wire; the checks make a direct call to
    this private step fail loudly instead of dereferencing nil.}
  if (FRSAKey = nil) and (FECKey = nil) then
    raise ETLS13Error.Create(
      'TLS 1.3 server: no credentials installed for the server flight');
  if Length(FServerHandshakeKeys.Key) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the server flight needs derived handshake keys');

  {--- EncryptedExtensions (RFC 8446, 4.3.1) ---------------------------}
  {server_name is acknowledged only when the ClientHello carried it: RFC
    6066, 3 lets the server send the extension back empty to confirm the
    name, and RFC 8446, 4.3.1 forbids extending the client's offer.}
  EEParams.AcknowledgeServerName := FClientHello.ServerName <> '';
  EEBody := BuildTLS13ServerEncryptedExtensionsBody(EEParams);
  SendProtectedHandshakeMessage(htEncryptedExtensions, EEBody);

  {--- Certificate (RFC 8446, 4.4.2) ------------------------------------}
  {The TLS 1.3 Certificate carries no request context (the server never
    answers a CertificateRequest) and no per-entry extensions.}
  CertBody := BuildTLS13ServerCertificateBody(FCertificates);
  SendProtectedHandshakeMessage(htCertificate, CertBody);

  {--- CertificateVerify (RFC 8446, 4.4.3) ------------------------------}
  {The signed content binds Transcript-Hash(Handshake Context,
    Certificate), so the hash is taken with Certificate already in the
    transcript.}
  TranscriptHash := TLS13TranscriptHash(FHashKind, FBuffer.Transcript);
  CertVerifyContent := TLS13CertificateVerifyContent(
    TLS13ContextStringServerCertificateVerify, TranscriptHash);
  if FRSAKey <> nil then
    Signature := SignTLS13ServerCertificateVerify(FRSAKey,
      CertVerifyContent, FSignatureScheme)
  else
    Signature := SignTLS13ServerCertificateVerify(FECKey,
      CertVerifyContent, FSignatureScheme);
  CertVerifyBody := BuildTLS13ServerCertificateVerifyBody(FSignatureScheme,
    Signature);
  SendProtectedHandshakeMessage(htCertificateVerify, CertVerifyBody);

  {--- Finished (RFC 8446, 4.4.4) ---------------------------------------}
  {verify_data covers the transcript through CertificateVerify; the
    Finished itself is excluded, which is why the hash is taken before this
    message is appended.}
  TranscriptHash := TLS13TranscriptHash(FHashKind, FBuffer.Transcript);
  FinishedBody := BuildTLS13ServerFinishedBody(FHashKind,
    FServerHandshakeTrafficSecret, TranscriptHash);
  SendProtectedHandshakeMessage(htFinished, FinishedBody);

  {--- Application traffic secrets (RFC 8446, 7.1) ----------------------}
  {The transcript now runs through the server Finished, which is exactly the
    context of "c ap traffic"/"s ap traffic". The client switches its read
    keys as soon as it has verified this Finished — before it sends its own —
    so the server application key set has to be installed now: a refusal of
    the client Finished below is then announced with an alert the client can
    still decrypt. DeriveApplicationKeys resets the server sequence number to
    zero, because a new key set numbers its records from there (RFC 8446,
    5.3).}
  TranscriptHash := TLS13TranscriptHash(FHashKind, FBuffer.Transcript);
  DeriveApplicationKeys(TranscriptHash);
end;

procedure TTLS13Server.ReadProtectedHandshakeRecord;
var
  Rec: TTLSRecord;
  Plain, Content: TBytes;
  ContentType: Byte;
  Alert: TTLSAlert;
begin
  {Every protected record needs the client handshake keys for its nonce and
    AEAD key; without them a peer record cannot be authenticated at all, so
    this is a programming error rather than a peer error.}
  if Length(FClientHandshakeKeys.Key) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: cannot read a protected record before the client '
      + 'handshake keys are derived');
  Rec := ReadTLSRecord(FTransport);
  case Ord(Rec.ContentType) of
    TLS13ContentChangeCipherSpec:
      begin
        {RFC 8446, 5 and Appendix D.4: a client may inject a bare
          compatibility change_cipher_spec between its ClientHello and its
          Finished. It stays unprotected, carries exactly one byte 0x01 and
          does not advance any sequence number, so it is validated and
          dropped without touching the buffer.}
        TLS13CheckLegacyChangeCipherSpec(Rec.Fragment);
        Exit;
      end;
    TLS13ContentAlert:
      begin
        {A client that rejects the ServerHello aborts before it has a
          protected channel, so an unprotected alert is legal here and must
          be reported as the abort it is (RFC 8446, 5/6).}
        Alert := DecodeTLSAlert(Rec.Fragment);
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 server: the client aborted the handshake with an '
          + 'unprotected %s alert (%s)', [TLSAlertLevelName(Alert.Level),
          TLSAlertDescriptionName(Alert.Description)]);
      end;
    TLS13ContentApplicationData:
      begin end;
  else
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: unexpected record type %d from the client during the '
      + 'handshake', [Ord(Rec.ContentType)]);
  end;

  {RFC 8446, 5.2: a protected record always has application_data as its
    outer type; the real type travels in the inner plaintext. A bad tag or
    a truncated fragment raises ETLS13Error in the unprotect helper, which
    must abort the handshake. Only a record that authenticated advances the
    read sequence number (RFC 8446, 5.3).}
  CheckRecordSequenceNumber(FClientSeq, 'client handshake');
  Plain := TLS13UnprotectRecordFragment(FCipherSuite,
    FClientHandshakeKeys.Key, FClientHandshakeKeys.IV, FClientSeq,
    Rec.Fragment);
  Inc(FClientSeq);
  TLS13DecodeInnerPlaintext(Plain, ContentType, Content);
  case ContentType of
    TLS13ContentHandshake:
      FBuffer.Append(Content);
    TLS13ContentAlert:
      begin
        Alert := DecodeTLSAlert(Content);
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 server: the client aborted the handshake with a %s alert '
          + '(%s)', [TLSAlertLevelName(Alert.Level),
          TLSAlertDescriptionName(Alert.Description)]);
      end;
  else
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: unexpected inner content type %d from the client '
      + 'during the handshake', [ContentType]);
  end;
end;

function TTLS13Server.NextProtectedHandshakeMessage: TTLSHandshakeMessage;
begin
  while not FBuffer.HasCompleteMessage do
    ReadProtectedHandshakeRecord;
  Result := FBuffer.TakeMessage;
end;

procedure TTLS13Server.ReadClientFinished;
var
  Msg: TTLSHandshakeMessage;
  TranscriptHash: TBytes;
begin
  if Length(FClientHandshakeTrafficSecret) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: cannot verify the client Finished before the client '
      + 'handshake traffic secret is derived');
  while not FBuffer.HasCompleteMessage do
    ReadProtectedHandshakeRecord;
  {verify_data covers the transcript through the server Finished — every
    message extracted from the buffer so far. FBuffer.TakeMessage appends the
    Finished to that transcript, so the hash is snapshotted first; a message
    of the wrong type or a failed comparison aborts the handshake before the
    transcript is used again.}
  TranscriptHash := TLS13TranscriptHash(FHashKind, FBuffer.Transcript);
  Msg := FBuffer.TakeMessage;
  if Msg.MsgType <> htFinished then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: expected the client Finished, got %s',
      [TLSHandshakeTypeName(Msg.MsgType)]);
  {The Finished body is exactly HashLen bytes of verify_data (RFC 8446,
    4.4.4); a different length cannot authenticate anything, and checking it
    keeps the comparison below from short-circuiting on a length mismatch.}
  if Length(Msg.Body) <> TLS13HashLen(FHashKind) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: the client Finished carries %d bytes of verify_data, '
      + 'expected %d', [Length(Msg.Body), TLS13HashLen(FHashKind)]);
  {verify_data is secret-dependent, so it is recomputed from the client
    handshake traffic secret and compared in constant time (RFC 8446,
    4.4.4): TLS13CheckVerifyDataFromHash never exits early on the first
    differing byte. A mismatch means the peer does not hold the handshake
    keys and must be treated as a fatal handshake failure.}
  if not TLS13CheckVerifyDataFromHash(FHashKind,
    FClientHandshakeTrafficSecret, TranscriptHash, Msg.Body) then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the client Finished verify_data does not match');
  {No key schedule work is left here: both application traffic secrets were
    derived from the same transcript hash as soon as the server Finished was
    sent (RFC 8446, 7.1), so that a failed comparison above can be reported
    under keys the client is already reading. Accept flips HandshakeDone only
    after this check, so no application data is sent before it.}
  {The client Finished was the last record of the client handshake key set and
    the client has already switched to its application keys, so the read side
    starts the new key set at sequence number zero (RFC 8446, 5.3). The write
    side was reset when the application keys were derived; if this handshake
    fails, the fatal alert is the first record of that key set.}
  FClientSeq := 0;
end;

procedure TTLS13Server.DeriveApplicationKeys(
  const ATranscriptHash: TBytes);
begin
  {The master secret is the IKM of both application traffic secrets and is
    derived with the ServerHello, so its absence is a programming error:
    without it no application key set can exist (RFC 8446, 7.1).}
  if Length(FMasterSecret) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: cannot derive the application keys before the master '
      + 'secret');
  {ATranscriptHash is already Transcript-Hash(ClientHello..server
    Finished), so the hash entry point is used: TLS13DeriveSecret would hash
    the digest a second time and produce keys no peer can compute. A hash of
    the wrong length cannot belong to this schedule (RFC 8446, 7.1).}
  if Length(ATranscriptHash) <> TLS13HashLen(FHashKind) then
    raise ETLS13Error.CreateFmt(
      'TLS 1.3 server: cannot derive the application keys from a %d-byte '
      + 'transcript hash, expected %d',
      [Length(ATranscriptHash), TLS13HashLen(FHashKind)]);

  {RFC 8446, 7.1: Derive-Secret(Master Secret, "c ap traffic"/"s ap
    traffic", ClientHello...server Finished).}
  FClientApplicationTrafficSecret := TLS13DeriveSecretFromHash(FHashKind,
    FMasterSecret, TLS13LabelClientApplicationTraffic, ATranscriptHash);
  FServerApplicationTrafficSecret := TLS13DeriveSecretFromHash(FHashKind,
    FMasterSecret, TLS13LabelServerApplicationTraffic, ATranscriptHash);
  {RFC 8446, 7.3: the record keys and IVs of each direction come from its
    own traffic secret, so the two directions never share a nonce.}
  FClientApplicationKeys := TLS13DeriveRecordKeys(FHashKind, FCipherSuite,
    FClientApplicationTrafficSecret);
  FServerApplicationKeys := TLS13DeriveRecordKeys(FHashKind, FCipherSuite,
    FServerApplicationTrafficSecret);

  {RFC 8446, 5.3: every key set numbers its records from zero. Switching the
    write side to the server application keys and the read side to the client
    application keys therefore restarts both counters; the handshake key sets
    keep their own, which is why the reset lives here and not in the record
    helpers.}
  FClientSeq := 0;
  FServerSeq := 0;
end;

procedure TTLS13Server.Accept(ATransport: ITLSTransport);
var
  Recorder: TTLS13ServerRecordingTransport;
begin
  {Every check runs before the transport is touched, so a misconfigured
    server never consumes a ClientHello it cannot answer.}
  if FStarted or FHandshakeDone then
    raise ETLS13Error.Create(
      'TLS 1.3 server: the server is single-use (Accept was already called)');
  if ATransport = nil then
    raise ETLS13Error.Create('TLS 1.3 server: transport is nil');
  if (FRSAKey = nil) and (FECKey = nil) then
    raise ETLS13Error.Create(
      'TLS 1.3 server: no credentials installed; call SetRSACredentials or '
      + 'SetECDSACredentials before Accept');

  FStarted := True;
  {The ClientHello is read through a recording wrapper so the exact bytes of a
    TLS 1.2-only ClientHello can be replayed to the fallback unchanged.}
  Recorder := TTLS13ServerRecordingTransport.Create(ATransport);
  FTransport := Recorder;
  FConnected := True;
  FHandshakeDone := False;
  FFallbackUsed := False;
  FPeerClosed := False;
  FServerHelloSent := False;
  FFatalAlertSent := False;
  FRecvBuf := nil;
  FRecvPos := 0;
  FClientHello := Default(TTLS13ServerClientHello);
  FBuffer.Clear;
  ReleaseEphemeralKey;
  ReleaseSecrets;
  try
    {Version negotiation first (RFC 8446, 4.2.1): a 0x0304 offer takes the
      TLS 1.3 path and is never downgraded; otherwise the fallback finishes
      the handshake and this object only proxies the stream operations.}
    if not ReadClientHello then
    begin
      UseTLS12Fallback;
      Exit;
    end;
    {The TLS 1.3 path is chosen, so the recorded prefix is no longer needed
      and must not grow for the rest of the connection.}
    Recorder.StopRecording;
    NegotiateAndSendServerHello;
    SendServerFlight;
    {The client Finished is the last message under the handshake keys and
      authenticates the whole handshake; the server is only done once its
      verify_data has been checked. The application keys already exist (they
      were installed right after the server Finished), but no application data
      is sent before this check passes.}
    ReadClientFinished;
    FHandshakeDone := True;
  except
    on E: ETLS13Error do
    begin
      {A refusal is announced with a fatal alert before the abandoned
        handshake state is released: plaintext while version negotiation and
        negotiation run, protected under the handshake keys once the
        ServerHello is on the wire (WriteAlert picks the level from the key
        set that is in use). On the fallback path the TLS 1.2 server has
        already sent its own alert.}
      if not FFallbackUsed then
        SendFailureAlert(adHandshakeFailure);
      FConnected := False;
      FHandshakeDone := False;
      FClientHello := Default(TTLS13ServerClientHello);
      FBuffer.Clear;
      ReleaseEphemeralKey;
      ReleaseSecrets;
      raise;
    end;
    on E: ETLS12Error do
    begin
      {The shared record/handshake layer reports truncation and malformed
        framing as ETLS12Error. The refusal is announced first, while the key
        set of the current state still exists, so a failure after the
        ServerHello is reported with a protected alert. The fallback reports
        its own handshake failures as ETLS12Error after resetting its state;
        that error keeps its type and its own alert.}
      if not FFallbackUsed then
        SendFailureAlert(adHandshakeFailure);
      FConnected := False;
      FHandshakeDone := False;
      FClientHello := Default(TTLS13ServerClientHello);
      FBuffer.Clear;
      ReleaseEphemeralKey;
      ReleaseSecrets;
      if FFallbackUsed then
        raise;
      raise ETLS13Error.Create('TLS 1.3 server: ' + E.Message);
    end;
    on E: Exception do
    begin
      {Anything unexpected still must not leave an ephemeral key or a half
        derived key schedule behind; the original exception propagates.}
      if not FFallbackUsed then
        SendFailureAlert(adInternalError);
      FConnected := False;
      FHandshakeDone := False;
      FClientHello := Default(TTLS13ServerClientHello);
      FBuffer.Clear;
      ReleaseEphemeralKey;
      ReleaseSecrets;
      raise;
    end;
  end;
end;



{ --- TTLS13Server: application data (RFC 8446, 5.2) -------------------- }

procedure TTLS13Server.Send(const AData: TBytes);
var
  Offset, Total, Chunk: Integer;
  Part, Inner, Fragment: TBytes;
begin
  {A fallback connection carries TLS 1.2 records; the TLS 1.2 server owns the
    write keys, counters and its own state checks.}
  if FFallbackUsed then
  begin
    FTLS12Fallback.Send(AData);
    Exit;
  end;
  if not FHandshakeDone then
    raise ETLS13Error.Create(
      'TLS 1.3 server: Send before the handshake completed');
  {The client closed its write side, so sending now would produce data the
    peer has committed to discarding (RFC 8446, 6). Report it instead of
    pretending the bytes were delivered.}
  if FPeerClosed then
    raise ETLS13Error.Create(
      'TLS 1.3 server: Send after the client sent close_notify');
  Total := Length(AData);
  if Total = 0 then
    Exit;
  {A record carries at most 2^14 plaintext bytes (RFC 8446, 5.1), so a larger
    write becomes several records, each protected on its own.}
  Offset := 0;
  while Offset < Total do
  begin
    Chunk := Total - Offset;
    if Chunk > TLSRecordMaxPayload then
      Chunk := TLSRecordMaxPayload;
    Part := Copy(AData, Offset, Chunk);
    {RFC 8446, 5.2: a protected record always has application_data as its
      outer type; the real content type travels in the inner plaintext. No
      padding is added — none is required and it would only enlarge the
      record.}
    CheckRecordSequenceNumber(FServerSeq, 'server application');
    Inner := TLS13EncodeInnerPlaintext(TLS13ContentApplicationData, Part);
    Fragment := TLS13ProtectRecordFragment(FCipherSuite,
      FServerApplicationKeys.Key, FServerApplicationKeys.IV, FServerSeq,
      Inner);
    {The ciphertext grows by the inner content type and the AEAD tag, so the
      record is measured against the ciphertext limit (RFC 8446, 5.2). The
      counter advances only after the record was written (RFC 8446, 5.3).}
    WriteTLSRecord(FTransport, ctApplicationData, Fragment,
      TLS13RecordLegacyVersion, TLSRecordMaxCiphertext);
    Inc(FServerSeq);
    Inc(Offset, Chunk);
  end;
end;

{Refuses a post-handshake handshake message from the client. Task 23 keeps
  KeyUpdate (RFC 8446, 4.6.3) and NewSessionTicket (RFC 8446, 4.6.1) out of
  scope, and no other post-handshake type is legal from a client here, so a
  silent drop would misrepresent the session state. The message is decoded
  first, so a truncated or badly framed one is reported as such instead of as
  an unsupported feature; an empty record is refused too, because a handshake
  record must never carry a zero-length plaintext (RFC 8446, 5.4).}
procedure TLS13ServerRejectPostHandshakeHandshake(const AContent: TBytes);
var
  Rest: TBytes;
  Msg: TTLSHandshakeMessage;
  Consumed: Integer;
begin
  if Length(AContent) = 0 then
    raise ETLS13Error.Create(
      'TLS 1.3 server: empty post-handshake handshake record');
  Rest := AContent;
  while Length(Rest) > 0 do
  begin
    if Length(Rest) < TLSHandshakeHeaderLen then
      raise ETLS13Error.Create(
        'TLS 1.3 server: truncated post-handshake handshake message');
    try
      Msg := DecodeTLSHandshakeMessage(Rest, Consumed);
    except
      on E: ETLS12Error do
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 server: malformed post-handshake handshake message: %s',
          [E.Message]);
    end;
    case Msg.MsgType of
      htKeyUpdate:
        raise ETLS13Error.Create(
          'TLS 1.3 server: the client requested a KeyUpdate, which is not '
          + 'supported (RFC 8446, 4.6.3 is out of scope)');
      htNewSessionTicket:
        raise ETLS13Error.Create(
          'TLS 1.3 server: the client sent a NewSessionTicket, which is not '
          + 'supported (RFC 8446, 4.6.1 is out of scope)');
    else
      raise ETLS13Error.CreateFmt(
        'TLS 1.3 server: unexpected post-handshake handshake message %s',
        [TLSHandshakeTypeName(Msg.MsgType)]);
    end;
    Rest := Copy(Rest, Consumed, Length(Rest) - Consumed);
  end;
end;

function TTLS13Server.Recv(var ABuffer; ACount: LongInt): LongInt;
var
  Rec: TTLSRecord;
  Plain, Content: TBytes;
  ContentType: Byte;
  Alert: TTLSAlert;
  Avail, ToCopy: LongInt;
begin
  {A fallback connection carries TLS 1.2 records; the TLS 1.2 server owns the
    read keys, counters, pending plaintext and the close_notify handling.}
  if FFallbackUsed then
    Exit(FTLS12Fallback.Recv(ABuffer, ACount));
  if not FHandshakeDone then
    raise ETLS13Error.Create(
      'TLS 1.3 server: Recv before the handshake completed');
  if ACount <= 0 then
    Exit(0);
  {The closure is remembered, so a caller that keeps polling after close_notify
    sees a stable end of stream instead of blocking on a stream that will never
    grow again.}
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
      timeout or a closed connection is reported as end of stream: returning 0
      keeps a polling caller from seeing a protocol error where nothing was
      actually corrupted, and the sequence counter is not touched because no
      record was consumed.}
    try
      Rec := ReadTLSRecord(FTransport);
    except
      on E: ETLS12Error do
        Exit(0);
    end;

    case Ord(Rec.ContentType) of
      TLS13ContentChangeCipherSpec:
        begin
          {RFC 8446, 5 and Appendix D.4: a bare compatibility change_cipher_spec
            carries no key change in TLS 1.3, stays unprotected and does not
            advance any sequence number. It is validated and dropped.}
          TLS13CheckLegacyChangeCipherSpec(Rec.Fragment);
          Continue;
        end;
      TLS13ContentAlert:
        begin
          {After the handshake every record is protected, alerts included
            (RFC 8446, 5/6); a bare one is a protocol violation, not a
            closure. The peer is told so with a protected fatal alert of our
            own (RFC 8446, 6).}
          Alert := DecodeTLSAlert(Rec.Fragment);
          SendFailureAlert(adUnexpectedMessage);
          raise ETLS13Error.CreateFmt(
            'TLS 1.3 server: the client sent an unprotected alert after the '
            + 'handshake (%s)',
            [TLSAlertDescriptionName(Alert.Description)]);
        end;
      TLS13ContentApplicationData:
        begin end;
    else
      begin
        SendFailureAlert(adUnexpectedMessage);
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 server: unexpected record type %d after the handshake',
          [Ord(Rec.ContentType)]);
      end;
    end;

    {A bad tag or a truncated fragment raises ETLS13Error inside the unprotect
      helper and must abort the connection (RFC 8446, 5.2). Only a record that
      authenticated advances the read sequence number (RFC 8446, 5.3). The
      failure is reported to the peer as bad_record_mac under the application
      keys before the error propagates (RFC 8446, 6).}
    CheckRecordSequenceNumber(FClientSeq, 'client application');
    try
      Plain := TLS13UnprotectRecordFragment(FCipherSuite,
        FClientApplicationKeys.Key, FClientApplicationKeys.IV, FClientSeq,
        Rec.Fragment);
    except
      on E: ETLS13Error do
      begin
        SendFailureAlert(adBadRecordMac);
        raise;
      end;
    end;
    Inc(FClientSeq);
    {A record that authenticated but whose inner plaintext has no valid content
      type is a decode failure (RFC 8446, 6); the peer is told so under the
      application keys before the error propagates.}
    try
      TLS13DecodeInnerPlaintext(Plain, ContentType, Content);
    except
      on E: ETLS13Error do
      begin
        SendFailureAlert(adDecodeError);
        raise;
      end;
    end;

    case ContentType of
      TLS13ContentApplicationData:
        begin
          {Keep whatever the caller does not take now for the next call.}
          FRecvBuf := Content;
          FRecvPos := 0;
        end;
      TLS13ContentAlert:
        begin
          Alert := DecodeTLSAlert(Content);
          {close_notify ends the byte stream without an error; the caller sees
            the same 0 as for a transport EOF (RFC 8446, 6.1). The closure is
            recorded so later calls return 0 at once and Send refuses.}
          if Alert.Description = adCloseNotify then
          begin
            FPeerClosed := True;
            Exit(0);
          end;
          if not TLS12AlertIsFatal(Alert) then
            Continue;  { warning alerts other than close_notify carry no data }
          raise ETLS13Error.CreateFmt(
            'TLS 1.3 server: fatal alert from the client: %s',
            [TLSAlertDescriptionName(Alert.Description)]);
        end;
      TLS13ContentHandshake:
        {KeyUpdate and NewSessionTicket are out of scope (task 23), and the
          client never legitimately sends any other post-handshake message; a
          silent ignore would misrepresent the session state, so it is
          refused loudly, naming the offending message. The refusal is
          announced to the peer with a protected unexpected_message alert.}
        try
          TLS13ServerRejectPostHandshakeHandshake(Content);
        except
          on E: ETLS13Error do
          begin
            SendFailureAlert(adUnexpectedMessage);
            raise;
          end;
        end;
    else
      begin
        SendFailureAlert(adUnexpectedMessage);
        raise ETLS13Error.CreateFmt(
          'TLS 1.3 server: unexpected inner content type %d after the '
          + 'handshake', [ContentType]);
      end;
    end;
  end;
end;

end.
