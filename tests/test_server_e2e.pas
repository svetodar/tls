{ SPDX-License-Identifier: Apache-2.0 }
unit test_server_e2e;
{ Server interop and end-to-end tests (task 25 — docs/tasks/25-server-e2e.md),
  stage S5 of docs/plan-server.md.

  The library server (tls.tlsserversocket.TTLSServerSession over
  TTLSTCPServerListener) is driven over a real loopback socket by an
  independent reference: `openssl s_client`. The server side of every round is
  read back from the session itself — the negotiated version, the cipher suite,
  the TLS 1.2 fallback flag and the request it received — while the client side
  is what openssl printed: the `-brief` summary — protocol version, cipher
  suite, peer certificate, signature scheme and digest, verification and the
  temporary key it got — plus the application data it read. A round therefore
  agrees on both ends of the same handshake, and the authentication is
  openssl's own: the leaf is checked against the CA the PKI generated, not
  against our verifier, and the signature lines name the scheme and the digest
  whose signature openssl verified, so the handshake signature the server
  produced (ServerKeyExchange in TLS 1.2, CertificateVerify in TLS 1.3) is
  checked by the independent reference.

  Credentials are throwaway: e2e_support.TE2EPki generates a fresh CA and a
  localhost leaf with the openssl CLI into a private temporary directory for
  every round, and deletes it on destruction (the git-ignored keys under
  tests/fixtures are never used here). The PKI is RSA or EC on P-256 or P-384,
  so the rounds cover both authentication types and both ECDSA signature schemes
  RFC 5246, 7.4.1.4.1 pairs with a curve. The server loads the leaf key through
  tls.privkey and presents the leaf DER the PKI exported — the exact bytes a
  Certificate message carries.

  Two protocol versions are driven. A TLS 1.2 round (`s_client -tls1_2`) offers
  no TLS 1.3 in supported_versions, so TTLS13Server replays the recorded
  ClientHello to the fallback (RFC 8446, 4.2.1) and the session reports snvTLS12
  with FallbackUsed set. A TLS 1.3 round (`s_client -tls1_3`) offers 0x0304 and
  takes the 1-RTT handshake of RFC 8446: the session reports snvTLS13 with
  FallbackUsed False and one of the three AEAD suites of RFC 8446, B.4. The
  suite names are the openssl spellings of the identifiers tls.tls12 and
  tls.tls13 negotiate, so a round pins the library's suite id and openssl's name
  for the same suite. TLS 1.3 key exchange is (EC)DHE over X25519, P-256 or
  P-384; the server prefers X25519, so an unpinned round must show the group the
  server picked, and `-groups` pins the other two to prove the offer is honoured.
  CertificateVerify is rsa_pss_rsae_sha256 for an RSA leaf (RFC 8446, 4.2.3
  keeps the PKCS#1 v1.5 schemes out of TLS 1.3) and the ECDSA scheme that names
  the curve of an EC leaf.

  Application data: the session writes its answer immediately after the
  handshake, before reading the request, because `s_client -no_ign_eof` exits
  the moment its stdin reaches EOF — the bytes have to be on the wire before the
  client stops reading. The request still arrives (the helper feeds stdin before
  closing it), and the server reports it.

  Security extensions are read from the reference too. A TLS 1.2 round echoes
  extended_master_secret (RFC 7627) and acknowledges server_name with the empty
  extension RFC 6066, 3 defines; a TLS 1.3 round acknowledges the name inside
  EncryptedExtensions and never carries EMS at all. `openssl s_client
  -tlsextdebug` prints every extension the server sent by name, id and the length
  of extension_data, so those rounds assert the acknowledgement and the echo as
  openssl parsed them. `-brief` implies `-quiet`, which sends that dump to a null
  BIO, so an extension round drops `-brief` and pins the certificate check with
  `-verify_return_error` instead: a chain openssl cannot verify to the generated
  CA aborts the handshake and the run exits non-zero. A round without
  `-servername` proves the acknowledgement is a response to an offer rather than
  a constant the server always sends.

  The chain the server presents is checked outside a handshake too. `openssl
  verify -CAfile <the CA that signed it> <leaf.der>` reads the DER the server
  puts into its Certificate message — openssl verify accepts DER as well as PEM —
  and says whether it chains to that CA; the same command with
  `-purpose sslserver` additionally says the leaf is usable as a TLS server
  certificate, which its CA:FALSE, keyUsage and EKU serverAuth extensions have
  to support. The two negative rounds prove the `OK` line is a verdict on this
  certificate rather than a verdict openssl gives to any input: a leaf offered
  against a foreign CA is rejected with "unable to get local issuer certificate",
  and the same leaf asked for the sslclient purpose is rejected with "unsuitable
  certificate purpose".

  A TLS 1.2 ServerKeyExchange signature is checked outside a handshake too. The
  library's own client drives the library server over a loopback socket behind a
  recording transport, so the ServerKeyExchange message the server sent can be
  read back off the wire: its parameters, its SignatureAndHashAlgorithm and its
  signature, together with the two randoms RFC 5246, 7.4.3 puts in front of the
  parameters. `openssl dgst -sha256|-sha384 -verify <leaf.pub> -signature <sig>
  <data>` then verifies that signature with the leaf's public key — the key the
  client received in the Certificate message — over signed data the test
  assembled from the recorded bytes rather than from a buffer the library handed
  it. A round whose signed data has one byte of client_random flipped must be
  rejected, so `Verified OK` is a statement about this signature over this data
  rather than a verdict openssl gives to any input.

  The loopback rounds drive the server with the library's own client on a real
  socket instead of openssl: the application channel carries 100 kB in each
  direction in 4 kB chunks. 100 kB is above TLSRecordMaxPayload (2^14), so the
  payload cannot travel in one record — the record layer must split it (RFC 5246,
  6.2.1 for a TLS 1.2 connection, RFC 8446, 5.2 for a TLS 1.3 one) and the byte
  stream has to arrive unchanged across the record boundaries. Both directions
  are checked against payloads that differ from each other, and the recorded
  flight pins the framing of every chunk: a full chunk plus the AEAD expansion of
  the suite (the explicit nonce and tag of RFC 5288, or the tag alone of RFC 7905
  in TLS 1.2; the tag plus the inner content-type byte of RFC 8446, 5.2 in TLS
  1.3), plus one record for the tail chunk.

  A clean close is driven on the same loopback socket. The session ends its
  connection through Shutdown, which writes close_notify under the protection the
  negotiated version owns — a protected alert record of content type 21 in TLS
  1.2 (RFC 5246, 7.2.1, 6.2.3), an encrypted one carried as the protected record
  of RFC 8446, 5.2 with inner content type alert in TLS 1.3 (RFC 8446, 6) — and
  the library client's next Recv returns 0 rather than a negative transport error
  or a raised protocol error: the library's equivalent of SSL_ERROR_ZERO_RETURN,
  an end of stream the peer announced rather than a connection that broke. The
  closure is permanent — a second read still says 0 with nothing buffered — and
  the session releases the connection as it closes it: Send and Recv after the
  close raise the typed ETLSServerSocketError, and no version or handshake
  survives it. The recorded flight pins the goodbye as a record: exactly one
  record of the two alert bytes plus the AEAD framing of the suite, of the outer
  content type the version requires, and nothing after it. A control round ends
  the same session through Close, which drops the socket without an alert: the
  client still reads 0, so the alert record of the clean rounds is a statement
  about this closure rather than a record every connection ends with — the
  library reports SSL_ERROR_ZERO_RETURN and an abrupt EOF with the same value, as
  openssl does, and the wire is what tells them apart.

  Heap neutrality is measured on the loopback rounds alone, so it needs no
  openssl: the cycle drives the server with library-built credentials — a leaf
  from BuildSelfSignedCertificate over a key the library generated — through both
  protocol versions, the TLS 1.2 fallback, a DHE exchange, a 100 kB multi-chunk
  exchange in both directions, a close_notify and an abrupt Close, and a handshake
  the server refuses. Under `make leaktest` (-gh -dTLS_HEAPTRACE) the heap in use
  is measured around each pass, so a session that left a key clone, an ephemeral
  (EC)DHE pair, a record buffer or an accepted socket behind shows up as kilobytes
  of live memory above the bound.

  Skipped, never weakened: a host without the openssl CLI ignores every round
  this suite drives through that CLI — SkipIfOpenSSLUnavailable raises
  EIgnoredTest, which consoletestrunner counts as an ignored test rather than a
  failure and the plain report of `make test` prints beside the name of each
  skipped round with the reason, so a host without openssl says what is missing
  instead of looking like a pass that never reached the reference. The
  heap-neutral cycle, which needs no openssl at all, still runs there. A present
  but failing openssl raises, so a broken setup never reports a pass. Both the
  client run and the worker join are bounded, so a server that never answers
  fails instead of hanging the run. }

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, fpcunit, testregistry, ssockets,
  e2e_support,
  tls.ec, tls.privkey, tls.rsa, tls.tls12, tls.tls13, tls.tlssocket,
  tls.tlsserversocket;

type
  { One `openssl s_client` round against the library server, as seen from both
    ends. RunSClientRoundKind collects it and asserts nothing, so each test
    method states its own expectations and a failure names the side that broke. }
  TSClientRound = record
    { What openssl reported. }
    Output: RawByteString;
    ExitCode: Integer;
    TimedOut: Boolean;
    { What the session completed on the accepted connection. A handshake
      failure lands in ServerFailure instead of crossing the thread boundary. }
    ServerFailure: string;
    ServerVersion: TTLSServerNegotiatedVersion;
    ServerCipherSuite: TTLSCipherSuite;
    FallbackUsed: Boolean;
    { The request the session read after the handshake; '' when the client went
      away before sending one. }
    Request: AnsiString;
    { Failure of the close_notify write or of the read loop after the handshake.
      Informational: a client that exits on stdin EOF can close the socket
      before the server says goodbye, which is not a handshake failure. }
    CloseFailure: string;
  end;

  { Result of one `openssl verify` run over a certificate file: the file openssl
    was given, what it printed (stdout with stderr merged in) and its exit code.
    openssl exits 0 only when the certificate chains to the CA file it was told
    to trust, so the exit code is the reference's verdict; a chain it cannot
    build or a certificate whose purpose does not match exits non-zero. }
  TE2EVerifyRun = record
    { The certificate file openssl was given — the leaf DER the PKI exported, the
      exact bytes a TLS Certificate message carries. The PKI directory is gone by
      the time a test asserts, so the path is only used in failure messages. }
    CertPath: string;
    Output: string;
    ExitCode: Integer;
  end;
  { Result of one `openssl dgst -<digest> -verify <pubkey> -signature <sig>
    <data>` run: the digest flag the reference was told to hash the data with,
    what it printed (stdout with stderr merged in) and its exit code. openssl
    exits 0 and prints `Verified OK` only when the signature file is a valid
    signature of the data file under that digest and that public key; a
    signature that does not match exits non-zero with a `Signature failure`
    line. }
  TE2EDgstRun = record
    DigestFlag: string;
    Output: string;
    ExitCode: Integer;
  end;

  { One TLS 1.2 loopback handshake read back off the wire the library client
    recorded: the ServerKeyExchange message the server sent, split into the
    parameters it signed, its SignatureAndHashAlgorithm and its signature, the
    two randoms that signature covers, the signed data rebuilt from those bytes
    (RFC 5246, 7.4.3), the outcome of both ends and openssl dgst's verdict on
    that signature with the leaf's public key. }
  TServerKeyExchangeRound = record
    { Failure of the library client handshake; '' when it completed. The client
      verifies the ServerKeyExchange signature itself with the key it parsed out
      of the Certificate message, so an empty string is our verifier's acceptance
      and the dgst run below is the independent reference's. }
    ClientFailure: string;
    { Failure of the server session, as in TSClientRound. }
    ServerFailure: string;
    ServerVersion: TTLSServerNegotiatedVersion;
    ServerCipherSuite: TTLSCipherSuite;
    ClientCipherSuite: TTLSCipherSuite;
    { The request the session read and the answer the client read back. }
    Request: AnsiString;
    Response: AnsiString;
    { client_random and server_random as they went on the wire. }
    ClientRandom: TBytes;
    ServerRandom: TBytes;
    { ServerKeyExchange body: the signed parameters (ServerECDHParams or
      ServerDHParams), the scheme and the signature. }
    Params: TBytes;
    Scheme: TTLSSignatureScheme;
    Signature: TBytes;
    { client_random || server_random || Params, assembled by the test from the
      recorded bytes rather than by the library. A tampered round hands openssl
      this buffer with one byte of client_random flipped. }
    SignedData: TBytes;
    Dgst: TE2EDgstRun;
  end;

  { Framing of one recorded flight of a bulk round: how many records carried a
    full chunk of application data, how many carried the tail chunk, how many
    carried anything else (handshake framing and the close_notify alert), and the
    widest record the flight holds. The classification is by ciphertext length
    against the framing a chunk gets, so records are counted without decrypting
    them. }
  TBulkWireStats = record
    FullChunkRecords: Integer;
    TailChunkRecords: Integer;
    OtherRecords: Integer;
    MaxRecordLen: Integer;
  end;

  { One 100 kB multi-chunk application-data exchange between the library's own
    client and the library server on a real loopback socket, seen from both ends:
    the payload each side wrote, the payload the other side read back, the
    recorded wire bytes of each direction and the outcome of both handshakes. The
    payload is larger than TLSRecordMaxPayload, so it cannot travel in one record
    — the round checks that the record layer split it into chunk-sized records
    and that the byte stream arrived unchanged in both directions. }
  TBulkExchangeRound = record
    { Failure of the library client handshake or of its application reads and
      writes; '' when the round ran through. }
    ClientFailure: string;
    { Failure of the server session, as in TSClientRound. }
    ServerFailure: string;
    ServerVersion: TTLSServerNegotiatedVersion;
    ServerCipherSuite: TTLSCipherSuite;
    ClientCipherSuite: TTLSCipherSuite;
    FallbackUsed: Boolean;
    { The payload the server wrote chunk by chunk and the payload the client
      wrote chunk by chunk. They differ, so a round that mixed the two directions
      cannot pass the byte comparison. }
    ServerPayload: TBytes;
    ClientPayload: TBytes;
    { What the client read from the server and what the session read from the
      client, reassembled from Recv calls of BulkReadLen bytes — larger than one
      chunk, so a read spans record boundaries. }
    ClientReceived: TBytes;
    ServerReceived: TBytes;
    { Recorded wire bytes of each direction as the client's recording transport
      saw them; AssertBulkExchangeRound walks their record headers. }
    ServerToClientFlight: TBytes;
    ClientToServerFlight: TBytes;
    { Failure of the client's close_notify write or of the session's Shutdown.
      Informational, as in TSClientRound.CloseFailure: whichever side finishes
      first can close the socket before the other says goodbye, and that is not a
      handshake failure. }
    ClientCloseFailure: string;
    ServerCloseFailure: string;
  end;

  { One loopback round whose connection ends on the server side: the library
    client drives the library server on a real socket, the session writes the
    answer and reads the request, then closes its write side — with close_notify
    (Shutdown) or without it (Close) — and the client's next Recv reports the
    closure. The library has no SSL_ERROR_ZERO_RETURN constant: a clean closure
    is a Recv that returns 0 rather than a negative transport error or a raised
    protocol error, and the recorded flight is what distinguishes the close_notify
    the server announced from a socket that simply broke. The session's own state
    after the close is recorded too, so a connection left half-open or a session
    that still accepts application data fails rather than passing. }
  TCloseNotifyRound = record
    { Failure of the library client handshake or of its application reads; ''
      when the round ran through. }
    ClientFailure: string;
    { Failure of the server session, as in TSClientRound. }
    ServerFailure: string;
    ServerVersion: TTLSServerNegotiatedVersion;
    ServerCipherSuite: TTLSCipherSuite;
    ClientCipherSuite: TTLSCipherSuite;
    FallbackUsed: Boolean;
    { The request the session read and the answer the client read before the
      stream ended. }
    Request: AnsiString;
    Response: AnsiString;
    { The value of the client Recv that ended the read loop: 0 is the closure, a
      negative value a transport error, and -1 when the loop never reached one. }
    ClientClosureResult: LongInt;
    { A second Recv after the closure and the bytes still buffered: a
      close_notify is a permanent end of stream, so both must be 0. }
    ClientRecvAfterClosure: LongInt;
    ClientPendingAfterClosure: LongInt;
    { Failure of the close_notify write, '' when Shutdown said goodbye cleanly or
      the round closed without an alert. }
    ServerCloseFailure: string;
    { What the session reports after it closed its write side: the class name of
      the error Send and Recv raised, the version it still names and whether it
      still claims an open handshake. }
    SessionVersionAfterClose: TTLSServerNegotiatedVersion;
    SessionHandshakeDoneAfterClose: Boolean;
    SendAfterClose: string;
    RecvAfterClose: string;
    { Recorded wire bytes of each direction as the client's recording transport
      saw them; AssertCloseNotifyRound walks the server flight's record headers. }
    ServerToClientFlight: TBytes;
    ClientToServerFlight: TBytes;
  end;

  { A server credential a loopback round can serve: the leaf DER the server puts
    into its Certificate message and the key it signs the handshake with. Exactly
    one key half is set — RSAKey for an RSA leaf, ECKey for an ECDSA one — so the
    configuration a round builds from it passes ServerConfigValidate as an RSA or
    an ECDSA endpoint. The key is always borrowed: it must outlive every session
    that clones it, which is why one key serves every round of a cycle, as one
    server key serves many connections in a real deployment. A credential built
    from a generated PKI owns its imported key object and is released by
    FreeCredential; one built from a library key is released by dropping the
    certificate bytes only. }
  TLoopbackCredential = record
    LeafDer: TBytes;
    RSAKey: TRSAKey;
    ECKey: TECPrivateKey;
  end;

  { Outcome of a connection the server refuses: what the library client raised,
    what the session reported and the version it left behind. The refused round is
    a cleanup path — the session drops the key clones, the ephemeral (EC)DHE pair
    and the accepted socket of a handshake that never completed — so the heap
    cycle runs it as well; nothing about the wire is asserted here. }
  TRefusedHandshakeRound = record
    ClientFailure: string;
    ServerFailure: string;
    ServerVersion: TTLSServerNegotiatedVersion;
  end;

  TServerE2ETests = class(TTestCase)
  private
    { The skip path of every round this suite drives through the openssl CLI. A
      host that does not have that CLI cannot run them, and the skip is reported
      rather than silent: `Ignore` raises EIgnoredTest, which consoletestrunner
      counts as an ignored test — not a failure, so the run still exits 0 — and
      the plain report prints it beside the name of the round with
      OpenSSLSkipMessage. Returns True so the caller exits: `Ignore` raises only
      when ignores are enabled, and the True return keeps the pass from asserting
      on the empty round a driver hands back without the CLI either way. A
      present but failing openssl is never skipped here — the round runs and
      fails naming the reference's own output. }
    function SkipIfOpenSSLUnavailable: Boolean;
    { One `openssl s_client` round against the library server with a PKI of
      AKind on ACurve: a fresh CA and localhost leaf, a listener on a free
      loopback port, a worker session serving one connection and
      `openssl s_client AVersionFlag ACipherFlag ACipherName AExtraArgs...`
      driving it. AVersionFlag selects the protocol version (`-tls1_2` offers
      no TLS 1.3, `-tls1_3` offers only it); ACipherFlag is the option that
      names the suite — `-cipher` for a TLS 1.2 suite, `-ciphersuites` for a
      TLS 1.3 one. ACipherSuite is the library identifier of ACipherName,
      checked against what the session negotiated. ACurve is the curve of an EC
      PKI (P-256 unless given) and is meaningless for an RSA PKI. ABrief adds
      the `-brief` summary; without it the round asks for `-tlsextdebug` and
      gets `-verify_return_error` instead. ASendServerName adds the
      `-servername` offer; AExtraArgs carries the per-round options (group
      pinning). Nothing is asserted here. }
    function RunSClientRoundKind(AKind: TE2EKeyKind; ACurve: TE2ECurve;
      const AVersionFlag: string; const ACipherFlag: string;
      const ACipherName: string; ACipherSuite: TTLSCipherSuite;
      ABrief: Boolean; ASendServerName: Boolean;
      const AExtraArgs: array of string): TSClientRound;
    { One TLS 1.2 round with a PKI of AKind on ACurve: the TLS 1.2 case of
      RunSClientRoundKind (`-tls1_2 -cipher ACipherName`), with `-brief` and
      `-servername` both on. }
    function RunTLS12SClientRoundKind(AKind: TE2EKeyKind; ACurve: TE2ECurve;
      const ACipherName: string; ACipherSuite: TTLSCipherSuite;
      const AExtraArgs: array of string): TSClientRound;
    { One TLS 1.2 round with an RSA server certificate: the RSA case of
      RunTLS12SClientRoundKind. }
    function RunTLS12SClientRound(const ACipherName: string;
      ACipherSuite: TTLSCipherSuite;
      const AExtraArgs: array of string): TSClientRound;
    { One TLS 1.3 round with a PKI of AKind on ACurve: the TLS 1.3 case of
      RunSClientRoundKind (`-tls1_3 -ciphersuites ACipherName`, ACipherName
      being one of the three AEAD suites of RFC 8446, B.4), with `-brief` and
      `-servername` both on. }
    function RunTLS13SClientRoundKind(AKind: TE2EKeyKind; ACurve: TE2ECurve;
      const ACipherName: string; ACipherSuite: TTLSCipherSuite;
      const AExtraArgs: array of string): TSClientRound;
    { One TLS 1.3 round with an RSA server certificate, signed with
      rsa_pss_rsae_sha256: the RSA case of RunTLS13SClientRoundKind. }
    function RunTLS13SClientRound(const ACipherName: string;
      ACipherSuite: TTLSCipherSuite;
      const AExtraArgs: array of string): TSClientRound;
    { One round that reads openssl's extension dump instead of its brief
      summary: `-tlsextdebug` plus `-verify_return_error` (see
      AssertExtensionRound for why `-brief` cannot be combined with the dump),
      with `-servername` offered only when ASendServerName is set. AVersionFlag
      and ACipherFlag mean the same as in RunSClientRoundKind. Nothing is
      asserted here. }
    function RunTLSExtDebugRoundKind(AKind: TE2EKeyKind; ACurve: TE2ECurve;
      const AVersionFlag: string; const ACipherFlag: string;
      const ACipherName: string; ACipherSuite: TTLSCipherSuite;
      ASendServerName: Boolean; const AExtraArgs: array of string):
      TSClientRound;
    { The checks every round shares, whatever version it negotiated: the client
      run ended inside its bound with exit code 0 and the session completed
      without a failure, openssl named AExpectedCipherName, read the leaf whose
      subject is the SNI host and verified it against the generated CA, its
      summary names the signature scheme AExpectedSignatureLine and the digest
      AExpectedHashLine of that scheme — the scheme whose signature openssl
      checked, not one our own verifier re-checked — the temporary key it printed
      is one of AExpectedTempKeys, and the session read the request s_client was
      fed. }
    procedure AssertRoundCommon(const ARound: TSClientRound;
      ACipherSuite: TTLSCipherSuite; const AExpectedCipherName: string;
      const AExpectedSignatureLine: string; const AExpectedHashLine: string;
      const AExpectedTempKeys: array of string);
    { Asserts the parts every TLS 1.2 round must show, on top of
      AssertRoundCommon: openssl saw TLSv1.2, the session completed the TLS 1.2
      fallback with FallbackUsed set, and the answer the session wrote reached
      openssl's output. A TLS 1.2 round authenticates with a ServerKeyExchange
      signature (RFC 5246, 7.4.3), so AExpectedSignatureLine is rsa_pkcs1_sha256
      for an RSA leaf or the ECDSA scheme naming the curve of an EC leaf. A P-256
      round accepts both spellings openssl uses for that curve — `secp256r1` and
      `prime256v1` — and rejects X25519, which a TLS 1.2 server never selects. }
    procedure AssertRound(const ARound: TSClientRound;
      ACipherSuite: TTLSCipherSuite; const AExpectedCipherName: string;
      const AExpectedSignatureLine: string; const AExpectedHashLine: string;
      const AExpectedTempKeys: array of string);
    { Asserts the parts every TLS 1.3 round must show, on top of
      AssertRoundCommon: openssl saw TLSv1.3, the session completed a TLS 1.3
      handshake with ACipherSuite and no fallback, and the session wrote the
      answer over the application traffic keys of the suite. TLS 1.3
      authenticates with CertificateVerify (RFC 8446, 4.4.3), so
      AExpectedSignatureLine is rsa_pss_rsae_sha256 for an RSA leaf (RFC 8446,
      4.2.3 keeps the PKCS#1 v1.5 schemes out of TLS 1.3) or the ECDSA scheme
      naming the curve of an EC leaf, whatever group the exchange ran over. The
      temporary key names the (EC)DHE group of RFC 8446, 4.2.8 the server
      answered with: X25519 leads both openssl's default group list and
      TLS13ServerGroups, so an unpinned round proves both sides took it, while a
      pinned round proves the client's offer was honoured over the server's
      preference order. The answer's echo in openssl's output is not asserted:
      the client's Finished is its last handshake message, so
      `s_client -no_ign_eof` can exit at stdin EOF before the answer arrives. }
    procedure AssertTLS13Round(const ARound: TSClientRound;
      ACipherSuite: TTLSCipherSuite; const AExpectedCipherName: string;
      const AExpectedSignatureLine: string; const AExpectedHashLine: string;
      const AExpectedTempKeys: array of string);
    { Asserts a `-tlsextdebug` round: the client run ended inside its bound with
      exit code 0 and the session completed without a failure, the session
      negotiated ACipherSuite and AServerVersion with the TLS 1.2 fallback state
      AExpectFallback, openssl read the leaf of the SNI host and verified it —
      the round runs `-verify_return_error`, so a chain openssl cannot verify to
      the generated CA exits non-zero — every line of AExpectedExtensions appears
      in openssl's dump of the extensions the server sent and no line of
      AForbiddenExtensions does, and the session read the request s_client was
      fed. The answer's echo is asserted only for TLS 1.2, as in AssertRound. }
    procedure AssertExtensionRound(const ARound: TSClientRound;
      ACipherSuite: TTLSCipherSuite; AServerVersion:
        TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
      const AExpectedExtensions: array of string;
      const AForbiddenExtensions: array of string);
    { Asserts an `openssl verify` run that accepted the chain: exit code 0, an
      `<path>: OK` line naming the certificate file the reference was given —
      which proves it read the DER the server presents rather than another copy —
      and no failure line at all. }
    procedure AssertChainVerified(const ARun: TE2EVerifyRun);
    { Asserts an `openssl verify` run that must reject the chain: a non-zero exit
      code, the reason AExpectedError in openssl's depth-lookup line, the failure
      line naming the certificate file and no OK line. A rejection is what makes
      the `OK` line of the accepted rounds a statement about this certificate
      rather than a verdict openssl gives to any input. }
    procedure AssertChainRejected(const ARun: TE2EVerifyRun;
      const AExpectedError: string);
    { One TLS 1.2 handshake between the library's own client and the library
      server on a real loopback socket, with a PKI of AKind on ACurve and a
      recording transport on the client side. The client offers ACipherSuite
      alone and AGroups as supported_groups (empty — the client's own default
      list), so the suite and the key-exchange group are pinned by the offer, and
      AKeyExchange says which ServerKeyExchange shape that suite carries —
      ServerECDHParams for keaECDHE, ServerDHParams for keaDHE. The session
      completes the handshake through its TLS 1.2 fallback, because the
      ClientHello carries no supported_versions. The client then sends the
      request and reads the answer. The recorded flight is parsed back into the
      ServerKeyExchange parameters, scheme and signature and the two randoms, and
      the signed data is rebuilt from those bytes; `openssl dgst -ADigestFlag`
      verifies the signature with the leaf's public key, and ATamper hands it
      signed data with one byte of client_random flipped instead. Nothing is
      asserted here; a setup failure raises rather than reporting a pass. }
    function RunTLS12ServerKeyExchangeRound(AKind: TE2EKeyKind;
      ACurve: TE2ECurve; ACipherSuite: TTLSCipherSuite;
      AKeyExchange: TTLSKeyExchangeAlgorithm;
      const AGroups: array of TTLSNamedGroup; const ADigestFlag: string;
      ATamper: Boolean): TServerKeyExchangeRound;
    { Asserts a ServerKeyExchange round both ends completed: the library client
      and the session finished the TLS 1.2 fallback with ACipherSuite, the wire
      carries two 32-byte randoms, the signature names AExpectedScheme and is
      over exactly client_random || server_random || parameters (RFC 5246, 7.4.3),
      and `openssl dgst -ADigestFlag` over that data with the leaf's public key
      exits 0 and prints `Verified OK`. AExpectedSignatureLen pins the width of
      an RSA signature (TLS carries it as an opaque vector the size of the
      modulus); 0 leaves an ECDSA DER signature, whose length varies, unchecked. }
    procedure AssertServerKeyExchangeRound(
      const ARound: TServerKeyExchangeRound; ACipherSuite: TTLSCipherSuite;
      AExpectedScheme: TTLSSignatureScheme; const ADigestFlag: string;
      AExpectedSignatureLen: Integer);
    { Asserts the negative control: the round's signed data was tampered, so
      `openssl dgst` must exit non-zero, print no `Verified OK` and name the
      failure. This is what makes the `Verified OK` of the accepted rounds a
      statement about this signature over this data rather than a verdict openssl
      gives to any input. }
    procedure AssertServerKeyExchangeRejected(
      const ARound: TServerKeyExchangeRound);
    { Asserts that the round's ServerKeyExchange parameters are ServerECDHParams
      (RFC 4492, 5.4): curve_type named_curve, the named_curve id ANamedGroup and
      an ECPoint of APointSize bytes in the uncompressed SEC 1 form, with nothing
      after them. }
    procedure AssertECDHEParams(const ARound: TServerKeyExchangeRound;
      ANamedGroup: TTLSNamedGroup; APointSize: Integer);
    { Asserts that the round's ServerKeyExchange parameters are ServerDHParams
      (RFC 5246, 7.4.3): dh_p and dh_Ys of APrimeLen bytes — the width of the
      FFDHE group under test — dh_g of one byte holding 2, and nothing after the
      three fields. }
    procedure AssertDHParams(const ARound: TServerKeyExchangeRound;
      APrimeLen: Integer);
    { One 100 kB multi-chunk application-data exchange between the library's own
      client and the library server on a real loopback socket, with a PKI of
      AKind on ACurve and ACipherSuite offered alone, so the suite cannot be
      negotiated as anything else. ATLS13 selects the client: True drives
      TTLS13Client through the 1-RTT handshake of RFC 8446, False drives
      TTLS12Client, whose ClientHello carries no supported_versions and is
      therefore completed by the session's TLS 1.2 fallback. The session writes
      its payload chunk by chunk and then reads the client's payload; the client
      reads first and writes second, so neither side can fill the socket buffer
      and stall the other. A recording transport on the client side keeps the
      wire bytes of both directions. Nothing is asserted here; a setup failure
      raises rather than reporting a pass. }
    function RunBulkLoopbackRound(AKind: TE2EKeyKind; ACurve: TE2ECurve;
      ACipherSuite: TTLSCipherSuite; ATLS13: Boolean): TBulkExchangeRound;
    { Asserts a bulk round from both ends: both sides completed the handshake
      with ACipherSuite and the version and fallback state AServerVersion and
      AExpectFallback name, each side read exactly BulkPayloadLen bytes and read
      them unchanged — byte for byte the payload the other side wrote — and the
      recorded flight of each direction carries BulkFullChunks records of a full
      chunk plus one record of the tail chunk, none wider than a chunk plus
      ARecordExpansion bytes of AEAD framing. ARecordExpansion is what the record
      layer adds to a plaintext chunk: the AEAD tag plus the explicit nonce in
      TLS 1.2 (RFC 5246, 6.2.3 with RFC 5288 or RFC 7905) or the tag plus the
      inner content-type byte in TLS 1.3 (RFC 8446, 5.2). The close_notify
      failures are not asserted: whichever side finishes first can close the
      socket before the other says goodbye. }
    procedure AssertBulkExchangeRound(const ARound: TBulkExchangeRound;
      ACipherSuite: TTLSCipherSuite; AServerVersion:
        TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
        ARecordExpansion: Integer);
    { Asserts the record framing one direction of a bulk round shows on the
      recorded wire: AStats counts BulkFullChunks records carrying a full chunk
      and exactly one record carrying the tail chunk, no record is wider than a
      chunk plus ARecordExpansion bytes of AEAD framing, and the chunk-band
      records account for the whole BulkPayloadLen. The handshake records and the
      close_notify alert sit in OtherRecords and are not pinned: their width
      depends on the certificate and the suite, not on this round. }
    procedure AssertBulkWireStats(const AWhat: string;
      const AStats: TBulkWireStats; ARecordExpansion: Integer);
    { One loopback round whose connection ends on the server side, with a PKI
      of AKind on ACurve and ACipherSuite offered alone, so the suite cannot be
      negotiated as anything else. ATLS13 selects the client: True drives
      TTLS13Client through the 1-RTT handshake of RFC 8446, False drives
      TTLS12Client, whose ClientHello carries no supported_versions and is
      therefore completed by the session's TLS 1.2 fallback. The session writes
      the answer, reads the request and then closes its write side — through
      Shutdown, which writes close_notify, when ASendCloseNotify is set, through
      Close when it is not — and reports what Send and Recv say after that
      close. The client reads the answer until the stream ends, reads once more
      to see whether the closure is permanent, and records the wire bytes of
      both directions. Nothing is asserted here; a setup failure lands in the
      round's failure fields. }
    function RunCloseNotifyRound(AKind: TE2EKeyKind; ACurve: TE2ECurve;
      ACipherSuite: TTLSCipherSuite; ATLS13: Boolean;
      ASendCloseNotify: Boolean): TCloseNotifyRound;
    { The checks a close_notify round shares, whatever version it negotiated:
      both ends completed the handshake with ACipherSuite and the version and
      fallback state AServerVersion and AExpectFallback name; the session read
      the whole request header block and the client read the whole answer
      unchanged; the client's read ended with 0 rather than a negative transport
      error or an exception — the library's equivalent of SSL_ERROR_ZERO_RETURN,
      an end of stream the peer announced rather than a connection that broke —
      and a second read still says 0 with nothing buffered, so the closure is
      remembered rather than polled; and the session released the connection:
      Send and Recv after the close raise the typed ETLSServerSocketError,
      NegotiatedVersion is snvNone and HandshakeDone is False. }
    procedure AssertCloseNotifyRoundCommon(const ARound: TCloseNotifyRound;
      ACipherSuite: TTLSCipherSuite;
      AServerVersion: TTLSServerNegotiatedVersion; AExpectFallback: Boolean);
    { Asserts the clean round: the session ended through Shutdown, so writing
      close_notify reported no failure, and the recorded server flight ends with
      exactly one record of AlertPlainLen + ARecordExpansion bytes — the
      two-byte alert of RFC 5246, 7.2 / RFC 8446, 6 under the AEAD framing
      ARecordExpansion pins for the suite — whose outer content type is
      AAlertContentType: 21 (alert) for the protected alert record of TLS 1.2
      (RFC 5246, 6.2.3), 23 (application) for the protected record RFC 8446, 5.2
      requires in TLS 1.3, where the real content type travels inside the inner
      plaintext. Nothing follows that record, and the answer travelled in
      exactly one record of its own length. }
    procedure AssertCloseNotifyRound(const ARound: TCloseNotifyRound;
      ACipherSuite: TTLSCipherSuite;
      AServerVersion: TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
      ARecordExpansion: Integer; AAlertContentType: Byte);
    { Asserts the abrupt control: the session ended through Close, which drops
      the socket without an alert, so the recorded server flight carries no
      record of the close_notify alert width at all and ends at the answer
      record, while the client still reads the same end-of-stream 0. That is
      what makes the alert record of the clean rounds a statement about this
      closure rather than a record every connection ends with. }
    procedure AssertAbruptCloseRound(const ARound: TCloseNotifyRound;
      ACipherSuite: TTLSCipherSuite;
      AServerVersion: TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
      ARecordExpansion: Integer);
    { The body of RunBulkLoopbackRound over a caller-owned credential instead of
      a generated PKI: ACredential carries the leaf the server presents and the
      key it borrows, and AGroups pins supported_groups (empty — the client's own
      default list). RunBulkLoopbackRound supplies the credential a generated PKI
      gives and an empty group list, so every published bulk round behaves exactly
      as before, while the heap cycle supplies library-built credentials that need
      no openssl at all. }
    function RunBulkLoopbackRoundWithCredential(
      const ACredential: TLoopbackCredential; ACipherSuite: TTLSCipherSuite;
      const AGroups: array of TTLSNamedGroup; ATLS13: Boolean):
      TBulkExchangeRound;
    { The body of RunCloseNotifyRound over a caller-owned credential, with
      AGroups pinning supported_groups as above. Same split as
      RunBulkLoopbackRoundWithCredential. }
    function RunCloseNotifyRoundWithCredential(
      const ACredential: TLoopbackCredential; ACipherSuite: TTLSCipherSuite;
      const AGroups: array of TTLSNamedGroup; ATLS13: Boolean;
      ASendCloseNotify: Boolean): TCloseNotifyRound;
    { One connection the server refuses: the library client offers ACipherSuite
      alone — a suite the library does not implement — so the handshake ends at
      the server's refusal and both sides release what the attempt took, the key
      clones and the accepted socket of a session that never completed included.
      ATimeoutMs bounds the session's reads. Nothing is asserted here. }
    function RunRefusedHandshakeRound(const ACredential: TLoopbackCredential;
      ACipherSuite: TTLSCipherSuite; ATimeoutMs: LongInt):
      TRefusedHandshakeRound;
    { One pass over the server paths this suite drives — both protocol versions,
      the TLS 1.2 fallback, an RSA and two EC credentials, a DHE exchange, a 100 kB
      multi-chunk exchange in both directions and a refused handshake — freeing
      everything it took before it returns, so a pass that releases everything
      leaves the heap allocation-neutral. Nothing is asserted inside the pass; a
      protocol failure raises. }
    procedure RunHeapNeutralCycle(const ARSACredential, AEC256Credential,
      AEC384Credential: TLoopbackCredential);
  published
    { --- TLS 1.2, RSA certificate, every supported suite --- }
    { ECDHE-RSA over the server's default curve: openssl offers X25519 and the
      NIST curves, the server takes secp256r1 from its preference order. }
    procedure TestTLS12SClientECDHERSAAES128GCMOnP256;
    procedure TestTLS12SClientECDHERSAAES256GCMOnP256;
    { The same suites pinned to P-384 by `-groups secp384r1`: the server must
      honour the offered group instead of falling back to its default. }
    procedure TestTLS12SClientECDHERSAAES256GCMOnP384;
    procedure TestTLS12SClientECDHERSAChaCha20Poly1305OnP256;
    procedure TestTLS12SClientECDHERSAChaCha20Poly1305OnP384;
    { DHE-RSA: the server sends ServerDHParams (RFC 5246, 7.4.3) from its
      default group ffdhe2048, which openssl reports as a 2048-bit DH key. }
    procedure TestTLS12SClientDHERSAAES128GCMOnFFDHE2048;
    procedure TestTLS12SClientDHERSAAES256GCMOnFFDHE2048;
    { --- TLS 1.2, ECDSA certificate, every supported suite --- }
    { ECDHE-ECDSA on a P-256 leaf: the server signs ServerKeyExchange with
      ecdsa_secp256r1_sha256, the scheme RFC 5246, 7.4.1.4.1 pairs with the
      curve of the certificate key, and takes the ephemeral group from its own
      preference order. }
    procedure TestTLS12SClientECDHEECDSAAES128GCMOnP256;
    procedure TestTLS12SClientECDHEECDSAAES256GCMOnP256;
    procedure TestTLS12SClientECDHEECDSAChaCha20Poly1305OnP256;
    { The same suites on a P-384 leaf with `-groups secp384r1`: certificate key
      and ephemeral key are both P-384, so the scheme is
      ecdsa_secp384r1_sha384. }
    procedure TestTLS12SClientECDHEECDSAAES128GCMOnP384;
    procedure TestTLS12SClientECDHEECDSAAES256GCMOnP384;
    procedure TestTLS12SClientECDHEECDSAChaCha20Poly1305OnP384;
    { A certificate curve different from the negotiated EC group is not driven
      here: openssl 3 refuses a TLS 1.2 ECDHE_ECDSA handshake whose
      ServerKeyExchange scheme names another curve than the group it negotiated,
      so every ECDSA round pins the group to the curve of the leaf. }
    { --- TLS 1.3, RSA certificate (rsa_pss_rsae_sha256) --- }
    { The three AEAD suites of RFC 8446, B.4 over the group both sides prefer:
      openssl offers X25519 first in its default group list and
      TLS13ServerGroups puts X25519 first too, so an unpinned round pins the
      server's preference order without any `-groups` option. }
    procedure TestTLS13SClientRSAAES128GCMOnX25519;
    procedure TestTLS13SClientRSAAES256GCMOnX25519;
    procedure TestTLS13SClientRSAChaCha20Poly1305OnX25519;
    { The same suites with the offer pinned to secp256r1: the server must take
      the group the client sent rather than its own first preference. }
    procedure TestTLS13SClientRSAAES128GCMOnP256;
    procedure TestTLS13SClientRSAAES256GCMOnP256;
    procedure TestTLS13SClientRSAChaCha20Poly1305OnP256;
    { The same suites pinned to secp384r1. }
    procedure TestTLS13SClientRSAAES128GCMOnP384;
    procedure TestTLS13SClientRSAAES256GCMOnP384;
    procedure TestTLS13SClientRSAChaCha20Poly1305OnP384;
    { --- TLS 1.3, ECDSA certificate on a P-256 leaf --- }
    { ecdsa_secp256r1_sha256: RFC 8446, 4.4.3 ties the CertificateVerify scheme
      to the curve of the certificate key, so the group of the key exchange is
      free — X25519 rounds below sign a P-256 key over an X25519 exchange. }
    procedure TestTLS13SClientECDSA256AES128GCMOnX25519;
    procedure TestTLS13SClientECDSA256AES256GCMOnX25519;
    procedure TestTLS13SClientECDSA256ChaCha20Poly1305OnX25519;
    { The same suites with the exchange pinned to the curve of the leaf. }
    procedure TestTLS13SClientECDSA256AES128GCMOnP256;
    procedure TestTLS13SClientECDSA256AES256GCMOnP256;
    procedure TestTLS13SClientECDSA256ChaCha20Poly1305OnP256;
    { --- TLS 1.3, ECDSA certificate on a P-384 leaf --- }
    { ecdsa_secp384r1_sha384 over the matching group, plus one round over
      X25519: TLS 1.3 has no rule tying the exchange group to the certificate
      curve (unlike openssl's TLS 1.2 check), so a P-384 key signs a handshake
      whose ephemeral key is X25519. }
    procedure TestTLS13SClientECDSA384AES128GCMOnP384;
    procedure TestTLS13SClientECDSA384AES256GCMOnP384;
    procedure TestTLS13SClientECDSA384ChaCha20Poly1305OnP384;
    procedure TestTLS13SClientECDSA384AES256GCMOnX25519;
    { --- Security extensions as openssl parsed them (-tlsextdebug) --- }
    { The SNI acknowledgement of RFC 6066, 3 and the extended_master_secret echo
      of RFC 7627, asserted on the extension dump the reference printed rather
      than on our own reading of the ServerHello. }
    procedure TestTLS12SClientExtDebugAcknowledgesSNIAndEMS;
    procedure TestTLS12SClientExtDebugECDSAAcknowledgesSNIAndEMS;
    { A client that offers no server_name must get no acknowledgement back. }
    procedure TestTLS12SClientExtDebugWithoutSNIHasNoServerNameAck;
    { TLS 1.3 acknowledges the name in EncryptedExtensions, never carries
      extended_master_secret, and names the version it completed in
      supported_versions. }
    procedure TestTLS13SClientExtDebugAcknowledgesSNI;
    procedure TestTLS13SClientExtDebugECDSAAcknowledgesSNI;
    procedure TestTLS13SClientExtDebugWithoutSNIHasNoServerNameAck;
    { --- The chain the server presents, checked outside a handshake --- }
    { The leaf DER the server puts into its Certificate message, chained by the
      reference to the CA that signed it: RSA, ECDSA on P-256 and ECDSA on P-384,
      plus the same leaves asked for openssl's TLS server purpose. }
    procedure TestVerifyRSALeafDerChainToGeneratedCA;
    procedure TestVerifyRSALeafDerChainToGeneratedCAForSSLServerPurpose;
    procedure TestVerifyECDSA256LeafDerChainToGeneratedCA;
    procedure TestVerifyECDSA384LeafDerChainToGeneratedCA;
    procedure TestVerifyECDSA384LeafDerChainToGeneratedCAForSSLServerPurpose;
    { Negative controls: the leaf against a foreign CA and the same leaf asked
      for the sslclient purpose must be rejected, so an `OK` line above is
      openssl's verdict on this certificate rather than a verdict it gives to any
      input. }
    procedure TestVerifyLeafDerAgainstForeignCAFails;
    procedure TestVerifyLeafDerForSSLClientPurposeFails;
    { --- The TLS 1.2 ServerKeyExchange signature, verified by openssl dgst --- }
    { The library's own client drives the library server over a loopback socket
      behind a recording transport, so the ServerKeyExchange the server sent is
      read back off the wire — parameters, scheme and signature — and handed to
      `openssl dgst -verify` with the leaf's public key over the signed data the
      test rebuilt from the two randoms (RFC 5246, 7.4.3). The signature the
      server produced is therefore checked by the reference, not only by our own
      verifier. }
    { RSA leaf over ECDHE: rsa_pkcs1_sha256 over ServerECDHParams of the curve the
      server picked, and an RSA signature the width of the 2048-bit modulus. }
    procedure TestTLS12ServerKeyExchangeRSASignatureVerifiedByOpenSSL;
    { RSA leaf over DHE: the same scheme over the ServerDHParams of ffdhe2048,
      under a suite whose handshake hash is SHA-384 — the signature digest is the
      scheme's, not the suite's. }
    procedure TestTLS12ServerKeyExchangeDHEParamsSignedByOpenSSL;
    { ECDSA leaf on P-256: ecdsa_secp256r1_sha256, a DER ECDSA-Sig-Value whose
      length varies with r and s. }
    procedure TestTLS12ServerKeyExchangeECDSA256SignatureVerifiedByOpenSSL;
    { ECDSA leaf on P-384 with the exchange pinned to secp384r1:
      ecdsa_secp384r1_sha384 over SHA-384 even under the SHA-256 suite. }
    procedure TestTLS12ServerKeyExchangeECDSA384SignatureVerifiedByOpenSSL;
    { Negative control: signed data with one byte of client_random flipped must be
      rejected, so `Verified OK` above is a verdict on this signature over this
      data. }
    procedure TestTLS12ServerKeyExchangeTamperedSignedDataRejectedByOpenSSL;
    { --- Loopback bulk exchange: 100 kB in chunks, both directions --- }
    { The library's own client drives the library server on a real socket, and
      the application channel carries 100 kB in each direction in 4 kB chunks.
      100 kB is above TLSRecordMaxPayload (2^14), so the payload cannot travel in
      one record: the record layer must split it (RFC 5246, 6.2.1 in TLS 1.2,
      RFC 8446, 5.2 in TLS 1.3), the byte stream must arrive unchanged across the
      record boundaries, and the wire must show the framing of every chunk — a
      full chunk plus the AEAD expansion of the suite, and one record for the
      tail chunk. Both directions are checked, so a session that lost, duplicated
      or reordered bytes on either side fails naming the byte where the stream
      stopped matching. }
    { TLS 1.2 (the session's TLS 1.2 fallback) with an RSA leaf over AES-128-GCM:
      records of RFC 5288 carry an explicit nonce and a tag, so a chunk travels as
      a record of chunk + 24 bytes. }
    procedure TestLoopbackBulkExchangeTLS12RSAAES128GCM;
    { TLS 1.2 with an ECDSA leaf over ChaCha20-Poly1305: RFC 7905 has no explicit
      nonce, so the record is chunk + 16 bytes — the two TLS 1.2 rounds pin which
      AEAD the suite negotiated by the width of its records. }
    procedure TestLoopbackBulkExchangeTLS12ECDSAChaCha20Poly1305;
    { TLS 1.3 with an RSA leaf over TLS_AES_256_GCM_SHA384: every protected
      record is an inner plaintext of content || type (RFC 8446, 5.2), so a chunk
      travels as a record of chunk + 17 bytes and the session completes the 1-RTT
      handshake with no fallback. }
    procedure TestLoopbackBulkExchangeTLS13RSAAES256GCM;
    { TLS 1.3 with an ECDSA leaf on P-384 over TLS_CHACHA20_POLY1305_SHA256: the
      same inner-plaintext framing under the third AEAD suite of RFC 8446, B.4. }
    procedure TestLoopbackBulkExchangeTLS13ECDSA384ChaCha20Poly1305;
    { --- Loopback close_notify: server Shutdown -> client SSL_ERROR_ZERO_RETURN }
    { The library's own client drives the library server on a real socket, and
      the connection ends on the server side: the session writes the answer,
      reads the request and then closes its write side. The client's read ends
      with 0 — the library's equivalent of SSL_ERROR_ZERO_RETURN, an end of
      stream the peer announced rather than a transport failure — and the
      recorded flight pins the goodbye as a record: exactly one alert record of
      the two alert bytes plus the AEAD framing of the suite, of the outer
      content type the version requires, and nothing after it. The session
      releases the connection as it closes it, so nothing half-open and no key
      material survives. }
    { TLS 1.2 (the session's TLS 1.2 fallback) with an RSA leaf over AES-128-GCM:
      a protected alert record of RFC 5246, 6.2.3 with RFC 5288 — outer content
      type 21 (alert), ciphertext 2 + 8 + 16 bytes. }
    procedure TestLoopbackCloseNotifyTLS12RSAAES128GCM;
    { TLS 1.2 with an ECDSA leaf over ChaCha20-Poly1305: RFC 7905 has no
      explicit nonce, so the alert record is 2 + 16 bytes — the width pins which
      AEAD protected the goodbye. }
    procedure TestLoopbackCloseNotifyTLS12ECDSAChaCha20Poly1305;
    { TLS 1.3 with an RSA leaf over TLS_AES_256_GCM_SHA384: close_notify is an
      encrypted warning alert (RFC 8446, 6) carried as the protected record of
      RFC 8446, 5.2 — outer content type 23 (application), inner plaintext alert
      || type, ciphertext 2 + 1 + 16 bytes. }
    procedure TestLoopbackCloseNotifyTLS13RSAAES256GCM;
    { TLS 1.3 with an ECDSA leaf on P-384 over TLS_CHACHA20_POLY1305_SHA256: the
      same inner-plaintext framing under the third AEAD suite of RFC 8446, B.4. }
    procedure TestLoopbackCloseNotifyTLS13ECDSA384ChaCha20Poly1305;
    { Negative controls: the session ends through Close, which drops the socket
      without an alert. The client still reads 0 — the library reports a clean
      close_notify and an abrupt EOF with the same value, as openssl does with
      SSL_ERROR_ZERO_RETURN and SSL_ERROR_SYSCALL — so only the wire tells them
      apart, and here it carries no record of the alert width at all. }
    procedure TestLoopbackCloseWithoutCloseNotifyTLS12HasNoAlert;
    procedure TestLoopbackCloseWithoutCloseNotifyTLS13HasNoAlert;
    { Heap neutrality of the server paths this suite drives over a real loopback
      socket, under `make leaktest`: the session, the key clones both layer-3
      servers take ownership of, the ephemeral (EC)DHE pair, the record buffers of
      a 100 kB multi-record exchange, the close_notify release and the
      refused-handshake release must all be gone by the time a pass returns. The
      credentials are library-built, so the cycle runs wherever the `openssl
      s_client` rounds skip. }
    procedure TestServerE2ECycleIsHeapNeutral;
  end;

implementation

uses
  Sockets;

const
  { The reason every round of this suite is ignored on a host without the CLI.
    The plain report prints it beside the name of each ignored test, so a
    skipped run says what is missing instead of looking like a pass that never
    reached the reference. }
  OpenSSLSkipMessage =
    'openssl CLI unavailable: server interop rounds need `openssl s_client`, '
    + '`openssl verify` and `openssl dgst`';

  { The listener binds the loopback address only: no test opens a port a host
    could reach from outside. }
  LoopbackBindHost = '127.0.0.1';

  { The SNI host_name s_client sends and the host the endpoint is configured
    for. The generated leaf carries localhost in subject and subjectAltName. }
  SNIHost = 'localhost';

  { Readiness bound of one session: generous for a handshake on a slow machine
    and under heap tracing (`make leaktest` builds with -gh, which slows every
    allocation down, so a pure-Pascal TLS 1.3 handshake can outlast the old
    10 s bound and the session would close mid-handshake, surfacing as a
    `transport write error` on the client); finite so a client that stops
    cannot hold the worker past the round. No test depends on the bound
    firing. }
  SessionTimeoutMs = 60000;

  { Budget for the worker join. The client run is bounded by
    OpenSSLClientTimeoutMs; the session then needs its own read and write
    timeouts to finish, so the join bound covers both plus slack. A worker that
    outlives it means a stuck accept or a stuck read, which fails the test
    rather than hanging the runner. }
  WorkerJoinTimeoutMs = OpenSSLClientTimeoutMs + 2 * SessionTimeoutMs + 5000;

  { The request s_client sends and the fixed answer the session writes back,
    the shape examples/https_server.pas serves. }
  RequestText = 'GET / HTTP/1.0'#13#10'Host: ' + SNIHost + #13#10 +
    'Connection: close'#13#10#13#10;
  ResponseText = 'HTTP/1.0 200 OK'#13#10'Content-Type: text/plain'#13#10 +
    'Content-Length: 5'#13#10#13#10'hello';

  { The `-brief` lines openssl prints for a completed session. }
  BriefProtocolTLS12 = 'Protocol version: TLSv1.2';
  BriefVerificationOK = 'Verification: OK';

  { The `-brief` line for a temporary key, as openssl spells the group it
    negotiated. P-256 has two spellings — `secp256r1` and `prime256v1` — and
    openssl picks between them by which name its group list carried, not by
    whether the round pinned the group, so a P-256 round accepts both. Neither
    is X25519, which a TLS 1.2 server never selects. }
  BriefTempKeyP256Pinned = 'Peer Temp Key: ECDH, secp256r1, 256 bits';
  BriefTempKeyP256Default = 'Peer Temp Key: ECDH, prime256v1, 256 bits';
  BriefTempKeyP384 = 'Peer Temp Key: ECDH, secp384r1, 384 bits';
  { A DHE round: openssl reports the prime the server sent in ServerDHParams by
    its bit length, so the line pins the width of ffdhe2048. }
  BriefTempKeyFFDHE2048 = 'Peer Temp Key: DH, 2048 bits';

  { The `-brief` line of a TLS 1.3 session. }
  BriefProtocolTLS13 = 'Protocol version: TLSv1.3';

  { The `-brief` line for an X25519 temporary key. openssl names the group and
    the bit length of the scalar it sent — 253 bits, the X25519 key size after
    the clamp, not the 255-bit field — so the line names the X25519 key_share of
    RFC 8446, 4.2.8 rather than an ECDH curve. It is what a TLS 1.3 round gets
    when nothing is pinned: X25519 is in openssl's default group list (ahead of
    the post-quantum group it prefers, which this server does not implement) and
    TLS13ServerGroups puts it first too. }
  BriefTempKeyX25519 = 'Peer Temp Key: X25519, 253 bits';
  { The peer certificate openssl took from the Certificate message: the subject
    CN of the leaf the PKI generated for SNIHost. The server presents the leaf as
    DER, so the line proves the reference parsed the bytes the server actually
    sent, not a file it was handed. }
  BriefPeerCertificate = 'Peer certificate: CN=' + SNIHost;

  { The signature lines of the `-brief` summary. openssl names the TLS signature
    scheme the server signed the handshake with and the digest that scheme uses,
    so these lines are the scheme whose signature openssl verified: the
    ServerKeyExchange scheme of RFC 5246, 7.4.3 for a TLS 1.2 round and the
    CertificateVerify scheme of RFC 8446, 4.4.3 for a TLS 1.3 one. TLS 1.2 signs
    an RSA leaf with rsa_pkcs1_sha256 (the rsa_pss_* schemes stay out of TLS 1.2
    ServerKeyExchange), TLS 1.3 signs it with rsa_pss_rsae_sha256 (RFC 8446,
    4.2.3 keeps PKCS#1 v1.5 out of TLS 1.3), and both versions sign an EC leaf
    with the ECDSA scheme naming the curve of the certificate key — SHA-256 on
    P-256, SHA-384 on P-384 — whatever digest the suite's handshake hash is. }
  BriefSignatureRSAPKCS1SHA256 = 'Signature type: rsa_pkcs1_sha256';
  BriefSignatureRSAPSSSHA256 = 'Signature type: rsa_pss_rsae_sha256';
  BriefSignatureECDSA256 = 'Signature type: ecdsa_secp256r1_sha256';
  BriefSignatureECDSA384 = 'Signature type: ecdsa_secp384r1_sha384';
  BriefHashSHA256 = 'Hash used: SHA256';
  BriefHashSHA384 = 'Hash used: SHA384';
  { The extension dump `openssl s_client -tlsextdebug` prints for every
    extension it parsed out of a message the server sent (apps/lib/s_cb.c
    tlsext_cb): `TLS server extension "<name>" (id=<n>), len=<len>` followed by a
    hex dump of extension_data. The names are openssl's spellings of the ids
    tls.tls12 and tls.tls13 put on the wire, so one line pins the id and the
    length of extension_data the server actually sent. }
  { server_name (id 0) with empty extension_data: the acknowledgement RFC 6066,
    3 defines for a name the server accepted — inside the ServerHello in TLS 1.2,
    inside EncryptedExtensions in TLS 1.3 (RFC 8446, 4.2 lists server_name as a
    ClientHello/EncryptedExtensions extension). openssl parses both contexts and
    prints both as a server extension. }
  ExtDebugServerNameAck =
    'TLS server extension "server name" (id=0), len=0';
  { extended_master_secret (id 23) with empty extension_data: the echo RFC 7627
    defines, which exists in TLS 1.2 and below only. }
  ExtDebugExtendedMasterSecret =
    'TLS server extension "extended master secret" (id=23), len=0';
  { supported_versions (id 43) in a TLS 1.3 ServerHello: its presence says the
    reference completed TLS 1.3, its absence in a TLS 1.2 round says it did not.
    The dump of that extension names the two selected version bytes, 0x0304. }
  ExtDebugSupportedVersions =
    'TLS server extension "supported versions" (id=43), len=2';
  ExtDebugSupportedVersionsTLS13Bytes = '0000 - 03 04';
  { openssl's own note that the session carried no server name, printed when the
    ClientHello offered none: a round without `-servername` then gets a statement
    from the reference that there was nothing to acknowledge. }
  ExtDebugNoServerName = 'Can''t use SSL_get_servername';
  { openssl verify's rejection lines (apps/verify `verify_cert_error_text`): an
    `error <n> at <depth> depth lookup: <reason>` line followed by
    `error <file>: verification failed`, with a non-zero exit code. The issuer
    line is what a leaf signed by some other CA gets; the purpose line is what a
    TLS server certificate asked to serve as a client certificate gets. }
  VerifyIssuerNotFound = 'unable to get local issuer certificate';
  VerifyUnsuitablePurpose = 'unsuitable certificate purpose';

{ ==================================================================== }
{ Helpers                                                              }
{ ==================================================================== }

{ AnsiString to bytes, for application-data payloads. }
function StrBytes(const S: AnsiString): TBytes;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Length(S));
  for I := 1 to Length(S) do
    Result[I - 1] := Ord(S[I]);
end;

{ Whole file as raw bytes; the caller owns the result. }
function ReadFileBytes(const APath: string): TBytes;
var
  FS: TFileStream;
begin
  Result := nil;
  FS := TFileStream.Create(APath, fmOpenRead);
  try
    SetLength(Result, FS.Size);
    if FS.Size > 0 then
      FS.ReadBuffer(Result[0], FS.Size);
  finally
    FS.Free;
  end;
end;

{ Whole file as raw text, for a PEM block. }
function ReadFileText(const APath: string): RawByteString;
var
  FS: TFileStream;
begin
  Result := '';
  FS := TFileStream.Create(APath, fmOpenRead);
  try
    SetLength(Result, FS.Size);
    if FS.Size > 0 then
      FS.ReadBuffer(Result[1], FS.Size);
  finally
    FS.Free;
  end;
end;

{ The leaf key of a generated RSA PKI, read through tls.privkey (task 21): the
  PEM header decides the parser, exactly as examples/https_server.pas does. The
  returned key is owned by the caller and must outlive every configuration that
  borrows it, because TTLSServerSession clones it per connection. }
function LoadRSAKeyFromPEM(const APath: string): TRSAKey;
var
  Blob: TKeyBlob;
begin
  Blob := SplitPEMKey(ReadFileText(APath));
  case Blob.Format of
    pfPKCS1: Result := ParsePKCS1PrivateKey(Blob.DER);
    pfPKCS8: Result := ParsePKCS8RSAPrivateKey(Blob.DER);
  else
    raise Exception.Create('test_server_e2e: ' + APath + ' holds a ' +
      PrivateKeyFormatName(Blob.Format) + ' key, not an RSA key');
  end;
end;

{ Configuration presenting the generated leaf for SNIHost with the caller-owned
  RSA key borrowed. The chain is the leaf DER the PKI exported — the exact bytes
  a Certificate message carries — so `openssl s_client -CAfile` chains it to the
  CA it was told to trust. }
function MakeRSAConfig(const ALeafDER: TBytes; const AKey: TRSAKey):
  TTTLSServerConfig;
begin
  { The record holds managed fields (the certificate chain and the ALPN list),
    so every field is written before use; ServerConfigClear would clear a
    record the compiler has not seen initialised. }
  Result.Certificates := nil;
  Result.ALPN := nil;
  Result.RSAKey := nil;
  Result.ECKey := nil;
  Result.Host := '';
  SetLength(Result.Certificates, 1);
  Result.Certificates[0].Data := ALeafDER;
  Result.RSAKey := AKey;
  Result.Host := SNIHost;
end;

{ The leaf key of a generated EC PKI, read through tls.privkey (task 21). The
  PKI writes an openssl `ecparam` key, which is a SEC1 "EC PRIVATE KEY" block;
  a PKCS#8 "PRIVATE KEY" block whose algorithm is id-ecPublicKey is accepted
  too, so a key file of either shape loads. The curve the key lives on is the
  curve the PKI generated, and TECPrivateKey takes ownership of the curve and
  the key pair the SEC1 parser returns. The returned key is owned by the caller
  and must outlive every configuration that borrows it. }
function LoadECKeyFromPEM(const APath: string): TECPrivateKey;
var
  Blob: TKeyBlob;
  Inner: TKeyBlob;
  Curve: TECCurve;
  Pair: TECKeypair;
begin
  Blob := SplitPEMKey(ReadFileText(APath));
  case Blob.Format of
    pfSEC1:
      begin
        Pair := ParseSEC1ECPrivateKey(Blob.DER, Curve);
        Result := TECPrivateKey.Create(Curve, Pair);
      end;
    pfPKCS8:
      begin
        { The envelope says which key it wraps; an RSA envelope is not an EC
          key and is refused rather than parsed as one. }
        Inner := ParsePKCS8PrivateKey(Blob.DER);
        if Inner.Format <> pfSEC1 then
          raise Exception.Create('test_server_e2e: ' + APath +
            ' holds a PKCS#8 ' + PrivateKeyFormatName(Inner.Format) +
            ' key, not an EC key');
        Pair := ParseSEC1ECPrivateKey(Inner.DER, Curve);
        Result := TECPrivateKey.Create(Curve, Pair);
      end;
  else
    raise Exception.Create('test_server_e2e: ' + APath + ' holds a ' +
      PrivateKeyFormatName(Blob.Format) + ' key, not an EC key');
  end;
end;

{ Configuration presenting the generated leaf for SNIHost with the caller-owned
  ECDSA key borrowed. Exactly one key half is set, so ServerConfigValidate
  accepts the endpoint as an ECDSA server; the chain is the leaf DER the PKI
  exported, as in MakeRSAConfig. }
function MakeECDSAConfig(const ALeafDER: TBytes; const AKey: TECPrivateKey):
  TTTLSServerConfig;
begin
  Result.Certificates := nil;
  Result.ALPN := nil;
  Result.RSAKey := nil;
  Result.ECKey := nil;
  Result.Host := '';
  SetLength(Result.Certificates, 1);
  Result.Certificates[0].Data := ALeafDER;
  Result.ECKey := AKey;
  Result.Host := SNIHost;
end;

{ The configuration of a credential: the leaf DER it carries and the key it
  borrows, exactly what MakeRSAConfig and MakeECDSAConfig build for a generated
  PKI. Exactly one key half is set, so ServerConfigValidate accepts the endpoint
  as an RSA or an ECDSA server. }
function MakeCredentialConfig(const ACredential: TLoopbackCredential):
  TTTLSServerConfig;
begin
  { The record holds managed fields (the certificate chain and the ALPN list),
    so every field is written before use; ServerConfigClear would clear a record
    the compiler has not seen initialised. }
  Result.Certificates := nil;
  Result.ALPN := nil;
  Result.RSAKey := nil;
  Result.ECKey := nil;
  Result.Host := '';
  SetLength(Result.Certificates, 1);
  Result.Certificates[0].Data := ACredential.LeafDer;
  Result.RSAKey := ACredential.RSAKey;
  Result.ECKey := ACredential.ECKey;
  Result.Host := SNIHost;
end;

{ A credential whose leaf the library built: ARSAKey or AECKey — exactly one of
  them — and the DER BuildSelfSignedCertificate produced for it. The key is
  borrowed, because the caller keeps it alive across rounds as one server key
  serves many connections, so releasing this credential drops only the
  certificate bytes. No openssl CLI is involved, which is what lets the heap
  cycle run on a host where the CLI is missing and the s_client rounds skip. }
function MakeLibraryCredential(const ARSAKey: TRSAKey;
  const AECKey: TECPrivateKey; const ALeafDER: TBytes): TLoopbackCredential;
begin
  Result.LeafDer := ALeafDER;
  Result.RSAKey := ARSAKey;
  Result.ECKey := AECKey;
end;

{ A credential from a generated PKI: the leaf key read through tls.privkey and
  the leaf DER the PKI exported. The PKI object is released here — a loopback
  round needs nothing else from its directory, because openssl never reads those
  files in these rounds — while the key and the certificate bytes stay with the
  caller. This credential owns the imported key object, so it is released by
  FreeCredential. }
function MakeGeneratedCredential(AKind: TE2EKeyKind; ACurve: TE2ECurve):
  TLoopbackCredential;
var
  Pki: TE2EPki;
begin
  Result.LeafDer := nil;
  Result.RSAKey := nil;
  Result.ECKey := nil;
  Pki := TE2EPki.Create(AKind, SNIHost, SNIHost, ACurve);
  try
    try
      Result.LeafDer := ReadFileBytes(Pki.LeafDerPath);
      if AKind = ekRSA then
        Result.RSAKey := LoadRSAKeyFromPEM(Pki.KeyPath)
      else
        Result.ECKey := LoadECKeyFromPEM(Pki.KeyPath);
    except
      { A half-built credential must not be handed back: the caller would release a
        key that was never finished. }
      on E: Exception do
        begin
          if Result.RSAKey <> nil then
            Result.RSAKey.Free;
          if Result.ECKey <> nil then
            Result.ECKey.Free;
          Result.LeafDer := nil;
          Result.RSAKey := nil;
          Result.ECKey := nil;
          raise;
        end;
    end;
  finally
    { The PKI object is released here: a loopback round needs nothing else from
      its directory, because openssl never reads those files in these rounds —
      the key and the certificate bytes are in memory. Destroying it also deletes
      the temporary directory; the imported key stays with the caller until
      FreeCredential, which owns it. }
    Pki.Free;
  end;
end;

{ Releases a credential that owns its key: the imported key object and the
  certificate bytes it carries. }
procedure FreeCredential(var ACredential: TLoopbackCredential);
begin
  ACredential.LeafDer := nil;
  if ACredential.RSAKey <> nil then
    ACredential.RSAKey.Free;
  if ACredential.ECKey <> nil then
    ACredential.ECKey.Free;
  ACredential.RSAKey := nil;
  ACredential.ECKey := nil;
end;

{ Drops the certificate bytes of a credential whose key the caller owns. }
procedure ClearCredentialCertificate(var ACredential: TLoopbackCredential);
begin
  ACredential.LeafDer := nil;
end;

{ One accepted connection, driven by the worker thread: accept, handshake
  through TTLSServerSession, write the answer, read the request and say
  goodbye. The thread reports a failure in a field instead of raising across
  the thread boundary, so a refused handshake fails the test with a message
  rather than killing the runner. }
type
  TInteropServerThread = class(TThread)
  private
    FListener: TTLSTCPServerListener;
    { Configuration copy: the certificate chain is a managed dynamic array, so
      the assignment gives the thread its own copy; the key field stays a
      borrowed reference owned by the test, which keeps it alive until the
      thread has been joined. }
    FConfig: TTTLSServerConfig;
    FTimeoutMs: LongInt;
    FFailure: string;
    FCloseFailure: string;
    FNegotiated: TTLSServerNegotiatedVersion;
    FCipherSuite: TTLSCipherSuite;
    FFallbackUsed: Boolean;
    FRequest: AnsiString;
  public
    constructor Create(AListener: TTLSTCPServerListener;
      const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt);
    procedure Execute; override;
    property Failure: string read FFailure;
    property CloseFailure: string read FCloseFailure;
    property NegotiatedVersion: TTLSServerNegotiatedVersion
      read FNegotiated;
    property CipherSuite: TTLSCipherSuite read FCipherSuite;
    property FallbackUsed: Boolean read FFallbackUsed;
    property Request: AnsiString read FRequest;
  end;

constructor TInteropServerThread.Create(AListener: TTLSTCPServerListener;
  const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt);
begin
  inherited Create(False);
  FListener := AListener;
  FConfig := AConfig;
  FTimeoutMs := ATimeoutMs;
  FFailure := '';
  FCloseFailure := '';
  FNegotiated := snvNone;
  FCipherSuite := 0;
  FFallbackUsed := False;
  FRequest := '';
end;

procedure TInteropServerThread.Execute;
var
  Stream: TSocketStream;
  Session: TTLSServerSession;
  Buf: array[0..4095] of Byte;
  N: LongInt;
begin
  try
    Stream := FListener.AcceptConnection;
    if Stream = nil then
    begin
      FFailure := 'the listener refused the connection through OnConnectQuery';
      Exit;
    end;
    Session := TTLSServerSession.Create(FConfig, FTimeoutMs);
    try
      { Every round gets a TLS 1.2 fallback: a `-tls1_2` round offers no TLS 1.3
        and is completed by it (RFC 8446, 4.2.1), while a `-tls1_3` round never
        reaches it. SupportsTLS12 has to be set before Accept. }
      Session.SupportsTLS12 := True;
      { Accept takes ownership of the accepted stream and closes the socket on
        every path, a refused handshake included, so the thread must not free
        the stream itself. }
      Session.Accept(Stream);
      FNegotiated := Session.NegotiatedVersion;
      FCipherSuite := Session.CipherSuite;
      FFallbackUsed := Session.FallbackUsed;
      { The answer goes out before the request is read: `s_client -no_ign_eof`
        exits as soon as its stdin reaches EOF, so the bytes must already be on
        the wire for the client to print them. }
      Session.Send(StrBytes(ResponseText));
      { Read the request until the header block ends or the peer stops. A
        client that goes silent ends at TimeoutMs with 0, not with a hang; a
        read failure after the answer is on the wire is a client that left, not
        a handshake failure, so it is recorded separately. }
      FRequest := '';
      while True do
      begin
        N := Session.Recv(Buf[0], SizeOf(Buf));
        if N <= 0 then
          Break;
        SetLength(FRequest, Length(FRequest) + N);
        Move(Buf[0], FRequest[Length(FRequest) - N + 1], N);
        if Pos(#13#10#13#10, FRequest) > 0 then
          Break;
      end;
      { close_notify, then the release: ReleaseSession frees the key clones, the
        ephemeral pair and the accepted socket. A client that already exited on
        stdin EOF can make the alert write fail; that is recorded, not treated
        as a handshake failure. }
      try
        Session.Shutdown;
      except
        on E: Exception do
          FCloseFailure := E.ClassName + ': ' + E.Message;
      end;
    except
      on E: Exception do
        FFailure := E.ClassName + ': ' + E.Message;
    end;
    Session.Free;
  except
    on E: Exception do
      FFailure := E.ClassName + ': ' + E.Message;
  end;
end;

{ Joins AThread within ATimeoutMs. False means it was still running when the
  bound expired; the caller then closes the listener, which ends a blocked
  accept, and fails the round. }
function JoinWithin(AThread: TThread; ATimeoutMs: LongInt): Boolean;
var
  Deadline: QWord;
begin
  Deadline := GetTickCount64 + QWord(ATimeoutMs);
  while not AThread.Finished do
  begin
    if GetTickCount64 >= Deadline then
      Exit(False);
    Sleep(20);
  end;
  Result := True;
end;

{ Named dynamic array of s_client arguments. The anonymous `array of string`
  syntax in a parameter is an open array, which SetLength cannot resize; a
  parameter of a named dynamic array type is the array itself, passed by
  reference. `+` is not overloaded for dynamic arrays in FPC 3.2.2 either, so
  the argument list of a round is built by explicit copies. }
type
  TStringArgList = array of string;

{ Appends ASrc to the first ACount entries of ADest and reports the new count. }
procedure AppendArgs(var ADest: TStringArgList; var ACount: Integer;
  const ASrc: array of string);
var
  I: Integer;
begin
  SetLength(ADest, ACount + Length(ASrc));
  for I := 0 to High(ASrc) do
    ADest[ACount + I] := ASrc[I];
  Inc(ACount, Length(ASrc));
end;

{ ==================================================================== }
{ The skip path: a host without the openssl CLI                      }
{ ==================================================================== }

{ Ignores the pass when the openssl CLI is not on this host. The reference
  every round of this suite is driven against — `openssl s_client`,
  `openssl verify`, `openssl dgst` — is that program, so a host without it has
  nothing to compare the server with. The pass is reported as an ignored test
  naming the missing CLI rather than exiting quietly: `make test` there prints
  the reason beside each skipped round instead of counting it as a pass that
  never reached the reference, and the heap-neutral cycle of this suite, whose
  credentials the library builds itself, still runs. Returns True so the caller
  exits before the driver, which hands back an empty round without the CLI. }
function TServerE2ETests.SkipIfOpenSSLUnavailable: Boolean;
begin
  Result := not OpenSSLAvailable;
  if Result then
    Ignore(OpenSSLSkipMessage);
end;

{ ==================================================================== }
{ Rounds                                                               }
{ ==================================================================== }

{ One `openssl s_client` round against the library server with a PKI of AKind on
  ACurve. A fresh CA and localhost leaf are generated by e2e_support, a listener
  binds a free loopback port, a worker session serves the one connection, and
  `openssl s_client AVersionFlag ACipherFlag ACipherName AExtraArgs...` drives
  it. AVersionFlag is `-tls1_2` or `-tls1_3`, ACipherFlag the option that names
  the suite (`-cipher` for a TLS 1.2 suite, `-ciphersuites` for a TLS 1.3 one);
  ACipherSuite is the library identifier of ACipherName, checked against what the
  session negotiated. ACurve is the curve of an EC PKI (P-256 unless given) and
  is meaningless for RSA. AExtraArgs carries the per-round options (group
  pinning). ABrief adds the `-brief` summary the suite and signature assertions
  read; an extension round drops it — `-brief` implies `-quiet`, and openssl
  then sends every other line, the `-tlsextdebug` dump included, to a null BIO —
  and gets `-verify_return_error` instead, so a chain openssl cannot verify
  still fails the run. ASendServerName decides whether `-servername` offers an
  SNI name at all: a round without it proves the server does not acknowledge a
  name the client never sent. Nothing is asserted here. }
function TServerE2ETests.RunSClientRoundKind(AKind: TE2EKeyKind;
  ACurve: TE2ECurve; const AVersionFlag: string; const ACipherFlag: string;
  const ACipherName: string; ACipherSuite: TTLSCipherSuite;
  ABrief: Boolean; ASendServerName: Boolean;
  const AExtraArgs: array of string): TSClientRound;
var
  Pki: TE2EPki;
  RSAKey: TRSAKey;
  ECKey: TECPrivateKey;
  Config: TTTLSServerConfig;
  Listener: TTLSTCPServerListener;
  Worker: TInteropServerThread;
  Port: Word;
  Args: TStringArgList;
  ArgCount: Integer;
  ClientRun: TE2EClientRun;
  Joined: Boolean;
begin
  Result.Output := '';
  Result.ExitCode := 0;
  Result.TimedOut := False;
  Result.ServerFailure := '';
  Result.ServerVersion := snvNone;
  Result.ServerCipherSuite := 0;
  Result.FallbackUsed := False;
  Result.Request := '';
  Result.CloseFailure := '';

  if not OpenSSLAvailable then
    Exit;   { defensive: the pass already reported the skip }

  Pki := TE2EPki.Create(AKind, SNIHost, SNIHost, ACurve);
  try
    { The leaf key of the generated PKI, imported through tls.privkey (task 21).
      It is owned here and must outlive the config and the worker, because
      TTLSServerSession clones it per connection. }
    RSAKey := nil;
    ECKey := nil;
    if AKind = ekRSA then
      RSAKey := LoadRSAKeyFromPEM(Pki.KeyPath)
    else
      ECKey := LoadECKeyFromPEM(Pki.KeyPath);
    try
      if RSAKey <> nil then
        Config := MakeRSAConfig(ReadFileBytes(Pki.LeafDerPath), RSAKey)
      else
        Config := MakeECDSAConfig(ReadFileBytes(Pki.LeafDerPath), ECKey);
      ServerConfigValidate(Config);

      Listener := TTLSTCPServerListener.Create(LoopbackBindHost,
        FindFreeLocalPort);
      try
        Listener.Open;
        Port := Listener.Port;
        { The listener is bound and listening before the worker starts and
          before s_client connects, so the worker always gets a connection and
          never sits in accept() past the round. }
        Worker := TInteropServerThread.Create(Listener, Config,
          SessionTimeoutMs);
        try
          { s_client arguments: the protocol version under test, the suite it
            must negotiate and the CA the leaf was signed by; then `-servername`
            when the round offers an SNI name, and either the `-brief` summary
            or the extension dump `-tlsextdebug` plus `-verify_return_error`
            (see the doc of RunSClientRoundKind). AExtraArgs comes last so a
            per-round option (a pinned group) wins. }
          SetLength(Args, 5);
          Args[0] := AVersionFlag;
          Args[1] := ACipherFlag;
          Args[2] := ACipherName;
          Args[3] := '-CAfile';
          Args[4] := Pki.CaCertPath;
          ArgCount := 5;
          if ASendServerName then
            AppendArgs(Args, ArgCount, ['-servername', SNIHost]);
          if ABrief then
            AppendArgs(Args, ArgCount, ['-brief'])
          else
            AppendArgs(Args, ArgCount,
              ['-tlsextdebug', '-verify_return_error']);
          AppendArgs(Args, ArgCount, AExtraArgs);

          if not RunOpenSSLClient(Port, Args, RequestText, ClientRun) then
            Exit;   { openssl vanished between the check and the run }

          Joined := JoinWithin(Worker, WorkerJoinTimeoutMs);
          if not Joined then
            Listener.Close;   { unblocks an accept the dead client never fed }
          Result.Output := ClientRun.Output;
          Result.ExitCode := ClientRun.ExitCode;
          Result.TimedOut := ClientRun.TimedOut;
          { The worker's fields are written by the thread itself, so they are
            read only after it has ended: a round whose join expired had its
            accept unblocked by the listener close above, and the session's own
            read and write bounds end a stuck connection, so the join here is
            finite too. }
          Worker.WaitFor;
          Result.ServerFailure := Worker.Failure;
          Result.ServerVersion := Worker.NegotiatedVersion;
          Result.ServerCipherSuite := Worker.CipherSuite;
          Result.FallbackUsed := Worker.FallbackUsed;
          Result.Request := Worker.Request;
          Result.CloseFailure := Worker.CloseFailure;
        finally
          Worker.Free;
        end;
      finally
        Listener.Close;
        Listener.Free;
      end;
    finally
      ServerConfigClear(Config);
      if RSAKey <> nil then
        RSAKey.Free;
      if ECKey <> nil then
        ECKey.Free;
    end;
  finally
    Pki.Free;
  end;
end;

{ One TLS 1.2 round with a PKI of AKind on ACurve: `-tls1_2` offers no TLS 1.3,
  so the session completes the handshake through its TLS 1.2 fallback, and
  `-cipher` names the TLS 1.2 suite under test. The `-brief` summary and the
  `-servername` offer are both on: a plain suite round checks openssl's summary
  of a named SNI handshake. }
function TServerE2ETests.RunTLS12SClientRoundKind(AKind: TE2EKeyKind;
  ACurve: TE2ECurve; const ACipherName: string;
  ACipherSuite: TTLSCipherSuite;
  const AExtraArgs: array of string): TSClientRound;
begin
  Result := RunSClientRoundKind(AKind, ACurve, '-tls1_2', '-cipher',
    ACipherName, ACipherSuite, True, True, AExtraArgs);
end;

{ One TLS 1.2 round with an RSA server certificate: the RSA case of
  RunTLS12SClientRoundKind. }
function TServerE2ETests.RunTLS12SClientRound(const ACipherName: string;
  ACipherSuite: TTLSCipherSuite;
  const AExtraArgs: array of string): TSClientRound;
begin
  Result := RunTLS12SClientRoundKind(ekRSA, ecP256, ACipherName, ACipherSuite,
    AExtraArgs);
end;

{ One TLS 1.3 round with a PKI of AKind on ACurve: `-tls1_3` offers only 0x0304,
  so the session runs the 1-RTT handshake of RFC 8446 with no fallback, and
  `-ciphersuites` names the TLS 1.3 AEAD suite under test. The `-brief` summary
  and the `-servername` offer are both on. }
function TServerE2ETests.RunTLS13SClientRoundKind(AKind: TE2EKeyKind;
  ACurve: TE2ECurve; const ACipherName: string;
  ACipherSuite: TTLSCipherSuite;
  const AExtraArgs: array of string): TSClientRound;
begin
  Result := RunSClientRoundKind(AKind, ACurve, '-tls1_3', '-ciphersuites',
    ACipherName, ACipherSuite, True, True, AExtraArgs);
end;

{ One TLS 1.3 round with an RSA server certificate: the CertificateVerify
  signature is rsa_pss_rsae_sha256, the only RSA scheme RFC 8446, 4.2.3 allows
  there. The RSA case of RunTLS13SClientRoundKind. }
function TServerE2ETests.RunTLS13SClientRound(const ACipherName: string;
  ACipherSuite: TTLSCipherSuite;
  const AExtraArgs: array of string): TSClientRound;
begin
  Result := RunTLS13SClientRoundKind(ekRSA, ecP256, ACipherName, ACipherSuite,
    AExtraArgs);
end;

{ One `openssl s_client` round that asks for the extension dump instead of the
  brief summary: `-tlsextdebug` prints every extension the server sent, and
  `-verify_return_error` stands in for the `-brief` `Verification: OK` line as
  the certificate check (see AssertExtensionRound for why `-brief` cannot be
  combined with the dump). ASendServerName decides whether `-servername` offers
  an SNI name at all. Nothing is asserted here. }
function TServerE2ETests.RunTLSExtDebugRoundKind(AKind: TE2EKeyKind;
  ACurve: TE2ECurve; const AVersionFlag: string; const ACipherFlag: string;
  const ACipherName: string; ACipherSuite: TTLSCipherSuite;
  ASendServerName: Boolean; const AExtraArgs: array of string): TSClientRound;
begin
  Result := RunSClientRoundKind(AKind, ACurve, AVersionFlag, ACipherFlag,
    ACipherName, ACipherSuite, False, ASendServerName, AExtraArgs);
end;

{ The checks a round shares whatever version it negotiated: the client run and
  the session outcome, the suite on both ends, the signature openssl verified,
  the temporary key it received and the request the session read. }
procedure TServerE2ETests.AssertRoundCommon(const ARound: TSClientRound;
  ACipherSuite: TTLSCipherSuite; const AExpectedCipherName: string;
  const AExpectedSignatureLine: string; const AExpectedHashLine: string;
  const AExpectedTempKeys: array of string);
var
  Text: string;
  Names: string;
  Found: Boolean;
  I: Integer;
begin
  Text := string(ARound.Output);

  AssertFalse('the s_client run hit its timeout: ' + Text, ARound.TimedOut);
  AssertEquals('openssl s_client exited non-zero: ' + Text, 0,
    ARound.ExitCode);
  AssertEquals('the server session failed: ' + ARound.ServerFailure, '',
    ARound.ServerFailure);

  { The suite: openssl's name for it and the identifier the session negotiated. }
  AssertTrue('openssl did not negotiate ' + AExpectedCipherName + ': ' + Text,
    Pos('Ciphersuite: ' + AExpectedCipherName, Text) > 0);
  AssertEquals('the session negotiated a different suite', ACipherSuite,
    ARound.ServerCipherSuite);

  { The key exchange: the temporary key openssl received. openssl spells one
    curve by two names — `secp256r1` when the group was pinned with `-groups`,
    `prime256v1` from its default list — so a round accepts the spellings of the
    group it expects and thereby pins the group and its size without depending
    on which name openssl happened to print. }
  Found := False;
  Names := '';
  for I := 0 to High(AExpectedTempKeys) do
  begin
    if Names <> '' then
      Names := Names + ' / ';
    Names := Names + AExpectedTempKeys[I];
    if Pos(AExpectedTempKeys[I], Text) > 0 then
      Found := True;
  end;
  AssertTrue('openssl reported no expected temporary key (' + Names + '): ' +
    Text, Found);

  { Authentication against the independent reference. The four `-brief` lines
    together are openssl's own verdict on the handshake signature: the leaf it
    read is the DER the server presented (`Peer certificate` names its subject,
    which is the SNI host the PKI generated), `Signature type` names the scheme
    the server signed with — the ServerKeyExchange scheme of RFC 5246, 7.4.3 or
    the CertificateVerify scheme of RFC 8446, 4.4.3 — `Hash used` names the
    digest of that scheme, and `Verification: OK` says the signature verified and
    the leaf chained to the CA the round handed to `-CAfile`. A signature made
    with another scheme or over another digest, or a leaf the reference cannot
    chain, fails here rather than in our own verifier. }
  AssertTrue('openssl did not read the leaf of ' + SNIHost + ': ' + Text,
    Pos(BriefPeerCertificate, Text) > 0);
  AssertTrue('openssl did not see the expected signature scheme (' +
    AExpectedSignatureLine + '): ' + Text,
    Pos(AExpectedSignatureLine, Text) > 0);
  AssertTrue('openssl did not see the expected signature digest (' +
    AExpectedHashLine + '): ' + Text, Pos(AExpectedHashLine, Text) > 0);
  AssertTrue('openssl did not verify the server certificate: ' + Text,
    Pos(BriefVerificationOK, Text) > 0);

  { Application data from the client: the session read the request s_client was
    fed. The answer in the other direction is asserted per version below,
    because how long the client stays alive differs between TLS 1.2 and TLS 1.3. }
  AssertTrue('the session did not read the request: ' + ARound.Request,
    Pos('GET / HTTP/1.0', ARound.Request) > 0);
end;

{ A TLS 1.2 round: openssl saw TLSv1.2, the session completed the TLS 1.2
  fallback with FallbackUsed set, and the answer reached the client. The
  signature lines come from AssertRoundCommon: a TLS 1.2 round authenticates
  with a ServerKeyExchange signature (RFC 5246, 7.4.3), so AExpectedSignatureLine
  is rsa_pkcs1_sha256 for an RSA leaf or the ECDSA scheme naming the curve of an
  EC leaf. }
procedure TServerE2ETests.AssertRound(const ARound: TSClientRound;
  ACipherSuite: TTLSCipherSuite; const AExpectedCipherName: string;
  const AExpectedSignatureLine: string; const AExpectedHashLine: string;
  const AExpectedTempKeys: array of string);
var
  Text: string;
begin
  AssertRoundCommon(ARound, ACipherSuite, AExpectedCipherName,
    AExpectedSignatureLine, AExpectedHashLine, AExpectedTempKeys);
  Text := string(ARound.Output);

  { The version both sides completed: openssl's summary and the session's own
    report of the TLS 1.2 fallback. }
  AssertTrue('openssl did not report TLSv1.2: ' + Text,
    Pos(BriefProtocolTLS12, Text) > 0);
  AssertTrue('the session did not complete the TLS 1.2 fallback',
    ARound.ServerVersion = snvTLS12);
  AssertTrue('the session did not mark the handshake as a fallback',
    ARound.FallbackUsed);

  { The answer reached the client. A TLS 1.2 fallback gives the client one more
    round trip after it sends its flight — it reads the server's Finished before
    it turns to stdin — so the answer the session pushed right after the
    handshake is on the wire by the time `s_client -no_ign_eof` exits on EOF. }
  AssertTrue('the client did not receive the answer: ' + Text,
    Pos(ResponseText, Text) > 0);
end;

{ A TLS 1.3 round: openssl saw TLSv1.3, the session completed a TLS 1.3
  handshake with no fallback, and the session wrote the answer over the
  application traffic keys of the suite. The signature lines come from
  AssertRoundCommon: TLS 1.3 authenticates with CertificateVerify (RFC 8446,
  4.4.3), so AExpectedSignatureLine is rsa_pss_rsae_sha256 for an RSA leaf
  (RFC 8446, 4.2.3 keeps the PKCS#1 v1.5 schemes out of TLS 1.3) or the ECDSA
  scheme naming the curve of an EC leaf, whatever group the exchange ran over. }
procedure TServerE2ETests.AssertTLS13Round(const ARound: TSClientRound;
  ACipherSuite: TTLSCipherSuite; const AExpectedCipherName: string;
  const AExpectedSignatureLine: string; const AExpectedHashLine: string;
  const AExpectedTempKeys: array of string);
var
  Text: string;
begin
  AssertRoundCommon(ARound, ACipherSuite, AExpectedCipherName,
    AExpectedSignatureLine, AExpectedHashLine, AExpectedTempKeys);
  Text := string(ARound.Output);

  { The version both sides completed: openssl's summary and the session's own
    report of a TLS 1.3 handshake. The ClientHello offered 0x0304, so the
    fallback must not have been used — RFC 8446, 4.2.1 negotiates the version
    from supported_versions and never downgrades a TLS 1.3 offer. }
  AssertTrue('openssl did not report TLSv1.3: ' + Text,
    Pos(BriefProtocolTLS13, Text) > 0);
  AssertTrue('the session did not complete a TLS 1.3 handshake',
    ARound.ServerVersion = snvTLS13);
  AssertTrue('the session downgraded a TLS 1.3 offer to the TLS 1.2 fallback',
    not ARound.FallbackUsed);

  { The answer went out over the application traffic keys of the TLS 1.3 suite:
    a failed write would have surfaced as a session failure above. Its echo in
    openssl's output is not asserted here — the client's Finished is its last
    handshake message, so it has no round trip left to wait for and exits at
    stdin EOF, which can come before the answer arrives. The decrypted read path
    of TLS 1.3 application data is covered by the in-memory server tests and by
    the library-client loopback round, not by this reference. }
  AssertTrue('the session did not send the answer: ' + ARound.ServerFailure,
    ARound.ServerFailure = '');
end;

{ A round driven with `-tlsextdebug` instead of `-brief`: the reference's own
  view of the extensions the server sent. The session side still pins the suite,
  the negotiated version and the TLS 1.2 fallback, and the certificate check is
  pinned by `-verify_return_error` — a chain openssl cannot verify to the
  generated CA aborts the handshake, so a zero exit code is openssl's verdict.
  The chain dump names the leaf the server presented (its subject CN is the SNI
  host) and no `verify error:num` line may appear. Every line of
  AExpectedExtensions must be in the dump and no line of AForbiddenExtensions
  may be. The answer's echo is asserted only for TLS 1.2, as in AssertRound: a
  TLS 1.3 client exits at stdin EOF with no round trip left to wait for it. }
procedure TServerE2ETests.AssertExtensionRound(const ARound: TSClientRound;
  ACipherSuite: TTLSCipherSuite; AServerVersion:
    TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
  const AExpectedExtensions: array of string;
  const AForbiddenExtensions: array of string);
var
  Text: string;
  I: Integer;
begin
  Text := string(ARound.Output);

  AssertFalse('the s_client run hit its timeout: ' + Text, ARound.TimedOut);
  AssertEquals('openssl s_client exited non-zero: ' + Text, 0,
    ARound.ExitCode);
  AssertEquals('the server session failed: ' + ARound.ServerFailure, '',
    ARound.ServerFailure);

  { The suite and the version from the session side. There is no `-brief`
    summary here whose spelling could be compared against openssl's, so the
    pinned suite is proven by the session negotiating ACipherSuite and by
    openssl exiting 0: a client that cannot use the pinned suite fails the
    handshake instead of reporting a session. }
  AssertEquals('the session negotiated a different suite', ACipherSuite,
    ARound.ServerCipherSuite);
  AssertEquals('the session negotiated a different version',
    Integer(AServerVersion), Integer(ARound.ServerVersion));
  AssertEquals('the TLS 1.2 fallback state differs', AExpectFallback,
    ARound.FallbackUsed);

  { Authentication by the independent reference, without a `-brief` summary.
    The leaf openssl read is the DER the server presented, and the run carries
    `-verify_return_error`, so a chain that does not verify to the generated CA
    surfaces as a non-zero exit code above rather than as a printed warning. }
  AssertTrue('openssl did not read the leaf of ' + SNIHost + ': ' + Text,
    Pos('0 s:CN=' + SNIHost, Text) > 0);
  AssertFalse('openssl reported a certificate verification error: ' + Text,
    Pos('verify error:num', Text) > 0);

  { The extensions the server sent, exactly as openssl parsed them: name, id
    and the length of extension_data. A missing acknowledgement or echo, or one
    the client never offered, fails here. }
  for I := 0 to High(AExpectedExtensions) do
    AssertTrue('openssl did not report the server extension ' +
      AExpectedExtensions[I] + ': ' + Text,
      Pos(AExpectedExtensions[I], Text) > 0);
  for I := 0 to High(AForbiddenExtensions) do
    AssertFalse('openssl reported the server extension ' +
      AForbiddenExtensions[I] + ': ' + Text,
      Pos(AForbiddenExtensions[I], Text) > 0);

  { Application data: the session read the request s_client was fed, and in
    TLS 1.2 the answer reached the client as well. }
  AssertTrue('the session did not read the request: ' + ARound.Request,
    Pos('GET / HTTP/1.0', ARound.Request) > 0);
  if AServerVersion = snvTLS12 then
    AssertTrue('the client did not receive the answer: ' + Text,
      Pos(ResponseText, Text) > 0);
end;

{ ==================================================================== }
{ Tests                                                                }
{ ==================================================================== }

{ TLS 1.2 authenticates the server with a ServerKeyExchange signature (RFC 5246,
  7.4.3). An RSA leaf is signed with rsa_pkcs1_sha256 — the rsa_pss_* schemes are
  deliberately not enabled for TLS 1.2 ServerKeyExchange — and the digest is
  SHA-256 whatever suite and hash the round negotiated. openssl prints the scheme
  and the digest it verified, so every round below checks the signature the
  server produced with the independent reference rather than our own verifier. }
procedure TServerE2ETests.TestTLS12SClientECDHERSAAES128GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRound('ECDHE-RSA-AES128-GCM-SHA256',
    TLSCipherECDHE_RSA_AES128GCM_SHA256, []),
    TLSCipherECDHE_RSA_AES128GCM_SHA256, 'ECDHE-RSA-AES128-GCM-SHA256',
    BriefSignatureRSAPKCS1SHA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS12SClientECDHERSAAES256GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRound('ECDHE-RSA-AES256-GCM-SHA384',
    TLSCipherECDHE_RSA_AES256GCM_SHA384, []),
    TLSCipherECDHE_RSA_AES256GCM_SHA384, 'ECDHE-RSA-AES256-GCM-SHA384',
    BriefSignatureRSAPKCS1SHA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

{ The group is pinned to P-384, so openssl prints its pinned name and the
  server must have taken secp384r1 rather than its default curve. The signature
  scheme stays rsa_pkcs1_sha256: an RSA key signs ServerKeyExchange over the
  curve of the certificate key, not over the ephemeral group. }
procedure TServerE2ETests.TestTLS12SClientECDHERSAAES256GCMOnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRound('ECDHE-RSA-AES256-GCM-SHA384',
    TLSCipherECDHE_RSA_AES256GCM_SHA384, ['-groups', 'secp384r1']),
    TLSCipherECDHE_RSA_AES256GCM_SHA384, 'ECDHE-RSA-AES256-GCM-SHA384',
    BriefSignatureRSAPKCS1SHA256, BriefHashSHA256, [BriefTempKeyP384]);
end;

procedure TServerE2ETests.TestTLS12SClientECDHERSAChaCha20Poly1305OnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRound('ECDHE-RSA-CHACHA20-POLY1305',
    TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256, []),
    TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256, 'ECDHE-RSA-CHACHA20-POLY1305',
    BriefSignatureRSAPKCS1SHA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS12SClientECDHERSAChaCha20Poly1305OnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRound('ECDHE-RSA-CHACHA20-POLY1305',
    TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256, ['-groups', 'secp384r1']),
    TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256, 'ECDHE-RSA-CHACHA20-POLY1305',
    BriefSignatureRSAPKCS1SHA256, BriefHashSHA256, [BriefTempKeyP384]);
end;

{ DHE-RSA: the server sends ServerDHParams of its default group ffdhe2048, and
  openssl reports the received prime as a 2048-bit DH key. The signature over
  those parameters is the same rsa_pkcs1_sha256 ServerKeyExchange signature. }
procedure TServerE2ETests.TestTLS12SClientDHERSAAES128GCMOnFFDHE2048;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRound('DHE-RSA-AES128-GCM-SHA256',
    TLSCipherDHE_RSA_AES128GCM_SHA256, []),
    TLSCipherDHE_RSA_AES128GCM_SHA256, 'DHE-RSA-AES128-GCM-SHA256',
    BriefSignatureRSAPKCS1SHA256, BriefHashSHA256, [BriefTempKeyFFDHE2048]);
end;

procedure TServerE2ETests.TestTLS12SClientDHERSAAES256GCMOnFFDHE2048;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRound('DHE-RSA-AES256-GCM-SHA384',
    TLSCipherDHE_RSA_AES256GCM_SHA384, []),
    TLSCipherDHE_RSA_AES256GCM_SHA384, 'DHE-RSA-AES256-GCM-SHA384',
    BriefSignatureRSAPKCS1SHA256, BriefHashSHA256, [BriefTempKeyFFDHE2048]);
end;

{ ==================================================================== }
{ TLS 1.2 rounds with an ECDSA server certificate                      }
{ ==================================================================== }

{ ECDHE-ECDSA on a P-256 leaf. RFC 5246, 7.4.1.4.1 pairs the signature scheme
  with the curve of the certificate key, so the server signs ServerKeyExchange
  with ecdsa_secp256r1_sha256; the ephemeral group comes from the server's
  preference order, and openssl reports it as a 256-bit ECDH key. The scheme's
  digest is SHA-256 whatever suite the round negotiated. }
procedure TServerE2ETests.TestTLS12SClientECDHEECDSAAES128GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRoundKind(ekEC, ecP256,
    'ECDHE-ECDSA-AES128-GCM-SHA256', TLSCipherECDHE_ECDSA_AES128GCM_SHA256, []),
    TLSCipherECDHE_ECDSA_AES128GCM_SHA256, 'ECDHE-ECDSA-AES128-GCM-SHA256',
    BriefSignatureECDSA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS12SClientECDHEECDSAAES256GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRoundKind(ekEC, ecP256,
    'ECDHE-ECDSA-AES256-GCM-SHA384', TLSCipherECDHE_ECDSA_AES256GCM_SHA384, []),
    TLSCipherECDHE_ECDSA_AES256GCM_SHA384, 'ECDHE-ECDSA-AES256-GCM-SHA384',
    BriefSignatureECDSA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS12SClientECDHEECDSAChaCha20Poly1305OnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRoundKind(ekEC, ecP256,
    'ECDHE-ECDSA-CHACHA20-POLY1305',
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256, []),
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256,
    'ECDHE-ECDSA-CHACHA20-POLY1305',
    BriefSignatureECDSA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

{ The same three suites on a P-384 leaf with the group pinned to secp384r1: the
  certificate key and the ephemeral key are both P-384, so the signature scheme
  is ecdsa_secp384r1_sha384 over SHA-384 and openssl reports a 384-bit temporary
  key. The digest of the scheme is SHA-384 even under the SHA-256 suites: RFC
  5246, 7.4.1.4.1 pairs the scheme with the curve of the certificate key, not
  with the MAC of the cipher suite. }
procedure TServerE2ETests.TestTLS12SClientECDHEECDSAAES128GCMOnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRoundKind(ekEC, ecP384,
    'ECDHE-ECDSA-AES128-GCM-SHA256', TLSCipherECDHE_ECDSA_AES128GCM_SHA256,
    ['-groups', 'secp384r1']),
    TLSCipherECDHE_ECDSA_AES128GCM_SHA256, 'ECDHE-ECDSA-AES128-GCM-SHA256',
    BriefSignatureECDSA384, BriefHashSHA384, [BriefTempKeyP384]);
end;

procedure TServerE2ETests.TestTLS12SClientECDHEECDSAAES256GCMOnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRoundKind(ekEC, ecP384,
    'ECDHE-ECDSA-AES256-GCM-SHA384', TLSCipherECDHE_ECDSA_AES256GCM_SHA384,
    ['-groups', 'secp384r1']),
    TLSCipherECDHE_ECDSA_AES256GCM_SHA384, 'ECDHE-ECDSA-AES256-GCM-SHA384',
    BriefSignatureECDSA384, BriefHashSHA384, [BriefTempKeyP384]);
end;

procedure TServerE2ETests.TestTLS12SClientECDHEECDSAChaCha20Poly1305OnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertRound(RunTLS12SClientRoundKind(ekEC, ecP384,
    'ECDHE-ECDSA-CHACHA20-POLY1305',
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256, ['-groups', 'secp384r1']),
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256,
    'ECDHE-ECDSA-CHACHA20-POLY1305',
    BriefSignatureECDSA384, BriefHashSHA384, [BriefTempKeyP384]);
end;

{ A certificate curve different from the negotiated EC group is not driven by
  `openssl s_client`: openssl 3 refuses a TLS 1.2 ECDHE_ECDSA handshake whose
  ServerKeyExchange scheme names another curve than the group it negotiated
  (`tls12_check_peer_sigalg: wrong curve`), even though RFC 5246, 7.4.3 ties the
  scheme to the certificate key alone. Every ECDSA round above therefore pins
  the group to the curve of the leaf, so the scheme and the temporary key agree
  and the reference checks the signature it received. }

{ ==================================================================== }
{ TLS 1.3 rounds — three AEAD suites x three groups, RSA-PSS and ECDSA }
{ ==================================================================== }

{ TLS 1.3 names no suite per key exchange: the suite of RFC 8446, B.4 fixes the
  AEAD and the handshake hash, and the key exchange is always (EC)DHE. A round
  therefore pins one suite plus one group, and authentication is the
  CertificateVerify scheme of RFC 8446, 4.4.3 — rsa_pss_rsae_sha256 for an RSA
  leaf (RFC 8446, 4.2.3 keeps rsa_pkcs1_* out of TLS 1.3), and the ECDSA scheme
  that names the curve of an EC leaf. openssl spells the negotiated group in the
  `-brief` summary, so the round also reads the group the server answered with. }

{ --- RSA certificate, rsa_pss_rsae_sha256 --- }

{ TLS 1.3 signs an RSA leaf only with rsa_pss_rsae_sha256: RFC 8446, 4.2.3 keeps
  the PKCS#1 v1.5 schemes out of CertificateVerify. The scheme's digest is
  SHA-256, so openssl reports `Hash used: SHA256` under every suite, including
  TLS_AES_256_GCM_SHA384 whose handshake hash is SHA-384. The scheme is the same
  whatever group the exchange ran over — the certificate key decides it, not the
  ephemeral group. }

{ No `-groups`: openssl offers X25519 first and TLS13ServerGroups prefers
  X25519, so the round pins the server's own preference order — the group it
  picks when a client offers everything. }
procedure TServerE2ETests.TestTLS13SClientRSAAES128GCMOnX25519;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_AES_128_GCM_SHA256',
    TLS13CipherAES128GCMSHA256, []), TLS13CipherAES128GCMSHA256,
    'TLS_AES_128_GCM_SHA256', BriefSignatureRSAPSSSHA256, BriefHashSHA256,
    [BriefTempKeyX25519]);
end;

procedure TServerE2ETests.TestTLS13SClientRSAAES256GCMOnX25519;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_AES_256_GCM_SHA384',
    TLS13CipherAES256GCMSHA384, []), TLS13CipherAES256GCMSHA384,
    'TLS_AES_256_GCM_SHA384', BriefSignatureRSAPSSSHA256, BriefHashSHA256,
    [BriefTempKeyX25519]);
end;

procedure TServerE2ETests.TestTLS13SClientRSAChaCha20Poly1305OnX25519;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_CHACHA20_POLY1305_SHA256',
    TLS13CipherChaCha20Poly1305SHA256, []),
    TLS13CipherChaCha20Poly1305SHA256, 'TLS_CHACHA20_POLY1305_SHA256',
    BriefSignatureRSAPSSSHA256, BriefHashSHA256, [BriefTempKeyX25519]);
end;

{ The offer pinned to secp256r1: the server must answer the client's group
  rather than its own first preference (RFC 8446, 4.2.8). openssl reports the
  256-bit ECDH key it received under either name of that curve, so the round
  pins the size of the key and the fact that it is a curve, not X25519. }
procedure TServerE2ETests.TestTLS13SClientRSAAES128GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_AES_128_GCM_SHA256',
    TLS13CipherAES128GCMSHA256, ['-groups', 'secp256r1']),
    TLS13CipherAES128GCMSHA256, 'TLS_AES_128_GCM_SHA256',
    BriefSignatureRSAPSSSHA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS13SClientRSAAES256GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_AES_256_GCM_SHA384',
    TLS13CipherAES256GCMSHA384, ['-groups', 'secp256r1']),
    TLS13CipherAES256GCMSHA384, 'TLS_AES_256_GCM_SHA384',
    BriefSignatureRSAPSSSHA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS13SClientRSAChaCha20Poly1305OnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_CHACHA20_POLY1305_SHA256',
    TLS13CipherChaCha20Poly1305SHA256, ['-groups', 'secp256r1']),
    TLS13CipherChaCha20Poly1305SHA256, 'TLS_CHACHA20_POLY1305_SHA256',
    BriefSignatureRSAPSSSHA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

{ The same suites pinned to secp384r1. }
procedure TServerE2ETests.TestTLS13SClientRSAAES128GCMOnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_AES_128_GCM_SHA256',
    TLS13CipherAES128GCMSHA256, ['-groups', 'secp384r1']),
    TLS13CipherAES128GCMSHA256, 'TLS_AES_128_GCM_SHA256',
    BriefSignatureRSAPSSSHA256, BriefHashSHA256, [BriefTempKeyP384]);
end;

procedure TServerE2ETests.TestTLS13SClientRSAAES256GCMOnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_AES_256_GCM_SHA384',
    TLS13CipherAES256GCMSHA384, ['-groups', 'secp384r1']),
    TLS13CipherAES256GCMSHA384, 'TLS_AES_256_GCM_SHA384',
    BriefSignatureRSAPSSSHA256, BriefHashSHA256, [BriefTempKeyP384]);
end;

procedure TServerE2ETests.TestTLS13SClientRSAChaCha20Poly1305OnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRound('TLS_CHACHA20_POLY1305_SHA256',
    TLS13CipherChaCha20Poly1305SHA256, ['-groups', 'secp384r1']),
    TLS13CipherChaCha20Poly1305SHA256, 'TLS_CHACHA20_POLY1305_SHA256',
    BriefSignatureRSAPSSSHA256, BriefHashSHA256, [BriefTempKeyP384]);
end;

{ --- ECDSA certificate on a P-256 leaf, ecdsa_secp256r1_sha256 --- }

{ RFC 8446, 4.4.3 ties the CertificateVerify scheme to the curve of the
  certificate key, so the exchange group is free: these rounds sign a P-256 key
  over the X25519 share both sides prefer. The scheme's digest is SHA-256, so
  openssl reports `Hash used: SHA256` even under TLS_AES_256_GCM_SHA384, whose
  handshake hash is SHA-384. }
procedure TServerE2ETests.TestTLS13SClientECDSA256AES128GCMOnX25519;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP256,
    'TLS_AES_128_GCM_SHA256', TLS13CipherAES128GCMSHA256, []),
    TLS13CipherAES128GCMSHA256, 'TLS_AES_128_GCM_SHA256',
    BriefSignatureECDSA256, BriefHashSHA256, [BriefTempKeyX25519]);
end;

procedure TServerE2ETests.TestTLS13SClientECDSA256AES256GCMOnX25519;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP256,
    'TLS_AES_256_GCM_SHA384', TLS13CipherAES256GCMSHA384, []),
    TLS13CipherAES256GCMSHA384, 'TLS_AES_256_GCM_SHA384',
    BriefSignatureECDSA256, BriefHashSHA256, [BriefTempKeyX25519]);
end;

procedure TServerE2ETests.TestTLS13SClientECDSA256ChaCha20Poly1305OnX25519;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP256,
    'TLS_CHACHA20_POLY1305_SHA256', TLS13CipherChaCha20Poly1305SHA256, []),
    TLS13CipherChaCha20Poly1305SHA256, 'TLS_CHACHA20_POLY1305_SHA256',
    BriefSignatureECDSA256, BriefHashSHA256, [BriefTempKeyX25519]);
end;

{ The same suites with the exchange pinned to the curve of the leaf. }
procedure TServerE2ETests.TestTLS13SClientECDSA256AES128GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP256,
    'TLS_AES_128_GCM_SHA256', TLS13CipherAES128GCMSHA256,
    ['-groups', 'secp256r1']),
    TLS13CipherAES128GCMSHA256, 'TLS_AES_128_GCM_SHA256',
    BriefSignatureECDSA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS13SClientECDSA256AES256GCMOnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP256,
    'TLS_AES_256_GCM_SHA384', TLS13CipherAES256GCMSHA384,
    ['-groups', 'secp256r1']),
    TLS13CipherAES256GCMSHA384, 'TLS_AES_256_GCM_SHA384',
    BriefSignatureECDSA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

procedure TServerE2ETests.TestTLS13SClientECDSA256ChaCha20Poly1305OnP256;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP256,
    'TLS_CHACHA20_POLY1305_SHA256', TLS13CipherChaCha20Poly1305SHA256,
    ['-groups', 'secp256r1']),
    TLS13CipherChaCha20Poly1305SHA256, 'TLS_CHACHA20_POLY1305_SHA256',
    BriefSignatureECDSA256, BriefHashSHA256,
    [BriefTempKeyP256Pinned, BriefTempKeyP256Default]);
end;

{ --- ECDSA certificate on a P-384 leaf, ecdsa_secp384r1_sha384 --- }

{ The scheme names the curve of the certificate key, not the suite: RFC 8446,
  4.4.3 pairs the CertificateVerify digest with the key, so a P-384 leaf signs
  every round below with ecdsa_secp384r1_sha384 over SHA-384 even under
  TLS_AES_128_GCM_SHA256 and TLS_CHACHA20_POLY1305_SHA256, whose handshake hash
  is SHA-256. Transcript-Hash (RFC 8446, 4.4.1) stays the hash of the suite; the
  digest of the signature is the scheme's. openssl prints the digest it verified,
  so the `Hash used: SHA384` line proves the signature it checked was made with
  SHA-384 rather than with the suite hash. }
procedure TServerE2ETests.TestTLS13SClientECDSA384AES128GCMOnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP384,
    'TLS_AES_128_GCM_SHA256', TLS13CipherAES128GCMSHA256,
    ['-groups', 'secp384r1']),
    TLS13CipherAES128GCMSHA256, 'TLS_AES_128_GCM_SHA256',
    BriefSignatureECDSA384, BriefHashSHA384, [BriefTempKeyP384]);
end;

procedure TServerE2ETests.TestTLS13SClientECDSA384AES256GCMOnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP384,
    'TLS_AES_256_GCM_SHA384', TLS13CipherAES256GCMSHA384,
    ['-groups', 'secp384r1']),
    TLS13CipherAES256GCMSHA384, 'TLS_AES_256_GCM_SHA384',
    BriefSignatureECDSA384, BriefHashSHA384, [BriefTempKeyP384]);
end;

procedure TServerE2ETests.TestTLS13SClientECDSA384ChaCha20Poly1305OnP384;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP384,
    'TLS_CHACHA20_POLY1305_SHA256', TLS13CipherChaCha20Poly1305SHA256,
    ['-groups', 'secp384r1']),
    TLS13CipherChaCha20Poly1305SHA256, 'TLS_CHACHA20_POLY1305_SHA256',
    BriefSignatureECDSA384, BriefHashSHA384, [BriefTempKeyP384]);
end;

{ A P-384 leaf over the X25519 exchange: TLS 1.3 has no rule tying the exchange
  group to the certificate curve, so the CertificateVerify scheme stays
  ecdsa_secp384r1_sha384 while the key_share is X25519 — unlike the TLS 1.2
  rounds above, where openssl 3 refuses the mismatch itself. }
procedure TServerE2ETests.TestTLS13SClientECDSA384AES256GCMOnX25519;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertTLS13Round(RunTLS13SClientRoundKind(ekEC, ecP384,
    'TLS_AES_256_GCM_SHA384', TLS13CipherAES256GCMSHA384, []),
    TLS13CipherAES256GCMSHA384, 'TLS_AES_256_GCM_SHA384',
    BriefSignatureECDSA384, BriefHashSHA384, [BriefTempKeyX25519]);
end;

{ ==================================================================== }
{ Security extensions as the reference parsed them (-tlsextdebug)      }
{ ==================================================================== }

{ The `-brief` summary names the suite and the signature but not the
  extensions, so these rounds ask openssl for its extension dump instead:
  `-tlsextdebug` prints every extension the server sent by name, id and the
  length of extension_data (apps/lib/s_cb.c tlsext_cb). `-brief` implies
  `-quiet`, which routes every other line — including that dump — to a null
  BIO, so an extension round drops `-brief` and pins the certificate check with
  `-verify_return_error` instead: a chain openssl cannot verify to the generated
  CA aborts the handshake and the run exits non-zero. The suite and the version
  are pinned from the session side.

  RFC 6066, 3: a server that accepts the SNI name answers with the empty
  server_name extension; RFC 7627: a server that supports the extended master
  secret echoes the empty extended_master_secret, and that echo exists in TLS
  1.2 and below only — its presence is itself proof the reference completed a
  TLS 1.2 session. In TLS 1.3 the acknowledgement lives in EncryptedExtensions
  (RFC 8446, 4.2 lists server_name as a ClientHello/EncryptedExtensions
  extension), and openssl prints what it parsed there as a server extension too. }
procedure TServerE2ETests.TestTLS12SClientExtDebugAcknowledgesSNIAndEMS;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertExtensionRound(
    RunTLSExtDebugRoundKind(ekRSA, ecP256, '-tls1_2', '-cipher',
      'ECDHE-RSA-AES128-GCM-SHA256', TLSCipherECDHE_RSA_AES128GCM_SHA256,
      True, []),
    TLSCipherECDHE_RSA_AES128GCM_SHA256, snvTLS12, True,
    [ExtDebugServerNameAck, ExtDebugExtendedMasterSecret],
    [ExtDebugSupportedVersions]);
end;

{ The same two extensions under an ECDSA certificate: the acknowledgement and
  the echo belong to the ServerHello whatever authentication the suite uses. }
procedure TServerE2ETests.TestTLS12SClientExtDebugECDSAAcknowledgesSNIAndEMS;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertExtensionRound(
    RunTLSExtDebugRoundKind(ekEC, ecP256, '-tls1_2', '-cipher',
      'ECDHE-ECDSA-AES256-GCM-SHA384', TLSCipherECDHE_ECDSA_AES256GCM_SHA384,
      True, []),
    TLSCipherECDHE_ECDSA_AES256GCM_SHA384, snvTLS12, True,
    [ExtDebugServerNameAck, ExtDebugExtendedMasterSecret],
    [ExtDebugSupportedVersions]);
end;

{ The acknowledgement is a response to an offer, not a constant: a client that
  sends no server_name must get no ack back. openssl says so itself — it prints
  "Can't use SSL_get_servername" when the session carried no server name — and
  the EMS echo is still there, so the missing ack is about SNI rather than about
  the dump having been empty. }
procedure TServerE2ETests.TestTLS12SClientExtDebugWithoutSNIHasNoServerNameAck;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertExtensionRound(
    RunTLSExtDebugRoundKind(ekRSA, ecP256, '-tls1_2', '-cipher',
      'ECDHE-RSA-AES128-GCM-SHA256', TLSCipherECDHE_RSA_AES128GCM_SHA256,
      False, []),
    TLSCipherECDHE_RSA_AES128GCM_SHA256, snvTLS12, True,
    [ExtDebugExtendedMasterSecret, ExtDebugNoServerName],
    [ExtDebugServerNameAck]);
end;

{ TLS 1.3: supported_versions selects 0x0304 (the dump names the two selected
  version bytes), the server_name acknowledgement arrives in EncryptedExtensions,
  and extended_master_secret must not appear at all — RFC 7627 is a TLS 1.2 and
  below extension, and openssl would refuse it in a TLS 1.3 ServerHello as an
  unsolicited extension. }
procedure TServerE2ETests.TestTLS13SClientExtDebugAcknowledgesSNI;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertExtensionRound(
    RunTLSExtDebugRoundKind(ekRSA, ecP256, '-tls1_3', '-ciphersuites',
      'TLS_AES_128_GCM_SHA256', TLS13CipherAES128GCMSHA256, True, []),
    TLS13CipherAES128GCMSHA256, snvTLS13, False,
    [ExtDebugSupportedVersions, ExtDebugSupportedVersionsTLS13Bytes,
      ExtDebugServerNameAck],
    [ExtDebugExtendedMasterSecret]);
end;

{ The same acknowledgement under an ECDSA certificate. }
procedure TServerE2ETests.TestTLS13SClientExtDebugECDSAAcknowledgesSNI;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertExtensionRound(
    RunTLSExtDebugRoundKind(ekEC, ecP256, '-tls1_3', '-ciphersuites',
      'TLS_AES_256_GCM_SHA384', TLS13CipherAES256GCMSHA384, True, []),
    TLS13CipherAES256GCMSHA384, snvTLS13, False,
    [ExtDebugSupportedVersions, ExtDebugSupportedVersionsTLS13Bytes,
      ExtDebugServerNameAck],
    [ExtDebugExtendedMasterSecret]);
end;

{ TLS 1.3 without an offered name: TTLS13Server sets AcknowledgeServerName only
  when the ClientHello carried server_name, so an EncryptedExtensions that
  acknowledges a name nobody offered is a protocol violation and must not show
  up in the dump. }
procedure TServerE2ETests.TestTLS13SClientExtDebugWithoutSNIHasNoServerNameAck;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertExtensionRound(
    RunTLSExtDebugRoundKind(ekRSA, ecP256, '-tls1_3', '-ciphersuites',
      'TLS_AES_128_GCM_SHA256', TLS13CipherAES128GCMSHA256, False, []),
    TLS13CipherAES128GCMSHA256, snvTLS13, False,
    [ExtDebugSupportedVersions, ExtDebugSupportedVersionsTLS13Bytes,
      ExtDebugNoServerName],
    [ExtDebugServerNameAck]);
end;

{ ==================================================================== }
{ The presented chain as `openssl verify` sees it                      }
{ ==================================================================== }

{ One `openssl verify AExtraArgs... -CAfile ACAFilePath ACertPath` run: the
  independent reference's verdict on a certificate file, taken outside a
  handshake. openssl exits 0 and prints `<path>: OK` when the certificate
  chains to the CA file it was told to trust; a chain it cannot build or a
  certificate whose purpose does not match the requested one exits non-zero
  after an `error <n> at <depth> depth lookup: <reason>` line and
  `error <path>: verification failed`. The certificate is handed over as DER —
  the exact bytes a TLS Certificate message carries — which openssl verify
  reads as DER as well as PEM, so the file the reference checks is the file the
  server sends. AExtraArgs carries the per-round options (`-purpose sslserver`,
  `-purpose sslclient`) and has to come *before* the certificate: openssl
  verify takes every argument after the first certificate as another
  certificate to verify, so an option written after it is read as a file name
  and the run fails with "Could not open file or uri". Raises EProcess when
  openssl is present but cannot be started; the caller skips when
  OpenSSLAvailable is False. }
function RunOpenSSLVerify(const ACertPath, ACAFilePath: string;
  const AExtraArgs: array of string): TE2EVerifyRun;
var
  Args: TStringArgList;
  Count: Integer;
  Text: string;
begin
  SetLength(Args, 1);
  Args[0] := 'verify';
  Count := 1;
  AppendArgs(Args, Count, AExtraArgs);
  AppendArgs(Args, Count, ['-CAfile', ACAFilePath, ACertPath]);
  Result.CertPath := ACertPath;
  Result.ExitCode := RunCapture('openssl', Args, Text);
  Result.Output := Text;
end;

{ The leaf DER of a freshly generated PKI of AKind on ACurve, verified by
  `openssl verify` against the CA that signed it. AExtraArgs means the same as
  in RunOpenSSLVerify. The PKI is created and destroyed here: the assertions
  read only what openssl printed, so no file has to outlive the call. }
function RunLeafChainVerify(AKind: TE2EKeyKind; ACurve: TE2ECurve;
  const AExtraArgs: array of string): TE2EVerifyRun;
var
  Pki: TE2EPki;
begin
  Pki := TE2EPki.Create(AKind, SNIHost, SNIHost, ACurve);
  try
    Result := RunOpenSSLVerify(Pki.LeafDerPath, Pki.CaCertPath, AExtraArgs);
  finally
    Pki.Free;
  end;
end;

{ The leaf DER of one generated PKI verified against the CA of a *second*,
  unrelated generated PKI of the same kind and curve. Both PKIs use the same
  subject names — the leaf CN is SNIHost, the CA CN the test-CA name — so the
  rejection cannot come from a name mismatch: openssl refuses because the leaf
  was signed by another CA's key, which is exactly what a client that was told
  to trust the wrong CA sees. }
function RunForeignLeafChainVerify(AKind: TE2EKeyKind;
  ACurve: TE2ECurve): TE2EVerifyRun;
var
  Signer: TE2EPki;
  Other: TE2EPki;
begin
  Signer := TE2EPki.Create(AKind, SNIHost, SNIHost, ACurve);
  try
    Other := TE2EPki.Create(AKind, SNIHost, SNIHost, ACurve);
    try
      Result := RunOpenSSLVerify(Signer.LeafDerPath, Other.CaCertPath, []);
    finally
      Other.Free;
    end;
  finally
    Signer.Free;
  end;
end;

{ openssl's verdict on a chain it accepts: exit code 0 and an `<path>: OK` line
  naming the leaf file it was given — which proves the reference read the DER
  the server presents rather than some other copy — and no failure line at all. }
procedure TServerE2ETests.AssertChainVerified(const ARun: TE2EVerifyRun);
var
  Text: string;
begin
  Text := ARun.Output;
  AssertEquals('openssl verify exited non-zero: ' + Text, 0, ARun.ExitCode);
  AssertTrue('openssl verify printed no OK line for ' + ARun.CertPath + ': ' +
    Text, Pos(ARun.CertPath + ': OK', Text) > 0);
  AssertFalse('openssl verify reported a verification failure: ' + Text,
    Pos('verification failed', Text) > 0);
  AssertFalse('openssl verify reported a depth-lookup error: ' + Text,
    Pos('depth lookup', Text) > 0);
end;

{ openssl's verdict on a chain it must reject: a non-zero exit code, the reason
  AExpectedError in its depth-lookup line, the failure line naming the leaf file
  and no OK line. A rejection is what makes the `OK` line of the rounds below a
  statement about this certificate rather than a verdict openssl gives to any
  input. }
procedure TServerE2ETests.AssertChainRejected(const ARun: TE2EVerifyRun;
  const AExpectedError: string);
var
  Text: string;
begin
  Text := ARun.Output;
  AssertTrue('openssl verify accepted a chain it must reject (' +
    AExpectedError + '): ' + Text, ARun.ExitCode <> 0);
  AssertTrue('openssl verify did not report the expected reason (' +
    AExpectedError + '): ' + Text, Pos(AExpectedError, Text) > 0);
  AssertTrue('openssl verify printed no failure line for ' + ARun.CertPath +
    ': ' + Text,
    Pos('error ' + ARun.CertPath + ': verification failed', Text) > 0);
  AssertFalse('openssl verify reported OK for a chain it must reject: ' + Text,
    Pos(ARun.CertPath + ': OK', Text) > 0);
end;

{ The server presents exactly the leaf DER the PKI exported: MakeRSAConfig and
  MakeECDSAConfig put those bytes into the Certificate chain, and the `-brief`
  rounds above show openssl parsed them out of the handshake. `openssl verify`
  checks that same file outside a handshake, so a chain failure names the
  certificate rather than a handshake step, and the verdict is the reference's
  own rather than tls.certstore's. openssl exits 0 only when the leaf chains to
  the CA file it was given, and prints `<leaf.der>: OK`. }
procedure TServerE2ETests.TestVerifyRSALeafDerChainToGeneratedCA;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertChainVerified(RunLeafChainVerify(ekRSA, ecP256, []));
end;

{ The same leaf asked for openssl's TLS server purpose: `-purpose sslserver`
  checks not only the chain but that the certificate is usable as a TLS server
  certificate — CA:FALSE, keyUsage digitalSignature (plus keyEncipherment for an
  RSA key, which TLS 1.2 RSA key exchange needs) and EKU serverAuth. The OK line
  therefore pins the extensions the PKI put on the leaf, which are the same ones
  a client's chain check reads. }
procedure TServerE2ETests.TestVerifyRSALeafDerChainToGeneratedCAForSSLServerPurpose;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertChainVerified(RunLeafChainVerify(ekRSA, ecP256,
    ['-purpose', 'sslserver']));
end;

{ An ECDSA leaf on P-256: the CA signs it with ecdsa-with-SHA256, and openssl
  builds the chain with that signature algorithm. }
procedure TServerE2ETests.TestVerifyECDSA256LeafDerChainToGeneratedCA;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertChainVerified(RunLeafChainVerify(ekEC, ecP256, []));
end;

{ An ECDSA leaf on P-384: the PKI signs it with SHA-384 (the digest the curve
  selects), so the chain check exercises ecdsa-with-SHA384 rather than the
  SHA-256 signature of the P-256 round. }
procedure TServerE2ETests.TestVerifyECDSA384LeafDerChainToGeneratedCA;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertChainVerified(RunLeafChainVerify(ekEC, ecP384, []));
end;

{ The P-384 leaf under the TLS server purpose too: an EC leaf carries
  digitalSignature only (no keyEncipherment — ECDSA signs, it does not encrypt),
  and openssl's sslserver purpose accepts that shape. }
procedure TServerE2ETests.TestVerifyECDSA384LeafDerChainToGeneratedCAForSSLServerPurpose;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertChainVerified(RunLeafChainVerify(ekEC, ecP384,
    ['-purpose', 'sslserver']));
end;

{ The leaf against a foreign CA: a second generated PKI of the same kind and
  curve, whose CA never signed this leaf. openssl cannot build a chain to it and
  exits non-zero with "unable to get local issuer certificate" — the failure a
  client that was told to trust the wrong CA reports. Both PKIs carry the same
  subject names, so the rejection is about the signature, not about a name. }
procedure TServerE2ETests.TestVerifyLeafDerAgainstForeignCAFails;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertChainRejected(RunForeignLeafChainVerify(ekRSA, ecP256),
    VerifyIssuerNotFound);
end;

{ The same leaf asked for the sslclient purpose: the leaf carries EKU serverAuth
  only and basicConstraints CA:FALSE, so openssl rejects it as unsuitable for a
  TLS client certificate. A server certificate the reference accepts as a server
  and refuses as a client is the negative control that makes the `OK` lines above
  meaningful. }
procedure TServerE2ETests.TestVerifyLeafDerForSSLClientPurposeFails;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  AssertChainRejected(RunLeafChainVerify(ekRSA, ecP256,
    ['-purpose', 'sslclient']), VerifyUnsuitablePurpose);
end;

{ ==================================================================== }
{ The TLS 1.2 ServerKeyExchange signature as `openssl dgst` sees it     }
{ ==================================================================== }

const
  { openssl dgst's two verdict lines (apps/dgst.c): `Verified OK` when the
    signature file is a valid signature of the data file under the digest and the
    public key it was given, and `Signature failure in <n> bytes` when it is not.
    The exit code is 0 only in the first case. }
  DgstVerifiedOK = 'Verified OK';
  DgstSignatureFailure = 'Signature failure';

  { Bound for the loopback connect of a library-client round. The listener is
    already bound and listening when the client connects, so this only covers a
    port the OS needs a moment to hand over; it stays well above the whole-second
    minimum TInetSocket's connect timeout honours. }
  LoopbackConnectTimeoutMs = 15000;

var
  { Counter used only to make the temporary directory of one dgst run unique. }
  DgstDirCounter: Integer;

type
  { One handshake message read back out of a recorded plaintext flight: the
    handshake_type byte and the message body. }
  TRecordedHandshakeMessage = record
    Kind: Byte;
    Body: TBytes;
  end;
  TRecordedHandshakeMessages = array of TRecordedHandshakeMessage;

  { A socket transport that copies every byte the peer sent and every byte this
    side sent, so a test can read the handshake messages back off the wire. The
    library client runs in the test thread, so recording needs no lock, and the
    recorded bytes are read only after the handshake has ended. The wrapper is not
    reference-counted and lives until Free, so a temporary interface parameter
    cannot destroy it; the inner transport it borrows is released through the
    interface reference when the wrapper is freed. }
  TRecordingSocketTransport = class(TObject, ITLSTransport)
  private
    FInner: ITLSTransport;
    FFromServer: TBytes;
    FToServer: TBytes;
    function QueryInterface(
      {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
      out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _AddRef: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _Release: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    { Appends ACount bytes of ASource to ADest; a non-positive count adds
      nothing. }
    procedure Append(var ADest: TBytes; const ASource; ACount: LongInt);
  public
    constructor Create(AInner: TTLSInetSocketTransport);
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    function BytesAvailable: LongInt;
    { Copies of what the peer sent and of what this side sent. }
    function RecordedFromServer: TBytes;
    function RecordedToServer: TBytes;
  end;

constructor TRecordingSocketTransport.Create(AInner: TTLSInetSocketTransport);
begin
  inherited Create;
  FInner := AInner;
  FFromServer := nil;
  FToServer := nil;
end;

function TRecordingSocketTransport.QueryInterface(
  {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
  out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  if GetInterface(iid, obj) then
    Result := 0
  else
    Result := LongInt($80004002);  { E_NOINTERFACE }
end;

function TRecordingSocketTransport._AddRef: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

function TRecordingSocketTransport._Release: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

procedure TRecordingSocketTransport.Append(var ADest: TBytes;
  const ASource; ACount: LongInt);
var
  Old: Integer;
begin
  if ACount <= 0 then
    Exit;
  Old := Length(ADest);
  SetLength(ADest, Old + ACount);
  Move(ASource, ADest[Old], ACount);
end;

function TRecordingSocketTransport.Read(var ABuffer; ACount: LongInt): LongInt;
begin
  Result := FInner.Read(ABuffer, ACount);
  if Result > 0 then
    Append(FFromServer, ABuffer, Result);
end;

function TRecordingSocketTransport.Write(const ABuffer;
  ACount: LongInt): LongInt;
begin
  Result := FInner.Write(ABuffer, ACount);
  if Result > 0 then
    Append(FToServer, ABuffer, Result);
end;

function TRecordingSocketTransport.BytesAvailable: LongInt;
begin
  Result := FInner.BytesAvailable;
end;

function CopyBytes(const ASource: TBytes): TBytes;
begin
  Result := nil;
  SetLength(Result, Length(ASource));
  if Length(ASource) > 0 then
    Move(ASource[0], Result[0], Length(ASource));
end;

function TRecordingSocketTransport.RecordedFromServer: TBytes;
begin
  Result := CopyBytes(FFromServer);
end;

function TRecordingSocketTransport.RecordedToServer: TBytes;
begin
  Result := CopyBytes(FToServer);
end;

{ Splits recorded TLS 1.2 record bytes into the handshake messages they carried.
  The walk stops at the first record whose content type is not handshake — a
  ChangeCipherSpec or an encrypted record means the plaintext flight is over
  there. A truncated record header, a record length that runs past the buffer or
  a message length that runs past its record raises: a flight the test cannot
  read is a protocol failure, not something to guess about. }
function SplitHandshakeRecords(const ABytes: TBytes): TRecordedHandshakeMessages;
var
  Off, EndOff, RecLen, MsgLen, N: Integer;
begin
  Result := nil;
  N := 0;
  Off := 0;
  EndOff := Length(ABytes);
  while Off < EndOff do
  begin
    if EndOff - Off < 5 then
      raise Exception.Create('test_server_e2e: truncated record header at offset '
        + IntToStr(Off));
    if Integer(ABytes[Off]) <> Integer(ctHandshake) then
      Break;
    RecLen := (Integer(ABytes[Off + 3]) shl 8) or Integer(ABytes[Off + 4]);
    if (RecLen < 1) or (Off + 5 + RecLen > EndOff) then
      raise Exception.Create('test_server_e2e: record length ' + IntToStr(RecLen)
        + ' does not fit the recorded flight');
    Inc(Off, 5);
    while RecLen > 0 do
    begin
      if RecLen < 4 then
        raise Exception.Create(
          'test_server_e2e: truncated handshake message header');
      MsgLen := (Integer(ABytes[Off + 1]) shl 16) or
        (Integer(ABytes[Off + 2]) shl 8) or Integer(ABytes[Off + 3]);
      if MsgLen > RecLen - 4 then
        raise Exception.Create('test_server_e2e: handshake message length ' +
          IntToStr(MsgLen) + ' runs past its record');
      SetLength(Result, N + 1);
      Result[N].Kind := ABytes[Off];
      SetLength(Result[N].Body, MsgLen);
      if MsgLen > 0 then
        Move(ABytes[Off + 4], Result[N].Body[0], MsgLen);
      Inc(N);
      Inc(Off, 4 + MsgLen);
      Dec(RecLen, 4 + MsgLen);
    end;
  end;
end;

{ The body of the first message of AKind in a flight, False when the flight
  carries none. }
function FindHandshakeMessage(const AMessages: TRecordedHandshakeMessages;
  AKind: TTLSHandshakeType; out ABody: TBytes): Boolean;
var
  I: Integer;
begin
  ABody := nil;
  Result := False;
  for I := 0 to High(AMessages) do
    if AMessages[I].Kind = Integer(AKind) then
    begin
      ABody := AMessages[I].Body;
      Result := True;
      Exit;
    end;
end;

{ The random of a Hello body: version(2) || random(32) (RFC 5246, 7.4.1.2 for
  the ClientHello and 7.4.1.3 for the ServerHello). A body shorter than that
  raises rather than yielding a short random. }
function HelloRandom(const ABody: TBytes): TBytes;
begin
  Result := nil;
  if Length(ABody) < 2 + TLSClientRandomLen then
    raise Exception.Create(
      'test_server_e2e: Hello body is shorter than its version and random');
  SetLength(Result, TLSClientRandomLen);
  Move(ABody[2], Result[0], TLSClientRandomLen);
end;

{ Splits a ServerKeyExchange body into the parameters the server signed, the
  SignatureAndHashAlgorithm and the signature (RFC 5246, 7.4.3):
    params || SignatureAndHashAlgorithm(2) || signature_length(2) || signature.
  The parameters carry no outer length, so their own length follows the shape of
  AKeyExchange — ServerECDHParams (RFC 4492, 5.4) is curve_type(1) ||
  named_curve(2) || ECPoint<1..2^8-1>, ServerDHParams (RFC 5246, 7.4.3) is
  dh_p<1..2^16-1> || dh_g<1..2^16-1> || dh_Ys<1..2^16-1>. The signature_length
  field must account for exactly the rest of the message, so a body whose tail
  does not match that arithmetic raises rather than being guessed about; an
  empty signature, an empty parameter field or a curve type other than
  named_curve raise too. }
procedure SplitServerKeyExchangeBody(const ABody: TBytes;
  AKeyExchange: TTLSKeyExchangeAlgorithm; out AParams: TBytes;
  out AScheme: TTLSSignatureScheme; out ASignature: TBytes);
var
  ParamsLen, SigLen, PointLen, PLen, GLen, YLen: Integer;
begin
  AParams := nil;
  ASignature := nil;
  AScheme := 0;
  if Length(ABody) < 5 then
    raise Exception.Create(
      'test_server_e2e: ServerKeyExchange body is shorter than scheme and signature');
  case AKeyExchange of
    keaECDHE:
      begin
        if Integer(ABody[0]) <> Integer(TLSNamedCurveTypeNamedCurve) then
          raise Exception.Create(
            'test_server_e2e: ServerECDHParams curve type is not named_curve');
        PointLen := Integer(ABody[3]);
        if PointLen < 1 then
          raise Exception.Create('test_server_e2e: ServerECDHParams ECPoint is empty');
        ParamsLen := 3 + 1 + PointLen;
      end;
    keaDHE:
      begin
        if Length(ABody) < 4 then
          raise Exception.Create(
            'test_server_e2e: ServerDHParams is shorter than its first length field');
        PLen := (Integer(ABody[0]) shl 8) or Integer(ABody[1]);
        if PLen < 1 then
          raise Exception.Create('test_server_e2e: ServerDHParams carries an empty dh_p');
        if Length(ABody) < 2 + PLen + 2 then
          raise Exception.Create(
            'test_server_e2e: ServerDHParams is shorter than dh_p and its dh_g length');
        GLen := (Integer(ABody[2 + PLen]) shl 8) or Integer(ABody[3 + PLen]);
        if GLen < 1 then
          raise Exception.Create('test_server_e2e: ServerDHParams carries an empty dh_g');
        if Length(ABody) < 2 + PLen + 2 + GLen + 2 then
          raise Exception.Create(
            'test_server_e2e: ServerDHParams is shorter than dh_g and its dh_Ys length');
        YLen := (Integer(ABody[2 + PLen + 2 + GLen]) shl 8) or
          Integer(ABody[3 + PLen + 2 + GLen]);
        if YLen < 1 then
          raise Exception.Create('test_server_e2e: ServerDHParams carries an empty dh_Ys');
        ParamsLen := 2 + PLen + 2 + GLen + 2 + YLen;
      end;
  else
    raise Exception.Create('test_server_e2e: ServerKeyExchange key exchange '
      + 'of this round is neither ECDHE nor DHE');
  end;
  if ParamsLen + 4 > Length(ABody) then
    raise Exception.CreateFmt(
      'test_server_e2e: ServerKeyExchange parameters (%d bytes) run past the '
        + 'body (%d bytes)', [ParamsLen, Length(ABody)]);
  AScheme := (Integer(ABody[ParamsLen]) shl 8) or Integer(ABody[ParamsLen + 1]);
  SigLen := (Integer(ABody[ParamsLen + 2]) shl 8) or
    Integer(ABody[ParamsLen + 3]);
  if SigLen <> Length(ABody) - ParamsLen - 4 then
    raise Exception.CreateFmt(
      'test_server_e2e: ServerKeyExchange signature length %d does not match '
        + 'the %d bytes after the scheme', [SigLen, Length(ABody) - ParamsLen - 4]);
  if SigLen < 1 then
    raise Exception.Create('test_server_e2e: ServerKeyExchange signature is empty');
  SetLength(AParams, ParamsLen);
  Move(ABody[0], AParams[0], ParamsLen);
  SetLength(ASignature, SigLen);
  Move(ABody[ParamsLen + 4], ASignature[0], SigLen);
end;

{ client_random || server_random || parameters (RFC 5246, 7.4.3), assembled by
  the test from the recorded wire bytes rather than by the library, so the
  reference verifies a buffer the implementation did not hand it. A random that
  is not 32 bytes or empty parameters raise. }
function BuildSignedDataFromWire(const AClientRandom, AServerRandom,
  AParams: TBytes): TBytes;
begin
  Result := nil;
  if Length(AClientRandom) <> TLSClientRandomLen then
    raise Exception.Create('test_server_e2e: client_random is not 32 bytes');
  if Length(AServerRandom) <> TLSClientRandomLen then
    raise Exception.Create('test_server_e2e: server_random is not 32 bytes');
  if Length(AParams) = 0 then
    raise Exception.Create('test_server_e2e: ServerKeyExchange carries no parameters');
  SetLength(Result, TLSClientRandomLen * 2 + Length(AParams));
  Move(AClientRandom[0], Result[0], TLSClientRandomLen);
  Move(AServerRandom[0], Result[TLSClientRandomLen], TLSClientRandomLen);
  Move(AParams[0], Result[TLSClientRandomLen * 2], Length(AParams));
end;

{ True when AData holds APrefix at AOffset. }
function BytesStartsWith(const AData, APrefix: TBytes;
  AOffset: Integer): Boolean;
var
  I: Integer;
begin
  if AOffset < 0 then
    Exit(False);
  if AOffset + Length(APrefix) > Length(AData) then
    Exit(False);
  for I := 0 to High(APrefix) do
    if AData[AOffset + I] <> APrefix[I] then
      Exit(False);
  Result := True;
end;

{ A one-element cipher suite list: the suite under test, offered alone, so the
  negotiated suite cannot be anything else. }
function MakeSuiteList(ASuite: TTLSCipherSuite): TTLSCipherSuites;
begin
  Result := nil;
  SetLength(Result, 1);
  Result[0] := ASuite;
end;

{ A named-group list from an open array. An empty open array gives an empty
  list, which the client replaces with TLS12DefaultSupportedGroups — so an
  unpinned round offers the client's own default list and a pinned round offers
  exactly the group under test. }
function MakeGroupList(const AGroups: array of TTLSNamedGroup):
  TTLSNamedGroups;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Length(AGroups));
  for I := 0 to High(AGroups) do
    Result[I] := AGroups[I];
end;

{ Raw bytes to a file: no codepage conversion and no CR/LF translation, so the
  signature and the signed data openssl hashes are exactly the bytes that went on
  the wire. }
procedure WriteRawBytes(const APath: string; const AData: TBytes);
var
  FS: TFileStream;
begin
  FS := TFileStream.Create(APath, fmCreate);
  try
    if Length(AData) > 0 then
      FS.WriteBuffer(AData[0], Length(AData));
  finally
    FS.Free;
  end;
end;

{ One `openssl dgst -ADigestFlag -verify APublicKeyPath -signature <sig> <data>`
  run over raw bytes: the signature and the signed data are written into a
  private temporary directory, openssl reads them back, and the directory is
  deleted again. openssl exits 0 and prints `Verified OK` exactly when the
  signature file is a valid signature of the data file under ADigestFlag and that
  public key — the leaf's SubjectPublicKeyInfo, which is the key the client
  received in the Certificate message. Empty signature or data raise; a present
  but unstartable openssl raises EProcess. }
function RunOpenSSLDgstVerify(const APublicKeyPath: string;
  const ASignature, ASignedData: TBytes; const ADigestFlag: string):
  TE2EDgstRun;
var
  Dir, SigPath, DataPath, DirName: string;
  SR: TSearchRec;
  Args: TStringArgList;
  Text: string;
begin
  Result.DigestFlag := ADigestFlag;
  Result.Output := '';
  Result.ExitCode := -1;
  if Length(ASignature) = 0 then
    raise Exception.Create('test_server_e2e: nothing to hand openssl dgst: empty signature');
  if Length(ASignedData) = 0 then
    raise Exception.Create('test_server_e2e: nothing to hand openssl dgst: empty signed data');

  Inc(DgstDirCounter);
  Dir := IncludeTrailingPathDelimiter(GetTempDir) + 'tls-e2e-dgst-' +
    IntToStr(GetTickCount64) + '-' + IntToStr(DgstDirCounter);
  if not ForceDirectories(Dir) then
    raise Exception.CreateFmt('test_server_e2e: cannot create %s', [Dir]);
  try
    SigPath := IncludeTrailingPathDelimiter(Dir) + 'skex.sig';
    DataPath := IncludeTrailingPathDelimiter(Dir) + 'skex.data';
    WriteRawBytes(SigPath, ASignature);
    WriteRawBytes(DataPath, ASignedData);

    SetLength(Args, 7);
    Args[0] := 'dgst';
    Args[1] := '-' + ADigestFlag;
    Args[2] := '-verify';
    Args[3] := APublicKeyPath;
    Args[4] := '-signature';
    Args[5] := SigPath;
    Args[6] := DataPath;
    Result.ExitCode := RunCapture('openssl', Args, Text);
    Result.Output := Text;
  finally
    DirName := IncludeTrailingPathDelimiter(Dir);
    if FindFirst(DirName + '*', faAnyFile, SR) = 0 then
    begin
      repeat
        if (SR.Name <> '.') and (SR.Name <> '..') then
          DeleteFile(DirName + SR.Name);
      until FindNext(SR) <> 0;
      FindClose(SR);
    end;
    RemoveDir(Dir);
  end;
end;

{ ==================================================================== }
{ A loopback handshake whose ServerKeyExchange is read back off the wire }
{ ==================================================================== }

{ One TLS 1.2 handshake between the library's own client and the library server
  on a real loopback socket, with a PKI of AKind on ACurve, driven by a
  recording transport on the client side. The client offers ACipherSuite alone
  and AGroups as supported_groups (empty — its own default list), so the suite
  and the key-exchange group of the round are pinned by the offer, and
  AKeyExchange says which ServerKeyExchange shape that suite's key exchange
  carries — ServerECDHParams for keaECDHE, ServerDHParams for keaDHE. The server
  answers through the TLS 1.2 fallback of TTLSServerSession (the ClientHello
  carries no supported_versions, RFC 8446, 4.2.1).

  After the handshake the client sends RequestText and reads the answer, so the
  application channel of the same session carries both directions. Then the
  recorded flight is parsed: the ServerHello's server_random, the ClientHello's
  client_random and the ServerKeyExchange's parameters, scheme and signature, and
  the signed data is rebuilt from those bytes (RFC 5246, 7.4.3). openssl dgst
  then verifies that signature with the leaf's public key over ADigestFlag; a
  tampered round hands it signed data with one byte of client_random flipped
  instead. Nothing is asserted here — the assert helpers state each round's own
  expectations, and a setup failure (no connection, a failed handshake, a flight
  without a ServerKeyExchange) raises rather than reporting a pass. }
function TServerE2ETests.RunTLS12ServerKeyExchangeRound(AKind: TE2EKeyKind;
  ACurve: TE2ECurve; ACipherSuite: TTLSCipherSuite;
  AKeyExchange: TTLSKeyExchangeAlgorithm;
  const AGroups: array of TTLSNamedGroup; const ADigestFlag: string;
  ATamper: Boolean): TServerKeyExchangeRound;
var
  Pki: TE2EPki;
  RSAKey: TRSAKey;
  ECKey: TECPrivateKey;
  Config: TTTLSServerConfig;
  Listener: TTLSTCPServerListener;
  Worker: TInteropServerThread;
  Socket: TInetSocket;
  Recorder: TRecordingSocketTransport;
  Client: TTLS12Client;
  Options: TTLSClientHelloOptions;
  Port: Word;
  ConnectError: string;
  Joined: Boolean;
  ServerFlight, ClientFlight: TBytes;
  ServerMessages, ClientMessages: TRecordedHandshakeMessages;
  HelloBody, SKEBody: TBytes;
  Buf: array[0..4095] of Byte;
  N: LongInt;
begin
  Result.ClientFailure := '';
  Result.ServerFailure := '';
  Result.ServerVersion := snvNone;
  Result.ServerCipherSuite := 0;
  Result.ClientCipherSuite := 0;
  Result.Request := '';
  Result.Response := '';
  Result.ClientRandom := nil;
  Result.ServerRandom := nil;
  Result.Params := nil;
  Result.Scheme := 0;
  Result.Signature := nil;
  Result.SignedData := nil;
  Result.Dgst.DigestFlag := ADigestFlag;
  Result.Dgst.Output := '';
  Result.Dgst.ExitCode := -1;

  if not OpenSSLAvailable then
    Exit;   { defensive: the pass already reported the skip }

  Pki := TE2EPki.Create(AKind, SNIHost, SNIHost, ACurve);
  try
    RSAKey := nil;
    ECKey := nil;
    if AKind = ekRSA then
      RSAKey := LoadRSAKeyFromPEM(Pki.KeyPath)
    else
      ECKey := LoadECKeyFromPEM(Pki.KeyPath);
    try
      if RSAKey <> nil then
        Config := MakeRSAConfig(ReadFileBytes(Pki.LeafDerPath), RSAKey)
      else
        Config := MakeECDSAConfig(ReadFileBytes(Pki.LeafDerPath), ECKey);
      ServerConfigValidate(Config);

      Listener := TTLSTCPServerListener.Create(LoopbackBindHost,
        FindFreeLocalPort);
      try
        Listener.Open;
        Port := Listener.Port;
        Worker := TInteropServerThread.Create(Listener, Config,
          SessionTimeoutMs);
        try
          Socket := ConnectLocal(Port, LoopbackConnectTimeoutMs, ConnectError);
          if Socket = nil then
            raise Exception.Create('test_server_e2e: no loopback connection to '
              + LoopbackBindHost + ':' + IntToStr(Port) + ' — ' + ConnectError);
          Recorder := TRecordingSocketTransport.Create(
            TTLSInetSocketTransport.Create(Socket));
          Client := TTLS12Client.Create;
          try
            Options := DefaultTLS12ClientHelloOptions;
            Options.ServerName := SNIHost;
            Options.CipherSuites := MakeSuiteList(ACipherSuite);
            Options.SupportedGroups := MakeGroupList(AGroups);
            Client.Options := Options;
            { No trust store: the chain the server presents is the leaf the
              `openssl verify` rounds already chain to the generated CA, and the
              point of this round is the ServerKeyExchange signature bytes. The
              client still verifies that signature itself with the public key it
              parsed out of the Certificate message, so a completed handshake is
              our verifier's acceptance and the dgst run below is the reference's. }
            try
              Client.Connect(Recorder);
              Result.ClientCipherSuite := Client.CipherSuite;
              Client.Send(StrBytes(RequestText));
              Result.Response := '';
              while True do
              begin
                N := Client.Recv(Buf[0], SizeOf(Buf));
                if N <= 0 then
                  Break;
                SetLength(Result.Response, Length(Result.Response) + N);
                Move(Buf[0], Result.Response[Length(Result.Response) - N + 1], N);
              end;
              { close_notify, so the session ends on a clean closure rather than
                on a socket the client dropped. A write that fails because the
                session already released the connection is not a handshake
                failure and is not recorded as one. }
              try
                Client.Shutdown;
              except
                on E: Exception do
                  { Informational only; the handshake and the recorded flight are
                    already complete. }
                  ;
              end;
            except
              on E: Exception do
                Result.ClientFailure := E.ClassName + ': ' + E.Message;
            end;
            { Read the flight back only after the client has finished, so nothing
              can still be appending to it. }
            ServerFlight := Recorder.RecordedFromServer;
            ClientFlight := Recorder.RecordedToServer;
          finally
            Client.Free;
            Recorder.Free;
            Socket.Free;
          end;

          Joined := JoinWithin(Worker, WorkerJoinTimeoutMs);
          if not Joined then
            Listener.Close;   { unblocks an accept the dead client never fed }
          Worker.WaitFor;
          Result.ServerFailure := Worker.Failure;
          Result.ServerVersion := Worker.NegotiatedVersion;
          Result.ServerCipherSuite := Worker.CipherSuite;
          Result.Request := Worker.Request;
        finally
          Worker.Free;
        end;
      finally
        Listener.Close;
        Listener.Free;
      end;
    finally
      ServerConfigClear(Config);
      if RSAKey <> nil then
        RSAKey.Free;
      if ECKey <> nil then
        ECKey.Free;
    end;

    if Result.ClientFailure <> '' then
      raise Exception.Create('test_server_e2e: the library client failed: ' +
        Result.ClientFailure);
    if Result.ServerFailure <> '' then
      raise Exception.Create('test_server_e2e: the server session failed: ' +
        Result.ServerFailure);

    ServerMessages := SplitHandshakeRecords(ServerFlight);
    ClientMessages := SplitHandshakeRecords(ClientFlight);
    if not FindHandshakeMessage(ServerMessages, htServerHello, HelloBody) then
      raise Exception.Create('test_server_e2e: the server flight carries no ServerHello');
    Result.ServerRandom := HelloRandom(HelloBody);
    if not FindHandshakeMessage(ClientMessages, htClientHello, HelloBody) then
      raise Exception.Create('test_server_e2e: the client flight carries no ClientHello');
    Result.ClientRandom := HelloRandom(HelloBody);
    if not FindHandshakeMessage(ServerMessages, htServerKeyExchange, SKEBody) then
      raise Exception.Create(
        'test_server_e2e: the server flight carries no ServerKeyExchange');
    SplitServerKeyExchangeBody(SKEBody, AKeyExchange, Result.Params,
      Result.Scheme, Result.Signature);
    Result.SignedData := BuildSignedDataFromWire(Result.ClientRandom,
      Result.ServerRandom, Result.Params);
    if ATamper then
      { One byte of client_random flipped: the digest the signature covers binds
        the randoms, so this signed data must not verify. }
        Result.SignedData[0] := Result.SignedData[0] xor $01;
    Result.Dgst := RunOpenSSLDgstVerify(Pki.PublicKeyPath, Result.Signature,
      Result.SignedData, ADigestFlag);
  finally
    Pki.Free;
  end;
end;

{ The checks a ServerKeyExchange round shares. Both ends completed the TLS 1.2
  fallback with ACipherSuite; the library client verifies the ServerKeyExchange
  signature itself with the leaf key it parsed out of the Certificate message, so
  an empty ClientFailure is our verifier's acceptance and the dgst run below is
  the independent one. The wire carries two 32-byte randoms, the signature names
  AExpectedScheme, and the signed data is exactly client_random || server_random
  || parameters as RFC 5246, 7.4.3 defines it — rebuilt from the recorded bytes,
  not handed over by the library. `openssl dgst -ADigestFlag` over that data with
  the leaf's public key must exit 0 and print `Verified OK`.
  AExpectedSignatureLen pins the width of an RSA signature, which TLS carries as
  an opaque vector the size of the modulus (RFC 5246, 7.4.3); 0 leaves an ECDSA
  DER signature, whose length varies with r and s, unchecked. The application
  channel of the same handshake is checked in both directions. }
procedure TServerE2ETests.AssertServerKeyExchangeRound(
  const ARound: TServerKeyExchangeRound; ACipherSuite: TTLSCipherSuite;
  AExpectedScheme: TTLSSignatureScheme; const ADigestFlag: string;
  AExpectedSignatureLen: Integer);
var
  Text: string;
begin
  AssertEquals('the library client failed: ' + ARound.ClientFailure, '',
    ARound.ClientFailure);
  AssertEquals('the server session failed: ' + ARound.ServerFailure, '',
    ARound.ServerFailure);
  AssertEquals('the session did not complete the TLS 1.2 fallback',
    Integer(snvTLS12), Integer(ARound.ServerVersion));
  AssertEquals('the session negotiated a different suite', ACipherSuite,
    ARound.ServerCipherSuite);
  AssertEquals('the client negotiated a different suite', ACipherSuite,
    ARound.ClientCipherSuite);

  { The two randoms the signature covers, read off the wire. }
  AssertEquals('client_random is not 32 bytes', TLSClientRandomLen,
    Integer(Length(ARound.ClientRandom)));
  AssertEquals('server_random is not 32 bytes', TLSClientRandomLen,
    Integer(Length(ARound.ServerRandom)));

  { The signature and its scheme. }
  AssertTrue('ServerKeyExchange carries no signed parameters',
    Length(ARound.Params) > 0);
  AssertTrue('ServerKeyExchange carries no signature',
    Length(ARound.Signature) > 0);
  AssertEquals('ServerKeyExchange names a different signature scheme',
    Integer(AExpectedScheme), Integer(ARound.Scheme));
  if AExpectedSignatureLen > 0 then
    AssertEquals('the signature is not the width TLS carries for this key',
      AExpectedSignatureLen, Integer(Length(ARound.Signature)));

  { The signed data is the two randoms followed by the parameters, exactly as
    RFC 5246, 7.4.3 says. }
  AssertEquals('the signed data is not client_random || server_random || params',
    TLSClientRandomLen * 2 + Integer(Length(ARound.Params)),
    Integer(Length(ARound.SignedData)));
  AssertTrue('the signed data does not start with client_random',
    BytesStartsWith(ARound.SignedData, ARound.ClientRandom, 0));
  AssertTrue('the signed data does not carry server_random next',
    BytesStartsWith(ARound.SignedData, ARound.ServerRandom, TLSClientRandomLen));
  AssertTrue('the signed data does not end with the parameters',
    BytesStartsWith(ARound.SignedData, ARound.Params, TLSClientRandomLen * 2));

  { The reference's verdict on that signature, made with the key the client
    received rather than with our own verifier. }
  Text := ARound.Dgst.Output;
  AssertEquals('openssl dgst -' + ARound.Dgst.DigestFlag + ' exited non-zero: ' +
    Text, 0, ARound.Dgst.ExitCode);
  AssertTrue('openssl dgst printed no Verified OK line: ' + Text,
    Pos(DgstVerifiedOK, Text) > 0);
  AssertFalse('openssl dgst reported a signature failure: ' + Text,
    Pos(DgstSignatureFailure, Text) > 0);

  { The application channel of the same handshake carried both directions. }
  AssertTrue('the session did not read the request: ' + ARound.Request,
    Pos('GET / HTTP/1.0', ARound.Request) > 0);
  AssertTrue('the client did not read the answer: ' + ARound.Response,
    Pos(ResponseText, ARound.Response) > 0);
end;

{ The negative control: `openssl dgst` over signed data with one byte of
  client_random flipped must exit non-zero, print no `Verified OK` and name the
  failure. Without it the `Verified OK` line of the accepted rounds would be a
  verdict openssl gives to any signature file rather than a verdict on this
  signature over this data. }
procedure TServerE2ETests.AssertServerKeyExchangeRejected(
  const ARound: TServerKeyExchangeRound);
var
  Text: string;
begin
  AssertEquals('the library client failed: ' + ARound.ClientFailure, '',
    ARound.ClientFailure);
  AssertEquals('the server session failed: ' + ARound.ServerFailure, '',
    ARound.ServerFailure);
  Text := ARound.Dgst.Output;
  AssertTrue('openssl dgst accepted a signature it must reject: ' + Text,
    ARound.Dgst.ExitCode <> 0);
  AssertFalse('openssl dgst printed Verified OK for tampered data: ' + Text,
    Pos(DgstVerifiedOK, Text) > 0);
  { openssl names the refusal in its own words — a `Signature failure` line for
    a signature of the wrong shape, an OpenSSL error line for a signature that
    does not match the key or the data — so the run must say something failed
    rather than stay silent. }
  AssertTrue('openssl dgst printed no failure text: ' + Text,
    (Pos(DgstSignatureFailure, Text) > 0) or (Pos('error:', Text) > 0));
end;

{ The ServerKeyExchange parameters of an ECDHE round (RFC 4492, 5.4): ECCurveType
  named_curve, the named_curve id of the group the round negotiated and an
  ECPoint of APointSize bytes in the uncompressed SEC 1 form 0x04 || X || Y — and
  nothing after them. }
procedure TServerE2ETests.AssertECDHEParams(
  const ARound: TServerKeyExchangeRound; ANamedGroup: TTLSNamedGroup;
  APointSize: Integer);
var
  ExpectedLen: Integer;
begin
  ExpectedLen := 1 + 2 + 1 + APointSize;
  AssertEquals('ServerECDHParams is not named_curve plus a ' +
    IntToStr(APointSize) + '-byte point', ExpectedLen,
    Integer(Length(ARound.Params)));
  AssertEquals('the curve type is not named_curve',
    Integer(TLSNamedCurveTypeNamedCurve), Integer(ARound.Params[0]));
  AssertEquals('ServerECDHParams names a different group', Integer(ANamedGroup),
    Integer((Integer(ARound.Params[1]) shl 8) or Integer(ARound.Params[2])));
  { The ECPoint field: its own length byte, then the uncompressed SEC 1 form
    0x04 || X || Y of that length. }
  AssertEquals('the ECPoint field is not ' + IntToStr(APointSize) + ' bytes',
    APointSize, Integer(ARound.Params[3]));
  AssertEquals('the ECPoint is not the uncompressed SEC 1 form', 4,
    Integer(ARound.Params[4]));
end;

{ The ServerKeyExchange parameters of a DHE round (RFC 5246, 7.4.3): dh_p and
  dh_Ys of APrimeLen bytes — the width of the FFDHE group under test — dh_g of one
  byte holding 2, and no bytes after the three fields. }
procedure TServerE2ETests.AssertDHParams(
  const ARound: TServerKeyExchangeRound; APrimeLen: Integer);
var
  PLen, GLen, YLen, Total: Integer;
begin
  if Length(ARound.Params) < 4 then
    raise Exception.Create(
      'test_server_e2e: ServerDHParams is shorter than its first length field');
  PLen := (Integer(ARound.Params[0]) shl 8) or Integer(ARound.Params[1]);
  if PLen < 1 then
    raise Exception.Create('test_server_e2e: ServerDHParams carries an empty dh_p');
  if Length(ARound.Params) < 2 + PLen + 2 then
    raise Exception.Create(
      'test_server_e2e: ServerDHParams is shorter than dh_p and its dh_g length');
  GLen := (Integer(ARound.Params[2 + PLen]) shl 8) or
    Integer(ARound.Params[3 + PLen]);
  if GLen < 1 then
    raise Exception.Create('test_server_e2e: ServerDHParams carries an empty dh_g');
  if Length(ARound.Params) < 2 + PLen + 2 + GLen + 2 then
    raise Exception.Create(
      'test_server_e2e: ServerDHParams is shorter than dh_g and its dh_Ys length');
  YLen := (Integer(ARound.Params[2 + PLen + 2 + GLen]) shl 8) or
    Integer(ARound.Params[3 + PLen + 2 + GLen]);
  Total := 2 + PLen + 2 + GLen + 2 + YLen;
  AssertEquals('ServerDHParams carries bytes past the three fields', Total,
    Integer(Length(ARound.Params)));
  AssertEquals('dh_p is not the width of the group under test', APrimeLen, PLen);
  AssertEquals('dh_g is not one byte', 1, GLen);
  AssertEquals('dh_g is not 2', 2, Integer(ARound.Params[2 + PLen + 2]));
  AssertEquals('dh_Ys is not the width of the group under test', APrimeLen, YLen);
end;

{ ==================================================================== }
{ ServerKeyExchange rounds                                             }
{ ==================================================================== }

{ An RSA leaf over ECDHE: the server signs ServerKeyExchange with
  rsa_pkcs1_sha256 — RFC 5246, 7.4.1.4.1 pairs RSA with the SHA-family schemes
  and the rsa_pss_* ones stay out of TLS 1.2 — over client_random ||
  server_random || ServerECDHParams of the curve it picked from its preference
  order. The signature bytes are read off the wire the library client recorded
  and handed to `openssl dgst -sha256 -verify <leaf.pub> -signature <sig>
  <data>`, so the reference checks the signature the server produced against the
  public key the client received. The RSA signature is the modulus width, 256
  bytes for the 2048-bit key the PKI generated. }
procedure TServerE2ETests.TestTLS12ServerKeyExchangeRSASignatureVerifiedByOpenSSL;
var
  Round: TServerKeyExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunTLS12ServerKeyExchangeRound(ekRSA, ecP256,
    TLSCipherECDHE_RSA_AES128GCM_SHA256, keaECDHE, [], 'sha256', False);
  AssertServerKeyExchangeRound(Round, TLSCipherECDHE_RSA_AES128GCM_SHA256,
    TLSSigRSA_PKCS1_SHA256, 'sha256', 256);
  AssertECDHEParams(Round, TLSNamedGroupSecp256r1, 65);
end;

{ The same RSA signature over ServerDHParams instead of ServerECDHParams: the
  server sends the ffdhe2048 prime, generator 2 and its ephemeral share, and
  signs exactly those bytes. The suite's handshake hash is SHA-384, but the
  signature digest is the scheme's SHA-256, so the reference verifies over
  -sha256. }
procedure TServerE2ETests.TestTLS12ServerKeyExchangeDHEParamsSignedByOpenSSL;
var
  Round: TServerKeyExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunTLS12ServerKeyExchangeRound(ekRSA, ecP256,
    TLSCipherDHE_RSA_AES256GCM_SHA384, keaDHE, [], 'sha256', False);
  AssertServerKeyExchangeRound(Round, TLSCipherDHE_RSA_AES256GCM_SHA384,
    TLSSigRSA_PKCS1_SHA256, 'sha256', 256);
  AssertDHParams(Round, 256);
end;

{ An ECDSA leaf on P-256: RFC 5246, 7.4.1.4.1 pairs the ECDSA scheme with the
  curve of the certificate key, so the signature is ecdsa_secp256r1_sha256 over
  SHA-256 and the wire signature is a DER ECDSA-Sig-Value (RFC 3279, 2.2.3),
  whose length varies with r and s — so no fixed width is pinned. openssl dgst
  verifies that DER form with the leaf's EC public key. }
procedure TServerE2ETests.TestTLS12ServerKeyExchangeECDSA256SignatureVerifiedByOpenSSL;
var
  Round: TServerKeyExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunTLS12ServerKeyExchangeRound(ekEC, ecP256,
    TLSCipherECDHE_ECDSA_AES256GCM_SHA384, keaECDHE, [], 'sha256', False);
  AssertServerKeyExchangeRound(Round, TLSCipherECDHE_ECDSA_AES256GCM_SHA384,
    TLSSigECDSA_Secp256r1_SHA256, 'sha256', 0);
  AssertECDHEParams(Round, TLSNamedGroupSecp256r1, 65);
end;

{ An ECDSA leaf on P-384 with the exchange pinned to secp384r1: the scheme stays
  ecdsa_secp384r1_sha384 and the digest SHA-384 even though
  ECDHE-ECDSA-CHACHA20-POLY1305 hashes the handshake with SHA-256 — the signature
  digest belongs to the scheme, not to the suite, and `openssl dgst -sha384`
  accepting the signature proves which digest the server hashed. The pinned group
  also proves the server honoured the client's offer over its own preference
  order. }
procedure TServerE2ETests.TestTLS12ServerKeyExchangeECDSA384SignatureVerifiedByOpenSSL;
var
  Round: TServerKeyExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunTLS12ServerKeyExchangeRound(ekEC, ecP384,
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256, keaECDHE,
    [TLSNamedGroupSecp384r1], 'sha384', False);
  AssertServerKeyExchangeRound(Round, TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256,
    TLSSigECDSA_Secp384r1_SHA384, 'sha384', 0);
  AssertECDHEParams(Round, TLSNamedGroupSecp384r1, 97);
end;

{ The same handshake with one byte of client_random flipped in the signed data:
  the digest the signature covers binds the randoms, so openssl must refuse it.
  A `Verified OK` on tampered data would mean the accepted rounds prove nothing
  about the data the signature was made over. }
procedure TServerE2ETests.TestTLS12ServerKeyExchangeTamperedSignedDataRejectedByOpenSSL;
var
  Round: TServerKeyExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunTLS12ServerKeyExchangeRound(ekRSA, ecP256,
    TLSCipherECDHE_RSA_AES128GCM_SHA256, keaECDHE, [], 'sha256', True);
  AssertServerKeyExchangeRejected(Round);
end;

{ ==================================================================== }
{ A loopback 100 kB multi-chunk exchange in both directions           }
{ ==================================================================== }

const
  { Application-data payload of a bulk loopback round: 100 kB in each direction,
    handed to Send in chunks of BulkChunkLen so every Send call carries exactly
    one record. 100 kB is above TLSRecordMaxPayload (2^14), so the payload
    cannot travel in a single record: the record layer must split it (RFC 5246,
    6.2.1 for a TLS 1.2 connection, RFC 8446, 5.2 for a TLS 1.3 one) and the
    byte stream has to arrive unchanged across the record boundaries. }
  BulkPayloadLen = 100000;
  BulkChunkLen = 4096;

  { Read size of both sides of a bulk round, larger than BulkChunkLen: one Recv
    call asks across a record boundary, so the layer must deliver the plaintext
    stream in order rather than one record per call. }
  BulkReadLen = 8192;

  { Shape of the chunk list: BulkFullChunks full chunks plus one tail chunk, so
    a payload of 100 kB in 4 kB chunks is 25 records per direction. }
  BulkFullChunks = BulkPayloadLen div BulkChunkLen;
  BulkTailLen = BulkPayloadLen mod BulkChunkLen;

{ A deterministic payload of ALen bytes: byte k mixes its own position with the
  index of the chunk that carries it and with ASeed. Two payloads of the same
  length therefore differ from each other, a truncated or duplicated payload
  differs from the expected one, and a reordered chunk changes the byte stream
  instead of repeating the pattern of its neighbour. This is test data, not key
  material, so it comes from arithmetic rather than from tls.rand. }
function MakeBulkPayload(ALen, ASeed: Integer): TBytes;
var
  k: Integer;
begin
  Result := nil;
  if ALen < 1 then
    raise Exception.Create(
      'test_server_e2e: bulk payload length is not positive');
  SetLength(Result, ALen);
  for k := 0 to ALen - 1 do
    Result[k] := Byte((k mod 251 + (ASeed + (k div BulkChunkLen) * 31) mod 251)
      mod 251);
end;

{ The payload split into chunks of at most BulkChunkLen bytes: the list a bulk
  round hands to Send one call at a time, so each chunk becomes exactly one
  record and the exchange spans BulkFullChunks + 1 records. }
type
  TBulkChunks = array of TBytes;

function MakeBulkChunks(const APayload: TBytes): TBulkChunks;
var
  Off, Chunk, N: Integer;
begin
  Result := nil;
  N := 0;
  Off := 0;
  while Off < Length(APayload) do
  begin
    Chunk := Length(APayload) - Off;
    if Chunk > BulkChunkLen then
      Chunk := BulkChunkLen;
    SetLength(Result, N + 1);
    Result[N] := Copy(APayload, Off, Chunk);
    Inc(N);
    Inc(Off, Chunk);
  end;
end;

{ Offset of the first byte where AActual differs from AExpected, or -1 when the
  two are equal. A different length is reported at the length boundary, so a
  lost or duplicated tail names the byte where the stream stopped matching. }
function FirstPayloadDiff(const AActual, AExpected: TBytes): Integer;
var
  n, i: Integer;
begin
  n := Length(AExpected);
  if Length(AActual) <> n then
    Exit(n);
  for i := 0 to n - 1 do
    if AActual[i] <> AExpected[i] then
      Exit(i);
  Result := -1;
end;

{ Walks the TLS record headers of a recorded flight and classifies every record
  by the width of its ciphertext: BulkChunkLen + AExpansion bytes carried a full
  chunk, BulkTailLen + AExpansion carried the tail chunk, anything else is not
  application data of this round. AExpansion is what the record layer adds to a
  plaintext chunk — the AEAD tag and the explicit nonce of a TLS 1.2 AEAD record
  (RFC 5246, 6.2.3 with RFC 5288 or RFC 7905) or the AEAD tag and the
  content-type byte of a TLS 1.3 inner plaintext (RFC 8446, 5.2). Only the
  5-byte headers are read, so the walk counts records without decrypting them;
  a truncated header, a length that runs past the flight or a record above the
  ciphertext limit of the record layer raises. }
function WalkBulkRecords(const AFlight: TBytes; AExpansion: Integer):
  TBulkWireStats;
var
  Off, EndOff, RecLen, FullLen, TailLen: Integer;
begin
  Result.FullChunkRecords := 0;
  Result.TailChunkRecords := 0;
  Result.OtherRecords := 0;
  Result.MaxRecordLen := 0;
  FullLen := BulkChunkLen + AExpansion;
  TailLen := BulkTailLen + AExpansion;
  Off := 0;
  EndOff := Length(AFlight);
  while Off < EndOff do
  begin
    if EndOff - Off < TLSRecordHeaderLen then
      raise Exception.Create('test_server_e2e: truncated record header at offset '
        + IntToStr(Off));
    RecLen := (Integer(AFlight[Off + 3]) shl 8) or Integer(AFlight[Off + 4]);
    if (RecLen < 1) or (Off + TLSRecordHeaderLen + RecLen > EndOff) then
      raise Exception.CreateFmt(
        'test_server_e2e: record length %d at offset %d does not fit the '
          + 'recorded flight', [RecLen, Off]);
    if RecLen > TLSRecordMaxCiphertext then
      raise Exception.CreateFmt(
        'test_server_e2e: record of %d bytes exceeds the ciphertext limit %d',
        [RecLen, TLSRecordMaxCiphertext]);
    if RecLen = FullLen then
      Inc(Result.FullChunkRecords)
    else if RecLen = TailLen then
      Inc(Result.TailChunkRecords)
    else
      Inc(Result.OtherRecords);
    if RecLen > Result.MaxRecordLen then
      Result.MaxRecordLen := RecLen;
    Inc(Off, TLSRecordHeaderLen + RecLen);
  end;
end;

{ Reads application data from AClient until BulkPayloadLen bytes arrived or the
  peer stopped. Each read asks for BulkReadLen bytes — more than one chunk — so
  it spans record boundaries and the record layer has to deliver the plaintext
  stream unchanged rather than one record per call. }
function RecvBulkTLS12(AClient: TTLS12Client): TBytes;
var
  Buf: array[0..BulkReadLen - 1] of Byte;
  N, Old: Integer;
begin
  Result := nil;
  while Length(Result) < BulkPayloadLen do
  begin
    N := AClient.Recv(Buf[0], SizeOf(Buf));
    if N <= 0 then
      Break;
    Old := Length(Result);
    SetLength(Result, Old + N);
    Move(Buf[0], Result[Old], N);
  end;
end;

function RecvBulkTLS13(AClient: TTLS13Client): TBytes;
var
  Buf: array[0..BulkReadLen - 1] of Byte;
  N, Old: Integer;
begin
  Result := nil;
  while Length(Result) < BulkPayloadLen do
  begin
    N := AClient.Recv(Buf[0], SizeOf(Buf));
    if N <= 0 then
      Break;
    Old := Length(Result);
    SetLength(Result, Old + N);
    Move(Buf[0], Result[Old], N);
  end;
end;

{ Writes APayload chunk by chunk: one Send call per chunk, so every chunk
  becomes exactly one record of the application channel. }
procedure SendBulkTLS12(AClient: TTLS12Client; const AChunks: TBulkChunks);
var
  I: Integer;
begin
  for I := 0 to High(AChunks) do
    AClient.Send(AChunks[I]);
end;

procedure SendBulkTLS13(AClient: TTLS13Client; const AChunks: TBulkChunks);
var
  I: Integer;
begin
  for I := 0 to High(AChunks) do
    AClient.Send(AChunks[I]);
end;

type
  { One accepted connection of a bulk round: accept, handshake, write the
    payload chunk by chunk, read the client's payload, then say goodbye. The
    answer is written before the request is read, and the client reads before it
    writes, so neither side can fill the socket buffer and stall the other. A
    failure is reported in a field rather than raised across the thread
    boundary, as in TInteropServerThread. }
  TBulkServerThread = class(TThread)
  private
    FListener: TTLSTCPServerListener;
    { Configuration copy, as in TInteropServerThread: the certificate chain is a
      managed dynamic array, so the assignment gives the thread its own copy;
      the key field stays a borrowed reference owned by the test. }
    FConfig: TTTLSServerConfig;
    FTimeoutMs: LongInt;
    FPayload: TBytes;
    FFailure: string;
    FCloseFailure: string;
    FNegotiated: TTLSServerNegotiatedVersion;
    FCipherSuite: TTLSCipherSuite;
    FFallbackUsed: Boolean;
    FReceived: TBytes;
  public
    constructor Create(AListener: TTLSTCPServerListener;
      const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt;
      const APayload: TBytes);
    procedure Execute; override;
    property Failure: string read FFailure;
    property CloseFailure: string read FCloseFailure;
    property NegotiatedVersion: TTLSServerNegotiatedVersion
      read FNegotiated;
    property CipherSuite: TTLSCipherSuite read FCipherSuite;
    property FallbackUsed: Boolean read FFallbackUsed;
    { The payload the session read from the client, in the order the records
      delivered it. }
    property Received: TBytes read FReceived;
  end;

constructor TBulkServerThread.Create(AListener: TTLSTCPServerListener;
  const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt;
  const APayload: TBytes);
begin
  inherited Create(False);
  FListener := AListener;
  FConfig := AConfig;
  FTimeoutMs := ATimeoutMs;
  FPayload := Copy(APayload);
  FFailure := '';
  FCloseFailure := '';
  FNegotiated := snvNone;
  FCipherSuite := 0;
  FFallbackUsed := False;
  FReceived := nil;
end;

procedure TBulkServerThread.Execute;
var
  Stream: TSocketStream;
  Session: TTLSServerSession;
  Chunks: TBulkChunks;
  Buf: array[0..BulkReadLen - 1] of Byte;
  N, Old, I: Integer;
begin
  try
    Stream := FListener.AcceptConnection;
    if Stream = nil then
    begin
      FFailure := 'the listener refused the connection through OnConnectQuery';
      Exit;
    end;
    Session := TTLSServerSession.Create(FConfig, FTimeoutMs);
    try
      { A TLS 1.2 round is completed by the fallback (the ClientHello carries no
        supported_versions, RFC 8446, 4.2.1); a TLS 1.3 round never reaches it. }
      Session.SupportsTLS12 := True;
      { Accept takes ownership of the accepted stream and closes the socket on
        every path, so the thread must not free the stream itself. }
      Session.Accept(Stream);
      FNegotiated := Session.NegotiatedVersion;
      FCipherSuite := Session.CipherSuite;
      FFallbackUsed := Session.FallbackUsed;
      { The answer goes out chunk by chunk before the request is read: every
        Send call carries one chunk, so the payload spans records rather than
        travelling in one. }
      Chunks := MakeBulkChunks(FPayload);
      for I := 0 to High(Chunks) do
        Session.Send(Chunks[I]);
      { Read the client's payload until the whole BulkPayloadLen arrived or the
        peer stopped. A read of BulkReadLen bytes asks across a record boundary;
        a read that returns 0 is the peer going away, not a hang. }
      FReceived := nil;
      while Length(FReceived) < BulkPayloadLen do
      begin
        N := Session.Recv(Buf[0], SizeOf(Buf));
        if N <= 0 then
          Break;
        Old := Length(FReceived);
        SetLength(FReceived, Old + N);
        Move(Buf[0], FReceived[Old], N);
      end;
      { close_notify, then the release: ReleaseSession frees the key clones, the
        ephemeral pair and the accepted socket. A client that already closed can
        make the alert write fail; that is recorded, not a handshake failure. }
      try
        Session.Shutdown;
      except
        on E: Exception do
          FCloseFailure := E.ClassName + ': ' + E.Message;
      end;
    except
      on E: Exception do
        FFailure := E.ClassName + ': ' + E.Message;
    end;
    Session.Free;
  except
    on E: Exception do
      FFailure := E.ClassName + ': ' + E.Message;
  end;
end;

{ A bulk round record with every managed field dropped: the two payloads, the
  payloads each side read back, the recorded flights and the failure strings. A
  round function starts from it, and ClearBulkRound hands a round back to it, so a
  round released inside the heap cycle leaves no 100 kB payload behind — the locals
  of the routine that holds a round live to its end, so a round must be cleared
  explicitly rather than left to go out of scope. }
function EmptyBulkRound: TBulkExchangeRound;
begin
  Result.ClientFailure := '';
  Result.ServerFailure := '';
  Result.ServerVersion := snvNone;
  Result.ServerCipherSuite := 0;
  Result.ClientCipherSuite := 0;
  Result.FallbackUsed := False;
  Result.ServerPayload := nil;
  Result.ClientPayload := nil;
  Result.ClientReceived := nil;
  Result.ServerReceived := nil;
  Result.ServerToClientFlight := nil;
  Result.ClientToServerFlight := nil;
  Result.ClientCloseFailure := '';
  Result.ServerCloseFailure := '';
end;

{ Drops every managed field a bulk round record holds. }
procedure ClearBulkRound(var ARound: TBulkExchangeRound);
begin
  ARound := EmptyBulkRound;
end;

{ The body of a 100 kB multi-chunk exchange over a caller-owned credential:
  ACredential carries the leaf the server presents and the key it borrows,
  ACipherSuite is offered alone so the suite cannot be negotiated as anything
  else, and AGroups pins supported_groups — empty means the client's own default
  list. ATLS13 selects the client: True drives TTLS13Client through the 1-RTT
  handshake of RFC 8446, False drives TTLS12Client, whose ClientHello carries no
  supported_versions and is therefore completed by the session's TLS 1.2
  fallback. A recording transport on the client side keeps the wire bytes of both
  directions, so the record framing of the exchange is read back off the socket
  rather than inferred from the library's buffers.

  The session writes its payload chunk by chunk and then reads the client's
  payload; the client reads first and writes second, so neither side can fill the
  socket buffer and stall the other. Nothing is asserted here: a connect or
  handshake failure lands in the round's failure fields, which
  AssertBulkExchangeRound turns into a failed test rather than a pass. }
function TServerE2ETests.RunBulkLoopbackRoundWithCredential(
  const ACredential: TLoopbackCredential; ACipherSuite: TTLSCipherSuite;
  const AGroups: array of TTLSNamedGroup; ATLS13: Boolean):
  TBulkExchangeRound;
var
  Config: TTTLSServerConfig;
  Listener: TTLSTCPServerListener;
  Worker: TBulkServerThread;
  Socket: TInetSocket;
  Recorder: TRecordingSocketTransport;
  Client12: TTLS12Client;
  Client13: TTLS13Client;
  Options: TTLSClientHelloOptions;
  Options13: TTLS13ClientHelloOptions;
  Port: Word;
  ConnectError: string;
  Joined: Boolean;
  Chunks: TBulkChunks;
  I: Integer;
begin
  Result := EmptyBulkRound;

  { Two payloads, not one: the server's answer and the client's request differ,
    so a round that mixed the directions cannot pass the byte comparison. }
  Result.ServerPayload := MakeBulkPayload(BulkPayloadLen, 0);
  Result.ClientPayload := MakeBulkPayload(BulkPayloadLen, 117);

  Config := MakeCredentialConfig(ACredential);
  ServerConfigValidate(Config);

  Listener := TTLSTCPServerListener.Create(LoopbackBindHost,
    FindFreeLocalPort);
  try
    Listener.Open;
    Port := Listener.Port;
    Worker := TBulkServerThread.Create(Listener, Config, SessionTimeoutMs,
      Result.ServerPayload);
    try
      Socket := ConnectLocal(Port, LoopbackConnectTimeoutMs, ConnectError);
      if Socket = nil then
        raise Exception.Create('test_server_e2e: no loopback connection to '
          + LoopbackBindHost + ':' + IntToStr(Port) + ' — ' + ConnectError);
      Recorder := TRecordingSocketTransport.Create(
        TTLSInetSocketTransport.Create(Socket));
      Client12 := nil;
      Client13 := nil;
      try
        try
          if ATLS13 then
          begin
            Options13 := DefaultTLS13ClientHelloOptions;
            Options13.ServerName := SNIHost;
            Options13.CipherSuites := MakeSuiteList(ACipherSuite);
            Options13.SupportedGroups := MakeGroupList(AGroups);
            Client13 := TTLS13Client.Create;
            Client13.Options := Options13;
            { No trust store, as in the ServerKeyExchange rounds: the chain the
              server presents is the leaf the `openssl verify` rounds already
              chain to the generated CA, and this round is about the record layer
              of the application channel. }
            Client13.Connect(Recorder);
            Result.ClientCipherSuite := Client13.CipherSuite;
          end
          else
          begin
            Options := DefaultTLS12ClientHelloOptions;
            Options.ServerName := SNIHost;
            Options.CipherSuites := MakeSuiteList(ACipherSuite);
            Options.SupportedGroups := MakeGroupList(AGroups);
            Client12 := TTLS12Client.Create;
            Client12.Options := Options;
            Client12.Connect(Recorder);
            Result.ClientCipherSuite := Client12.CipherSuite;
          end;
          { Read first, then write: the session writes its payload before it
            reads, so a client that wrote first could fill the socket buffer and
            stall the session's write. }
          if Client13 <> nil then
            Result.ClientReceived := RecvBulkTLS13(Client13)
          else
            Result.ClientReceived := RecvBulkTLS12(Client12);
          Chunks := MakeBulkChunks(Result.ClientPayload);
          for I := 0 to High(Chunks) do
            if Client13 <> nil then
              Client13.Send(Chunks[I])
            else
              Client12.Send(Chunks[I]);
          { close_notify from the client; a write that fails because the session
            already released the connection is not a handshake failure. }
          try
            if Client13 <> nil then
              Client13.Shutdown
            else
              Client12.Shutdown;
          except
            on E: Exception do
              Result.ClientCloseFailure := E.ClassName + ': ' + E.Message;
          end;
        except
          on E: Exception do
            Result.ClientFailure := E.ClassName + ': ' + E.Message;
        end;
        { The flight is read back only after the client has finished, so nothing
          can still be appending to it. }
        Result.ServerToClientFlight := Recorder.RecordedFromServer;
        Result.ClientToServerFlight := Recorder.RecordedToServer;
      finally
        if Client13 <> nil then
          Client13.Free;
        if Client12 <> nil then
          Client12.Free;
        Recorder.Free;
        Socket.Free;
      end;

      Joined := JoinWithin(Worker, WorkerJoinTimeoutMs);
      if not Joined then
        Listener.Close;   { unblocks an accept the dead client never fed }
      Worker.WaitFor;
      Result.ServerFailure := Worker.Failure;
      Result.ServerVersion := Worker.NegotiatedVersion;
      Result.ServerCipherSuite := Worker.CipherSuite;
      Result.FallbackUsed := Worker.FallbackUsed;
      Result.ServerReceived := Worker.Received;
      Result.ServerCloseFailure := Worker.CloseFailure;
    finally
      Worker.Free;
    end;
  finally
    Listener.Close;
    Listener.Free;
    ServerConfigClear(Config);
  end;
end;

{ One 100 kB multi-chunk exchange between the library's own client and the
  library server on a real loopback socket, served by a generated PKI of AKind on
  ACurve and ACipherSuite offered alone, so the suite cannot be negotiated as
  anything else. The round itself is the credential driver above, fed the leaf
  and key the PKI produced and an empty group list — the client's own default —
  so a published bulk round and a heap-cycle round run the same code path with
  different credentials. Nothing is asserted here; a setup failure raises rather
  than reporting a pass. }
function TServerE2ETests.RunBulkLoopbackRound(AKind: TE2EKeyKind;
  ACurve: TE2ECurve; ACipherSuite: TTLSCipherSuite; ATLS13: Boolean):
  TBulkExchangeRound;
var
  Credential: TLoopbackCredential;
begin
  Result := EmptyBulkRound;
  if not OpenSSLAvailable then
    Exit;   { defensive: the pass already reported the skip }
  Credential := MakeGeneratedCredential(AKind, ACurve);
  try
    Result := RunBulkLoopbackRoundWithCredential(Credential, ACipherSuite, [],
      ATLS13);
  finally
    FreeCredential(Credential);
  end;
end;

{ Asserts the record framing one direction of a bulk round shows on the wire:
  BulkFullChunks records carrying a full chunk and exactly one record carrying
  the tail chunk, no record wider than a chunk plus its AEAD framing, and the
  chunk-band records accounting for the whole payload. The handshake records and
  the close_notify alert sit in OtherRecords and are not pinned: their width
  depends on the certificate and the suite, not on this round. }
procedure TServerE2ETests.AssertBulkWireStats(const AWhat: string;
  const AStats: TBulkWireStats; ARecordExpansion: Integer);
begin
  AssertEquals(AWhat + ': ' + IntToStr(AStats.FullChunkRecords) +
    ' records carried a full chunk of ' + IntToStr(BulkChunkLen) +
    ' bytes, not ' + IntToStr(BulkFullChunks), BulkFullChunks,
    AStats.FullChunkRecords);
  AssertEquals(AWhat + ': ' + IntToStr(AStats.TailChunkRecords) +
    ' records carried the tail chunk of ' + IntToStr(BulkTailLen) + ' bytes',
    1, AStats.TailChunkRecords);
  AssertEquals(AWhat + ': the widest record is not a chunk plus its framing of '
    + IntToStr(ARecordExpansion) + ' bytes', BulkChunkLen + ARecordExpansion,
    AStats.MaxRecordLen);
  AssertEquals(AWhat + ': the chunk records do not account for the whole '
    + IntToStr(BulkPayloadLen) + '-byte payload', BulkPayloadLen,
    AStats.FullChunkRecords * BulkChunkLen +
    AStats.TailChunkRecords * BulkTailLen);
end;

{ Asserts a bulk round from both ends. Both sides completed the handshake with
  ACipherSuite and the version and fallback state the offer implies; the payload
  is above TLSRecordMaxPayload, so the exchange cannot be a single record and
  the round is a multi-record test. Each side read exactly BulkPayloadLen bytes
  and read them unchanged — byte for byte the payload the other side wrote — so
  a record boundary that lost, duplicated or reordered bytes fails naming the
  byte where the stream stopped matching. The recorded flight of each direction
  then pins the framing: BulkFullChunks records of a full chunk plus one record
  of the tail chunk, none wider than a chunk plus ARecordExpansion bytes of AEAD
  framing. ARecordExpansion is what the record layer adds to a plaintext chunk:
  the AEAD tag plus the explicit nonce in TLS 1.2 (RFC 5246, 6.2.3, RFC 5288 or
  RFC 7905) or the tag plus the inner content-type byte in TLS 1.3 (RFC 8446,
  5.2). The close_notify failures are not asserted: whichever side finishes
  first can close the socket before the other says goodbye. }
procedure TServerE2ETests.AssertBulkExchangeRound(
  const ARound: TBulkExchangeRound; ACipherSuite: TTLSCipherSuite;
  AServerVersion: TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
  ARecordExpansion: Integer);
var
  ServerWire, ClientWire: TBulkWireStats;
  Off: Integer;
begin
  AssertEquals('the library client failed: ' + ARound.ClientFailure, '',
    ARound.ClientFailure);
  AssertEquals('the server session failed: ' + ARound.ServerFailure, '',
    ARound.ServerFailure);
  AssertEquals('the session completed a different version',
    Integer(AServerVersion), Integer(ARound.ServerVersion));
  AssertEquals('the TLS 1.2 fallback state differs from the offer',
    AExpectFallback, ARound.FallbackUsed);
  AssertEquals('the session negotiated a different suite', ACipherSuite,
    ARound.ServerCipherSuite);
  AssertEquals('the client negotiated a different suite', ACipherSuite,
    ARound.ClientCipherSuite);

  { The payload cannot fit in one record, so the framing assertions below are
    about a multi-record exchange rather than about a single record. }
  AssertTrue('the bulk payload is not above the record payload limit of '
    + IntToStr(TLSRecordMaxPayload) + ' bytes',
    BulkPayloadLen > TLSRecordMaxPayload);

  { server -> client }
  AssertEquals('the client read ' + IntToStr(Length(ARound.ClientReceived)) +
    ' bytes of the server answer, not the whole payload', BulkPayloadLen,
    Integer(Length(ARound.ClientReceived)));
  Off := FirstPayloadDiff(ARound.ClientReceived, ARound.ServerPayload);
  AssertTrue('the server answer reached the client changed (first difference at '
    + 'byte ' + IntToStr(Off) + ' of ' + IntToStr(BulkPayloadLen) + ')',
    Off < 0);
  ServerWire := WalkBulkRecords(ARound.ServerToClientFlight, ARecordExpansion);
  AssertBulkWireStats('the server answer', ServerWire, ARecordExpansion);

  { client -> server }
  AssertEquals('the session read ' + IntToStr(Length(ARound.ServerReceived)) +
    ' bytes of the client request, not the whole payload', BulkPayloadLen,
    Integer(Length(ARound.ServerReceived)));
  Off := FirstPayloadDiff(ARound.ServerReceived, ARound.ClientPayload);
  AssertTrue('the client request reached the session changed (first difference '
    + 'at byte ' + IntToStr(Off) + ' of ' + IntToStr(BulkPayloadLen) + ')',
    Off < 0);
  ClientWire := WalkBulkRecords(ARound.ClientToServerFlight, ARecordExpansion);
  AssertBulkWireStats('the client request', ClientWire, ARecordExpansion);
end;

{ ==================================================================== }
{ Bulk loopback rounds                                                 }
{ ==================================================================== }

{ TLS 1.2 (the session's fallback) with an RSA leaf over AES-128-GCM: a record
  of RFC 5288 carries the 8-byte explicit nonce ahead of the ciphertext and the
  16-byte tag after it, so a 4 kB chunk travels as a 4104-byte record and the
  1696-byte tail chunk as a 1712-byte one. }
procedure TServerE2ETests.TestLoopbackBulkExchangeTLS12RSAAES128GCM;
var
  Round: TBulkExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunBulkLoopbackRound(ekRSA, ecP256,
    TLSCipherECDHE_RSA_AES128GCM_SHA256, False);
  AssertBulkExchangeRound(Round, TLSCipherECDHE_RSA_AES128GCM_SHA256, snvTLS12,
    True, TLSGCMExplicitNonceLen + TLSAEADTagLen);
end;

{ TLS 1.2 with an ECDSA leaf over ChaCha20-Poly1305: RFC 7905 has no explicit
  per-record nonce, so the framing of a record is the tag alone. The two TLS 1.2
  rounds together pin which AEAD the suite negotiated by the width of its
  records rather than by the suite id alone. }
procedure TServerE2ETests.TestLoopbackBulkExchangeTLS12ECDSAChaCha20Poly1305;
var
  Round: TBulkExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunBulkLoopbackRound(ekEC, ecP256,
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256, False);
  AssertBulkExchangeRound(Round, TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256,
    snvTLS12, True, TLSAEADTagLen);
end;

{ TLS 1.3 with an RSA leaf over TLS_AES_256_GCM_SHA384: every protected record
  is an inner plaintext of content || type (RFC 8446, 5.2), so a chunk travels as
  a record of chunk + 1 + tag bytes and the session completes the 1-RTT
  handshake with no fallback. }
procedure TServerE2ETests.TestLoopbackBulkExchangeTLS13RSAAES256GCM;
var
  Round: TBulkExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunBulkLoopbackRound(ekRSA, ecP256, TLS13CipherAES256GCMSHA384,
    True);
  AssertBulkExchangeRound(Round, TLS13CipherAES256GCMSHA384, snvTLS13, False,
    TLS13RecordTagLength + 1);
end;

{ TLS 1.3 with an ECDSA leaf on P-384 over TLS_CHACHA20_POLY1305_SHA256: the
  same inner-plaintext framing under the third AEAD suite of RFC 8446, B.4, with
  a certificate key on the curve the exchange can also run over. }
procedure TServerE2ETests.TestLoopbackBulkExchangeTLS13ECDSA384ChaCha20Poly1305;
var
  Round: TBulkExchangeRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunBulkLoopbackRound(ekEC, ecP384,
    TLS13CipherChaCha20Poly1305SHA256, True);
  AssertBulkExchangeRound(Round, TLS13CipherChaCha20Poly1305SHA256, snvTLS13,
    False, TLS13RecordTagLength + 1);
end;
{ ==================================================================== }
{ Clean close_notify: server Shutdown -> client SSL_ERROR_ZERO_RETURN  }
{ ==================================================================== }

const
  { An alert message is two bytes on the wire — level and description
    (RFC 5246, 7.2, RFC 8446, 6) — so a close_notify record is those two bytes
    plus whatever the record layer adds to a protected record of the negotiated
    suite: the explicit nonce and the tag of RFC 5288 in TLS 1.2, the tag alone
    of RFC 7905, or the tag and the inner content-type byte of RFC 8446, 5.2 in
    TLS 1.3. ARecordExpansion is the same expansion a bulk round pins for a
    chunk, so the width of the goodbye is derived from the suite rather than
    measured off the implementation. }
  AlertPlainLen = 2;

type
  { One accepted connection of a close_notify round: accept, handshake, write
    the answer, read the request, then close the write side — with close_notify
    (Shutdown) or without it (Close) — and report what the session says
    afterwards. Failures are recorded in fields rather than raised across the
    thread boundary, as in TInteropServerThread. }
  TCloseNotifyServerThread = class(TThread)
  private
    FListener: TTLSTCPServerListener;
    { Configuration copy, as in TInteropServerThread: the certificate chain is
      a managed dynamic array, so the assignment gives the thread its own copy;
      the key field stays a borrowed reference owned by the test. }
    FConfig: TTTLSServerConfig;
    FTimeoutMs: LongInt;
    { True: the session ends through Shutdown, which writes close_notify first.
      False: it ends through Close, which drops the socket without an alert. }
    FSendAlert: Boolean;
    FFailure: string;
    FCloseFailure: string;
    FNegotiated: TTLSServerNegotiatedVersion;
    FCipherSuite: TTLSCipherSuite;
    FFallbackUsed: Boolean;
    FRequest: AnsiString;
    { Outcome of Send and Recv after the session closed its write side: the
      class name of the typed error it raised, or a note that it returned. }
    FSendAfterClose: string;
    FRecvAfterClose: string;
    { Session state after the close: snvNone and HandshakeDone False mean the
      connection was released rather than left half-open. }
    FVersionAfterClose: TTLSServerNegotiatedVersion;
    FHandshakeDoneAfterClose: Boolean;
  public
    constructor Create(AListener: TTLSTCPServerListener;
      const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt;
      ASendAlert: Boolean);
    procedure Execute; override;
    property Failure: string read FFailure;
    property CloseFailure: string read FCloseFailure;
    property NegotiatedVersion: TTLSServerNegotiatedVersion
      read FNegotiated;
    property CipherSuite: TTLSCipherSuite read FCipherSuite;
    property FallbackUsed: Boolean read FFallbackUsed;
    property Request: AnsiString read FRequest;
    property SendAfterClose: string read FSendAfterClose;
    property RecvAfterClose: string read FRecvAfterClose;
    property VersionAfterClose: TTLSServerNegotiatedVersion
      read FVersionAfterClose;
    property HandshakeDoneAfterClose: Boolean read FHandshakeDoneAfterClose;
  end;

constructor TCloseNotifyServerThread.Create(AListener: TTLSTCPServerListener;
  const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt;
  ASendAlert: Boolean);
begin
  inherited Create(False);
  FListener := AListener;
  FConfig := AConfig;
  FTimeoutMs := ATimeoutMs;
  FSendAlert := ASendAlert;
  FFailure := '';
  FCloseFailure := '';
  FNegotiated := snvNone;
  FCipherSuite := 0;
  FFallbackUsed := False;
  FRequest := '';
  FSendAfterClose := '';
  FRecvAfterClose := '';
  FVersionAfterClose := snvNone;
  FHandshakeDoneAfterClose := False;
end;

procedure TCloseNotifyServerThread.Execute;
var
  Stream: TSocketStream;
  Session: TTLSServerSession;
  Buf: array[0..4095] of Byte;
  N: LongInt;
begin
  try
    Stream := FListener.AcceptConnection;
    if Stream = nil then
    begin
      FFailure := 'the listener refused the connection through OnConnectQuery';
      Exit;
    end;
    Session := TTLSServerSession.Create(FConfig, FTimeoutMs);
    try
      { A TLS 1.2 round is completed by the fallback (the ClientHello carries no
        supported_versions, RFC 8446, 4.2.1); a TLS 1.3 round never reaches it. }
      Session.SupportsTLS12 := True;
      { Accept takes ownership of the accepted stream and closes the socket on
        every path, so the thread must not free the stream itself. }
      Session.Accept(Stream);
      FNegotiated := Session.NegotiatedVersion;
      FCipherSuite := Session.CipherSuite;
      FFallbackUsed := Session.FallbackUsed;
      Session.Send(StrBytes(ResponseText));
      { Read the request until the header block ends. The client sends it and
        then waits for the goodbye, so the read cannot stall the close. }
      FRequest := '';
      while True do
      begin
        N := Session.Recv(Buf[0], SizeOf(Buf));
        if N <= 0 then
          Break;
        SetLength(FRequest, Length(FRequest) + N);
        Move(Buf[0], FRequest[Length(FRequest) - N + 1], N);
        if Pos(#13#10#13#10, FRequest) > 0 then
          Break;
      end;
      { The write side is closed here. Shutdown says goodbye with close_notify
        (RFC 5246, 7.2.1, RFC 8446, 6) and then releases; Close releases
        without an alert. Both free the key clones, the ephemeral pair and the
        socket, so the only difference the peer sees is the alert record. A
        write failure of the alert is recorded, not treated as a handshake
        failure: the handshake and the application exchange already completed. }
      if FSendAlert then
      begin
        try
          Session.Shutdown;
        except
          on E: Exception do
            FCloseFailure := E.ClassName + ': ' + E.Message;
        end;
      end
      else
        Session.Close;
      { After the close the session must refuse the application channel with a
        typed error and report no open handshake. Whatever it did instead is
        recorded so the assertion names it. }
      try
        Session.Send(StrBytes('after close'));
        FSendAfterClose := 'Send returned without raising';
      except
        on E: Exception do
          FSendAfterClose := E.ClassName;
      end;
      try
        N := Session.Recv(Buf[0], SizeOf(Buf));
        FRecvAfterClose := 'Recv returned ' + IntToStr(N);
      except
        on E: Exception do
          FRecvAfterClose := E.ClassName;
      end;
      FVersionAfterClose := Session.NegotiatedVersion;
      FHandshakeDoneAfterClose := Session.HandshakeDone;
    except
      on E: Exception do
        FFailure := E.ClassName + ': ' + E.Message;
    end;
    Session.Free;
  except
    on E: Exception do
      FFailure := E.ClassName + ': ' + E.Message;
  end;
end;

{ Shape of a recorded server flight of a close_notify round, read from the
  record headers only: how many records carry AAnswerLen bytes (the answer),
  how many carry AAlertLen bytes (a close_notify alert of the suite's framing),
  the content type and ciphertext length of the last record, and how many bytes
  follow it. A truncated header, a record length that runs past the flight or a
  record above the ciphertext limit of the record layer raises, so a malformed
  flight fails rather than being counted. }
type
  TCloseNotifyFlight = record
    AnswerRecords: Integer;
    AlertRecords: Integer;
    LastContentType: Byte;
    LastRecordLen: Integer;
    TrailingBytes: Integer;
  end;

function InspectCloseNotifyFlight(const AFlight: TBytes; AAnswerLen,
  AAlertLen: Integer): TCloseNotifyFlight;
var
  Off, EndOff, RecLen: Integer;
begin
  Result.AnswerRecords := 0;
  Result.AlertRecords := 0;
  Result.LastContentType := 0;
  Result.LastRecordLen := 0;
  Result.TrailingBytes := 0;
  Off := 0;
  EndOff := Length(AFlight);
  while Off < EndOff do
  begin
    if EndOff - Off < TLSRecordHeaderLen then
      Break;   { a partial header is trailing bytes, not a record }
    RecLen := (Integer(AFlight[Off + 3]) shl 8) or Integer(AFlight[Off + 4]);
    if (RecLen < 1) or (Off + TLSRecordHeaderLen + RecLen > EndOff) then
      raise Exception.CreateFmt(
        'test_server_e2e: record length %d at offset %d does not fit the '
          + 'recorded flight', [RecLen, Off]);
    if RecLen > TLSRecordMaxCiphertext then
      raise Exception.CreateFmt(
        'test_server_e2e: record of %d bytes exceeds the ciphertext limit %d',
        [RecLen, TLSRecordMaxCiphertext]);
    if RecLen = AAnswerLen then
      Inc(Result.AnswerRecords)
    else if RecLen = AAlertLen then
      Inc(Result.AlertRecords);
    Result.LastContentType := AFlight[Off];
    Result.LastRecordLen := RecLen;
    Inc(Off, TLSRecordHeaderLen + RecLen);
  end;
  Result.TrailingBytes := EndOff - Off;
end;

{ Reads application data from the library client until the peer ends the stream
  and reports the value that ended it: 0 is the closure (the library's
  SSL_ERROR_ZERO_RETURN), a negative value is a transport error, and the loop
  never runs past a closure, so the bytes read are exactly what arrived before
  the goodbye. }
function ReadUntilClosure(AClient12: TTLS12Client;
  AClient13: TTLS13Client; out AClosure: LongInt): AnsiString;
var
  Buf: array[0..4095] of Byte;
  N: LongInt;
begin
  Result := '';
  while True do
  begin
    if AClient13 <> nil then
      N := AClient13.Recv(Buf[0], SizeOf(Buf))
    else
      N := AClient12.Recv(Buf[0], SizeOf(Buf));
    if N <= 0 then
    begin
      AClosure := N;
      Break;
    end;
    SetLength(Result, Length(Result) + N);
    Move(Buf[0], Result[Length(Result) - N + 1], N);
  end;
end;

{ A close_notify round record with every managed field dropped: the request and
  the answer, the recorded flights and the failure strings. A round function
  starts from it, and ClearCloseNotifyRound hands a round back to it, so a round
  released inside the heap cycle leaves no recorded flight behind — the locals of
  the routine that holds a round live to its end, so a round must be cleared
  explicitly rather than left to go out of scope. }
function EmptyCloseNotifyRound: TCloseNotifyRound;
begin
  Result.ClientFailure := '';
  Result.ServerFailure := '';
  Result.ServerVersion := snvNone;
  Result.ServerCipherSuite := 0;
  Result.ClientCipherSuite := 0;
  Result.FallbackUsed := False;
  Result.Request := '';
  Result.Response := '';
  Result.ClientClosureResult := -1;
  Result.ClientRecvAfterClosure := -1;
  Result.ClientPendingAfterClosure := -1;
  Result.ServerCloseFailure := '';
  Result.SessionVersionAfterClose := snvNone;
  Result.SessionHandshakeDoneAfterClose := False;
  Result.SendAfterClose := '';
  Result.RecvAfterClose := '';
  Result.ServerToClientFlight := nil;
  Result.ClientToServerFlight := nil;
end;

{ Drops every managed field a close_notify round record holds. }
procedure ClearCloseNotifyRound(var ARound: TCloseNotifyRound);
begin
  ARound := EmptyCloseNotifyRound;
end;

{ The body of a close_notify round over a caller-owned credential: ACredential
  carries the leaf the server presents and the key it borrows, ACipherSuite is
  offered alone so the suite cannot be negotiated as anything else, and AGroups
  pins supported_groups — empty means the client's own default list. ATLS13
  selects the client: True drives TTLS13Client through the 1-RTT handshake of
  RFC 8446, False drives TTLS12Client, whose ClientHello carries no
  supported_versions and is therefore completed by the session's TLS 1.2
  fallback. The session writes the answer, reads the request and then closes its
  write side — through Shutdown, which writes close_notify, when
  ASendCloseNotify is set, through Close when it is not — and reports what Send
  and Recv say after that close. The client reads the answer until the stream
  ends, reads once more to see whether the closure is permanent, and records the
  wire bytes of both directions. Nothing is asserted here; a setup failure lands
  in the round's failure fields. }
function TServerE2ETests.RunCloseNotifyRoundWithCredential(
  const ACredential: TLoopbackCredential; ACipherSuite: TTLSCipherSuite;
  const AGroups: array of TTLSNamedGroup; ATLS13: Boolean;
  ASendCloseNotify: Boolean): TCloseNotifyRound;
var
  Config: TTTLSServerConfig;
  Listener: TTLSTCPServerListener;
  Worker: TCloseNotifyServerThread;
  Socket: TInetSocket;
  Recorder: TRecordingSocketTransport;
  Client12: TTLS12Client;
  Client13: TTLS13Client;
  Options: TTLSClientHelloOptions;
  Options13: TTLS13ClientHelloOptions;
  Port: Word;
  ConnectError: string;
  Joined: Boolean;
  Buf: array[0..4095] of Byte;
begin
  Result := EmptyCloseNotifyRound;
  Config := MakeCredentialConfig(ACredential);
  ServerConfigValidate(Config);

  Listener := TTLSTCPServerListener.Create(LoopbackBindHost,
    FindFreeLocalPort);
  try
    Listener.Open;
    Port := Listener.Port;
    Worker := TCloseNotifyServerThread.Create(Listener, Config,
      SessionTimeoutMs, ASendCloseNotify);
    try
      Socket := ConnectLocal(Port, LoopbackConnectTimeoutMs, ConnectError);
      if Socket = nil then
        raise Exception.Create('test_server_e2e: no loopback connection to '
          + LoopbackBindHost + ':' + IntToStr(Port) + ' — ' + ConnectError);
      Recorder := TRecordingSocketTransport.Create(
        TTLSInetSocketTransport.Create(Socket));
      Client12 := nil;
      Client13 := nil;
      try
        try
          if ATLS13 then
          begin
            Options13 := DefaultTLS13ClientHelloOptions;
            Options13.ServerName := SNIHost;
            Options13.CipherSuites := MakeSuiteList(ACipherSuite);
            Options13.SupportedGroups := MakeGroupList(AGroups);
            Client13 := TTLS13Client.Create;
            Client13.Options := Options13;
            { No trust store, as in the bulk and ServerKeyExchange rounds: the
              chain the server presents is the leaf the `openssl verify` rounds
              already chain to the generated CA, and this round is about how the
              connection ends. }
            Client13.Connect(Recorder);
            Result.ClientCipherSuite := Client13.CipherSuite;
          end
          else
          begin
            Options := DefaultTLS12ClientHelloOptions;
            Options.ServerName := SNIHost;
            Options.CipherSuites := MakeSuiteList(ACipherSuite);
            Options.SupportedGroups := MakeGroupList(AGroups);
            Client12 := TTLS12Client.Create;
            Client12.Options := Options;
            Client12.Connect(Recorder);
            Result.ClientCipherSuite := Client12.CipherSuite;
          end;
          { The request goes out in one record; the client then waits for the
            answer and for the goodbye that follows it. }
          if Client13 <> nil then
            Client13.Send(StrBytes(RequestText))
          else
            Client12.Send(StrBytes(RequestText));
          Result.Response := ReadUntilClosure(Client12, Client13,
            Result.ClientClosureResult);
          { A second read after the stream ended: a close_notify is a permanent
            end of stream, not a transient "nothing yet", so this read must
            report 0 again with nothing left buffered. }
          if Client13 <> nil then
          begin
            Result.ClientRecvAfterClosure :=
              Client13.Recv(Buf[0], SizeOf(Buf));
            Result.ClientPendingAfterClosure := Client13.PendingBytes;
          end
          else
          begin
            Result.ClientRecvAfterClosure :=
              Client12.Recv(Buf[0], SizeOf(Buf));
            Result.ClientPendingAfterClosure := Client12.PendingBytes;
          end;
        except
          on E: Exception do
            Result.ClientFailure := E.ClassName + ': ' + E.Message;
        end;
        { The flight is read back only after the client has finished, so nothing
          can still be appending to it. }
        Result.ServerToClientFlight := Recorder.RecordedFromServer;
        Result.ClientToServerFlight := Recorder.RecordedToServer;
      finally
        if Client13 <> nil then
          Client13.Free;
        if Client12 <> nil then
          Client12.Free;
        Recorder.Free;
        Socket.Free;
      end;

      Joined := JoinWithin(Worker, WorkerJoinTimeoutMs);
      if not Joined then
        Listener.Close;   { unblocks an accept the dead client never fed }
      Worker.WaitFor;
      Result.ServerFailure := Worker.Failure;
      Result.ServerVersion := Worker.NegotiatedVersion;
      Result.ServerCipherSuite := Worker.CipherSuite;
      Result.FallbackUsed := Worker.FallbackUsed;
      Result.Request := Worker.Request;
      Result.ServerCloseFailure := Worker.CloseFailure;
      Result.SessionVersionAfterClose := Worker.VersionAfterClose;
      Result.SessionHandshakeDoneAfterClose :=
        Worker.HandshakeDoneAfterClose;
      Result.SendAfterClose := Worker.SendAfterClose;
      Result.RecvAfterClose := Worker.RecvAfterClose;
    finally
      Worker.Free;
    end;
  finally
    Listener.Close;
    Listener.Free;
    ServerConfigClear(Config);
  end;
end;

{ One loopback round whose connection ends on the server side, served by a
  generated PKI of AKind on ACurve and ACipherSuite offered alone, so the suite
  cannot be negotiated as anything else. The round itself is the credential
  driver above, fed the leaf and key the PKI produced and an empty group list —
  the client's own default — so a published close_notify round and a heap-cycle
  round run the same code path with different credentials. Nothing is asserted
  here; a setup failure lands in the round's failure fields. }
function TServerE2ETests.RunCloseNotifyRound(AKind: TE2EKeyKind;
  ACurve: TE2ECurve; ACipherSuite: TTLSCipherSuite; ATLS13: Boolean;
  ASendCloseNotify: Boolean): TCloseNotifyRound;
var
  Credential: TLoopbackCredential;
begin
  Result := EmptyCloseNotifyRound;
  if not OpenSSLAvailable then
    Exit;   { defensive: the pass already reported the skip }
  Credential := MakeGeneratedCredential(AKind, ACurve);
  try
    Result := RunCloseNotifyRoundWithCredential(Credential, ACipherSuite, [],
      ATLS13, ASendCloseNotify);
  finally
    FreeCredential(Credential);
  end;
end;

{ The checks a close_notify round shares, whatever version it negotiated: both
  ends completed the handshake with ACipherSuite and the version and fallback
  state AServerVersion and AExpectFallback name; the session read the whole
  request header block and the client read the whole answer unchanged; the
  client's read ended with 0 rather than a negative transport error or an
  exception — the library's equivalent of SSL_ERROR_ZERO_RETURN, an end of
  stream the peer announced rather than a connection that broke — and a second
  read still says 0 with nothing buffered, so the closure is remembered rather
  than polled. The session released the connection too: Send and Recv after the
  close raise the typed ETLSServerSocketError, NegotiatedVersion is snvNone and
  HandshakeDone is False, so no half-open session and no key material survives
  the goodbye. }
procedure TServerE2ETests.AssertCloseNotifyRoundCommon(
  const ARound: TCloseNotifyRound; ACipherSuite: TTLSCipherSuite;
  AServerVersion: TTLSServerNegotiatedVersion; AExpectFallback: Boolean);
begin
  AssertEquals('the library client failed: ' + ARound.ClientFailure, '',
    ARound.ClientFailure);
  AssertEquals('the server session failed: ' + ARound.ServerFailure, '',
    ARound.ServerFailure);
  AssertEquals('the session completed a different version',
    Integer(AServerVersion), Integer(ARound.ServerVersion));
  AssertEquals('the TLS 1.2 fallback state differs from the offer',
    AExpectFallback, ARound.FallbackUsed);
  AssertEquals('the session negotiated a different suite', ACipherSuite,
    ARound.ServerCipherSuite);
  AssertEquals('the client negotiated a different suite', ACipherSuite,
    ARound.ClientCipherSuite);

  AssertEquals('the session read ' + IntToStr(Length(ARound.Request)) +
    ' bytes of the request, not the whole header block', Length(RequestText),
    Length(ARound.Request));
  AssertTrue('the request reached the session changed',
    ARound.Request = RequestText);
  AssertEquals('the client read ' + IntToStr(Length(ARound.Response)) +
    ' bytes of the answer, not the whole ' + IntToStr(Length(ResponseText)) +
    '-byte response', Length(ResponseText), Length(ARound.Response));
  AssertTrue('the answer reached the client changed',
    ARound.Response = ResponseText);

  AssertEquals('the client read ' + IntToStr(ARound.ClientClosureResult) +
    ' at the end of the stream, not the 0 of a closure', 0,
    Integer(ARound.ClientClosureResult));
  AssertEquals('a read after the closure reported ' +
    IntToStr(ARound.ClientRecvAfterClosure) + ' rather than end of stream', 0,
    Integer(ARound.ClientRecvAfterClosure));
  AssertEquals('decrypted bytes are still buffered after the closure', 0,
    Integer(ARound.ClientPendingAfterClosure));

  AssertEquals('Send after the close raised ' + ARound.SendAfterClose +
    ' instead of the typed session error', 'ETLSServerSocketError',
    ARound.SendAfterClose);
  AssertEquals('Recv after the close raised ' + ARound.RecvAfterClose +
    ' instead of the typed session error', 'ETLSServerSocketError',
    ARound.RecvAfterClose);
  AssertEquals('the session still reports a negotiated version after the close',
    Integer(snvNone), Integer(ARound.SessionVersionAfterClose));
  AssertEquals('the session still reports an open handshake after the close',
    False, ARound.SessionHandshakeDoneAfterClose);
end;

{ Asserts the clean round: the session ended through Shutdown, so writing
  close_notify reported no failure, and the recorded server flight ends with
  exactly one record of AlertPlainLen + ARecordExpansion bytes — the two-byte
  alert of RFC 5246, 7.2 / RFC 8446, 6 under the AEAD framing ARecordExpansion
  pins for the suite — whose outer content type is AAlertContentType: 21
  (alert) for the protected alert record of TLS 1.2 (RFC 5246, 6.2.3), and 23
  (application) for the protected record RFC 8446, 5.2 requires in TLS 1.3,
  where the real content type travels inside the inner plaintext. Nothing
  follows that record, and the answer travelled in exactly one record of its own
  length, so the goodbye is the last thing the connection carried. }
procedure TServerE2ETests.AssertCloseNotifyRound(
  const ARound: TCloseNotifyRound; ACipherSuite: TTLSCipherSuite;
  AServerVersion: TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
  ARecordExpansion: Integer; AAlertContentType: Byte);
var
  AnswerLen, AlertLen: Integer;
  Flight: TCloseNotifyFlight;
begin
  AssertCloseNotifyRoundCommon(ARound, ACipherSuite, AServerVersion,
    AExpectFallback);
  AssertEquals('the session reported a failure writing close_notify: ' +
    ARound.ServerCloseFailure, '', ARound.ServerCloseFailure);

  AnswerLen := Length(ResponseText) + ARecordExpansion;
  AlertLen := AlertPlainLen + ARecordExpansion;
  Flight := InspectCloseNotifyFlight(ARound.ServerToClientFlight, AnswerLen,
    AlertLen);
  AssertEquals('the server flight carries ' + IntToStr(Flight.AlertRecords) +
    ' records of the close_notify alert length ' + IntToStr(AlertLen) +
    ' bytes, not one', 1, Flight.AlertRecords);
  AssertEquals('the last record of the server flight is not the close_notify '
    + 'alert of ' + IntToStr(AlertLen) + ' bytes', AlertLen,
    Flight.LastRecordLen);
  AssertEquals('the close_notify record is not of outer content type ' +
    IntToStr(AAlertContentType), Integer(AAlertContentType),
    Integer(Flight.LastContentType));
  AssertEquals(IntToStr(Flight.TrailingBytes) + ' bytes follow the close_notify '
    + 'record in the server flight', 0, Flight.TrailingBytes);
  AssertEquals('the answer did not travel in exactly one record of ' +
    IntToStr(AnswerLen) + ' bytes', 1, Flight.AnswerRecords);
end;

{ Asserts the abrupt control: the session ended through Close, which drops the
  socket without an alert, so the recorded server flight carries no record of
  the close_notify alert length at all and ends at the answer record — while the
  client still reads the same end-of-stream 0. That is what makes the alert
  record of the clean rounds a statement about this closure rather than a record
  every connection ends with: the library client reports a clean close_notify
  and an abrupt EOF with the same value, as openssl does with
  SSL_ERROR_ZERO_RETURN and SSL_ERROR_SYSCALL, so the wire is what tells them
  apart. }
procedure TServerE2ETests.AssertAbruptCloseRound(
  const ARound: TCloseNotifyRound; ACipherSuite: TTLSCipherSuite;
  AServerVersion: TTLSServerNegotiatedVersion; AExpectFallback: Boolean;
  ARecordExpansion: Integer);
var
  AnswerLen, AlertLen: Integer;
  Flight: TCloseNotifyFlight;
begin
  AssertCloseNotifyRoundCommon(ARound, ACipherSuite, AServerVersion,
    AExpectFallback);
  AssertEquals('the silent close reported a failure: ' +
    ARound.ServerCloseFailure, '', ARound.ServerCloseFailure);

  AnswerLen := Length(ResponseText) + ARecordExpansion;
  AlertLen := AlertPlainLen + ARecordExpansion;
  Flight := InspectCloseNotifyFlight(ARound.ServerToClientFlight, AnswerLen,
    AlertLen);
  AssertEquals('the flight of a Close carries ' +
    IntToStr(Flight.AlertRecords) + ' records of the close_notify alert length '
    + IntToStr(AlertLen) + ' bytes', 0, Flight.AlertRecords);
  AssertEquals('the server flight does not end at the answer record of ' +
    IntToStr(AnswerLen) + ' bytes', AnswerLen, Flight.LastRecordLen);
  AssertEquals(IntToStr(Flight.TrailingBytes) + ' bytes follow the answer '
    + 'record in the server flight', 0, Flight.TrailingBytes);
  AssertEquals('the answer did not travel in exactly one record of ' +
    IntToStr(AnswerLen) + ' bytes', 1, Flight.AnswerRecords);
end;

{ ==================================================================== }
{ Close_notify rounds                                                  }
{ ==================================================================== }

{ TLS 1.2 (the session's TLS 1.2 fallback) with an RSA leaf over AES-128-GCM:
  the goodbye is a protected alert record of RFC 5246, 6.2.3 with RFC 5288 —
  outer content type 21, ciphertext 2 + 8 + 16 = 26 bytes — and the client's
  next Recv returns 0, the library's SSL_ERROR_ZERO_RETURN. }
procedure TServerE2ETests.TestLoopbackCloseNotifyTLS12RSAAES128GCM;
var
  Round: TCloseNotifyRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunCloseNotifyRound(ekRSA, ecP256,
    TLSCipherECDHE_RSA_AES128GCM_SHA256, False, True);
  AssertCloseNotifyRound(Round, TLSCipherECDHE_RSA_AES128GCM_SHA256, snvTLS12,
    True, TLSGCMExplicitNonceLen + TLSAEADTagLen, Ord(ctAlert));
end;

{ TLS 1.2 with an ECDSA leaf over ChaCha20-Poly1305: RFC 7905 carries no
  explicit nonce, so the alert record is 2 + 16 bytes under the same outer
  content type — the two TLS 1.2 rounds pin which AEAD protected the goodbye by
  its width, not only by the suite id. }
procedure TServerE2ETests.TestLoopbackCloseNotifyTLS12ECDSAChaCha20Poly1305;
var
  Round: TCloseNotifyRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunCloseNotifyRound(ekEC, ecP256,
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256, False, True);
  AssertCloseNotifyRound(Round, TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256,
    snvTLS12, True, TLSAEADTagLen, Ord(ctAlert));
end;

{ TLS 1.3 with an RSA leaf over TLS_AES_256_GCM_SHA384: close_notify is an
  encrypted warning alert (RFC 8446, 6) sent as the protected record RFC 8446,
  5.2 defines — outer content type 23, inner plaintext alert || type, ciphertext
  2 + 1 + 16 = 19 bytes — under the server application traffic keys. }
procedure TServerE2ETests.TestLoopbackCloseNotifyTLS13RSAAES256GCM;
var
  Round: TCloseNotifyRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunCloseNotifyRound(ekRSA, ecP256, TLS13CipherAES256GCMSHA384,
    True, True);
  AssertCloseNotifyRound(Round, TLS13CipherAES256GCMSHA384, snvTLS13, False,
    TLS13RecordTagLength + 1, TLS13ContentApplicationData);
end;

{ TLS 1.3 with an ECDSA leaf on P-384 over TLS_CHACHA20_POLY1305_SHA256: the
  same inner-plaintext framing of the goodbye under the third AEAD suite of
  RFC 8446, B.4. }
procedure TServerE2ETests.TestLoopbackCloseNotifyTLS13ECDSA384ChaCha20Poly1305;
var
  Round: TCloseNotifyRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunCloseNotifyRound(ekEC, ecP384,
    TLS13CipherChaCha20Poly1305SHA256, True, True);
  AssertCloseNotifyRound(Round, TLS13CipherChaCha20Poly1305SHA256, snvTLS13,
    False, TLS13RecordTagLength + 1, TLS13ContentApplicationData);
end;

{ Negative control in TLS 1.2: the session ends through Close, so the client
  reaches EOF without an alert and still reads 0 — the value a clean close_notify
  gives too. Only the wire distinguishes them, and here it says there was no
  alert record at all. }
procedure TServerE2ETests.TestLoopbackCloseWithoutCloseNotifyTLS12HasNoAlert;
var
  Round: TCloseNotifyRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunCloseNotifyRound(ekRSA, ecP256,
    TLSCipherECDHE_RSA_AES128GCM_SHA256, False, False);
  AssertAbruptCloseRound(Round, TLSCipherECDHE_RSA_AES128GCM_SHA256, snvTLS12,
    True, TLSGCMExplicitNonceLen + TLSAEADTagLen);
end;

{ The same control in TLS 1.3, where an alert record is indistinguishable from
  an application record by its header alone: the flight of a silent Close
  carries no record of the alert width, so the alert the clean rounds assert is
  a record this connection did not send rather than one every TLS 1.3 flight
  happens to contain. }
procedure TServerE2ETests.TestLoopbackCloseWithoutCloseNotifyTLS13HasNoAlert;
var
  Round: TCloseNotifyRound;
begin
  if SkipIfOpenSSLUnavailable then
    Exit;   { openssl CLI unavailable — reported as an ignored test }
  Round := RunCloseNotifyRound(ekRSA, ecP256, TLS13CipherAES256GCMSHA384,
    True, False);
  AssertAbruptCloseRound(Round, TLS13CipherAES256GCMSHA384, snvTLS13, False,
    TLS13RecordTagLength + 1);
end;
{ ==================================================================== }
{ Heap neutrality of the end-to-end server paths (task 25,             }
{ `make leaktest`)                                                     }
{ ==================================================================== }

{$ifdef TLS_HEAPTRACE}
const
  { The leak bound, the same order the other server suites use. Everything a
    round takes — the key clone the session owns per connection, the ephemeral
    (EC)DHE pair, the key schedule and record keys, the handshake transcript, the
    record buffers, the certificate chain copies, the TLS 1.3 server and its TLS
    1.2 fallback, the transport adapter and the accepted socket, plus the payloads
    and recorded flights a round hands back — is released before the pass returns,
    so a pass that frees everything measures a delta of exactly zero. A single
    retained object is far above this bound: a 1024-bit RSA key alone holds about
    1.7 KB, a P-256 key wrapper about 5.6 KB, and one retained bulk payload is
    BulkPayloadLen bytes. }
  LEAK_BOUND = 2048;

{ Bytes currently held by the heap, read straight from the RTL heap status.
  Deliberately not heaptrc's DumpHeap: DumpHeap walks every block heaptrc has
  ever handed out, freed ones included, and dereferences their headers. Once the
  memory manager returns a freed page to the OS — a handshake and a multi-record
  exchange allocate multi-kilobyte record and big-integer buffers — those headers
  are gone and the walk faults under FPC 3.2.2. The heap status is a counter,
  safe to read at any time. The same helper tests/test_tls12server.pas,
  tests/test_tls13server.pas and tests/test_tlsserversocket.pas use. }
function HeapUsedBytes: PtrUInt;
var
  status: TFPCHeapStatus;
begin
  status := GetFPCHeapStatus;
  Result := status.CurrHeapUsed;
end;
{$endif TLS_HEAPTRACE}

{ A refused-handshake round with every managed field dropped: the two failure
  strings and the version. ClearRefusedRound hands a round back to it. }
function EmptyRefusedRound: TRefusedHandshakeRound;
begin
  Result.ClientFailure := '';
  Result.ServerFailure := '';
  Result.ServerVersion := snvNone;
end;

{ Drops the managed fields a refused-handshake round holds. }
procedure ClearRefusedRound(var ARound: TRefusedHandshakeRound);
begin
  ARound := EmptyRefusedRound;
end;

{ One connection the server refuses, on the same loopback socket as the other
  loopback rounds: the library client offers ACipherSuite alone, a suite the
  library does not implement, so the handshake ends at the server's refusal — a
  handshake_failure alert (RFC 5246, 7.4) and a typed error on the client — and
  both sides release what the attempt took. ResetAfterFailure is the path this
  round measures: it frees the key clones, the ephemeral (EC)DHE pair and the
  accepted socket of a handshake that never completed. ATimeoutMs bounds the
  session's reads, so a refusal that never came back fails inside the bound
  rather than holding the pass. Nothing is asserted here; a connect failure
  raises rather than reporting a pass. }
function TServerE2ETests.RunRefusedHandshakeRound(
  const ACredential: TLoopbackCredential; ACipherSuite: TTLSCipherSuite;
  ATimeoutMs: LongInt): TRefusedHandshakeRound;
var
  Config: TTTLSServerConfig;
  Listener: TTLSTCPServerListener;
  Worker: TInteropServerThread;
  Socket: TInetSocket;
  Recorder: TRecordingSocketTransport;
  Client12: TTLS12Client;
  Options: TTLSClientHelloOptions;
  Port: Word;
  ConnectError: string;
  Joined: Boolean;
begin
  Result := EmptyRefusedRound;
  Config := MakeCredentialConfig(ACredential);
  ServerConfigValidate(Config);
  Listener := TTLSTCPServerListener.Create(LoopbackBindHost,
    FindFreeLocalPort);
  try
    Listener.Open;
    Port := Listener.Port;
    Worker := TInteropServerThread.Create(Listener, Config, ATimeoutMs);
    try
      Socket := ConnectLocal(Port, LoopbackConnectTimeoutMs, ConnectError);
      if Socket = nil then
        raise Exception.Create('test_server_e2e: no loopback connection to '
          + LoopbackBindHost + ':' + IntToStr(Port) + ' — ' + ConnectError);
      Recorder := TRecordingSocketTransport.Create(
        TTLSInetSocketTransport.Create(Socket));
      Client12 := nil;
      try
        Options := DefaultTLS12ClientHelloOptions;
        Options.ServerName := SNIHost;
        Options.CipherSuites := MakeSuiteList(ACipherSuite);
        Client12 := TTLS12Client.Create;
        Client12.Options := Options;
        try
          Client12.Connect(Recorder);
          { A suite outside the supported list must never be negotiated: a
            round that completed is reported as a client failure, which the
            caller turns into a failed pass. }
            raise Exception.Create('test_server_e2e: the server negotiated '
              + IntToStr(Client12.CipherSuite) + ', a suite out of scope');
        except
          on E: Exception do
            Result.ClientFailure := E.ClassName + ': ' + E.Message;
        end;
      finally
        if Client12 <> nil then
          Client12.Free;
        Recorder.Free;
        Socket.Free;
      end;

      Joined := JoinWithin(Worker, WorkerJoinTimeoutMs);
      if not Joined then
        Listener.Close;   { unblocks an accept the dead client never fed }
      Worker.WaitFor;
      Result.ServerFailure := Worker.Failure;
      Result.ServerVersion := Worker.NegotiatedVersion;
    finally
      Worker.Free;
    end;
  finally
    Listener.Close;
    Listener.Free;
    ServerConfigClear(Config);
  end;
end;

{ One pass over the server paths this suite drives over a real loopback socket,
  freeing everything it took before it returns: a TLS 1.3 handshake and a TLS 1.2
  fallback handshake with the RSA leaf, a TLS 1.2 DHE handshake whose
  ServerDHParams carry a 3072-bit prime, a TLS 1.3 handshake over a P-384 leaf
  pinned to secp384r1, a TLS 1.2 ECDHE-ECDSA handshake over ChaCha20-Poly1305,
  one 100 kB multi-chunk exchange in TLS 1.3 and one in the TLS 1.2 fallback, and
  a handshake the server refuses. Connections end through Shutdown (close_notify)
  or through Close, so both release paths run. The credentials are borrowed from
  the caller — one key per credential, as one server key serves many connections
  — while every round clones them into its own session, so what a pass measures
  is what a session takes and releases: the key clone, the ephemeral (EC)DHE pair,
  the key schedule and record keys, the transcript, the record buffers, the
  certificate chain copies, the TLS 1.3 server and its TLS 1.2 fallback, the
  transport adapter and the accepted socket. Every round releases its own
  listener, worker thread, client, recorder and socket before it returns, and the
  payload and flight bytes a round hands back are dropped explicitly, because the
  locals of this routine live to its end. Nothing is asserted here — an
  assertion's message string would be retained by the test framework and read as
  heap growth in the next pass — so a protocol failure raises instead. }
procedure TServerE2ETests.RunHeapNeutralCycle(const ARSACredential,
  AEC256Credential, AEC384Credential: TLoopbackCredential);
var
  Round: TCloseNotifyRound;
  Bulk: TBulkExchangeRound;
  Refused: TRefusedHandshakeRound;

  { A round that does not behave as its published test asserts is a failure of
    the cycle itself, so it stops the pass loudly rather than being recorded. }
  procedure Fail(const What: string);
  begin
    raise Exception.Create('test_server_e2e: heap cycle: ' + What);
  end;

begin
  { --- TLS 1.3 with the RSA leaf over AES-256-GCM, ended through Shutdown --- }
  Round := RunCloseNotifyRoundWithCredential(ARSACredential,
    TLS13CipherAES256GCMSHA384, [], True, True);
  if Round.ClientFailure <> '' then
    Fail('TLS 1.3 RSA round: ' + Round.ClientFailure);
  if Round.ServerFailure <> '' then
    Fail('TLS 1.3 RSA round: ' + Round.ServerFailure);
  if (Round.ServerVersion <> snvTLS13) or Round.FallbackUsed then
    Fail('TLS 1.3 RSA round did not negotiate TLS 1.3 without the fallback');
  if Round.ServerCipherSuite <> TLS13CipherAES256GCMSHA384 then
    Fail('TLS 1.3 RSA round negotiated another suite');
  if Round.SessionVersionAfterClose <> snvNone then
    Fail('TLS 1.3 RSA round left a negotiated version after the close');
  ClearCloseNotifyRound(Round);

  { --- TLS 1.2 fallback with the same leaf over ECDHE-RSA AES-128-GCM --- }
  Round := RunCloseNotifyRoundWithCredential(ARSACredential,
    TLSCipherECDHE_RSA_AES128GCM_SHA256, [], False, True);
  if Round.ClientFailure <> '' then
    Fail('TLS 1.2 RSA round: ' + Round.ClientFailure);
  if Round.ServerFailure <> '' then
    Fail('TLS 1.2 RSA round: ' + Round.ServerFailure);
  if (Round.ServerVersion <> snvTLS12) or (not Round.FallbackUsed) then
    Fail('TLS 1.2 RSA round did not go through the fallback');
  if Round.ServerCipherSuite <> TLSCipherECDHE_RSA_AES128GCM_SHA256 then
    Fail('TLS 1.2 RSA round negotiated another suite');
  ClearCloseNotifyRound(Round);

  { --- TLS 1.2 fallback with the RSA leaf over DHE-RSA AES-256-GCM, pinned to
      ffdhe3072: the ServerDHParams prime is a 3072-bit big integer, the widest
      allocation the key-exchange path takes, and the connection ends through
      Close rather than Shutdown --- }
  Round := RunCloseNotifyRoundWithCredential(ARSACredential,
    TLSCipherDHE_RSA_AES256GCM_SHA384, [TLSNamedGroupFFDHE3072], False, False);
  if Round.ClientFailure <> '' then
    Fail('TLS 1.2 DHE round: ' + Round.ClientFailure);
  if Round.ServerFailure <> '' then
    Fail('TLS 1.2 DHE round: ' + Round.ServerFailure);
  if (Round.ServerVersion <> snvTLS12) or (not Round.FallbackUsed) then
    Fail('TLS 1.2 DHE round did not go through the fallback');
  if Round.ServerCipherSuite <> TLSCipherDHE_RSA_AES256GCM_SHA384 then
    Fail('TLS 1.2 DHE round negotiated another suite');
  ClearCloseNotifyRound(Round);

  { --- TLS 1.3 with the P-384 leaf over ChaCha20-Poly1305, pinned to
      secp384r1: the P-384 key clone, the P-384 ephemeral pair and the SHA-384
      key schedule, closed without an alert --- }
  Round := RunCloseNotifyRoundWithCredential(AEC384Credential,
    TLS13CipherChaCha20Poly1305SHA256, [TLSNamedGroupSecp384r1], True, False);
  if Round.ClientFailure <> '' then
    Fail('TLS 1.3 P-384 round: ' + Round.ClientFailure);
  if Round.ServerFailure <> '' then
    Fail('TLS 1.3 P-384 round: ' + Round.ServerFailure);
  if (Round.ServerVersion <> snvTLS13) or Round.FallbackUsed then
    Fail('TLS 1.3 P-384 round did not negotiate TLS 1.3 without the fallback');
  if Round.ServerCipherSuite <> TLS13CipherChaCha20Poly1305SHA256 then
    Fail('TLS 1.3 P-384 round negotiated another suite');
  ClearCloseNotifyRound(Round);

  { --- TLS 1.2 fallback with the P-256 leaf over ECDHE-ECDSA
      ChaCha20-Poly1305, ended through Shutdown --- }
  Round := RunCloseNotifyRoundWithCredential(AEC256Credential,
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256, [], False, True);
  if Round.ClientFailure <> '' then
    Fail('TLS 1.2 ECDSA round: ' + Round.ClientFailure);
  if Round.ServerFailure <> '' then
    Fail('TLS 1.2 ECDSA round: ' + Round.ServerFailure);
  if (Round.ServerVersion <> snvTLS12) or (not Round.FallbackUsed) then
    Fail('TLS 1.2 ECDSA round did not go through the fallback');
  if Round.ServerCipherSuite <> TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256 then
    Fail('TLS 1.2 ECDSA round negotiated another suite');
  ClearCloseNotifyRound(Round);

  { --- A 100 kB exchange in TLS 1.3: the record layer splits every chunk, so
      this is the path that holds the widest record buffers --- }
  Bulk := RunBulkLoopbackRoundWithCredential(ARSACredential,
    TLS13CipherAES128GCMSHA256, [], True);
  if Bulk.ClientFailure <> '' then
    Fail('TLS 1.3 bulk round: ' + Bulk.ClientFailure);
  if Bulk.ServerFailure <> '' then
    Fail('TLS 1.3 bulk round: ' + Bulk.ServerFailure);
  if Bulk.ServerVersion <> snvTLS13 then
    Fail('TLS 1.3 bulk round did not negotiate TLS 1.3');
  if Length(Bulk.ClientReceived) <> BulkPayloadLen then
    Fail('TLS 1.3 bulk round read ' + IntToStr(Length(Bulk.ClientReceived))
      + ' bytes at the client, not ' + IntToStr(BulkPayloadLen));
  if Length(Bulk.ServerReceived) <> BulkPayloadLen then
    Fail('TLS 1.3 bulk round read ' + IntToStr(Length(Bulk.ServerReceived))
      + ' bytes at the session, not ' + IntToStr(BulkPayloadLen));
  ClearBulkRound(Bulk);

  { --- The same exchange through the TLS 1.2 fallback with the ECDSA leaf --- }
  Bulk := RunBulkLoopbackRoundWithCredential(AEC256Credential,
    TLSCipherECDHE_ECDSA_AES256GCM_SHA384, [], False);
  if Bulk.ClientFailure <> '' then
    Fail('TLS 1.2 bulk round: ' + Bulk.ClientFailure);
  if Bulk.ServerFailure <> '' then
    Fail('TLS 1.2 bulk round: ' + Bulk.ServerFailure);
  if (Bulk.ServerVersion <> snvTLS12) or (not Bulk.FallbackUsed) then
    Fail('TLS 1.2 bulk round did not go through the fallback');
  if Length(Bulk.ClientReceived) <> BulkPayloadLen then
    Fail('TLS 1.2 bulk round read ' + IntToStr(Length(Bulk.ClientReceived))
      + ' bytes at the client, not ' + IntToStr(BulkPayloadLen));
  if Length(Bulk.ServerReceived) <> BulkPayloadLen then
    Fail('TLS 1.2 bulk round read ' + IntToStr(Length(Bulk.ServerReceived))
      + ' bytes at the session, not ' + IntToStr(BulkPayloadLen));
  ClearBulkRound(Bulk);

  { --- A handshake the server refuses: the cleanup path of a session that
      never completed, key clones and accepted socket included --- }
  Refused := RunRefusedHandshakeRound(ARSACredential,
    TLSCipherRSA_AES128CBC_SHA, SessionTimeoutMs);
  if Refused.ClientFailure = '' then
    Fail('the refused round completed a handshake');
  if Refused.ServerFailure = '' then
    Fail('the refused round reported no server failure');
  if Refused.ServerVersion <> snvNone then
    Fail('the refused round left a negotiated version behind');
  ClearRefusedRound(Refused);
end;

{ Heap neutrality of the end-to-end server paths: the session, the key clones
  both layer-3 servers take ownership of, the ephemeral (EC)DHE pair, the record
  buffers of a 100 kB multi-record exchange, the close_notify release and the
  refused-handshake release must all be gone by the time a pass returns. Under
  `make leaktest` (-gh -dTLS_HEAPTRACE) the heap in use is measured around each
  pass, so a retained object shows up as kilobytes of live memory above the
  bound; a pass that frees everything measures no growth at all. Without heap
  tracing there is nothing to measure, but the cycle still runs so the paths stay
  exercised. The credentials are built by the library alone — a leaf from
  BuildSelfSignedCertificate over a key the library generated — so the cycle does
  not depend on the openssl CLI and runs on a host where the `openssl s_client`
  rounds of this suite skip. Key generation happens once, before the baseline: it
  is the expensive part of a round and must not be measured, and one key serving
  every pass is the shape of a real server. }
procedure TServerE2ETests.TestServerE2ECycleIsHeapNeutral;
var
  RSAKey: TRSAKey;
  ECKey256: TECPrivateKey;
  ECKey384: TECPrivateKey;
  { One P-256 curve object and one P-384 one: TECPrivateKey.Create takes
    ownership of the curve and GenerateKeyPair borrows the same object. A second
    CurveP256 call would hand out a fresh curve that nobody owns — see
    tests/test_tlsserversocket.pas. }
  Curve256, Curve384: TECCurve;
  RSACredential, EC256Credential, EC384Credential: TLoopbackCredential;
{$ifdef TLS_HEAPTRACE}
  before, after: PtrUInt;
  i: Integer;
{$endif}
begin
  RSAKey := nil;
  ECKey256 := nil;
  ECKey384 := nil;
  RSACredential.LeafDer := nil;
  RSACredential.RSAKey := nil;
  RSACredential.ECKey := nil;
  EC256Credential.LeafDer := nil;
  EC256Credential.RSAKey := nil;
  EC256Credential.ECKey := nil;
  EC384Credential.LeafDer := nil;
  EC384Credential.RSAKey := nil;
  EC384Credential.ECKey := nil;
  try
    RSAKey := TRSAKey.Create;
    RSAKey.Generate(1024);
    RSACredential := MakeLibraryCredential(RSAKey, nil,
      BuildSelfSignedCertificate(RSAKey, MakeCertSpec(SNIHost, SNIHost, False)));
    Curve256 := CurveP256;
    ECKey256 := TECPrivateKey.Create(Curve256, GenerateKeyPair(Curve256));
    EC256Credential := MakeLibraryCredential(nil, ECKey256,
      BuildSelfSignedCertificate(ECKey256, MakeCertSpec(SNIHost, SNIHost, False)));
    Curve384 := CurveP384;
    ECKey384 := TECPrivateKey.Create(Curve384, GenerateKeyPair(Curve384));
    EC384Credential := MakeLibraryCredential(nil, ECKey384,
      BuildSelfSignedCertificate(ECKey384, MakeCertSpec(SNIHost, SNIHost, False)));

    { Warm-up pass first: one-time allocations (big-integer pools, curve
      constants, the RNG state, the thread manager) must happen before the
      baseline is taken. }
    RunHeapNeutralCycle(RSACredential, EC256Credential, EC384Credential);

{$ifdef TLS_HEAPTRACE}
    for i := 1 to 2 do
    begin
      before := HeapUsedBytes;
      RunHeapNeutralCycle(RSACredential, EC256Credential, EC384Credential);
      after := HeapUsedBytes;
      AssertTrue('no heap growth from a full end-to-end server cycle',
        Int64(after) - Int64(before) < LEAK_BOUND);
    end;
{$else}
    { Not built with heap tracing: nothing to measure here, the check runs under
      `make leaktest`. }
{$endif}
  finally
    ClearCredentialCertificate(RSACredential);
    ClearCredentialCertificate(EC256Credential);
    ClearCredentialCertificate(EC384Credential);
    if ECKey384 <> nil then
      ECKey384.Free;
    if ECKey256 <> nil then
      ECKey256.Free;
    if RSAKey <> nil then
      RSAKey.Free;
  end;
end;
initialization
  RegisterTest(TServerE2ETests);

end.
