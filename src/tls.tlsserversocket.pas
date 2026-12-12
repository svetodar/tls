{ SPDX-License-Identifier: Apache-2.0 }
unit tls.tlsserversocket;

{Server socket integration (layer 4, task 24 —
  docs/tasks/24-server-socket.md), stage S4 of docs/plan-server.md.

  Milestone H. This is the only layer that touches a socket on the server
  side: the layer-3 servers (tls.tls12server.TTLS12Server and
  tls.tls13server.TTLS13Server) stay transport-agnostic and speak through
  ITLSTransport (tls.tls12), so a handshake stays testable over paired
  memory streams.

  Three pieces live here:

    - TTLSTCPServerListener — a TInetServer (FPC ssockets) subclass with a
      public accept wrapper. No TSocketHandler is attached: the TLS session,
      not FPC's handler machinery, owns the connection. SO_REUSEADDR is set
      before bind so a restart on the same port does not hit TIME_WAIT.
    - TTLSServerSocketTransport — an ITLSTransport adapter over an accepted
      socket that talks to the file descriptor with fprecv/fpsend (like
      tls.tlssocket.TTLSInetSocketTransport), bypassing the socket's own
      handler, with a read timeout so a stalled peer cannot hang a session.
    - TTLSServerSession — one accepted connection: configuration (certificate
      chain, private key, optional SNI host, optional advertised ALPN), a
      TLS 1.3 handshake through TTLS13Server with the TLS 1.2 fallback driven
      by its TLS12Fallback property (the session never sniffs ClientHellos
      itself), then Send/Recv/Shutdown/Close. A failed handshake sends a
      best-effort alert and closes the socket cleanly, leaving no half-open
      session and no leaked key material.

  Threading: a single-threaded accept loop; concurrency is a host concern.
  Configuration is passed in by the consumer — the library reads no files of
  its own; keys enter only through tls.privkey (task 21) and are cloned per
  session, because both layer-3 servers take ownership of the key object they
  are given and are single-use. The library never serializes a private key.

  Out of scope, as in AGENTS.md: renegotiation, TLS 1.0/1.1, CBC suites,
  static-RSA key exchange, PSK resumption, 0-RTT, NewSessionTicket, KeyUpdate,
  HelloRetryRequest, client certificates and OCSP stapling; ALPN is advertised
  but never enforced. Unsupported offers produce a clear error and a fatal
  alert, never a silent misbehaviour. }

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, Sockets, ssockets,
{$ifdef windows}
  { The select wait below uses the raw winsock select/FD_* set on Windows;
    the Sockets unit does not re-export them, so name the unit explicitly. }
  winsock2,
{$endif}
  tls.rsa, tls.ec, tls.privkey, tls.tls12,
  tls.tls12server, tls.tls13server;

{--- Configuration -------------------------------------------------------}

const
  { Maximum length of an SNI host_name (RFC 6066, 3: the host_name of a
    ServerNameList entry is a DNS host name, at most 255 characters). A longer
    value is a configuration mistake, not a wire condition, so it is refused
    before a ClientHello is ever read. }
  TLSServerHostMaxLen = 255;

  { Maximum length of one advertised ALPN protocol_id (RFC 7301, 3.1:
    opaque protocol_id<1..2^16-1>). }
  TLSServerProtocolIDMaxLen = 65535;

  { Minimum modulus length of an RSA server key. The TLS 1.3 CertificateVerify
    scheme rsa_pss_rsae_sha256 needs an RSASSA-PSS encoding of SHA-256 with a
    32-byte salt, and RFC 8017, 9.1.1 requires emLen >= hLen + sLen + 2 with
    emBits = modBits - 1, i.e. 66 bytes. A TLS 1.2 ServerKeyExchange signature
    (PKCS#1 v1.5) needs at least a 32-byte DigestInfo plus padding, so 66
    covers both paths; this mirrors the check tls.tls13server applies when the
    key is installed. }
  TLSServerRSAPSSMinModulusLen = 66;

type
  { Typed error of this layer: a bad configuration, a listener failure or a
    socket/session problem of the server side. Credential problems are
    reported here rather than through a layer-3 protocol error, because they
    are a deployment mistake the caller can fix before any handshake runs. }
  ETLSServerSocketError = class(Exception);

  { Advertised application-layer protocol names (RFC 7301, 3.1 protocol_id).
    They are configuration input only: this library advertises them and never
    enforces them, because neither layer-3 server emits an ALPN extension in
    its EncryptedExtensions/ServerHello (out of scope, docs/plan-server.md). }
  TTLSProtocolIDs = array of string;

  { Configuration of one TLS server endpoint, passed in by the consumer — the
    library reads no files and no configuration of its own.

    Certificates is the certificate chain in DER, leaf first, exactly the
    form both layer-3 credential setters take. It is a managed dynamic array,
    so a config assignment copies the chain and the record owns its own copy;
    ServerConfigClear releases it.

    RSAKey and ECKey are the private key objects imported by tls.privkey
    (task 21). Exactly one of them must be set. Both are BORROWED, not owned:
    the config never frees them, because a session clones a fresh key object
    per connection (both TTLS13Server and TTLS12Server take ownership of the
    key handed to them and are single-use), so the caller keeps the imported
    key alive for the lifetime of every config that references it. The key
    material is never written back out or logged.

    Host is the expected SNI host_name (RFC 6066): '' means the endpoint
    serves any host, a non-empty value names the host this certificate is
    issued for. It is a host-level routing hint, checked against the SNI a
    session sees, not a certificate-name check.

    ALPN lists the protocol ids this endpoint advertises (RFC 7301); like
    Host it is informational — advertised, never enforced. }
  TTTLSServerConfig = record
    { DER certificates, leaf first; owned by the record. }
    Certificates: TTLSCertificateEntries;
    { RSA private key, or nil. Borrowed reference, never freed here. }
    RSAKey: TRSAKey;
    { ECDSA private key on P-256 or P-384, or nil. Borrowed, never freed. }
    ECKey: TECPrivateKey;
    { Expected SNI host_name; '' serves any host. }
    Host: string;
    { Advertised ALPN protocol ids; empty advertises nothing. }
    ALPN: TTLSProtocolIDs;
  end;

{ Empties a configuration: drops the certificate chain and the ALPN list,
  clears Host and nils both key references. The key objects are NOT freed —
  they belong to the caller — so a config may be reused or overwritten freely
  after this call. Calling it twice is harmless. }
procedure ServerConfigClear(var AConfig: TTTLSServerConfig);

{ Which certificate key signs this endpoint's handshake messages: tkaRSA for
  an RSA config, tkaECDSA for an ECDSA one. Raises ETLSServerSocketError when
  no key or both keys are configured — a server cannot hold two private keys. }
function ServerConfigKeyAlgorithm(const AConfig: TTTLSServerConfig):
  TTLS13ServerKeyAlgorithm;

{ Checks a certificate chain: at least one entry (an anonymous server is out
  of scope) and no empty certificate. Raises ETLSServerSocketError. }
procedure ServerConfigCheckChain(const ACertificates: TTLSCertificateEntries);

{ Checks an expected SNI host name: '' is allowed (any host); a non-empty
  value must be an ASCII DNS host name of at most TLSServerHostMaxLen
  characters — letters, digits, '-' and '.' only, no leading or trailing
  '.' or '-', no empty label (".."). Rejects spaces, control characters and
  non-ASCII bytes loudly rather than accepting a name no client can send. }
procedure ServerConfigCheckHost(const AHost: string);

{ Checks an advertised ALPN list: every protocol_id is non-empty and at most
  TLSServerProtocolIDMaxLen bytes (RFC 7301, 3.1), and no id appears twice.
  An empty list is valid — it advertises nothing. }
procedure ServerConfigCheckALPN(const AProtocols: TTLSProtocolIDs);

{ Checks the key half of a configuration: exactly one key is set and it can
  actually sign. An RSA key must carry a modulus and a private exponent and a
  modulus long enough for the rsa_pss_rsae_sha256 PSS encoding (RFC 8017,
  9.1.1); an ECDSA key must carry a private scalar on a curve with a TLS
  signature scheme (P-256 or P-384). Raises ETLSServerSocketError. }
procedure ServerConfigCheckKey(const AConfig: TTTLSServerConfig);

{ Validates a whole configuration before it is used: chain, key, host and
  ALPN. Running this before a socket is accepted keeps a misconfigured
  endpoint from consuming a ClientHello it cannot answer.
  Raises ETLSServerSocketError on any problem. }
procedure ServerConfigValidate(const AConfig: TTTLSServerConfig);

{ Whether AProtocolID is one of the advertised ALPN ids of AConfig. Protocol
  ids are compared verbatim (RFC 7301 ids are case-sensitive ASCII). This is
  an informational query for the host — advertising is not enforcement, so a
  False result does not refuse a connection. }
function ServerConfigAdvertisesProtocol(const AConfig: TTTLSServerConfig;
  const AProtocolID: string): Boolean;

{--- TCP listener --------------------------------------------------------}

type
  { A TCP listener on top of FPC's TInetServer (ssockets), with no
    TSocketHandler attached: the TLS session, not FPC's handler machinery,
    owns the accepted connection, so the accept loop is driven by the host
    calling AcceptConnection, one connection at a time.

    SO_REUSEADDR is set before bind (in the Bind override) so a restart on
    the same port does not fail on a lingering TIME_WAIT socket. On Windows
    FPC's ReuseAddress setter is a no-op, so this only takes effect on Unix;
    the behaviour there is exactly what TInetServer would do without the
    override.

    Accept is overridden rather than reused from TInetServer: the inherited
    Accept closes the freshly accepted socket when the server is not in its
    accepting state — a private flag of TSocketServer that only
    StartAccepting can raise, and StartAccepting runs its own blocking loop
    with handler callbacks, which is the wrong shape for a TLS session. This
    override performs a plain fpAccept with an EINTR retry and reports a
    failure as a typed ETLSServerSocketError instead of an ESocketError.

    IPv4 only, like TInetServer itself (AF_INET). Host is the bind address,
    e.g. '0.0.0.0' for all interfaces or '127.0.0.1' for loopback; it is
    checked with the same rules as an SNI host name. Concurrency is a host
    concern: this listener accepts one connection per call. }
  TTLSTCPServerListener = class(TInetServer)
  private
    FListening: Boolean;
  protected
    { Plain fpAccept with an EINTR retry; raises ETLSServerSocketError. }
    function Accept: Longint; override;
    { Accept + OnConnectQuery + wrap the new fd in a TSocketStream. }
    function GetConnection: TSocketStream; override;
  public
    { Sets SO_REUSEADDR, then binds this host:port. Public because
      TInetServer.Bind is public; Open is the intended entry point. }
    procedure Bind; override;
    { AHost is the bind address, APort the listening port (1..65535). No
      handler is attached. Raises ETLSServerSocketError when the socket
      cannot be created. }
    constructor Create(const AHost: string; APort: Word);
    destructor Destroy; override;

    { Binds (with SO_REUSEADDR) and listens with the inherited QueueSize
      backlog (FPC default 5). Opening twice raises ETLSServerSocketError;
      so does opening a listener that was closed, because Close closes the
      fd TSocketServer owns and there is no way to make a new one — restart
      means a fresh instance, which SO_REUSEADDR lets bind the same port. }
    procedure Open;

    { Stops listening and closes the listening socket through the inherited
      Close; safe to call more than once and from Destroy. Terminal: a closed
      listener cannot be reopened. }
    procedure Close; override;

    { Waits for one connection and returns it as a TSocketStream, or nil if
      an OnConnectQuery handler refused it. Raises ETLSServerSocketError
      when the listener is not open or accept fails. The returned stream is
      owned by the caller (the TLS session), which must free it. }
    function AcceptConnection: TSocketStream;

    { True between Open and Close. }
    property Listening: Boolean read FListening;
  end;

{--- Accepted-socket transport ------------------------------------------}

const
  { Default readiness wait for one accepted connection, in milliseconds.
    A stalled or malicious peer must not hang a server session: every Read
    waits at most this long for the socket to become readable and returns
    TLSTransportError when the wait expires, which the layer-3 servers turn
    into a protocol error and the session turns into a clean close. 0 means
    "wait indefinitely" — an explicit opt-out, not the default. Sub-second
    values are honoured: the timeout reaches select() as tv_sec/tv_usec, so
    it is not subject to the whole-second rounding of TInetSocket connect
    timeouts recorded in AGENTS.md. }
  TLSServerSocketDefaultTimeoutMs = 10000;

type
  { ITLSTransport adapter over an accepted socket — the server-side twin of
    tls.tlssocket.TTLSInetSocketTransport. It talks to the file descriptor
    with fprecv/fpsend and bypasses TSocketStream's buffered Read/Write and
    any handler, so the layer-3 servers see exactly the bytes on the wire.

    Return codes follow the ITLSTransport convention:
      Read  > 0 — bytes read;  0 — EOF (peer closed); -1 — error or timeout;
      Write > 0 — bytes written (possibly fewer than requested, the caller
                  repeats until the whole buffer is sent); -1 — error or
                  timeout.

    Ownership: the stream is borrowed, not owned — the session that accepted
    the connection frees it. Before every Read/Write the adapter waits for
    socket readiness with select(), bounded by TimeoutMs, so neither a peer
    that stops sending nor one that stops reading can block the accept loop;
    an expired wait is reported as TLSTransportError, never as a partial
    record. Writes use MSG_NOSIGNAL on Unix: a broken pipe is an error
    return, not a fatal SIGPIPE. }
  TTLSServerSocketTransport = class(TInterfacedObject, ITLSTransport)
  private
    FSocket: TSocketStream;
    FTimeoutMs: LongInt;
  public
    { Bounds one readiness wait in milliseconds; 0 waits indefinitely. A
      negative value raises ETLSServerSocketError. }
    procedure SetTimeoutMs(AValue: LongInt);
    { ASocket is the stream returned by AcceptConnection; ATimeoutMs bounds
      one readiness wait (0 = indefinite). A nil stream or a negative
      timeout is a configuration mistake and raises ETLSServerSocketError. }
    constructor Create(ASocket: TSocketStream;
      ATimeoutMs: LongInt = TLSServerSocketDefaultTimeoutMs);
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    { Always 0: decrypted application data is buffered inside the layer-3
      server object, and raw socket readiness is not an application-level
      byte count — mirrors TTLSInetSocketTransport.BytesAvailable. }
    function BytesAvailable: LongInt;
    property Socket: TSocketStream read FSocket;
    { Readiness wait bound in milliseconds; 0 waits indefinitely. A negative
      value raises ETLSServerSocketError. }
    property TimeoutMs: LongInt read FTimeoutMs write SetTimeoutMs;
  end;
{--- Per-connection TLS session ------------------------------------------}

type
  { Which handshake one session completed: snvNone before Accept or after a
    refused connection, snvTLS13 for a TLS 1.3 handshake, snvTLS12 for one
    completed by the TLS 1.2 fallback (RFC 8446, 4.2.1). }
  TTLSServerNegotiatedVersion = (snvNone, snvTLS13, snvTLS12);

  { One accepted connection: configuration in, handshake out, then plain
    application bytes.

    The session owns the socket stream returned by AcceptConnection, the
    TTLSServerSocketTransport that adapts it, and the layer-3 server objects
    that do the actual protocol work. Version negotiation is entirely the
    TLS 1.3 server's business: TTLS13Server.Accept reads the ClientHello,
    selects TLS 1.3 when supported_versions offers 0x0304 and otherwise
    replays the recorded ClientHello to the TLS 1.2 server this session hands
    it through TLS12Fallback. The session never sniffs a ClientHello itself —
    a second parser would be a second, weaker version of the same decision.

    Credentials: both layer-3 servers take ownership of the key object they
    are given and are single-use, so one connection needs one key object per
    server. The session clones the configured key once per server (a TLS 1.2
    fallback needs its own clone) and hands each clone over; the config keeps
    its own borrowed key, so a config can serve any number of connections.
    Nothing else about the key is copied anywhere: the clone is built from the
    key's own components and is freed by the server that received it.

    Single-use: one Accept per instance, like the servers it wraps. A failed
    handshake is not left half-open — the servers are freed (which releases
    the key clones they own, the ephemeral pairs and every session secret),
    the socket is closed, and the original typed error is re-raised unchanged.
    The alert that tells the peer why the handshake ended is written by the
    layer-3 server that refused it (a fatal protocol_version during version
    negotiation, a handshake_failure for an unservable offer), so the session
    sends no alert of its own and never replaces the error.

    Host and ALPN of the configuration are host-level hints: the layer-3
    servers acknowledge the SNI the client sent and advertise nothing, so
    routing a connection to the right session is the host's job, and this
    layer only validates those fields (ServerConfigValidate) before a socket
    is touched. }
  TTLSServerSession = class
  private
    { Configuration copy: the certificate chain and the ALPN list are managed
      dynamic arrays, so the assignment gives the session its own copy; the
      key fields stay borrowed references owned by the caller. }
    FConfig: TTTLSServerConfig;
    { Readiness bound for this connection, handed to the transport. }
    FTimeoutMs: LongInt;
    { Whether a TLS 1.2 fallback server is built for this session. False makes
      the endpoint TLS 1.3-only: a ClientHello without a 0x0304 offer is then
      refused by TTLS13Server with a fatal protocol_version alert. }
    FSupportsTLS12: Boolean;
    { The accepted socket, owned here, and its transport adapter. The
      adapter is owned through the interface reference FTransport — the
      layer-3 server keeps its own reference (and, during negotiation, a
      recording wrapper around it), so the adapter is released by the last
      reference, never by a manual Free. FTransportAdapter is a non-owning
      view used to reach the TimeoutMs property. }
    FStream: TSocketStream;
    FTransport: ITLSTransport;
    FTransportAdapter: TTLSServerSocketTransport;
    { The two servers: FServer13 always, FServer12 only when SupportsTLS12.
      FServer13.TLS12Fallback points at FServer12 and never frees it, so the
      session frees both. }
    FServer13: TTLS13Server;
    FServer12: TTLS12Server;
    function GetNegotiatedVersion: TTLSServerNegotiatedVersion;
    function GetCipherSuite: TTLSCipherSuite;
    function GetHandshakeDone: Boolean;
    function GetFallbackUsed: Boolean;
    { Bounds one readiness wait; 0 waits indefinitely, negative is refused.
      Changing it after Accept also changes the live transport. }
    procedure SetTimeoutMs(AValue: LongInt);
    { SupportsTLS12 may only be changed before Accept, because it decides
      whether a fallback server exists for the connection. }
    procedure SetSupportsTLS12(AValue: Boolean);
    { Builds a fresh TRSAKey carrying the same n, e, d, p, q as AKey:
      TRSAKey.FromPrivate clones every component and re-checks p*q = n and
      d < n, so the result is a complete, usable key the receiving server
      owns outright. A key that cannot be cloned raises
      ETLSServerSocketError rather than yielding a partial key. }
    function CloneRSACertificateKey(const AKey: TRSAKey): TRSAKey;
    { Builds a fresh TECPrivateKey on the same curve with the same scalar and
      public point: a new curve parameter object plus a key pair whose halves
      are clones, wrapped by TECPrivateKey, which takes ownership of both.
      A key on an unsupported curve or with a missing half raises
      ETLSServerSocketError. }
    function CloneECDSACertificateKey(const AKey: TECPrivateKey):
      TECPrivateKey;
    { Clones the configured key once per server and installs it through that
      server's credential setter. A setter takes ownership only when it
      accepts the key, so every clone that was not handed over is freed here;
      a rejected install is reported as ETLSServerSocketError and leaves the
      servers without credentials. }
    procedure InstallCredentials(AServer13: TTLS13Server;
      AServer12: TTLS12Server);
    { Releases the connection, whatever ended it: frees both servers (the
      fallback is freed here because TLS12Fallback only borrows it, and freeing
      a server frees the key clone it took over, its ephemeral (EC)DHE pair and
      every secret of the session), drops the transport reference and frees the
      socket stream, which closes the descriptor. Every step is guarded, so a
      failure of one never skips the next and the socket is always closed; the
      routine never raises itself, which keeps the handshake error that ended
      the connection the error the caller sees. Idempotent, and it sends no
      alert — Shutdown says goodbye, ResetAfterFailure does not, and both end
      in this call. }
    procedure ReleaseSession;
    { Drops everything a refused connection created: both servers (freeing
      the key clones they own and every secret of the failed handshake), the
      transport reference and the socket stream. Idempotent, and it sends no
      alert — the refusing server already wrote one when the wire allowed it,
      and that alert stays the reason the peer sees. It never raises, so the
      caller re-raises the original typed error unchanged. }
    procedure ResetAfterFailure;
  public
    { AConfig is validated here (chain, key, host, ALPN), so a misconfigured
      endpoint fails before any socket is accepted, and ATimeoutMs bounds one
      readiness wait for the whole connection (0 waits indefinitely). The
      configuration is copied; the key objects stay owned by the caller and
      must outlive every session built from this config. }
    constructor Create(const AConfig: TTTLSServerConfig;
      ATimeoutMs: LongInt = TLSServerSocketDefaultTimeoutMs);

    { Runs the handshake on AStream — the stream AcceptConnection returned,
      which this session takes ownership of — through a
      TTLSServerSocketTransport with TimeoutMs. A ClientHello offering TLS 1.3
      gets a TLS 1.3 handshake; one that does not is replayed to the TLS 1.2
      fallback when SupportsTLS12 is set, and refused with a fatal
      protocol_version alert when it is not.

      Single-use: a second Accept raises ETLSServerSocketError, as does a nil
      stream. Configuration is validated again before the transport is
      touched, so a session whose config was cleared never consumes a
      ClientHello it cannot answer. Every failure path — a transport that
      refuses its arguments, a rejected credential install, a refused or
      truncated handshake — releases the servers, closes the socket and
      re-raises the original typed error (ETLS13Error or ETLS12Error from the
      layer-3 server, ETLSServerSocketError from this layer) unchanged. The
      alert the refusing server wrote is the peer's only signal; this layer
      sends no alert of its own and never replaces that error. }
    procedure Accept(AStream: TSocketStream);
    { Sends AData as application data over the encrypted channel of the
      completed handshake.

      Delegation only: the server that completed the handshake owns the record
      framing, the write keys and the record counters, so this layer never
      touches the transport. A TLS 1.3 connection is written by TTLS13Server
      (RFC 8446, 5.2), a TLS 1.2 fallback connection by the TLS 1.2 server that
      TLS13Server delegates to (RFC 5246, 6.2.3). The data is split into records
      of at most TLSRecordMaxPayload plaintext bytes and an empty AData sends
      nothing.

      Errors — ETLSServerSocketError when no handshake has completed (Accept was
      not called, failed, or the session was shut down or closed). Protocol and
      transport failures of the underlying server — a refused write (timeout,
      peer gone), a write after the peer sent close_notify, an exhausted record
      sequence number — propagate unchanged as ETLS13Error or ETLS12Error; this
      layer never rewrites them. A failed write leaves the connection unusable:
      Close it, which frees the socket and the key material. }
    procedure Send(const AData: TBytes);

    { Reads at most ACount bytes of application data into ABuffer and returns
      how many bytes were copied (0 when ACount <= 0).

      Same delegation as Send: the server that completed the handshake decrypts
      the records and keeps the plaintext a record carried beyond ACount for the
      next call, so the byte stream is delivered unchanged. A return value of 0
      means end of stream — the peer sent close_notify, reached EOF, or the
      readiness wait of TimeoutMs expired; a timeout is reported as "nothing
      more to read" instead of an error, and the session state is left untouched
      so the caller may retry or close.

      Errors — ETLSServerSocketError when no handshake has completed. A fatal
      alert from the peer, a record that fails AEAD authentication or an
      unexpected record type after the handshake propagate unchanged as
      ETLS13Error or ETLS12Error. }
    function Recv(var ABuffer; ACount: LongInt): LongInt;

    { Says goodbye to the peer and releases the connection.

      close_notify is written by the server that completed the handshake, at the
      protection level it owns: an encrypted warning alert for TLS 1.3
      (RFC 8446, 6), a protected alert for a TLS 1.2 fallback (RFC 5246, 7.2.1),
      so a peer that decrypted the channel sees a well-formed closure rather
      than a truncated stream. A connection whose handshake never completed has
      no write state, so no alert is sent.

      The release runs either way and always: both servers are freed (which
      frees the key clones they took over, the ephemeral (EC)DHE pairs and every
      secret of the session), the transport reference is dropped and the socket
      is closed. A second Shutdown, or a Close afterwards, does nothing. When
      the transport refuses the alert the cleanup still happens and the transport
      error is re-raised afterwards, so the caller learns the peer was not told
      while no secret and no half-open socket survive. }
    procedure Shutdown;

    { Closes the connection without sending close_notify — use it when the peer
      has already gone away or the channel is considered compromised (RFC 8446,
      6, RFC 5246, 7.2.1). Releases exactly what Shutdown releases; idempotent
      and never raises, so it is safe from a cleanup path. }
    procedure Close;
    { Releases the connection whatever the caller did with it. A session
      freed without Shutdown or Close still frees both servers, and freeing a
      server frees the key clone it took over, its ephemeral (EC)DHE pair and
      every secret of the session; the socket is closed too, so a session
      dropped by an accept loop never leaves a half-open connection or key
      material behind. ReleaseSession is idempotent, so a session already
      released by Shutdown, Close or a failed Accept frees nothing extra here,
      and a session that never handshaked has no key clones at all. Destroy
      writes no alert: it is a cleanup path, not a goodbye. }
    destructor Destroy; override;

    { Readiness bound in milliseconds for this connection's transport. }
    property TimeoutMs: LongInt read FTimeoutMs write SetTimeoutMs;
    { Whether a TLS 1.2 fallback is served on this connection (default True).
      Set before Accept only. }
    property SupportsTLS12: Boolean read FSupportsTLS12
      write SetSupportsTLS12;
    { Version of the completed handshake; snvNone before Accept, after a
      refused connection and after the session was shut down or closed. }
    property NegotiatedVersion: TTLSServerNegotiatedVersion
      read GetNegotiatedVersion;
    { Cipher suite of the completed handshake — the TLS 1.3 suite, or the
      TLS 1.2 suite when the fallback completed the handshake. }
    property CipherSuite: TTLSCipherSuite read GetCipherSuite;
    { Whether the handshake completed and the application channel is open. }
    property HandshakeDone: Boolean read GetHandshakeDone;
    { Whether this connection was negotiated down to TLS 1.2. }
    property FallbackUsed: Boolean read GetFallbackUsed;
  end;
implementation

{ ESysEINTR, used by the accept retry, comes from the unix BaseUnix unit;
  Windows has no EINTR, so the retry branch is compiled out there. }
{$ifdef unix}
uses
  BaseUnix;
{$endif}
procedure ServerConfigClear(var AConfig: TTTLSServerConfig);
begin
  { The managed fields release themselves; the key fields are borrowed
    references, so niling them frees nothing. }
  AConfig.Certificates := nil;
  AConfig.ALPN := nil;
  AConfig.Host := '';
  AConfig.RSAKey := nil;
  AConfig.ECKey := nil;
end;

function ServerConfigKeyAlgorithm(const AConfig: TTTLSServerConfig):
  TTLS13ServerKeyAlgorithm;
begin
  if (AConfig.RSAKey <> nil) and (AConfig.ECKey <> nil) then
    raise ETLSServerSocketError.Create(
      'server config: both an RSA and an ECDSA private key are configured; '
      + 'exactly one is allowed');
  if AConfig.RSAKey <> nil then
    Exit(tkaRSA);
  if AConfig.ECKey <> nil then
    Exit(tkaECDSA);
  raise ETLSServerSocketError.Create(
    'server config: no private key is configured');
end;

procedure ServerConfigCheckChain(const ACertificates: TTLSCertificateEntries);
var
  I: Integer;
begin
  if Length(ACertificates) = 0 then
    raise ETLSServerSocketError.Create(
      'server config: the certificate chain is empty');
  for I := 0 to High(ACertificates) do
    if Length(ACertificates[I].Data) = 0 then
      raise ETLSServerSocketError.CreateFmt(
        'server config: certificate %d of the chain is empty', [I]);
end;

{ One label character of a DNS host name (RFC 6066, 3 / RFC 1035, 3.5).
  Anything else — a space, a control byte, a non-ASCII byte, a '/' or a '@' —
  cannot appear in a host_name a client sends, so it is a configuration error. }
function ServerConfigHostCharAllowed(c: Char): Boolean;
begin
  Result := (c in ['a'..'z', 'A'..'Z', '0'..'9', '-', '.']);
end;

procedure ServerConfigCheckHost(const AHost: string);
var
  I: Integer;
begin
  if AHost = '' then
    Exit; { '' means "serve any host" }
  if Length(AHost) > TLSServerHostMaxLen then
    raise ETLSServerSocketError.CreateFmt(
      'server config: host name is %d characters, the SNI host_name limit is '
      + '%d (RFC 6066, 3)', [Length(AHost), TLSServerHostMaxLen]);
  if (AHost[1] = '.') or (AHost[Length(AHost)] = '.') then
    raise ETLSServerSocketError.CreateFmt(
      'server config: host name "%s" has a leading or trailing dot', [AHost]);
  if (AHost[1] = '-') or (AHost[Length(AHost)] = '-') then
    raise ETLSServerSocketError.CreateFmt(
      'server config: host name "%s" starts or ends with a hyphen', [AHost]);
  for I := 1 to Length(AHost) do
  begin
    if not ServerConfigHostCharAllowed(AHost[I]) then
      raise ETLSServerSocketError.CreateFmt(
        'server config: host name "%s" contains character "%s" at position '
        + '%d, which is not allowed in an SNI host_name',
        [AHost, AHost[I], I]);
    if (AHost[I] = '.') and (I < Length(AHost)) and (AHost[I + 1] = '.') then
      raise ETLSServerSocketError.CreateFmt(
        'server config: host name "%s" has an empty label', [AHost]);
  end;
end;

procedure ServerConfigCheckALPN(const AProtocols: TTLSProtocolIDs);
var
  I, J: Integer;
begin
  for I := 0 to High(AProtocols) do
  begin
    if AProtocols[I] = '' then
      raise ETLSServerSocketError.CreateFmt(
        'server config: ALPN protocol %d is empty; a protocol_id must be at '
        + 'least one byte (RFC 7301, 3.1)', [I]);
    if Length(AProtocols[I]) > TLSServerProtocolIDMaxLen then
      raise ETLSServerSocketError.CreateFmt(
        'server config: ALPN protocol %d is %d bytes, the protocol_id limit '
        + 'is %d (RFC 7301, 3.1)',
        [I, Length(AProtocols[I]), TLSServerProtocolIDMaxLen]);
    { A duplicated id is a configuration mistake: it would advertise the same
      protocol twice and make the advertised list ambiguous. }
    for J := 0 to I - 1 do
      if AProtocols[J] = AProtocols[I] then
        raise ETLSServerSocketError.CreateFmt(
          'server config: ALPN protocol "%s" is advertised twice',
          [AProtocols[I]]);
  end;
end;

procedure ServerConfigCheckKey(const AConfig: TTTLSServerConfig);
var
  EMLen: Integer;
begin
  case ServerConfigKeyAlgorithm(AConfig) of
    tkaRSA:
      begin
        { A public-only key cannot sign CertificateVerify or
          ServerKeyExchange, and a key shorter than 66 bytes cannot carry the
          rsa_pss_rsae_sha256 PSS encoding (RFC 8017, 9.1.1). Both would fail
          mid-handshake, so they are refused here. }
        if (AConfig.RSAKey.N = nil) or AConfig.RSAKey.N.IsZero then
          raise ETLSServerSocketError.Create(
            'server config: the RSA private key has no modulus');
        if (AConfig.RSAKey.D = nil) or AConfig.RSAKey.D.IsZero then
          raise ETLSServerSocketError.Create(
            'server config: the RSA private key has no private exponent');
        EMLen := (AConfig.RSAKey.N.BitLength - 1 + 7) div 8;
        if EMLen < TLSServerRSAPSSMinModulusLen then
          raise ETLSServerSocketError.CreateFmt(
            'server config: the RSA key is %d bits; signing needs a modulus '
            + 'long enough for a %d-byte PSS encoding (RFC 8017, 9.1.1)',
            [AConfig.RSAKey.N.BitLength, TLSServerRSAPSSMinModulusLen]);
      end;
    tkaECDSA:
      begin
        if AConfig.ECKey.PrivateKey = nil then
          raise ETLSServerSocketError.Create(
            'server config: the ECDSA private key has no private scalar');
        { Only the two curves with a TLS signature scheme can sign; a key on
          another curve could never produce CertificateVerify or
          ServerKeyExchange. }
        if (AConfig.ECKey.CurveName <> 'P-256') and
           (AConfig.ECKey.CurveName <> 'P-384') then
          raise ETLSServerSocketError.CreateFmt(
            'server config: ECDSA key curve "%s" has no usable TLS signature '
            + 'scheme (only P-256 and P-384 are supported)',
            [AConfig.ECKey.CurveName]);
      end;
  end;
end;

procedure ServerConfigValidate(const AConfig: TTTLSServerConfig);
begin
  ServerConfigCheckChain(AConfig.Certificates);
  ServerConfigCheckKey(AConfig);
  ServerConfigCheckHost(AConfig.Host);
  ServerConfigCheckALPN(AConfig.ALPN);
end;

function ServerConfigAdvertisesProtocol(const AConfig: TTTLSServerConfig;
  const AProtocolID: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  if AProtocolID = '' then
    Exit;
  for I := 0 to High(AConfig.ALPN) do
    if AConfig.ALPN[I] = AProtocolID then
      Exit(True);
end;

{--- TCP listener --------------------------------------------------------}

constructor TTLSTCPServerListener.Create(const AHost: string; APort: Word);
begin
  { The bind address is validated with the same rules as an SNI host name:
    letters, digits, '-' and '.' only, so '0.0.0.0' and '127.0.0.1' pass and
    anything a resolver could not name is refused before a socket is made.
    '' is not accepted here: for a listener it means no address at all. }
  if AHost = '' then
    raise ETLSServerSocketError.Create(
      'server listener: the bind address is empty');
  ServerConfigCheckHost(AHost);
  if APort = 0 then
    raise ETLSServerSocketError.Create(
      'server listener: port 0 is not a listening port');
  try
    { No handler: FPC installs its default no-op TSocketHandler, and the
      TLS session drives the connection itself. }
    inherited Create(AHost, APort, nil);
  except
    on E: ESocketError do
      raise ETLSServerSocketError.CreateFmt(
        'server listener: cannot create a listening socket on %s:%d: %s',
        [AHost, APort, E.Message]);
  end;
  FListening := False;
end;

destructor TTLSTCPServerListener.Destroy;
begin
  Close;
  inherited Destroy;
end;

procedure TTLSTCPServerListener.Bind;
begin
  { SO_REUSEADDR before bind, so a restart on the same port does not fail on
    a socket still in TIME_WAIT. On Windows FPC's setter does nothing, which
    is fine: Windows binds freely after a close. }
  try
    ReuseAddress := True;
  except
    on E: ESocketError do
      raise ETLSServerSocketError.CreateFmt(
        'server listener: cannot set SO_REUSEADDR on %s:%d: %s',
        [Host, Port, E.Message]);
  end;
  try
    inherited Bind;
  except
    on E: ESocketError do
      raise ETLSServerSocketError.CreateFmt(
        'server listener: cannot bind %s:%d: %s', [Host, Port, E.Message]);
  end;
end;

procedure TTLSTCPServerListener.Open;
begin
  if FListening then
    raise ETLSServerSocketError.CreateFmt(
      'server listener on %s:%d is already open', [Host, Port]);
  { TSocketServer owns the listening fd and Close closes it; there is no way
    to create a new one here, so a closed listener is terminal. }
  if Socket = -1 then
    raise ETLSServerSocketError.CreateFmt(
      'server listener on %s:%d is closed; create a new listener to bind '
      + 'this port again', [Host, Port]);
  try
    { inherited Listen binds (through the override above, which sets
      SO_REUSEADDR) if not bound yet and then fpListen with QueueSize. }
    Listen;
  except
    on E: ESocketError do
      begin
        { A failed listen leaves the listener closed: a half-open endpoint
          would accept nothing and misreport itself as open. }
        Close;
        raise ETLSServerSocketError.CreateFmt(
          'server listener: cannot listen on %s:%d: %s',
          [Host, Port, E.Message]);
      end;
  end;
  FListening := True;
end;

procedure TTLSTCPServerListener.Close;
begin
  FListening := False;
  { inherited Close closes the listening fd and sets it to -1, so calling
    Close twice (here and from Destroy) closes exactly one socket. }
  inherited Close;
end;

function TTLSTCPServerListener.Accept: Longint;
var
  NameLen: TSockLen;
  Err: Integer;
  NewSocket: Longint;
begin
  if not FListening then
    raise ETLSServerSocketError.CreateFmt(
      'server listener on %s:%d is not open', [Host, Port]);
  { A plain blocking fpAccept, retried on EINTR exactly as TInetServer does.
    Unlike the inherited Accept this does not consult the server's accepting
    flag — that flag is private to TSocketServer and only StartAccepting can
    raise it, and the inherited version then closes the socket it just
    accepted. A failure is reported as ETLSServerSocketError, the typed error
    of this layer, rather than an ESocketError. }
  NameLen := SizeOf(FAddr);
{$ifdef unix}
  Err := ESysEINTR;
  while Err = ESysEINTR do
  begin
    NewSocket := Sockets.fpAccept(Socket, @FAddr, @NameLen);
    Err := SocketError;
  end;
{$else}
  NewSocket := Sockets.fpAccept(Socket, @FAddr, @NameLen);
  Err := SocketError;
{$endif}
  if NewSocket < 0 then
    raise ETLSServerSocketError.CreateFmt(
      'server listener: accept on %s:%d failed: socket error %d',
      [Host, Port, Err]);
  Result := NewSocket;
end;

function TTLSTCPServerListener.GetConnection: TSocketStream;
var
  NewSocket: Longint;
begin
  NewSocket := Accept;
  if DoConnectQuery(NewSocket) then
    Result := SockToStream(NewSocket)
  else
  begin
    { The host refused this connection through OnConnectQuery; drop it
      without handing a stream to the caller. }
    Sockets.CloseSocket(NewSocket);
    Result := nil;
  end;
end;

function TTLSTCPServerListener.AcceptConnection: TSocketStream;
begin
  Result := GetConnection;
end;

{--- TTLSServerSocketTransport -------------------------------------------}

{ Send flags: MSG_NOSIGNAL keeps a broken pipe from raising SIGPIPE on Unix;
  on Windows there is no SIGPIPE, so flag 0 is safe. A local copy of the
  constant tls.tlssocket uses — layer 4 does not depend on the client unit. }
{$ifdef windows}
const
  TLSServerSendFlags = 0;
{$else}
const
  TLSServerSendFlags = MSG_NOSIGNAL;
{$endif}

{ Waits until AFD is ready for reading (AForWrite = False) or for writing
  (True), for at most ATimeoutMs milliseconds; ATimeoutMs <= 0 waits
  indefinitely. Returns True when the descriptor became ready, False on an
  expired wait, on a select failure or on a descriptor select cannot watch.
  A select interrupted by a signal (EINTR on Unix) restarts the wait window:
  a signal is not a peer event, so it must not be reported as a timeout.
  The timeout is handed to select as a timeval, so milliseconds below 1000
  are honoured exactly. }
function ServerSocketWaitReady(AFD: LongInt; AForWrite: Boolean;
  ATimeoutMs: LongInt): Boolean;
var
  ReadySet: TFDSet;
  SetPtr: PFDSet;
  TimeoutPtr: PTimeVal;
  TV: TTimeVal;
  Ret: Integer;
begin
  Result := False;
  if AFD < 0 then
    Exit;
  TimeoutPtr := nil;
  if ATimeoutMs > 0 then
  begin
    TV.tv_sec := ATimeoutMs div 1000;
    TV.tv_usec := (ATimeoutMs mod 1000) * 1000;
    TimeoutPtr := @TV;
  end;
{$ifdef unix}
  { Ret stays negative while the wait has to be repeated (EINTR); fpFD_SET
    refuses a descriptor at or above FD_MAXFDSET, which no select set can
    hold, so such an fd is reported as not ready rather than waited on. }
  Ret := -1;
  while Ret < 0 do
  begin
    fpFD_ZERO(ReadySet);
    if fpFD_SET(AFD, ReadySet) <> 0 then
      Exit;
    SetPtr := @ReadySet;
    if AForWrite then
      Ret := fpselect(AFD + 1, nil, SetPtr, nil, TimeoutPtr)
    else
      Ret := fpselect(AFD + 1, SetPtr, nil, nil, TimeoutPtr);
    if (Ret < 0) and (SocketError <> ESysEINTR) then
      Exit;
  end;
  Result := (Ret > 0) and (fpFD_ISSET(AFD, ReadySet) <> 0);
{$else}
  { Winsock ignores nfds, but the socket value is passed as is customary.
    The explicit fd_count := 0 is the same write FD_ZERO performs (FPC's
    winsock2 FD_ZERO sets nothing else); it is written directly so the
    compiler sees ReadySet initialized before FD_SET reads its address,
    which keeps the "does not seem to be initialized" hint away. }
  ReadySet.fd_count := 0;
  FD_ZERO(ReadySet);
  FD_SET(AFD, ReadySet);
  SetPtr := @ReadySet;
  if AForWrite then
    Ret := select(AFD + 1, nil, SetPtr, nil, TimeoutPtr)
  else
    Ret := select(AFD + 1, SetPtr, nil, nil, TimeoutPtr);
  if Ret < 0 then
    Exit;
  Result := (Ret > 0) and FD_ISSET(AFD, ReadySet);
{$endif}
end;

constructor TTLSServerSocketTransport.Create(ASocket: TSocketStream;
  ATimeoutMs: LongInt);
begin
  if ASocket = nil then
    raise ETLSServerSocketError.Create(
      'server transport: no socket stream to adapt');
  if ATimeoutMs < 0 then
    raise ETLSServerSocketError.CreateFmt(
      'server transport: timeout %d ms is negative; pass 0 to wait '
      + 'indefinitely', [ATimeoutMs]);
  inherited Create;
  FSocket := ASocket;
  FTimeoutMs := ATimeoutMs;
end;

procedure TTLSServerSocketTransport.SetTimeoutMs(AValue: LongInt);
begin
  if AValue < 0 then
    raise ETLSServerSocketError.CreateFmt(
      'server transport: timeout %d ms is negative; 0 means wait '
      + 'indefinitely', [AValue]);
  FTimeoutMs := AValue;
end;

function TTLSServerSocketTransport.Read(var ABuffer; ACount: LongInt): LongInt;
var
  Got: LongInt;
begin
  if (FSocket = nil) or (ACount <= 0) then
    Exit(TLSTransportError);
  Got := TLSTransportError;
  while True do
  begin
    { A stalled peer is a timeout, not a hang: the wait is bounded by
      TimeoutMs and an expired wait returns TLSTransportError, which the
      layer-3 server turns into a protocol error and the session into a
      clean close. }
    if not ServerSocketWaitReady(FSocket.Handle, False, FTimeoutMs) then
      Exit(TLSTransportError);
    Got := fprecv(FSocket.Handle, @ABuffer, ACount, 0);
    if Got >= 0 then
      Break;
{$ifdef unix}
    { A signal can interrupt fprecv even after select reported readiness;
      retry inside the same bounded wait window. }
    if SocketError <> ESysEINTR then
      Break;
{$else}
    Break;
{$endif}
  end;
  if Got < 0 then
    Exit(TLSTransportError);
  Result := Got;
end;

function TTLSServerSocketTransport.Write(const ABuffer; ACount: LongInt): LongInt;
begin
  if (FSocket = nil) or (ACount <= 0) then
    Exit(TLSTransportError);
  { Wait for send-buffer space before fpsend, so a peer that stopped reading
    cannot block the session indefinitely in the middle of a flight. }
  if not ServerSocketWaitReady(FSocket.Handle, True, FTimeoutMs) then
    Exit(TLSTransportError);
  Result := fpsend(FSocket.Handle, @ABuffer, ACount, TLSServerSendFlags);
  if Result < 0 then
    Result := TLSTransportError;
end;

function TTLSServerSocketTransport.BytesAvailable: LongInt;
begin
  { Raw socket readiness is not an application byte count: decrypted records
    are buffered inside the layer-3 server, which exposes them itself. }
  Result := 0;
end;
{--- TTLSServerSession ---------------------------------------------------}

constructor TTLSServerSession.Create(const AConfig: TTTLSServerConfig;
  ATimeoutMs: LongInt);
begin
  if ATimeoutMs < 0 then
    raise ETLSServerSocketError.CreateFmt(
      'server session: timeout %d ms is negative; pass 0 to wait '
      + 'indefinitely', [ATimeoutMs]);
  { A misconfigured endpoint is a deployment mistake, so it is refused before
    an object that could consume a ClientHello exists. }
  ServerConfigValidate(AConfig);
  inherited Create;
  { Managed fields copy on assignment: the certificate chain and the ALPN
    list become the session's own copy, the key fields stay borrowed
    references the caller keeps alive. }
  FConfig := AConfig;
  FTimeoutMs := ATimeoutMs;
  { A TLS 1.2 fallback is served unless the host opts out: only a TLS 1.3-only
    endpoint refuses a ClientHello that offers no 0x0304. }
  FSupportsTLS12 := True;
  FStream := nil;
  FTransport := nil;
  FTransportAdapter := nil;
  FServer13 := nil;
  FServer12 := nil;
end;

destructor TTLSServerSession.Destroy;
begin
  { The last release path of a connection. Servers are freed here rather than
    closed: Destroy is cleanup, not a goodbye, so no close_notify is written —
    a caller that wants the peer told calls Shutdown first. Freeing each server
    releases the key clone it took over in InstallCredentials (TTLS13Server and
    TTLS12Server own the key handed to them and free it in their destructors),
    its ephemeral (EC)DHE pair and every secret of the session; the fallback is
    freed here too, because TLS12Fallback only borrows it. ReleaseSession is
    idempotent and never raises, so a session already released by Shutdown,
    Close or a refused Accept frees nothing extra, and a session that never
    handshaked releases only the socket it may have taken over. }
  ReleaseSession;
  { The configuration record holds managed dynamic arrays — the session's own
    copy of the certificate chain and of the ALPN list — which are released
    here. The key fields are borrowed references owned by the caller, so they
    are cleared, not freed: a config outlives every session built from it. }
  ServerConfigClear(FConfig);
  inherited Destroy;
end;

procedure TTLSServerSession.SetTimeoutMs(AValue: LongInt);
begin
  if AValue < 0 then
    raise ETLSServerSocketError.CreateFmt(
      'server session: timeout %d ms is negative; 0 means wait '
      + 'indefinitely', [AValue]);
  FTimeoutMs := AValue;
  { A connection that already exists gets the new bound; the adapter keeps
    its own validation of the value. }
  if FTransportAdapter <> nil then
    FTransportAdapter.TimeoutMs := AValue;
end;

procedure TTLSServerSession.SetSupportsTLS12(AValue: Boolean);
begin
  { The fallback server is built when the connection is accepted, so the
    choice cannot change while a handshake is running. }
  if FServer13 <> nil then
    raise ETLSServerSocketError.Create(
      'server session: SupportsTLS12 cannot change after Accept; the TLS 1.2 '
      + 'fallback is built when the connection is accepted');
  FSupportsTLS12 := AValue;
end;

function TTLSServerSession.CloneRSACertificateKey(const AKey: TRSAKey):
  TRSAKey;
begin
  { Every component must be present: a key without p or q cannot be rebuilt,
    and a partial clone is exactly the half-key the crypto rules forbid. }
  if (AKey = nil) or (AKey.N = nil) or (AKey.E = nil) or (AKey.D = nil) or
     (AKey.P = nil) or (AKey.Q = nil) then
    raise ETLSServerSocketError.Create(
      'server session: the RSA key is missing a component and cannot be '
      + 'cloned');
  try
    { FromPrivate clones n, e, d, p and q and re-checks p*q = n and d < n, so
      the result is a complete, usable key the receiving server owns outright. }
    Result := TRSAKey.FromPrivate(AKey.N, AKey.E, AKey.D, AKey.P, AKey.Q);
  except
    on E: Exception do
      raise ETLSServerSocketError.CreateFmt(
        'server session: cannot clone the RSA key: %s', [E.Message]);
  end;
end;

function TTLSServerSession.CloneECDSACertificateKey(
  const AKey: TECPrivateKey): TECPrivateKey;
var
  Curve: TECCurve;
  Pair: TECKeypair;
begin
  if (AKey = nil) or (AKey.PrivateKey = nil) or (AKey.PublicKey = nil) then
    raise ETLSServerSocketError.Create(
      'server session: the ECDSA key is missing a half and cannot be cloned');
  { A fresh curve object per clone: TECPrivateKey takes ownership of the curve
    it is given, so two servers must never share one parameter object.
    CurveP256 and CurveP384 build a new object on every call. }
  if AKey.CurveName = 'P-256' then
    Curve := CurveP256
  else if AKey.CurveName = 'P-384' then
    Curve := CurveP384
  else
    raise ETLSServerSocketError.CreateFmt(
      'server session: ECDSA key curve "%s" has no usable TLS signature '
      + 'scheme (only P-256 and P-384 are supported)', [AKey.CurveName]);
  Pair := TECKeypair.Create;
  try
    Pair.PrivateKey := AKey.PrivateKey.Clone;
    Pair.PublicKey := AKey.PublicKey.Clone;
    { TECPrivateKey takes ownership of both halves when it accepts them and
      frees nothing when it refuses, so the except branch still owns them. Its
      checks (scalar in [1, n-1], point on the curve) are the ones the
      imported key already passed. }
    Result := TECPrivateKey.Create(Curve, Pair);
  except
    on E: Exception do
      begin
        Pair.Free;
        Curve.Free;
        raise ETLSServerSocketError.CreateFmt(
          'server session: cannot clone the ECDSA key: %s', [E.Message]);
      end;
  end;
end;

procedure TTLSServerSession.InstallCredentials(AServer13: TTLS13Server;
  AServer12: TTLS12Server);
var
  Algorithm: TTLS13ServerKeyAlgorithm;
  RSA13, RSA12: TRSAKey;
  EC13, EC12: TECPrivateKey;
begin
  Algorithm := ServerConfigKeyAlgorithm(FConfig);
  RSA13 := nil;
  RSA12 := nil;
  EC13 := nil;
  EC12 := nil;
  try
    { One clone per server: both credential setters take ownership of the key
      they accept, so the TLS 1.3 server and the TLS 1.2 fallback never share
      one key object, and the configured key stays owned by the caller. }
    if Algorithm = tkaRSA then
    begin
      RSA13 := CloneRSACertificateKey(FConfig.RSAKey);
      if AServer12 <> nil then
        RSA12 := CloneRSACertificateKey(FConfig.RSAKey);
      try
        { A setter takes ownership only when it accepts the key, so the field
          is cleared only after a successful call. }
        AServer13.SetRSACredentials(FConfig.Certificates, RSA13);
        RSA13 := nil;
        if AServer12 <> nil then
        begin
          AServer12.SetRSACredentials(FConfig.Certificates, RSA12);
          RSA12 := nil;
        end;
      except
        on E: Exception do
          raise ETLSServerSocketError.CreateFmt(
            'server session: cannot install the RSA credentials: %s',
            [E.Message]);
      end;
    end
    else
    begin
      EC13 := CloneECDSACertificateKey(FConfig.ECKey);
      if AServer12 <> nil then
        EC12 := CloneECDSACertificateKey(FConfig.ECKey);
      try
        AServer13.SetECDSACredentials(FConfig.Certificates, EC13);
        EC13 := nil;
        if AServer12 <> nil then
        begin
          AServer12.SetECDSACredentials(FConfig.Certificates, EC12);
          EC12 := nil;
        end;
      except
        on E: Exception do
          raise ETLSServerSocketError.CreateFmt(
            'server session: cannot install the ECDSA credentials: %s',
            [E.Message]);
      end;
    end;
  finally
    { Anything not handed to a server is still ours to free: a rejected
      install leaves the key owned by the caller, never half-installed. }
    if RSA13 <> nil then
      RSA13.Free;
    if RSA12 <> nil then
      RSA12.Free;
    if EC13 <> nil then
      EC13.Free;
    if EC12 <> nil then
      EC12.Free;
  end;
end;

{ Runs one release step and swallows a failure of it. ReleaseSession must reach
  every step, because the accepted socket has to be closed even when freeing a
  server object raises; a release failure has no recovery path and nothing is
  logged, so it is dropped rather than allowed to replace the handshake error
  that ended the connection. }
procedure ServerReleaseObject(AObject: TObject);
begin
  if AObject = nil then
    Exit;
  try
    AObject.Free;
  except
  end;
end;

procedure TTLSServerSession.ReleaseSession;
begin
  { The release every end of a connection performs: a completed handshake
    through Shutdown or Close, a refused one through ResetAfterFailure. Freeing
    a server releases the key clone it took over, its ephemeral (EC)DHE pair and
    every secret of the session; the fallback is freed here because
    TLS12Fallback only borrows it. The interface references the servers held to
    the adapter — including the recording wrapper TLS 1.3 keeps during version
    negotiation — are gone with them, so dropping the session's own references
    releases the adapter too.

    The fields are cleared before each object is freed, so a step that raises
    cannot leave a dangling pointer behind and the next step still runs: the
    socket is closed whatever happened earlier. Idempotent, and it sends no
    alert — Shutdown says goodbye, ResetAfterFailure does not, and both end in
    this call. }
  ServerReleaseObject(FServer13);
  FServer13 := nil;
  ServerReleaseObject(FServer12);
  FServer12 := nil;
  { The interface reference is dropped after the servers, which hold their own;
    the adapter object itself is released by the last reference. FTransportAdapter
    is a non-owning view, so niling it frees nothing. }
  FTransportAdapter := nil;
  FTransport := nil;
  { Freeing the stream closes the accepted socket: TSocketStream owns the
    descriptor it was built from and closes it in its destructor, so no
    connection — completed, refused or shut down — stays half-open. Closing
    does not retract bytes already queued, so a fatal alert the refusing server
    wrote still reaches the peer. }
  ServerReleaseObject(FStream);
  FStream := nil;
end;

procedure TTLSServerSession.ResetAfterFailure;
begin
  { No alert is written here: the server that refused the handshake already
    sent one where the wire allowed it, and a second alert would only confuse
    the peer — the reason the peer sees must stay the refusal the layer-3
    server chose. ReleaseSession is total, so this never raises and the caller
    re-raises the original typed error unchanged. }
  ReleaseSession;
end;

procedure TTLSServerSession.Accept(AStream: TSocketStream);
begin
  if FServer13 <> nil then
    raise ETLSServerSocketError.Create(
      'server session: Accept was already called; one session serves one '
      + 'connection');
  if AStream = nil then
    raise ETLSServerSocketError.Create(
      'server session: no accepted socket to handshake');
  { Checked before the socket is touched, so a cleared or broken config never
    consumes a ClientHello it cannot answer. }
  ServerConfigValidate(FConfig);
  { The transport is built before the stream is taken over: a transport that
    refuses its arguments must not leave an accepted socket owned by a session
    that never handshaked it. From the moment the stream becomes ours every
    failure path runs through ResetAfterFailure, so no way out of Accept leaves
    a half-open socket, a key clone or a session secret behind. }
  FTransportAdapter := TTLSServerSocketTransport.Create(AStream, FTimeoutMs);
  FStream := AStream;
  { The interface field holds the owning reference; the servers add their own. }
  FTransport := FTransportAdapter;
  try
    FServer13 := TTLS13Server.Create;
    if FSupportsTLS12 then
      FServer12 := TTLS12Server.Create;
    InstallCredentials(FServer13, FServer12);
    if FServer12 <> nil then
    begin
      { A deployment that also serves TLS 1.3 marks a negotiated downgrade
        with the RFC 8446, 4.2.10 sentinel in server_random. TTLS13Server sets
        this itself on the fallback path; setting it here keeps the promise
        even for a connection that never reaches that branch. }
      FServer12.SupportsTLS13 := True;
      FServer13.TLS12Fallback := FServer12;
    end;
    { Version negotiation is the TLS 1.3 server's decision alone (RFC 8446,
      4.2.1): a supported_versions offer of 0x0304 is served as TLS 1.3 and
      never downgraded, a lower offer is replayed unchanged to the fallback,
      and with no fallback configured it is refused with a fatal
      protocol_version alert. }
    FServer13.Accept(FTransport);
  except
    on E: Exception do
      begin
        { The peer was told why the handshake ended by the server that refused
          it — a fatal protocol_version or handshake_failure alert, already in
          the socket send buffer — so this layer writes no alert of its own and
          rewriting or replacing that error would misreport the refusal.
          ResetAfterFailure drops the servers (freeing the key clones, the
          ephemeral (EC)DHE pairs and every secret of the failed handshake) and
          closes the socket; closing a socket does not retract bytes already
          queued, so the alert still reaches the peer. ReleaseSession never
          raises, so the original typed error — ETLS13Error or ETLS12Error from
          the layer-3 server, ETLSServerSocketError from this layer — is
          re-raised unchanged. }
        ResetAfterFailure;
        raise;
      end;
  end;
end;

procedure TTLSServerSession.Send(const AData: TBytes);
begin
  if FServer13 = nil then
    raise ETLSServerSocketError.Create(
      'server session: Send before the handshake completed; Accept has not '
      + 'run, failed, or the session is closed');
  { Delegation only: the server that completed the handshake owns the record
    framing, the write keys and the record counters, so this layer never
    touches the transport. TTLS13Server writes a TLS 1.3 connection itself
    (RFC 8446, 5.2) and delegates a fallback connection to the TLS 1.2 server
    that negotiated it (RFC 5246, 6.2.3). Protocol and transport failures of
    that server — a refused write (timeout, peer gone), a write after the peer
    sent close_notify, an exhausted record sequence number — propagate
    unchanged; a failed write leaves the connection unusable, and the caller
    closes it, which frees the socket and the key material. }
  FServer13.Send(AData);
end;

function TTLSServerSession.Recv(var ABuffer; ACount: LongInt): LongInt;
begin
  if FServer13 = nil then
    raise ETLSServerSocketError.Create(
      'server session: Recv before the handshake completed; Accept has not '
      + 'run, failed, or the session is closed');
  { The server that completed the handshake decrypts the records and keeps the
    plaintext a record carried beyond ACount for the next call, so the byte
    stream is delivered unchanged. A 0 return means end of stream — the peer
    sent close_notify, reached EOF, or the readiness wait of TimeoutMs expired;
    a timeout is reported as "nothing more to read" rather than an error, and
    the session state stays untouched so the caller may retry or close. A fatal
    alert from the peer, a record that fails AEAD authentication or an
    unexpected record type after the handshake propagate unchanged. }
  Result := FServer13.Recv(ABuffer, ACount);
end;

procedure TTLSServerSession.Shutdown;
begin
  if FServer13 = nil then
    Exit; { Nothing to shut down: no handshake ran, or the session is released. }
  try
    { close_notify is written by the server that completed the handshake, at
      the protection level it owns: an encrypted warning alert for TLS 1.3
      (RFC 8446, 6), a protected alert for a TLS 1.2 fallback (RFC 5246, 7.2.1)
      — so a peer that decrypted the channel sees a well-formed closure instead
      of a truncated stream. A connection whose handshake never completed has
      no write state, so no alert is sent. }
    FServer13.Shutdown;
  finally
    { The socket and the key material are released even when the alert could
      not be written; the transport error still reaches the caller through the
      finally, so the peer being unreachable never leaves a secret or a
      half-open socket behind. }
    ReleaseSession;
  end;
end;

procedure TTLSServerSession.Close;
begin
  { Silent closure, no close_notify: the peer has already gone away or the
    channel is not trusted enough to say goodbye on it (RFC 8446, 6,
    RFC 5246, 7.2.1). Nothing is written here, so there is no alert to preserve
    and no transport error worth reporting — a failure of the server-side close
    is swallowed rather than raised, because Close is the cleanup path and the
    socket and the key material must go away whatever the server objects do.
    The release runs even when that close raises, so Close never raises and is
    idempotent. }
  try
    if FServer13 <> nil then
      try
        FServer13.Close;
      except
        { Swallowed on purpose: this connection is being dropped, not
          negotiated, and the release below is what the caller asked for. }
      end;
  finally
    ReleaseSession;
  end;
end;

function TTLSServerSession.GetNegotiatedVersion:
  TTLSServerNegotiatedVersion;
begin
  if FServer13 = nil then
    Exit(snvNone);
  if FServer13.FallbackUsed then
    Exit(snvTLS12);
  if FServer13.HandshakeDone then
    Exit(snvTLS13);
  { Accept is running or the handshake was refused: no version yet. }
  Exit(snvNone);
end;

function TTLSServerSession.GetCipherSuite: TTLSCipherSuite;
begin
  { On the fallback path TTLS13Server keeps its own TLS 1.3 fields unset and
    only proxies the stream, so the suite comes from the TLS 1.2 server that
    actually negotiated it. 0 means no handshake has completed. }
  if FServer13 = nil then
    Exit(0);
  if FServer13.FallbackUsed and (FServer12 <> nil) then
    Exit(FServer12.CipherSuite);
  Exit(FServer13.CipherSuite);
end;

function TTLSServerSession.GetHandshakeDone: Boolean;
begin
  { TTLS13Server sets its completion flag from the fallback on the TLS 1.2
    path, so this covers both versions. }
  Result := (FServer13 <> nil) and FServer13.HandshakeDone;
end;

function TTLSServerSession.GetFallbackUsed: Boolean;
begin
  Result := (FServer13 <> nil) and FServer13.FallbackUsed;
end;
end.
