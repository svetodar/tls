{ SPDX-License-Identifier: Apache-2.0 }
unit test_tlsserversocket;
{ Tests for the server socket layer (layer 4, task 24 —
  docs/tasks/24-server-socket.md), stage S4 of docs/plan-server.md.

  The unit under test is src/tls.tlsserversocket.pas: the listener
  (TTLSTCPServerListener), the accepted-socket transport
  (TTLSServerSocketTransport) and the per-connection session
  (TTLSServerSession). Unlike the layer-3 server tests, which drive handshakes
  over paired memory transports, these tests run a handshake over a *real*
  loopback TCP socket: the listener binds a free port on 127.0.0.1, a worker
  thread accepts one connection and drives TTLSServerSession, and the library's
  own client connects to it from the main thread over
  tls.tlssocket.TTLSInetSocketTransport — tls.tls13.TTLS13Client for TLS 1.3 and
  tls.tls12.TTLS12Client for the TLS 1.2 fallback.

  Nothing here needs the openssl CLI: the server certificate and key are
  throwaway material built by e2e_support.BuildSelfSignedCertificate, exactly
  as the in-memory server tests do, and the client authenticates the chain
  against a trust store holding that certificate.

  Coverage of this file:
    - TLS 1.3 loopback handshakes with RSA (rsa_pss_rsae_sha256) and ECDSA
      (ecdsa_secp256r1_sha256) credentials: the version the session reports,
      cipher-suite agreement between the two sides, the SNI host, application
      data in both directions, a close_notify the client reads as a clean end
      of stream, and the server chain the client verified.
    - TLS 1.2 fallback over the same socket with both credentials: the
      library's TLS 1.2 client offers no supported_versions extension, so the
      session replays that recorded ClientHello to the TLS 1.2 fallback
      (RFC 8446, 4.2.1), reports snvTLS12 with FallbackUsed set, negotiates the
      AEAD suite the certificate can sign, and ends the stream with a protected
      close_notify (RFC 5246, 7.2.1).

    - certificate chains authenticated against the fixture CA store: the
      endpoint presents leaf + issuer (tests/fixtures/leaf_rsa.der with
      ca_rsa.der, and leaf_ec.der with ca_ec.der; the leaf keys come from
      `make fixtures` and the round skips when they are absent) while the
      client trusts only the CA, so a completed round means
      tls.certstore.VerifyChain chained the leaf to that CA through the entry
      the server sent — and a store holding the unrelated fixture CA must
      refuse the handshake.

    - refused handshakes: a TLS 1.3-only endpoint answers a ClientHello that
      offers no TLS 1.3 with a fatal protocol_version alert, an offer of CBC or
      static-RSA suites is refused by the TLS 1.2 fallback with a fatal
      handshake_failure alert, and a TLS 1.3 offer whose signature scheme the
      certificate cannot produce is refused the same way. Each refusal is read
      back from the wire as a plaintext alert record (tls.tls12.ReadTLSRecord),
      the session reports the typed error the refusing server raised, and the
      peer's end of the accepted socket ends — EOF or a reset — so the listener
      still serves the next connection and a refused round leaves no open socket
      behind. A client that vanishes before sending a ClientHello is closed the
      same way, without an alert because there is nothing on the wire to answer.

    - heap neutrality of a server session (`make leaktest`): a cycle of the
      completed TLS 1.3 and TLS 1.2-fallback rounds with both credential types
      plus every refused path, measured around the RTL heap status, so a key
      clone, an ephemeral pair, a session object or an accepted socket left
      behind shows up as live memory above the bound. }

{$mode objfpc}{$H+}

interface

uses
  SysUtils, fpcunit, testregistry, ssockets,
{$ifdef windows}
  { The select wait mirrors the raw winsock select/FD_* set used by
    tls.tlsserversocket; name the unit explicitly on Windows. }
  winsock2,
{$endif}
  tls.ec, tls.privkey, tls.rsa, tls.tls12, tls.tlsserversocket;

type
  { What one loopback round produced, on both sides. The round helper collects
    it instead of asserting, so each test method states its own expectations
    with the assertion methods of TTestCase and a failure names the side that
    broke. }
  TRoundOutcome = record
    { TCP connect and TLS handshake of the client. }
    Connected: Boolean;
    ClientError: string;
    ClientCipherSuite: TTLSCipherSuite;
    ChainCount: LongInt;
    LeafCommonName: string;
    { commonName of the last certificate the client received — the issuer entry
      of a multi-cert chain; '' when the chain has fewer than two entries. }
    IssuerCommonName: string;
    { What the server side saw. }
    ServerFailure: string;
    ServerVersion: TTLSServerNegotiatedVersion;
    ServerCipherSuite: TTLSCipherSuite;
    FallbackUsed: Boolean;
    Request: AnsiString;
    { Application data the client read, and the return value of its last Recv:
      0 is a close_notify or EOF, negative is a transport error. }
    Response: AnsiString;
    LastRecv: LongInt;
    { After a refused handshake: True when the peer's end of the client socket
      ended within PeerCloseWaitMs — EOF or a reset — i.e. the session closed
      the accepted socket instead of leaving it half-open. Meaningless on a
      completed round. }
    PeerClosedSocket: Boolean;
  end;

  { The client half of one loopback round behind one small abstract class, so
    the round helper is written once and a TLS 1.3 round differs from a TLS 1.2
    round only in which client drives the wire. A wrapper owns the TLS client
    object it wraps; the trust store it builds is only needed during the
    handshake and is released by the wrapper right after Connect. }
  TLoopbackClient = class
  public
    { Performs the handshake on an already connected socket, authenticating the
      server chain against a trust store holding ATrustDER. False — the
      handshake failed and ErrorText carries the reason. }
    function Handshake(ASocket: TInetSocket;
      const ATrustDER: TBytes): Boolean; virtual; abstract;
    { Why Handshake failed; '' after a completed handshake. }
    function ErrorText: string; virtual; abstract;
    { Sends RequestText over the encrypted channel. }
    procedure SendRequest; virtual; abstract;
    { Reads application data until the peer ends the stream; ALast is the
      return value of the last Recv — 0 is a close_notify or EOF. }
    function ReadUntilEnd(out ALast: LongInt): AnsiString; virtual; abstract;
    { The cipher suite the client negotiated. }
    function CipherSuite: TTLSCipherSuite; virtual; abstract;
    { How many certificates the client received. }
    function ChainCount: LongInt; virtual; abstract;
    { commonName of the leaf certificate the client received; '' when it got
      none. }
    function LeafCommonName: string; virtual; abstract;
    { commonName of the last certificate the client received — the issuer the
      server sent after the leaf; '' when the chain has fewer than two entries. }
    function IssuerCommonName: string; virtual; abstract;
    { Sends close_notify. }
    procedure Shutdown; virtual; abstract;
  end;
  { What a raw probe saw on the wire: the record the endpoint answered with and
    whether it closed the socket afterwards. A probe sends a ClientHello the
    library's own clients never send — an offer the endpoint must refuse — so
    the refusal is observed as raw record bytes rather than through a client
    that turns the alert into its own error text. }
  TRawProbeOutcome = record
    Connected: Boolean;
    { Why no record came back, or why the session refused. '' when the probe
      read a record. }
    ClientError: string;
    { True when a record arrived before the socket closed. }
    Answered: Boolean;
    RecordType: TTLSContentType;
    RecordVersion: Word;
    { The Alert decoded from an alert record; meaningless for any other type. }
    Alert: TTLSAlert;
    ServerFailure: string;
    PeerClosedSocket: Boolean;
  end;

  TTLSServerSocketTests = class(TTestCase)
  private
    { One full loopback round on an already-open listener: TCP-connect, start
      the server worker on the queued connection, run AClient's handshake from
      the main thread, exchange the request and the answer, then join the
      worker. Nothing is asserted here; the outcome record is what the test
      method checks. The helper owns AClient and frees it on every path.
      ASupportsTLS12 is handed to the session: False makes the endpoint TLS
      1.3-only, so a ClientHello that offers no TLS 1.3 is refused instead of
      served by the fallback. }
    function RunRoundOnListener(AListener: TTLSTCPServerListener;
      const AConfig: TTTLSServerConfig; const ACertDER: TBytes;
      AClient: TLoopbackClient; ASupportsTLS12: Boolean): TRoundOutcome;
    { One full loopback round on a listener this helper binds itself — the
      shape every completed test uses. Owns and frees AClient on every path. }
    function RunLoopbackRound(const AConfig: TTTLSServerConfig;
      const ACertDER: TBytes; AClient: TLoopbackClient): TRoundOutcome;
    { One refused round on an already-open listener: connect, send AHelloBody
      as a raw TLS 1.2 ClientHello record, read back the record the endpoint
      answers with, then join the worker. AHelloBody is the ClientHello message
      body; the record framing is tls.tls12's. ASupportsTLS12 decides whether a
      TLS 1.2 offer reaches the fallback or is refused outright. Nothing is
      asserted here. }
    function RunRawProbeOnListener(AListener: TTLSTCPServerListener;
      const AConfig: TTTLSServerConfig; const AHelloBody: TBytes;
      ASupportsTLS12: Boolean): TRawProbeOutcome;
    { A listener bound on a free loopback port, for rounds that run more than
      one connection on the same listener: the caller frees it. }
    function OpenLoopbackListener(out APort: Word): TTLSTCPServerListener;
    { One pass over the server-socket paths for the heap-neutrality check:
      completed TLS 1.3 and TLS 1.2-fallback rounds with both credential types,
      then the refused paths. The credentials are borrowed from the caller and
      stay alive across passes; every configuration, listener, worker thread,
      client wrapper and socket the pass takes is released before it returns, and
      it raises instead of asserting so no message string survives a pass. }
    procedure RunHeapNeutralCycle(const ARSAKey: TRSAKey;
      const AECKey: TECPrivateKey; const ARSACertDER, AECDCertDER: TBytes);
  published
    { --- TLS 1.3 over a real loopback socket --- }
    procedure TestTLS13LoopbackRSA;
    procedure TestTLS13LoopbackECDSA;
    { --- TLS 1.2 fallback over the same socket --- }
    procedure TestTLS12FallbackLoopbackRSA;
    procedure TestTLS12FallbackLoopbackECDSA;
    { --- certificate chains authenticated against the fixture CA store --- }
    procedure TestFixtureChainTLS13RSA;
    procedure TestFixtureChainTLS13ECDSA;
    procedure TestFixtureChainTLS12FallbackRSA;
    procedure TestFixtureChainUntrustedCARejected;
    { --- refused handshakes: an alert on the wire and no open socket --- }
    procedure TestTLS13OnlyEndpointRefusesTLS12Hello;
    procedure TestTLS13OnlyEndpointRefusesLibraryTLS12Client;
    procedure TestUnservableTLS12OfferSendsHandshakeFailureAlert;
    procedure TestTLS13UnusableSignatureSchemeRefused;
    procedure TestRefusedRoundClosesSocketAndListenerSurvives;
    procedure TestClientVanishesMidHandshakeClosesSocket;
    { --- heap neutrality of a server session (`make leaktest`) --- }
    procedure TestServerSessionNoLeak;
  end;

implementation

uses
  Classes, Sockets,
  e2e_support,
  { tls.ec, tls.rsa and tls.privkey are already in the interface uses clause,
    where the heap-cycle signature needs their key types. }
  tls.x509, tls.certstore,
  tls.tls13, tls.tlssocket
{$ifdef unix}
  { The select set helpers (fpFD_ZERO, fpFD_SET, fpFD_ISSET, fpselect) come
    from the unix BaseUnix unit; the sockets unit only carries fprecv there.
    On Windows the sockets unit provides FD_ZERO/FD_SET/FD_ISSET/select, so no
    extra unit is needed. }
  , BaseUnix
{$endif}
  ;

const
  { The listener binds the loopback address only: no test opens a port on an
    interface a host could reach from outside. }
  LoopbackBindHost = '127.0.0.1';

  { The SNI host_name the client sends and the host the endpoint is configured
    for. The certificate carries localhost in subject and subjectAltName, so
    the client's name check and the endpoint's Host agree. }
  SNIHost = 'localhost';

  { Readiness bound of one session. Generous enough that a handshake on a slow
    machine is never reported as a timeout, finite so a client that stops
    cannot hang the worker thread past the end of the test. 60 s rather than
    10 s: under the -gh heaptrc build of `make leaktest` every allocation is
    traced and the pure-Pascal TLS 1.3 handshake work (certificate verify,
    key schedule) can outlast 10 s, which made the server close the
    connection mid-handshake and every TLS 1.3 loopback test fail with a
    transport write error even though the handshake logic is sound. The
    bound only has to stay finite; no test depends on it firing. }
  SessionTimeoutMs = 60000;

  { Total budget for the TCP connect. The per-attempt bound e2e_support uses
    must stay at or above 1000 ms, because FPC 3.2.2 truncates a connect
    timeout to whole seconds (fcl-net/ssockets.pp, CheckSocketConnectTimeout) —
    see AGENTS.md. }
  LoopbackConnectTimeoutMs = 15000;

  { Budget for the EOF check after a refused handshake. The refusing server
    writes its alert and then closes the accepted socket, so the close lands
    milliseconds after the client read the alert; the bound only has to cover
    that ordering, and it is finite so a session that left the socket open
    fails the test instead of hanging it. }
  PeerCloseWaitMs = 5000;

  { A GET the client sends and the fixed answer the session writes back, the
    shape examples/https_server.pas serves. }
  RequestText = 'GET / HTTP/1.0'#13#10'Host: ' + SNIHost + #13#10 +
    'Connection: close'#13#10#13#10;
  ResponseText = 'HTTP/1.0 200 OK'#13#10'Content-Type: text/plain'#13#10 +
    'Content-Length: 5'#13#10#13#10'hello';

  { OID of the commonName attribute (RFC 5280, A.1), read from the leaf the
    client received. }
  OIDCommonName = '2.5.4.3';

{ ==================================================================== }
{ Helpers                                                              }
{ ==================================================================== }

{AnsiString to bytes, for application-data payloads.}
function StrBytes(const S: AnsiString): TBytes;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Length(S));
  for I := 1 to Length(S) do
    Result[I - 1] := Ord(S[I]);
end;

{Trust store holding ACertDER as its only root. The store takes ownership of
  the parsed certificate, like the in-memory server tests do.}
function TrustStoreForCertificate(const ACertDER: TBytes): TCertStore;
begin
  Result := TCertStore.Create;
  try
    Result.AddOwnedCert(ParseCertificate(ACertDER));
  except
    Result.Free;
    raise;
  end;
end;

const
  { The fixture PKI produced by tests/fixtures/gen_certs.sh (`make fixtures`):
    a self-signed CA and a localhost leaf signed by it, with SAN localhost and
    EKU serverAuth. The certificate DER is committed; the leaf keys are
    git-ignored, so the chain tests below skip when `make fixtures` has not been
    run. }
  FixtureRSACa = 'ca_rsa.der';
  FixtureRSALeaf = 'leaf_rsa.der';
  FixtureRSAKey = 'leaf_rsa.key';
  FixtureECCa = 'ca_ec.der';
  FixtureECLeaf = 'leaf_ec.der';
  FixtureECKey = 'leaf_ec.key';

  { The issuer commonNames gen_certs.sh writes into the two fixture CAs; a
    chain test reads them back from the last certificate the client received. }
  FixtureRSACaCN = 'TLS Test RSA CA';
  FixtureECCaCN = 'TLS Test EC CA';

{ Path of a fixture under tests/fixtures, '' when the file is not there. The
  runner runs from bin/, so the parent directory is tried first (the shape
  test_certverify.pas uses); the plain relative path covers a runner started
  from the repository root. }
function FixturePath(const AName: string): string;
var
  P: string;
begin
  P := ExtractFilePath(ParamStr(0)) + '..' + PathDelim + 'tests' + PathDelim +
    'fixtures' + PathDelim + AName;
  if FileExists(P) then
    Exit(P);
  P := 'tests' + PathDelim + 'fixtures' + PathDelim + AName;
  if FileExists(P) then
    Exit(P);
  Result := '';
end;

{ True when every named fixture exists. A missing one means the test skips
  rather than fails: the leaf keys are git-ignored and rebuilt by
  `make fixtures`. }
function FixturesAvailable(const ANames: array of string): Boolean;
var
  i: Integer;
begin
  for i := 0 to High(ANames) do
    if FixturePath(ANames[i]) = '' then
      Exit(False);
  Result := True;
end;

{ DER bytes of a fixture file; the caller owns the result. }
function LoadFixtureBytes(const AName: string): TBytes;
var
  Stream: TFileStream;
  Path: string;
begin
  Result := nil;
  Path := FixturePath(AName);
  if Path = '' then
    raise Exception.Create('test_tlsserversocket: fixture ' + AName +
      ' is missing');
  Stream := TFileStream.Create(Path, fmOpenRead);
  try
    SetLength(Result, Stream.Size);
    if Stream.Size > 0 then
      Stream.ReadBuffer(Result[0], Stream.Size);
  finally
    Stream.Free;
  end;
end;

{ Whole fixture file as text, for a PEM key block. }
function LoadFixtureText(const AName: string): RawByteString;
var
  Stream: TFileStream;
  Path: string;
begin
  Result := '';
  Path := FixturePath(AName);
  if Path = '' then
    raise Exception.Create('test_tlsserversocket: fixture ' + AName +
      ' is missing');
  Stream := TFileStream.Create(Path, fmOpenRead);
  try
    SetLength(Result, Stream.Size);
    if Stream.Size > 0 then
      Stream.ReadBuffer(Result[1], Stream.Size);
  finally
    Stream.Free;
  end;
end;

{ A fixture private key read through tls.privkey (task 21): the PEM header
  decides the parser, exactly as examples/https_server.pas does. The returned
  key is owned by the caller and must outlive every configuration that borrows
  it, because TTLSServerSession clones it per connection. }
function LoadFixtureRSAKey(const AName: string): TRSAKey;
var
  Blob: TKeyBlob;
begin
  Blob := SplitPEMKey(LoadFixtureText(AName));
  case Blob.Format of
    pfPKCS1: Result := ParsePKCS1PrivateKey(Blob.DER);
    pfPKCS8: Result := ParsePKCS8RSAPrivateKey(Blob.DER);
  else
    raise Exception.Create('test_tlsserversocket: ' + AName + ' holds a ' +
      PrivateKeyFormatName(Blob.Format) + ' key, not an RSA key');
  end;
end;

{ The same for an EC key: SEC1 ("EC PRIVATE KEY") or PKCS#8 ("PRIVATE KEY"),
  wrapped in a TECPrivateKey that takes ownership of the curve and the pair. }
function LoadFixtureECKey(const AName: string): TECPrivateKey;
var
  Blob: TKeyBlob;
  Curve: TECCurve;
  Pair: TECKeypair;
begin
  Blob := SplitPEMKey(LoadFixtureText(AName));
  case Blob.Format of
    pfSEC1:
      begin
        Pair := ParseSEC1ECPrivateKey(Blob.DER, Curve);
        Result := TECPrivateKey.Create(Curve, Pair);
      end;
    pfPKCS8:
      begin
        Pair := ParsePKCS8ECPrivateKey(Blob.DER, Curve);
        Result := TECPrivateKey.Create(Curve, Pair);
      end;
  else
    raise Exception.Create('test_tlsserversocket: ' + AName + ' holds a ' +
      PrivateKeyFormatName(Blob.Format) + ' key, not an EC key');
  end;
end;

{ Configuration presenting a two-entry chain — leaf first, its issuer second —
  for SNIHost, with the caller-owned key borrowed. This is the shape a real
  deployment serves and the shape the client has to chain to its trust store. }
function MakeChainConfig(const ALeafDER, AIssuerDER: TBytes;
  const AKey: TRSAKey): TTTLSServerConfig; overload;
begin
  Result.Certificates := nil;
  Result.ALPN := nil;
  Result.Host := '';
  Result.RSAKey := nil;
  Result.ECKey := nil;
  SetLength(Result.Certificates, 2);
  Result.Certificates[0].Data := ALeafDER;
  Result.Certificates[1].Data := AIssuerDER;
  Result.RSAKey := AKey;
  Result.Host := SNIHost;
end;

function MakeChainConfig(const ALeafDER, AIssuerDER: TBytes;
  const AKey: TECPrivateKey): TTTLSServerConfig; overload;
begin
  Result.Certificates := nil;
  Result.ALPN := nil;
  Result.Host := '';
  Result.RSAKey := nil;
  Result.ECKey := nil;
  SetLength(Result.Certificates, 2);
  Result.Certificates[0].Data := ALeafDER;
  Result.Certificates[1].Data := AIssuerDER;
  Result.ECKey := AKey;
  Result.Host := SNIHost;
end;

{ One accepted connection, driven by the worker thread: accept, handshake
  through TTLSServerSession, read the request, write the answer and shut down.
  The thread reports a failure in Failure instead of raising across the thread
  boundary, so a refused handshake fails the test with a message rather than
  killing the runner. }
type
  TLoopbackServerThread = class(TThread)
  private
    FListener: TTLSTCPServerListener;
    { Configuration copy: the certificate chain and the ALPN list are managed
      dynamic arrays, so the assignment gives the thread its own copy; the key
      fields stay borrowed references owned by the test, which keeps them alive
      until the thread has been joined. }
    FConfig: TTTLSServerConfig;
    FTimeoutMs: LongInt;
    { Passed straight to the session: False makes this connection TLS 1.3-only,
      which is what turns a TLS 1.2 offer into a refusal. }
    FSupportsTLS12: Boolean;
    FFailure: string;
    FNegotiated: TTLSServerNegotiatedVersion;
    FCipherSuite: TTLSCipherSuite;
    FFallbackUsed: Boolean;
    FRequest: AnsiString;
  public
    constructor Create(AListener: TTLSTCPServerListener;
      const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt;
      ASupportsTLS12: Boolean = True);
    procedure Execute; override;
    property Failure: string read FFailure;
    property NegotiatedVersion: TTLSServerNegotiatedVersion
      read FNegotiated;
    property CipherSuite: TTLSCipherSuite read FCipherSuite;
    property FallbackUsed: Boolean read FFallbackUsed;
    property Request: AnsiString read FRequest;
  end;

constructor TLoopbackServerThread.Create(AListener: TTLSTCPServerListener;
  const AConfig: TTTLSServerConfig; ATimeoutMs: LongInt;
  ASupportsTLS12: Boolean);
begin
  inherited Create(False);
  FListener := AListener;
  FConfig := AConfig;
  FTimeoutMs := ATimeoutMs;
  FSupportsTLS12 := ASupportsTLS12;
  FFailure := '';
  FNegotiated := snvNone;
  FCipherSuite := 0;
  FFallbackUsed := False;
  FRequest := '';
end;

procedure TLoopbackServerThread.Execute;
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
      { Set before Accept: SupportsTLS12 decides whether a TLS 1.2 fallback
        server exists for this connection, and the session refuses the change
        once the handshake has started. }
      Session.SupportsTLS12 := FSupportsTLS12;
      { Accept takes ownership of the accepted stream: once the transport is
        built it closes the socket on every path, a refused handshake included.
        The two refusals that never touch the transport — a nil stream and a
        cleared configuration — cannot happen here, so the thread must not free
        the stream itself: doing that after a failed Accept would double-free
        the socket the session already closed. }
      Session.Accept(Stream);
      FNegotiated := Session.NegotiatedVersion;
      FCipherSuite := Session.CipherSuite;
      FFallbackUsed := Session.FallbackUsed;
      { Read until the header block ends or the peer stops. A client that goes
        silent ends at TimeoutMs with 0, not with a hang. }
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
      Session.Send(StrBytes(ResponseText));
      { close_notify first, then the release: the client must see a clean end
        of stream, and ReleaseSession frees the key clones, the ephemeral pair
        and the accepted socket. }
      Session.Shutdown;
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

{ Establishes the TCP connection to 127.0.0.1:APort. The connect runs before
  the worker thread is started, so the listener always has a queued connection
  and never blocks in accept(): a connect that never gets through fails the
  test instead of hanging the join. }
function ConnectOverLoopback(APort: Word; out ASocket: TInetSocket;
  out AError: string): Boolean;
var
  LastErr: string;
begin
  { ConnectLocal already connects: TInetSocket.Create(host, port, timeout)
    calls Connect itself with the bounded per-attempt timeout e2e_support
    sets (fcl-net ssockets.pp). Calling Connect again on the connected
    socket fails at once on Windows (connect() on a connected stream
    socket), which is what used to make every test here report
    "Connect to 127.0.0.1:<port> failed". }
  Result := False;
  ASocket := nil;
  AError := '';
  ASocket := ConnectLocal(APort, LoopbackConnectTimeoutMs, LastErr);
  if ASocket = nil then
  begin
    AError := 'loopback connect failed: ' + LastErr;
    Exit;
  end;
  Result := True;
end;

{ Whether the peer's end of ASocket is gone within ATimeoutMs: select reports it
  readable and recv then says the connection ended. A session released after a
  refused handshake frees the accepted socket (TTLSServerSession.ReleaseSession),
  so a refused round must end that way; data still pending, or the socket
  stays unreadable past the wait, means the connection was left open. Two
  endings prove the peer closed: recv returning 0 (EOF, a clean FIN) and recv
  failing with a reset or a broken pipe — the kernel sends RST instead of FIN
  when the server closes with bytes it never read still in its buffer, which is
  what a TLS 1.3 client in compatibility mode leaves behind (the compatibility
  change_cipher_spec after the ClientHello is never consumed by a refused
  handshake). The check runs while the client's own socket is still open, so
  either ending is the peer's close rather than our own shutdown. }
function PeerClosedSocket(ASocket: TInetSocket; ATimeoutMs: LongInt): Boolean;
var
  FD: LongInt;
  ReadySet: TFDSet;
  SetPtr: PFDSet;
  TV: TTimeVal;
  Ret: Integer;
  Buf: array[0..15] of Byte;
  Got: LongInt;
begin
  Result := False;
  if ASocket = nil then
    Exit;
  FD := LongInt(ASocket.Handle);
  if FD < 0 then
    Exit;
  TV.tv_sec := ATimeoutMs div 1000;
  TV.tv_usec := (ATimeoutMs mod 1000) * 1000;
{$ifdef unix}
  fpFD_ZERO(ReadySet);
  if fpFD_SET(FD, ReadySet) <> 0 then
    Exit;
  SetPtr := @ReadySet;
  Ret := fpselect(FD + 1, SetPtr, nil, nil, @TV);
  if (Ret <= 0) or (fpFD_ISSET(FD, ReadySet) = 0) then
    Exit;
{$else}
  FD_ZERO(ReadySet);
  FD_SET(FD, ReadySet);
  SetPtr := @ReadySet;
  Ret := select(FD + 1, SetPtr, nil, nil, @TV);
  { winsock2's FD_ISSET returns Boolean, baseunix's fpFD_ISSET an Integer. }
  if (Ret <= 0) or (not FD_ISSET(FD, ReadySet)) then
    Exit;
{$endif}
  { Readable with nothing to read is EOF: the peer sent a FIN. Readable with a
    reset is the same close seen through an RST. Bytes still pending is a server
    that has something left to say, so it is not a close. }
  Got := fprecv(ASocket.Handle, @Buf[0], SizeOf(Buf), 0);
{$ifdef unix}
  Result := (Got = 0) or
    ((Got < 0) and ((SocketError = ESysECONNRESET) or
      (SocketError = ESysEPIPE)));
{$else}
  { Winsock reports a peer that is gone as an error (WSAECONNRESET) rather than
    as EOF; this socket is ours and still open, so any non-positive recv means
    the connection ended. }
  Result := Got <= 0;
{$endif}
end;

{ ==================================================================== }
{ Client wrappers                                                      }
{ ==================================================================== }

{ The library's TLS 1.3 client behind TLoopbackClient: tls.tls13.TTLS13Client
  over tls.tlssocket.TTLSInetSocketTransport, offering TLS 1.3 in
  supported_versions and SNI localhost. }
type
  TTLS13LoopbackClient = class(TLoopbackClient)
  private
    FClient: TTLS13Client;
    FError: string;
    { Empty — the library's default schemes. A non-empty list replaces them in
      the ClientHello, which is how a test offers a signature scheme the
      endpoint's certificate cannot produce. }
    FSignatureSchemes: TTLSSignatureSchemes;
  public
    destructor Destroy; override;
    function Handshake(ASocket: TInetSocket;
      const ATrustDER: TBytes): Boolean; override;
    function ErrorText: string; override;
    procedure SendRequest; override;
    function ReadUntilEnd(out ALast: LongInt): AnsiString; override;
    function CipherSuite: TTLSCipherSuite; override;
    function ChainCount: LongInt; override;
    function LeafCommonName: string; override;
    function IssuerCommonName: string; override;
    procedure Shutdown; override;
    { Signature schemes to advertise instead of the defaults; set before
      Handshake. }
    property SignatureSchemes: TTLSSignatureSchemes read FSignatureSchemes
      write FSignatureSchemes;
  end;

destructor TTLS13LoopbackClient.Destroy;
begin
  FClient.Free;
  inherited Destroy;
end;

function TTLS13LoopbackClient.Handshake(ASocket: TInetSocket;
  const ATrustDER: TBytes): Boolean;
var
  Store: TCertStore;
  Options: TTLS13ClientHelloOptions;
  Transport: TTLSInetSocketTransport;
begin
  Result := False;
  FError := '';
  Store := nil;
  FClient := TTLS13Client.Create;
  try
    { The client borrows the trust store — it is needed only during Connect —
      so the wrapper releases it afterwards. }
    if ATrustDER <> nil then
      Store := TrustStoreForCertificate(ATrustDER);
    FClient.TrustStore := Store;
    Options := DefaultTLS13ClientHelloOptions;
    Options.ServerName := SNIHost;
    { A non-empty override replaces the default schemes, so a test can offer a
      CertificateVerify scheme the endpoint's key cannot produce. }
    if FSignatureSchemes <> nil then
      Options.SignatureSchemes := FSignatureSchemes;
    FClient.Options := Options;
    { The transport bypasses the socket's own handler and talks to the file
      descriptor, so the client sees exactly the bytes on the wire. }
    Transport := TTLSInetSocketTransport.Create(ASocket);
    FClient.Connect(Transport);
    FClient.TrustStore := nil;
    Result := True;
  except
    on E: Exception do
    begin
      FError := E.ClassName + ': ' + E.Message;
      FClient.TrustStore := nil;
      FreeAndNil(FClient);
    end;
  end;
  Store.Free;
end;

function TTLS13LoopbackClient.ErrorText: string;
begin
  Result := FError;
end;

procedure TTLS13LoopbackClient.SendRequest;
begin
  FClient.Send(StrBytes(RequestText));
end;

function TTLS13LoopbackClient.ReadUntilEnd(out ALast: LongInt): AnsiString;
var
  Buf: array[0..8191] of Byte;
  N: LongInt;
begin
  Result := '';
  ALast := 0;
  repeat
    N := FClient.Recv(Buf[0], SizeOf(Buf));
    if N <= 0 then
      Break;
    SetLength(Result, Length(Result) + N);
    Move(Buf[0], Result[Length(Result) - N + 1], N);
  until False;
  ALast := N;
end;

function TTLS13LoopbackClient.CipherSuite: TTLSCipherSuite;
begin
  Result := FClient.CipherSuite;
end;

function TTLS13LoopbackClient.ChainCount: LongInt;
begin
  if FClient.CertChain = nil then
    Result := 0
  else
    Result := FClient.CertChain.Count;
end;

function TTLS13LoopbackClient.LeafCommonName: string;
begin
  Result := '';
  if (FClient.CertChain <> nil) and (FClient.CertChain.Leaf <> nil) then
    Result := FClient.CertChain.Leaf.Subject.GetByOID(OIDCommonName);
end;

function TTLS13LoopbackClient.IssuerCommonName: string;
begin
  Result := '';
  if (FClient.CertChain <> nil) and (FClient.CertChain.Count > 1) then
    Result := FClient.CertChain.Cert(FClient.CertChain.Count - 1).Subject.
      GetByOID(OIDCommonName);
end;

procedure TTLS13LoopbackClient.Shutdown;
begin
  FClient.Shutdown;
end;

{ The library's TLS 1.2 client behind TLoopbackClient, over the same socket
  transport. Its ClientHello carries legacy version 0x0303 and no
  supported_versions extension — exactly the offer that makes TTLS13Server
  replay the recorded ClientHello to the TLS 1.2 fallback (RFC 8446, 4.2.1),
  so driving this wrapper against TTLSServerSession is the loopback test of the
  downgrade path. }
type
  TTLS12LoopbackClient = class(TLoopbackClient)
  private
    FClient: TTLS12Client;
    FError: string;
  public
    destructor Destroy; override;
    function Handshake(ASocket: TInetSocket;
      const ATrustDER: TBytes): Boolean; override;
    function ErrorText: string; override;
    procedure SendRequest; override;
    function ReadUntilEnd(out ALast: LongInt): AnsiString; override;
    function CipherSuite: TTLSCipherSuite; override;
    function ChainCount: LongInt; override;
    function LeafCommonName: string; override;
    function IssuerCommonName: string; override;
    procedure Shutdown; override;
  end;

destructor TTLS12LoopbackClient.Destroy;
begin
  FClient.Free;
  inherited Destroy;
end;

function TTLS12LoopbackClient.Handshake(ASocket: TInetSocket;
  const ATrustDER: TBytes): Boolean;
var
  Store: TCertStore;
  Options: TTLSClientHelloOptions;
  Transport: TTLSInetSocketTransport;
begin
  Result := False;
  FError := '';
  Store := nil;
  FClient := TTLS12Client.Create;
  try
    { The same trust-store handling as the TLS 1.3 wrapper: borrowed during
      Connect, released afterwards. The default options are the library's own
      offer — ECDHE/DHE + AEAD suites, P-256/P-384 groups, PKCS#1 v1.5 RSA and
      ECDSA signature schemes, extended_master_secret and renegotiation_info —
      with SNI added, so the fallback negotiates against what our client really
      sends rather than a hand-written ClientHello. }
    if ATrustDER <> nil then
      Store := TrustStoreForCertificate(ATrustDER);
    FClient.TrustStore := Store;
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := SNIHost;
    FClient.Options := Options;
    Transport := TTLSInetSocketTransport.Create(ASocket);
    FClient.Connect(Transport);
    FClient.TrustStore := nil;
    Result := True;
  except
    on E: Exception do
    begin
      FError := E.ClassName + ': ' + E.Message;
      FClient.TrustStore := nil;
      FreeAndNil(FClient);
    end;
  end;
  Store.Free;
end;

function TTLS12LoopbackClient.ErrorText: string;
begin
  Result := FError;
end;

procedure TTLS12LoopbackClient.SendRequest;
begin
  FClient.Send(StrBytes(RequestText));
end;

function TTLS12LoopbackClient.ReadUntilEnd(out ALast: LongInt): AnsiString;
var
  Buf: array[0..8191] of Byte;
  N: LongInt;
begin
  Result := '';
  ALast := 0;
  repeat
    N := FClient.Recv(Buf[0], SizeOf(Buf));
    if N <= 0 then
      Break;
    SetLength(Result, Length(Result) + N);
    Move(Buf[0], Result[Length(Result) - N + 1], N);
  until False;
  ALast := N;
end;

function TTLS12LoopbackClient.CipherSuite: TTLSCipherSuite;
begin
  Result := FClient.CipherSuite;
end;

function TTLS12LoopbackClient.ChainCount: LongInt;
begin
  if FClient.CertChain = nil then
    Result := 0
  else
    Result := FClient.CertChain.Count;
end;

function TTLS12LoopbackClient.LeafCommonName: string;
begin
  Result := '';
  if (FClient.CertChain <> nil) and (FClient.CertChain.Leaf <> nil) then
    Result := FClient.CertChain.Leaf.Subject.GetByOID(OIDCommonName);
end;

function TTLS12LoopbackClient.IssuerCommonName: string;
begin
  Result := '';
  if (FClient.CertChain <> nil) and (FClient.CertChain.Count > 1) then
    Result := FClient.CertChain.Cert(FClient.CertChain.Count - 1).Subject.
      GetByOID(OIDCommonName);
end;

procedure TTLS12LoopbackClient.Shutdown;
begin
  FClient.Shutdown;
end;

{ A configuration with throwaway self-signed credentials for localhost: the
  certificate is CA:TRUE, so the client can use it as a trust anchor and check
  the handshake signature with the key it publishes — the same shape the
  in-memory server tests use. ACertDER is the DER the caller also puts in the
  trust store. The key stays owned by the caller, because TTLSServerSession
  clones it per connection; the configuration only borrows it. }
function MakeLoopbackConfig(const ACertDER: TBytes; const AKey: TRSAKey):
  TTTLSServerConfig;
begin
  { Every managed field is assigned explicitly, so the result record is
    initialized rather than left as stack garbage; the key fields are nil
    until the caller's key is borrowed below. }
  Result.Certificates := nil;
  Result.ALPN := nil;
  Result.Host := '';
  Result.RSAKey := nil;
  Result.ECKey := nil;
  SetLength(Result.Certificates, 1);
  Result.Certificates[0].Data := ACertDER;
  Result.RSAKey := AKey;
  Result.Host := SNIHost;
end;

function MakeLoopbackConfig(const ACertDER: TBytes;
  const AKey: TECPrivateKey): TTTLSServerConfig;
begin
  { The same explicit initialization as the RSA overload: the record's managed
    fields are assigned, the ECDSA key is borrowed below. }
  Result.Certificates := nil;
  Result.ALPN := nil;
  Result.Host := '';
  Result.RSAKey := nil;
  Result.ECKey := nil;
  SetLength(Result.Certificates, 1);
  Result.Certificates[0].Data := ACertDER;
  Result.ECKey := AKey;
  Result.Host := SNIHost;
end;

{ A listener bound on a free loopback port. Rounds that run more than one
  connection on the same listener use this, because "a refused handshake leaves
  no open socket" is only visible when the accept loop goes on serving. }
function TTLSServerSocketTests.OpenLoopbackListener(out APort: Word):
  TTLSTCPServerListener;
begin
  APort := FindFreeLocalPort;
  Result := TTLSTCPServerListener.Create(LoopbackBindHost, APort);
  Result.Open;
end;

function TTLSServerSocketTests.RunRoundOnListener(
  AListener: TTLSTCPServerListener; const AConfig: TTTLSServerConfig;
  const ACertDER: TBytes; AClient: TLoopbackClient;
  ASupportsTLS12: Boolean): TRoundOutcome;
var
  Worker: TLoopbackServerThread;
  Socket: TInetSocket;
begin
  Result.Connected := False;
  Result.ClientError := '';
  Result.ClientCipherSuite := 0;
  Result.ChainCount := -1;
  Result.LeafCommonName := '';
  Result.IssuerCommonName := '';
  Result.ServerFailure := '';
  Result.ServerVersion := snvNone;
  Result.ServerCipherSuite := 0;
  Result.FallbackUsed := False;
  Result.Request := '';
  Result.Response := '';
  Result.LastRecv := 0;
  Result.PeerClosedSocket := False;

  Worker := nil;
  Socket := nil;
  try
    Result.Connected := ConnectOverLoopback(AListener.Port, Socket,
      Result.ClientError);
    if Result.Connected then
    begin
      { The connection is already queued, so the worker accepts at once and
        runs the server side of the handshake concurrently with the client. }
      Worker := TLoopbackServerThread.Create(AListener, AConfig,
        SessionTimeoutMs, ASupportsTLS12);
      { Which TLS version the client speaks is the wrapper's choice; the round
        itself is identical for TLS 1.3 and for the TLS 1.2 fallback. }
      Result.Connected := AClient.Handshake(Socket, ACertDER);
      Result.ClientError := AClient.ErrorText;
      if Result.Connected then
      begin
        { Send is a procedure: the record framing and the byte count are the
          client's business. That the request arrived whole is asserted by the
          test method through Outcome.Request. }
        AClient.SendRequest;
        Result.Response := AClient.ReadUntilEnd(Result.LastRecv);
        Result.ClientCipherSuite := AClient.CipherSuite;
        Result.ChainCount := AClient.ChainCount;
        Result.LeafCommonName := AClient.LeafCommonName;
        { The last chain entry is the issuer the server sent; a chain test
          checks it against the fixture CA. }
        Result.IssuerCommonName := AClient.IssuerCommonName;
        AClient.Shutdown;
      end;
      if not Result.Connected then
      begin
        { The EOF check runs while the client's socket is still open, so a
          readable-and-empty socket is the peer's close rather than our own
          shutdown. Closing the socket afterwards then makes the session see
          EOF instead of sitting until its readiness timeout, so a refusal
          round costs a round trip rather than TimeoutMs. }
        Result.PeerClosedSocket := PeerClosedSocket(Socket, PeerCloseWaitMs);
        FreeAndNil(Socket);
      end;
      { Join before reading the worker's results: after Free the object is
        gone, so the outcome fields are copied here. }
      Worker.WaitFor;
      Result.ServerFailure := Worker.Failure;
      Result.ServerVersion := Worker.NegotiatedVersion;
      Result.ServerCipherSuite := Worker.CipherSuite;
      Result.FallbackUsed := Worker.FallbackUsed;
      Result.Request := Worker.Request;
    end;
  finally
    Worker.Free;
    { The helper owns the wrapper the caller handed it, so the TLS client and
      the transport it built are released here on every path. }
    AClient.Free;
    Socket.Free;
  end;
end;

function TTLSServerSocketTests.RunLoopbackRound(
  const AConfig: TTTLSServerConfig; const ACertDER: TBytes;
  AClient: TLoopbackClient): TRoundOutcome;
var
  Port: Word;
  Listener: TTLSTCPServerListener;
begin
  Listener := OpenLoopbackListener(Port);
  try
    AssertTrue('listener is listening on port ' + IntToStr(Port),
      Listener.Listening);
    Result := RunRoundOnListener(Listener, AConfig, ACertDER, AClient, True);
  finally
    Listener.Close;
    Listener.Free;
  end;
end;

function TTLSServerSocketTests.RunRawProbeOnListener(
  AListener: TTLSTCPServerListener; const AConfig: TTTLSServerConfig;
  const AHelloBody: TBytes; ASupportsTLS12: Boolean): TRawProbeOutcome;
var
  Worker: TLoopbackServerThread;
  Socket: TInetSocket;
  Transport: ITLSTransport;
  Rec: TTLSRecord;
begin
  Result.Connected := False;
  Result.ClientError := '';
  Result.Answered := False;
  Result.RecordType := ctAlert;
  Result.RecordVersion := 0;
  Result.Alert.Level := alFatal;
  Result.Alert.Description := adCloseNotify;
  Result.ServerFailure := '';
  Result.PeerClosedSocket := False;

  Worker := nil;
  Socket := nil;
  Transport := nil;
  try
    Result.Connected := ConnectOverLoopback(AListener.Port, Socket,
      Result.ClientError);
    if Result.Connected then
    begin
      Worker := TLoopbackServerThread.Create(AListener, AConfig,
        SessionTimeoutMs, ASupportsTLS12);
      { The probe drives the wire itself: tls.tls12's record layer writes the
        ClientHello and reads back the record the endpoint answers with, so a
        refusal is seen as alert bytes on the socket rather than as a client's
        error text. }
      Transport := TTLSInetSocketTransport.Create(Socket);
      try
        WriteTLSHandshakeMessage(Transport, htClientHello, AHelloBody);
        Rec := ReadTLSRecord(Transport);
        Result.Answered := True;
        Result.RecordType := Rec.ContentType;
        Result.RecordVersion := Rec.Version;
        if Rec.ContentType = ctAlert then
          Result.Alert := DecodeTLSAlert(Rec.Fragment);
      except
        on E: Exception do
          Result.ClientError := E.ClassName + ': ' + E.Message;
      end;
      { RFC 5246, 7.2 and RFC 8446, 6: a fatal alert is the last record of the
        connection, so EOF immediately after it is the clean close the session
        owes; anything else means the socket stayed open. }
      Result.PeerClosedSocket := PeerClosedSocket(Socket, PeerCloseWaitMs);
      FreeAndNil(Socket);
      Worker.WaitFor;
      Result.ServerFailure := Worker.Failure;
    end;
  finally
    Worker.Free;
    { The transport borrows the socket, so it is dropped before the socket is
      freed and never outlives the descriptor it reads. }
    Transport := nil;
    Socket.Free;
  end;
end;

{ ==================================================================== }
{ Tests                                                                }
{ ==================================================================== }

{ TLS 1.3 over a real loopback socket with an RSA credential: the session
  reports a TLS 1.3 handshake with no fallback, both sides agree on
  TLS_AES_128_GCM_SHA256, the client verifies the chain against the trust
  store, the request reaches the server, the answer reaches the client, and the
  server's close_notify is a clean end of stream. A 1024-bit key keeps the round
  fast and is still long enough for rsa_pss_rsae_sha256 with a 32-byte salt
  (RFC 8017, 9.1.1). }
procedure TTLSServerSocketTests.TestTLS13LoopbackRSA;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Outcome := RunLoopbackRound(Config, CertDER, TTLS13LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('client handshake over loopback: ' + Outcome.ClientError,
      Outcome.Connected);
    AssertEquals('the server session reported no failure', '',
      Outcome.ServerFailure);
    AssertTrue('the session negotiated TLS 1.3',
      Outcome.ServerVersion = snvTLS13);
    AssertTrue('no TLS 1.2 fallback was used', not Outcome.FallbackUsed);
    AssertEquals('client cipher suite', TLS13CipherAES128GCMSHA256,
      Outcome.ClientCipherSuite);
    AssertEquals('server cipher suite agrees with the client',
      Outcome.ClientCipherSuite, Outcome.ServerCipherSuite);
    AssertEquals('the client received one certificate', 1, Outcome.ChainCount);
    AssertEquals('the leaf is issued for localhost', SNIHost,
      Outcome.LeafCommonName);
    AssertTrue('the request reached the server',
      Pos('GET / HTTP/1.0', Outcome.Request) = 1);
    AssertTrue('the request carried the SNI host',
      Pos('Host: ' + SNIHost, Outcome.Request) > 0);
    AssertTrue('the answer reached the client: ' + Outcome.Response,
      Pos('HTTP/1.0 200 OK', Outcome.Response) = 1);
    AssertTrue('the answer body was delivered',
      Pos('hello', Outcome.Response) > 0);
    AssertEquals('the server closed with close_notify, not EOF or an error',
      0, Outcome.LastRecv);
  finally
    Key.Free;
  end;
end;

{ TLS 1.3 over the same loopback socket with an ECDSA credential on P-256:
  CertificateVerify is signed with ecdsa_secp256r1_sha256 and verified by the
  client's own verifier during Connect, so a completed handshake is evidence
  that both the signature and the chain checked out. }
procedure TTLSServerSocketTests.TestTLS13LoopbackECDSA;
var
  { One P-256 curve object: TECPrivateKey.Create takes ownership of it and
    GenerateKeyPair borrows the same curve. A second CurveP256 call would hand
    out a fresh curve that nobody owns — see tests/test_tls12server.pas. }
  Curve: TECCurve;
  Key: TECPrivateKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  Curve := CurveP256;
  Key := TECPrivateKey.Create(Curve, GenerateKeyPair(Curve));
  try
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Outcome := RunLoopbackRound(Config, CertDER, TTLS13LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('client handshake over loopback: ' + Outcome.ClientError,
      Outcome.Connected);
    AssertEquals('the server session reported no failure', '',
      Outcome.ServerFailure);
    AssertTrue('the session negotiated TLS 1.3',
      Outcome.ServerVersion = snvTLS13);
    AssertTrue('no TLS 1.2 fallback was used', not Outcome.FallbackUsed);
    AssertEquals('client cipher suite', TLS13CipherAES128GCMSHA256,
      Outcome.ClientCipherSuite);
    AssertEquals('server cipher suite agrees with the client',
      Outcome.ClientCipherSuite, Outcome.ServerCipherSuite);
    AssertEquals('the client received one certificate', 1, Outcome.ChainCount);
    AssertEquals('the leaf is issued for localhost', SNIHost,
      Outcome.LeafCommonName);
    AssertTrue('the request reached the server',
      Pos('GET / HTTP/1.0', Outcome.Request) = 1);
    AssertTrue('the answer reached the client: ' + Outcome.Response,
      Pos('HTTP/1.0 200 OK', Outcome.Response) = 1);
    AssertEquals('the server closed with close_notify, not EOF or an error',
      0, Outcome.LastRecv);
  finally
    Key.Free;
  end;
end;

{ TLS 1.2 fallback over the same loopback socket with an RSA credential: the
  library's TLS 1.2 client sends no supported_versions extension, so
  TTLS13Server declines TLS 1.3 and replays the recorded ClientHello unchanged
  to the TLS 1.2 fallback (RFC 8446, 4.2.1). The session reports snvTLS12 with
  FallbackUsed set, both sides agree on TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 —
  the first suite of the server preference list an RSA certificate can sign —
  the client verifies the chain and the ServerKeyExchange signature with the key
  the certificate publishes, application data flows both ways, and the fallback
  ends the stream with a protected close_notify (RFC 5246, 7.2.1). The fallback
  does not weaken the TLS 1.3 path: a client that offers 0x0304 still gets TLS
  1.3, which the two TLS 1.3 tests above prove on the same listener. }
procedure TTLSServerSocketTests.TestTLS12FallbackLoopbackRSA;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Outcome := RunLoopbackRound(Config, CertDER, TTLS12LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('client handshake over loopback: ' + Outcome.ClientError,
      Outcome.Connected);
    AssertEquals('the fallback handshake reported no failure', '',
      Outcome.ServerFailure);
    AssertTrue('the session negotiated TLS 1.2 through the fallback',
      Outcome.ServerVersion = snvTLS12);
    AssertTrue('the session says the downgrade was used', Outcome.FallbackUsed);
    AssertEquals('client cipher suite', TLSCipherECDHE_RSA_AES128GCM_SHA256,
      Outcome.ClientCipherSuite);
    AssertEquals('server cipher suite agrees with the client',
      Outcome.ClientCipherSuite, Outcome.ServerCipherSuite);
    AssertEquals('the client received one certificate', 1, Outcome.ChainCount);
    AssertEquals('the leaf is issued for localhost', SNIHost,
      Outcome.LeafCommonName);
    AssertTrue('the request reached the server',
      Pos('GET / HTTP/1.0', Outcome.Request) = 1);
    AssertTrue('the request carried the SNI host',
      Pos('Host: ' + SNIHost, Outcome.Request) > 0);
    AssertTrue('the answer reached the client: ' + Outcome.Response,
      Pos('HTTP/1.0 200 OK', Outcome.Response) = 1);
    AssertTrue('the answer body was delivered',
      Pos('hello', Outcome.Response) > 0);
    AssertEquals('the fallback closed with a protected close_notify, not EOF',
      0, Outcome.LastRecv);
  finally
    Key.Free;
  end;
end;

{ TLS 1.2 fallback with an ECDSA credential on P-256: the suite selector walks
  the server preference list and takes TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
  whose ServerKeyExchange is signed with ecdsa_secp256r1_sha256 and verified by
  the client against the public key of the certificate it received, so a
  completed handshake is evidence that the downgraded handshake signs with the
  algorithm the credential implies rather than an RSA one. }
procedure TTLSServerSocketTests.TestTLS12FallbackLoopbackECDSA;
var
  { One P-256 curve object: TECPrivateKey.Create takes ownership of it and
    GenerateKeyPair borrows the same curve. A second CurveP256 call would hand
    out a fresh curve that nobody owns — see tests/test_tls12server.pas. }
  Curve: TECCurve;
  Key: TECPrivateKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  Curve := CurveP256;
  Key := TECPrivateKey.Create(Curve, GenerateKeyPair(Curve));
  try
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Outcome := RunLoopbackRound(Config, CertDER, TTLS12LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('client handshake over loopback: ' + Outcome.ClientError,
      Outcome.Connected);
    AssertEquals('the fallback handshake reported no failure', '',
      Outcome.ServerFailure);
    AssertTrue('the session negotiated TLS 1.2 through the fallback',
      Outcome.ServerVersion = snvTLS12);
    AssertTrue('the session says the downgrade was used', Outcome.FallbackUsed);
    AssertEquals('client cipher suite', TLSCipherECDHE_ECDSA_AES128GCM_SHA256,
      Outcome.ClientCipherSuite);
    AssertEquals('server cipher suite agrees with the client',
      Outcome.ClientCipherSuite, Outcome.ServerCipherSuite);
    AssertEquals('the client received one certificate', 1, Outcome.ChainCount);
    AssertEquals('the leaf is issued for localhost', SNIHost,
      Outcome.LeafCommonName);
    AssertTrue('the request reached the server',
      Pos('GET / HTTP/1.0', Outcome.Request) = 1);
    AssertTrue('the answer reached the client: ' + Outcome.Response,
      Pos('HTTP/1.0 200 OK', Outcome.Response) = 1);
    AssertEquals('the fallback closed with a protected close_notify, not EOF',
      0, Outcome.LastRecv);
  finally
    Key.Free;
  end;
end;

{ Certificate-chain verification over the loopback socket with the fixture RSA
  PKI: the endpoint presents the leaf first and the CA that signed it second
  (tests/fixtures/leaf_rsa.der + ca_rsa.der), and the client trusts only that CA
  (ca_rsa.der). The round completes only when the client chains the leaf to the
  trusted CA through the entry the server sent (tls.certstore.VerifyChain),
  checks the validity window and the serverAuth EKU, matches localhost against
  the leaf subjectAltName, and verifies the TLS 1.3 CertificateVerify
  (rsa_pss_rsae_sha256) with the public key of the leaf — so a completed
  handshake is evidence that the chain really was verified, while ChainCount
  and the issuer commonName show the server sent the whole chain rather than the
  leaf alone. The leaf key is a git-ignored fixture, so the round skips when
  `make fixtures` has not been run. }
procedure TTLSServerSocketTests.TestFixtureChainTLS13RSA;
var
  Key: TRSAKey;
  LeafDER, IssuerDER: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  if not FixturesAvailable([FixtureRSALeaf, FixtureRSACa, FixtureRSAKey]) then
    Exit;   { git-ignored key material — `make fixtures` rebuilds it }
  Key := LoadFixtureRSAKey(FixtureRSAKey);
  try
    LeafDER := LoadFixtureBytes(FixtureRSALeaf);
    IssuerDER := LoadFixtureBytes(FixtureRSACa);
    Config := MakeChainConfig(LeafDER, IssuerDER, Key);
    { The trust store holds the CA, not the leaf: the leaf must reach a trust
      anchor through the issuer entry the server sends. }
    Outcome := RunLoopbackRound(Config, IssuerDER, TTLS13LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('client handshake over loopback: ' + Outcome.ClientError,
      Outcome.Connected);
    AssertEquals('the server session reported no failure', '',
      Outcome.ServerFailure);
    AssertTrue('the session negotiated TLS 1.3',
      Outcome.ServerVersion = snvTLS13);
    AssertEquals('client cipher suite', TLS13CipherAES128GCMSHA256,
      Outcome.ClientCipherSuite);
    AssertEquals('the client received the leaf and its issuer', 2,
      Outcome.ChainCount);
    AssertEquals('the leaf is issued for localhost', SNIHost,
      Outcome.LeafCommonName);
    AssertEquals('the second chain entry is the fixture CA', FixtureRSACaCN,
      Outcome.IssuerCommonName);
    AssertTrue('the request reached the server',
      Pos('GET / HTTP/1.0', Outcome.Request) = 1);
    AssertTrue('the answer reached the client: ' + Outcome.Response,
      Pos('HTTP/1.0 200 OK', Outcome.Response) = 1);
    AssertEquals('the server closed with close_notify, not EOF or an error',
      0, Outcome.LastRecv);
  finally
    Key.Free;
  end;
end;

{ The same chain test with the fixture ECDSA PKI (leaf_ec.der signed by
  ca_ec.der on P-256): CertificateVerify is signed with
  ecdsa_secp256r1_sha256 over the leaf's own key and the chain runs to the EC
  CA the client trusts, so the EC verification path is exercised over a real
  socket, not only in memory. }
procedure TTLSServerSocketTests.TestFixtureChainTLS13ECDSA;
var
  Key: TECPrivateKey;
  LeafDER, IssuerDER: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  if not FixturesAvailable([FixtureECLeaf, FixtureECCa, FixtureECKey]) then
    Exit;   { git-ignored key material — `make fixtures` rebuilds it }
  Key := LoadFixtureECKey(FixtureECKey);
  try
    LeafDER := LoadFixtureBytes(FixtureECLeaf);
    IssuerDER := LoadFixtureBytes(FixtureECCa);
    Config := MakeChainConfig(LeafDER, IssuerDER, Key);
    Outcome := RunLoopbackRound(Config, IssuerDER, TTLS13LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('client handshake over loopback: ' + Outcome.ClientError,
      Outcome.Connected);
    AssertEquals('the server session reported no failure', '',
      Outcome.ServerFailure);
    AssertTrue('the session negotiated TLS 1.3',
      Outcome.ServerVersion = snvTLS13);
    AssertEquals('client cipher suite', TLS13CipherAES128GCMSHA256,
      Outcome.ClientCipherSuite);
    AssertEquals('the client received the leaf and its issuer', 2,
      Outcome.ChainCount);
    AssertEquals('the leaf is issued for localhost', SNIHost,
      Outcome.LeafCommonName);
    AssertEquals('the second chain entry is the fixture EC CA', FixtureECCaCN,
      Outcome.IssuerCommonName);
    AssertTrue('the answer reached the client: ' + Outcome.Response,
      Pos('HTTP/1.0 200 OK', Outcome.Response) = 1);
    AssertEquals('the server closed with close_notify, not EOF or an error',
      0, Outcome.LastRecv);
  finally
    Key.Free;
  end;
end;

{ The fixture RSA chain over the TLS 1.2 fallback: the client authenticates the
  chain to the CA store before it verifies the ServerKeyExchange signature
  (tls.tls12.TTLS12Client.Connect verifies the chain, then the signature with
  the leaf's public key), so the downgraded handshake is authenticated against
  the same test CA as the TLS 1.3 one. }
procedure TTLSServerSocketTests.TestFixtureChainTLS12FallbackRSA;
var
  Key: TRSAKey;
  LeafDER, IssuerDER: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  if not FixturesAvailable([FixtureRSALeaf, FixtureRSACa, FixtureRSAKey]) then
    Exit;   { git-ignored key material — `make fixtures` rebuilds it }
  Key := LoadFixtureRSAKey(FixtureRSAKey);
  try
    LeafDER := LoadFixtureBytes(FixtureRSALeaf);
    IssuerDER := LoadFixtureBytes(FixtureRSACa);
    Config := MakeChainConfig(LeafDER, IssuerDER, Key);
    Outcome := RunLoopbackRound(Config, IssuerDER, TTLS12LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('client handshake over loopback: ' + Outcome.ClientError,
      Outcome.Connected);
    AssertEquals('the fallback handshake reported no failure', '',
      Outcome.ServerFailure);
    AssertTrue('the session negotiated TLS 1.2 through the fallback',
      Outcome.ServerVersion = snvTLS12);
    AssertTrue('the session says the downgrade was used', Outcome.FallbackUsed);
    AssertEquals('client cipher suite', TLSCipherECDHE_RSA_AES128GCM_SHA256,
      Outcome.ClientCipherSuite);
    AssertEquals('the client received the leaf and its issuer', 2,
      Outcome.ChainCount);
    AssertEquals('the leaf is issued for localhost', SNIHost,
      Outcome.LeafCommonName);
    AssertEquals('the second chain entry is the fixture CA', FixtureRSACaCN,
      Outcome.IssuerCommonName);
    AssertTrue('the answer reached the client: ' + Outcome.Response,
      Pos('HTTP/1.0 200 OK', Outcome.Response) = 1);
    AssertEquals('the fallback closed with a protected close_notify, not EOF',
      0, Outcome.LastRecv);
  finally
    Key.Free;
  end;
end;

{ The fixture RSA chain presented to a client whose store holds the *EC* fixture
  CA instead: the leaf's issuer is not in the store, so VerifyChain reports a
  missing issuer and the client must refuse the handshake. This is the negative
  half of chain verification — a client that ignored its trust store would
  complete this round, so the refusal proves the loopback handshake really
  authenticates the certificate rather than merely reading it. }
procedure TTLSServerSocketTests.TestFixtureChainUntrustedCARejected;
var
  Key: TRSAKey;
  LeafDER, IssuerDER, WrongCA: TBytes;
  Config: TTTLSServerConfig;
  Outcome: TRoundOutcome;
begin
  if not FixturesAvailable([FixtureRSALeaf, FixtureRSACa, FixtureECCa]) then
    Exit;   { the certificates themselves are committed; guard anyway }
  Key := LoadFixtureRSAKey(FixtureRSAKey);
  try
    LeafDER := LoadFixtureBytes(FixtureRSALeaf);
    IssuerDER := LoadFixtureBytes(FixtureRSACa);
    WrongCA := LoadFixtureBytes(FixtureECCa);
    Config := MakeChainConfig(LeafDER, IssuerDER, Key);
    Outcome := RunLoopbackRound(Config, WrongCA, TTLS13LoopbackClient.Create);
    ServerConfigClear(Config);

    AssertTrue('the client must refuse a chain that does not chain to its store',
      not Outcome.Connected);
    AssertTrue('the refusal names the missing issuer: ' + Outcome.ClientError,
      Pos('issuer', LowerCase(Outcome.ClientError)) > 0);
  finally
    Key.Free;
  end;
end;

{ ==================================================================== }
{ Refused handshakes                                                   }
{ ==================================================================== }

{ A TLS 1.3-only endpoint (SupportsTLS12 = False) and a plain TLS 1.2
  ClientHello. RFC 8446, 4.2.1 forbids answering with a version the client did
  not offer, and with no fallback configured there is nothing to replay the
  Hello to, so the refusal must be announced — a fatal protocol_version alert,
  in plaintext because no handshake keys exist yet — and the connection must
  then be closed. The probe reads the alert as raw record bytes, so the alert
  itself is asserted rather than a client's paraphrase of it. }
procedure TTLSServerSocketTests.TestTLS13OnlyEndpointRefusesTLS12Hello;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Options: TTLSClientHelloOptions;
  Port: Word;
  Listener: TTLSTCPServerListener;
  Outcome: TRawProbeOutcome;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    { Legacy version 0x0303 and no supported_versions extension: exactly the
      offer TTLS13Server declines when it has no TLS 1.2 fallback. }
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := SNIHost;
    Listener := OpenLoopbackListener(Port);
    try
      Outcome := RunRawProbeOnListener(Listener, Config,
        BuildTLS12ClientHelloBody(Options), False);
    finally
      Listener.Close;
      Listener.Free;
    end;
    ServerConfigClear(Config);

    AssertTrue('probe connected to port ' + IntToStr(Port), Outcome.Connected);
    AssertTrue('the endpoint answered the refused offer: ' + Outcome.ClientError,
      Outcome.Answered);
    AssertEquals('the refusal arrives as an alert record', Ord(ctAlert),
      Ord(Outcome.RecordType));
    AssertEquals('the alert travels in a plaintext record with the legacy '
      + 'version', TLS12Version, Outcome.RecordVersion);
    AssertEquals('the alert is fatal', Ord(alFatal), Ord(Outcome.Alert.Level));
    AssertEquals('the refusal names the version: ' +
      TLSAlertDescriptionName(Outcome.Alert.Description),
      Ord(adProtocolVersion), Ord(Outcome.Alert.Description));
    AssertTrue('the session reports the refusal: ' + Outcome.ServerFailure,
      Pos('TLS 1.3', Outcome.ServerFailure) > 0);
    AssertTrue('the session closed the accepted socket',
      Outcome.PeerClosedSocket);
  finally
    Key.Free;
  end;
end;

{ The same refusal driven by the library's own TLS 1.2 client instead of a raw
  probe: the client must not complete the handshake, must see the alert record
  where a ServerHello was expected, and the session must report the typed
  refusal with no negotiated state left behind. This is the path a real
  consumer hits, so it is tested with the real client rather than only with
  raw bytes. }
procedure TTLSServerSocketTests.TestTLS13OnlyEndpointRefusesLibraryTLS12Client;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Port: Word;
  Listener: TTLSTCPServerListener;
  Outcome: TRoundOutcome;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Listener := OpenLoopbackListener(Port);
    try
      Outcome := RunRoundOnListener(Listener, Config, CertDER,
        TTLS12LoopbackClient.Create, False);
    finally
      Listener.Close;
      Listener.Free;
    end;
    ServerConfigClear(Config);

    AssertTrue('the TLS 1.2 client must not complete a TLS 1.3-only endpoint',
      not Outcome.Connected);
    AssertTrue('the client read an alert record where a handshake record was '
      + 'expected: ' + Outcome.ClientError, Pos('type 21', Outcome.ClientError) > 0);
    AssertTrue('the session reports the refusal: ' + Outcome.ServerFailure,
      Pos('TLS 1.3', Outcome.ServerFailure) > 0);
    AssertTrue('no handshake state survived', Outcome.ServerVersion = snvNone);
    AssertEquals('no cipher suite was negotiated', 0, Outcome.ServerCipherSuite);
    AssertTrue('the session closed the accepted socket',
      Outcome.PeerClosedSocket);
  finally
    Key.Free;
  end;
end;

{ An offer the TLS 1.2 fallback cannot serve: TLS_RSA_WITH_AES_128_CBC_SHA is
  out of scope twice over — static-RSA key transport and a CBC cipher — so the
  fallback must refuse it rather than negotiate anything. The refusal is a
  fatal handshake_failure alert written in plaintext (RFC 5246, 7.2: the server
  is still in the null cipher at that point), and the connection ends there. }
procedure TTLSServerSocketTests.TestUnservableTLS12OfferSendsHandshakeFailureAlert;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Options: TTLSClientHelloOptions;
  Port: Word;
  Listener: TTLSTCPServerListener;
  Outcome: TRawProbeOutcome;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := SNIHost;
    SetLength(Options.CipherSuites, 1);
    Options.CipherSuites[0] := TLSCipherRSA_AES128CBC_SHA;
    Listener := OpenLoopbackListener(Port);
    try
      { SupportsTLS12 = True: the Hello is replayed to the fallback, which is
        the object that refuses it. }
      Outcome := RunRawProbeOnListener(Listener, Config,
        BuildTLS12ClientHelloBody(Options), True);
    finally
      Listener.Close;
      Listener.Free;
    end;
    ServerConfigClear(Config);

    AssertTrue('probe connected to port ' + IntToStr(Port), Outcome.Connected);
    AssertTrue('the endpoint answered the refused offer: ' + Outcome.ClientError,
      Outcome.Answered);
    AssertEquals('the refusal arrives as an alert record', Ord(ctAlert),
      Ord(Outcome.RecordType));
    AssertEquals('the alert travels in a plaintext TLS 1.2 record',
      TLS12Version, Outcome.RecordVersion);
    AssertEquals('the alert is fatal', Ord(alFatal), Ord(Outcome.Alert.Level));
    AssertEquals('the refusal is handshake_failure: ' +
      TLSAlertDescriptionName(Outcome.Alert.Description),
      Ord(adHandshakeFailure), Ord(Outcome.Alert.Description));
    AssertTrue('the fallback says which suites it refuses: ' +
      Outcome.ServerFailure, Pos('CBC', Outcome.ServerFailure) > 0);
    AssertTrue('the session closed the accepted socket',
      Outcome.PeerClosedSocket);
  finally
    Key.Free;
  end;
end;

{ A TLS 1.3 offer whose signature scheme the credential cannot produce: an RSA
  certificate signs CertificateVerify only with rsa_pss_rsae_sha256, so a client
  advertising only ecdsa_secp256r1_sha256 offers nothing usable. Negotiation
  fails before the ServerHello, the peer is told with a fatal handshake_failure
  alert (RFC 8446, 6), and the library's TLS 1.3 client reports that alert
  description — the refusal must be named, not silently dropped. }
procedure TTLSServerSocketTests.TestTLS13UnusableSignatureSchemeRefused;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Client: TTLS13LoopbackClient;
  Port: Word;
  Listener: TTLSTCPServerListener;
  Outcome: TRoundOutcome;
  Schemes: TTLSSignatureSchemes;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Client := TTLS13LoopbackClient.Create;
    { Built in a local variable: SetLength cannot act on a property result. }
    SetLength(Schemes, 1);
    Schemes[0] := TLSSigECDSA_Secp256r1_SHA256;
    Client.SignatureSchemes := Schemes;
    Listener := OpenLoopbackListener(Port);
    try
      Outcome := RunRoundOnListener(Listener, Config, CertDER, Client, True);
    finally
      Listener.Close;
      Listener.Free;
    end;
    ServerConfigClear(Config);

    AssertTrue('the client must refuse an offer the certificate cannot sign',
      not Outcome.Connected);
    AssertTrue('the client reports the alert it read: ' + Outcome.ClientError,
      Pos('handshake_failure', Outcome.ClientError) > 0);
    AssertTrue('the server reports the scheme mismatch: ' +
      Outcome.ServerFailure, Pos('signature scheme', Outcome.ServerFailure) > 0);
    AssertTrue('no handshake state survived', Outcome.ServerVersion = snvNone);
    AssertTrue('the session closed the accepted socket',
      Outcome.PeerClosedSocket);
  finally
    Key.Free;
  end;
end;

{ A refused connection must not consume the listener: the session closes the
  accepted socket, so the next accept gets a fresh connection and a fresh
  handshake. One listener serves both rounds — the refused one and the good one
  that follows it on the same port. }
procedure TTLSServerSocketTests.TestRefusedRoundClosesSocketAndListenerSurvives;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Options: TTLSClientHelloOptions;
  Port: Word;
  Listener: TTLSTCPServerListener;
  Refused: TRawProbeOutcome;
  Next: TRoundOutcome;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := SNIHost;
    SetLength(Options.CipherSuites, 1);
    Options.CipherSuites[0] := TLSCipherRSA_AES128CBC_SHA;
    Listener := OpenLoopbackListener(Port);
    try
      Refused := RunRawProbeOnListener(Listener, Config,
        BuildTLS12ClientHelloBody(Options), True);
      AssertTrue('the probe was refused with a record: ' + Refused.ClientError,
        Refused.Answered);
      AssertEquals('the refusal is an alert record', Ord(ctAlert),
        Ord(Refused.RecordType));
      AssertEquals('the alert is fatal handshake_failure',
        Ord(adHandshakeFailure), Ord(Refused.Alert.Description));
      AssertTrue('the refused socket was closed, not left half-open',
        Refused.PeerClosedSocket);

      Next := RunRoundOnListener(Listener, Config, CertDER,
        TTLS13LoopbackClient.Create, True);
      AssertTrue('the listener serves the next connection: ' +
        Next.ClientError, Next.Connected);
      AssertEquals('the next round reports no server failure', '',
        Next.ServerFailure);
      AssertTrue('the next round negotiated TLS 1.3',
        Next.ServerVersion = snvTLS13);
      AssertTrue('the answer reached the client: ' + Next.Response,
        Pos('HTTP/1.0 200 OK', Next.Response) = 1);
      AssertEquals('the next round closed with close_notify', 0, Next.LastRecv);
    finally
      Listener.Close;
      Listener.Free;
    end;
    ServerConfigClear(Config);
  finally
    Key.Free;
  end;
end;

{ A client that vanishes before sending a ClientHello: there is nothing on the
  wire to answer, so no alert is owed — but the truncated stream must be
  reported as an error and the accepted socket must be released, and the
  listener must go on serving. }
procedure TTLSServerSocketTests.TestClientVanishesMidHandshakeClosesSocket;
var
  Key: TRSAKey;
  CertDER: TBytes;
  Config: TTTLSServerConfig;
  Port: Word;
  Listener: TTLSTCPServerListener;
  Worker: TLoopbackServerThread;
  Socket: TInetSocket;
  Err: string;
  Outcome: TRoundOutcome;
begin
  Key := TRSAKey.Create;
  Err := '';
  try
    Key.Generate(1024);
    CertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    Config := MakeLoopbackConfig(CertDER, Key);
    Listener := OpenLoopbackListener(Port);
    Worker := nil;
    Socket := nil;
    try
      AssertTrue('loopback connect: ' + Err,
        ConnectOverLoopback(Port, Socket, Err));
      Worker := TLoopbackServerThread.Create(Listener, Config,
        SessionTimeoutMs, True);
      { The connection is queued, so the worker accepts it and reads EOF from
        a socket this thread has just closed. }
      FreeAndNil(Socket);
      Worker.WaitFor;
      AssertTrue('the session reports the vanished client: ' + Worker.Failure,
        Pos('end of stream', Worker.Failure) > 0);
      AssertTrue('no handshake completed', Worker.NegotiatedVersion = snvNone);
      AssertTrue('no fallback was used', not Worker.FallbackUsed);

      Outcome := RunRoundOnListener(Listener, Config, CertDER,
        TTLS13LoopbackClient.Create, True);
      AssertTrue('the listener still serves the next connection: ' +
        Outcome.ClientError, Outcome.Connected);
      AssertEquals('the next round reports no server failure', '',
        Outcome.ServerFailure);
      AssertTrue('the next round negotiated TLS 1.3',
        Outcome.ServerVersion = snvTLS13);
    finally
      Worker.Free;
      Socket.Free;
    end;
    ServerConfigClear(Config);
  finally
    Listener.Close;
    Listener.Free;
    Key.Free;
  end;
end;
{ ==================================================================== }
{ Heap neutrality of a server session (task 24, `make leaktest`)       }
{ ==================================================================== }

{$ifdef TLS_HEAPTRACE}
const
  { The leak bound, the same order as the other server suites use. Everything a
    session takes - the cloned certificate key, the (EC)DHE ephemeral pair, the
    key-schedule and record keys, the transcript and record buffers, the
    certificate chain copies, the TLS 1.3 server and its TLS 1.2 fallback, the
    transport adapter and the accepted socket - is released by
    TTLSServerSession.Destroy before the cycle returns, so a pass that frees
    everything measures a delta of exactly zero. A single retained object is far
    above this bound: a 1024-bit RSA key alone holds about 1.7 KB and a P-256
    key wrapper about 5.6 KB. }
  LEAK_BOUND = 2048;

{ Bytes currently held by the heap, read straight from the RTL heap status.
  Deliberately not heaptrc's DumpHeap: DumpHeap walks every block heaptrc has
  ever handed out, freed ones included, and dereferences their headers. Once the
  memory manager returns a freed page to the OS - a handshake allocates
  multi-kilobyte record and big-integer buffers - those headers are gone and the
  walk faults under FPC 3.2.2. The heap status is a counter, safe to read at any
  time. The same helper tests/test_privkey.pas, tests/test_tls12server.pas and
  tests/test_tls13server.pas use. }
function HeapUsedBytes: PtrUInt;
var
  status: TFPCHeapStatus;
begin
  status := GetFPCHeapStatus;
  Result := status.CurrHeapUsed;
end;
{$endif TLS_HEAPTRACE}

{ One pass over the server-socket paths, freeing everything it takes before it
  returns: four completed rounds over a real loopback socket - TLS 1.3 and the
  TLS 1.2 fallback with an RSA credential, and the same two with an ECDSA one -
  then the paths that must clean up without a session: a TLS 1.3-only endpoint
  refusing a TLS 1.2 ClientHello, the TLS 1.2 fallback refusing an unservable
  offer, and a client that vanishes before sending anything. The credentials are
  borrowed from the caller - ARSAKey, AECKey and their certificates stay alive
  across passes, as one key serves many connections in a real server - while each
  round clones them into its own session, so what a pass measures is what a
  session takes and releases: the key clone, the ephemeral (EC)DHE pair, the
  handshake state, the certificate chain copies, the TLS 1.3 server and its TLS
  1.2 fallback, the transport adapter and the accepted socket. Every round
  releases its own configuration, listener, worker thread, client wrapper and
  socket before it returns, so anything left behind shows up as live memory in
  the next pass. Nothing is asserted here - an assertion's message string would
  be retained by the test framework and read as heap growth in the next pass - so
  a protocol failure raises instead. }
procedure TTLSServerSocketTests.RunHeapNeutralCycle(const ARSAKey: TRSAKey;
  const AECKey: TECPrivateKey; const ARSACertDER, AECDCertDER: TBytes);
var
  Config: TTTLSServerConfig;
  Options: TTLSClientHelloOptions;
  Port: Word;
  Listener: TTLSTCPServerListener;
  Outcome: TRoundOutcome;
  Probe: TRawProbeOutcome;
  Worker: TLoopbackServerThread;
  Socket: TInetSocket;
  Err: string;

  { A round that does not behave as its test method asserts is a failure of the
    cycle itself, so it stops the pass loudly rather than being recorded. }
  procedure Fail(const What: string);
  begin
    raise ETLSServerSocketError.Create('heap cycle: ' + What);
  end;

  { Drops the strings an outcome record holds. The locals of this routine live
    to its end, so the request, the answer and the error text of a round must be
    released explicitly - otherwise the next pass measures them as growth. }
  procedure ClearOutcome(var A: TRoundOutcome);
  begin
    A.ClientError := '';
    A.ServerFailure := '';
    A.Request := '';
    A.Response := '';
    A.LeafCommonName := '';
    A.IssuerCommonName := '';
  end;

  procedure ClearProbe(var A: TRawProbeOutcome);
  begin
    A.ClientError := '';
    A.ServerFailure := '';
  end;

begin
  { --- TLS 1.3 with the RSA credential: the session's own path --- }
  Config := MakeLoopbackConfig(ARSACertDER, ARSAKey);
  Outcome := RunLoopbackRound(Config, ARSACertDER, TTLS13LoopbackClient.Create);
  ServerConfigClear(Config);
  if not Outcome.Connected then
    Fail('TLS 1.3 RSA round: ' + Outcome.ClientError);
  if Outcome.ServerFailure <> '' then
    Fail('TLS 1.3 RSA round: ' + Outcome.ServerFailure);
  if Outcome.ServerVersion <> snvTLS13 then
    Fail('TLS 1.3 RSA round did not negotiate TLS 1.3');
  ClearOutcome(Outcome);

  { --- TLS 1.2 through the fallback with the same credential --- }
  Config := MakeLoopbackConfig(ARSACertDER, ARSAKey);
  Outcome := RunLoopbackRound(Config, ARSACertDER, TTLS12LoopbackClient.Create);
  ServerConfigClear(Config);
  if not Outcome.Connected then
    Fail('TLS 1.2 fallback RSA round: ' + Outcome.ClientError);
  if Outcome.ServerFailure <> '' then
    Fail('TLS 1.2 fallback RSA round: ' + Outcome.ServerFailure);
  if (Outcome.ServerVersion <> snvTLS12) or (not Outcome.FallbackUsed) then
    Fail('TLS 1.2 fallback RSA round did not go through the fallback');
  ClearOutcome(Outcome);

  { --- TLS 1.3 with the ECDSA credential: the EC clone and P-256 signing --- }
  Config := MakeLoopbackConfig(AECDCertDER, AECKey);
  Outcome := RunLoopbackRound(Config, AECDCertDER, TTLS13LoopbackClient.Create);
  ServerConfigClear(Config);
  if not Outcome.Connected then
    Fail('TLS 1.3 ECDSA round: ' + Outcome.ClientError);
  if Outcome.ServerFailure <> '' then
    Fail('TLS 1.3 ECDSA round: ' + Outcome.ServerFailure);
  if Outcome.ServerVersion <> snvTLS13 then
    Fail('TLS 1.3 ECDSA round did not negotiate TLS 1.3');
  ClearOutcome(Outcome);

  { --- TLS 1.2 through the fallback with the ECDSA credential --- }
  Config := MakeLoopbackConfig(AECDCertDER, AECKey);
  Outcome := RunLoopbackRound(Config, AECDCertDER, TTLS12LoopbackClient.Create);
  ServerConfigClear(Config);
  if not Outcome.Connected then
    Fail('TLS 1.2 fallback ECDSA round: ' + Outcome.ClientError);
  if Outcome.ServerFailure <> '' then
    Fail('TLS 1.2 fallback ECDSA round: ' + Outcome.ServerFailure);
  if (Outcome.ServerVersion <> snvTLS12) or (not Outcome.FallbackUsed) then
    Fail('TLS 1.2 fallback ECDSA round did not go through the fallback');
  ClearOutcome(Outcome);

  { --- A refused handshake on the TLS 1.3 side: no fallback exists, so the
      session refuses the TLS 1.2 offer and releases the accepted socket --- }
  Config := MakeLoopbackConfig(ARSACertDER, ARSAKey);
  Listener := OpenLoopbackListener(Port);
  Outcome := RunRoundOnListener(Listener, Config, ARSACertDER,
    TTLS12LoopbackClient.Create, False);
  Listener.Close;
  Listener.Free;
  ServerConfigClear(Config);
  if Outcome.Connected then
    Fail('a TLS 1.3-only endpoint accepted a TLS 1.2 ClientHello');
  if Outcome.ServerFailure = '' then
    Fail('the refused round reported no server failure');
  if Outcome.ServerVersion <> snvNone then
    Fail('the refused round left a negotiated version behind');
  if not Outcome.PeerClosedSocket then
    Fail('the refused round left the accepted socket open');
  ClearOutcome(Outcome);

  { --- A refused handshake on the TLS 1.2 side: the fallback rejects an offer
      it cannot serve, alert and cleanup included --- }
  Config := MakeLoopbackConfig(ARSACertDER, ARSAKey);
  Options := DefaultTLS12ClientHelloOptions;
  Options.ServerName := SNIHost;
  SetLength(Options.CipherSuites, 1);
  Options.CipherSuites[0] := TLSCipherRSA_AES128CBC_SHA;
  Listener := OpenLoopbackListener(Port);
  Probe := RunRawProbeOnListener(Listener, Config,
    BuildTLS12ClientHelloBody(Options), True);
  Listener.Close;
  Listener.Free;
  ServerConfigClear(Config);
  Options.CipherSuites := nil;
  if not Probe.Answered then
    Fail('the unservable offer was not answered: ' + Probe.ClientError);
  if Probe.RecordType <> ctAlert then
    Fail('the unservable offer was answered with a non-alert record');
  if Probe.Alert.Description <> adHandshakeFailure then
    Fail('the unservable offer was not refused with handshake_failure');
  if Probe.ServerFailure = '' then
    Fail('the fallback reported no failure for the unservable offer');
  if not Probe.PeerClosedSocket then
    Fail('the refused probe left the accepted socket open');
  ClearProbe(Probe);

  { --- A client that vanishes before the ClientHello: the session reads EOF,
      sends no alert and releases the socket --- }
  Config := MakeLoopbackConfig(ARSACertDER, ARSAKey);
  Listener := OpenLoopbackListener(Port);
  Worker := nil;
  Socket := nil;
  Err := '';
  if not ConnectOverLoopback(Port, Socket, Err) then
    Fail('loopback connect: ' + Err);
  { The connection is queued, so the worker accepts it and reads EOF from a
    socket this routine has just closed. }
  FreeAndNil(Socket);
  Worker := TLoopbackServerThread.Create(Listener, Config, SessionTimeoutMs,
    True);
  Worker.WaitFor;
  if Pos('end of stream', Worker.Failure) = 0 then
    Fail('the vanished client was not reported: ' + Worker.Failure);
  if Worker.NegotiatedVersion <> snvNone then
    Fail('the vanished client left a negotiated version behind');
  Worker.Free;
  Listener.Close;
  Listener.Free;
  ServerConfigClear(Config);
  Err := '';
end;

{ Heap neutrality of the server-socket paths: the session, the key clones both
  layer-3 servers take ownership of, the ephemeral (EC)DHE pair, the handshake
  state, the transport adapter and the accepted socket must be released by the
  time a round returns - a completed handshake, a fallback handshake and each
  refused handshake alike. Under `make leaktest` (-gh -dTLS_HEAPTRACE) the heap
  in use is measured around each pass, so a retained object shows up as kilobytes
  of live memory above the bound; a pass that frees everything measures no growth
  at all. Without heap tracing there is nothing to measure, but the cycle still
  runs so the paths stay exercised. }
procedure TTLSServerSocketTests.TestServerSessionNoLeak;
var
  Key: TRSAKey;
  ECKey: TECPrivateKey;
  RSACert, ECCert: TBytes;
  { One P-256 curve object: TECPrivateKey.Create takes ownership of it and
    GenerateKeyPair borrows the same curve. A second CurveP256 call would hand
    out a fresh curve that nobody owns — see tests/test_tls12server.pas. }
  ECCurve: TECCurve;
{$ifdef TLS_HEAPTRACE}
  before, after: PtrUInt;
  i: Integer;
{$endif}
begin
  { The credentials are built once for the whole method: key generation is the
    expensive part of a round and must not be measured, so the keys and their
    certificates stay alive across passes - the shape of one server key serving
    many connections - while each round clones them into its own session. }
  Key := TRSAKey.Create;
  ECKey := nil;
  RSACert := nil;
  ECCert := nil;
  try
    Key.Generate(1024);
    RSACert := BuildSelfSignedCertificate(Key,
      MakeCertSpec(SNIHost, SNIHost, True));
    ECCurve := CurveP256;
    ECKey := TECPrivateKey.Create(ECCurve, GenerateKeyPair(ECCurve));
    ECCert := BuildSelfSignedCertificate(ECKey,
      MakeCertSpec(SNIHost, SNIHost, True));

    { Warm-up pass first: one-time allocations (big-integer pools, curve
      constants, the RNG state, the thread manager) must happen before the
      baseline is taken. }
    RunHeapNeutralCycle(Key, ECKey, RSACert, ECCert);

{$ifdef TLS_HEAPTRACE}
    for i := 1 to 2 do
    begin
      before := HeapUsedBytes;
      RunHeapNeutralCycle(Key, ECKey, RSACert, ECCert);
      after := HeapUsedBytes;
      AssertTrue('no heap growth from a full server-session socket cycle',
        Int64(after) - Int64(before) < LEAK_BOUND);
    end;
{$else}
    { Not built with heap tracing: nothing to measure here, the check runs under
      `make leaktest`. }
{$endif}
  finally
    RSACert := nil;
    ECCert := nil;
    ECKey.Free;
    Key.Free;
  end;
end;

initialization
  RegisterTest(TTLSServerSocketTests);

end.
