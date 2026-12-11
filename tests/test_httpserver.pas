{ SPDX-License-Identifier: Apache-2.0 }
unit test_httpserver;
{ Tests for the HTTPS server integration (layer 4, task 27 —
  docs/tasks/27-http-server.md), stage S7 of docs/plan-server.md.

  The unit under test is src/tls.httpserver.pas: THTTPServer (the
  thread-per-connection accept loop on top of TTLSTCPServerListener),
  THTTPServerConfig and the handler contract, with tls.httpcore doing every
  protocol byte. Unlike the in-memory core tests (test_httpcore.pas), these
  run a *real* loopback TCP socket: the server binds a free port on
  127.0.0.1, every connection is served on its own thread, and the library's
  own TLS 1.3 client (tls.tls13.TTLS13Client over
  tls.tlssocket.TTLSInetSocketTransport) drives the request/response
  exchange from the main thread.

  No openssl CLI is needed for the library-client tests: the server
  certificate is throwaway material built by e2e_support.BuildSelfSignedCertificate
  (CA:TRUE, so the client uses it as a trust anchor), and the client
  authenticates the chain against a store holding that certificate. One
  interop test drives the running server with `openssl s_client` and skips
  itself when the CLI is unavailable.

  Coverage of this file, mapped to the task's server acceptance criteria:
    - GET /hello -> 200 with the exact body the handler wrote, and the
      handler saw the parsed method/target;
    - POST /echo -> 200 with the request body echoed back;
    - two connections served concurrently: one client completes a TLS
      handshake and then stays silent while a second client gets a full
      request/response round — impossible if the accept loop blocked on the
      first connection;
    - keep-alive: several requests on one connection, the server closing
      after the one that said Connection: close;
    - a silent client: the connection worker ends at TimeoutMs and closes
      the peer's socket, and the server keeps accepting afterwards;
    - a broken handshake (garbage bytes, a client that vanishes): the
      worker swallows the failure and the server keeps accepting;
    - heap neutrality of the served-connection paths (`make leaktest`):
      a cycle of server start/stop and request rounds leaves no growth;
    - interop: `openssl s_client` against the running server gets the
      200 response. }

{$mode objfpc}{$H+}

interface

uses
  SysUtils, Classes, fpcunit, testregistry, ssockets,
{$ifdef windows}
  { The peer-close select mirrors the raw winsock select/FD_* set used by
    test_tlsserversocket; name the unit explicitly on Windows. }
  winsock2,
{$endif}
  tls.rsa, tls.tls13, tls.httpcore, tls.httpserver;

type
  { Handler the tests drive: a scripted answer per target and the record of
    what the core delivered. State is only written from connection threads
    and read after the round is over; the tests serialize their rounds so no
    lock is needed, and the parallel test reads only its own round's fields. }
  TScriptedHandler = class(TInterfacedObject, IHTTPHandler)
  private
    FCount: Integer;
    FLastMethod: string;
    FLastTarget: string;
    FLastBody: string;
  public
    procedure HandleRequest(const ARequest: THTTPServerRequest;
      out AResponse: THTTPServerResponse);
    property Requests: Integer read FCount;
    property LastMethod: string read FLastMethod;
    property LastTarget: string read FLastTarget;
    property LastBody: string read FLastBody;
  end;

  { The client half of one round: the library's TLS 1.3 client over a raw
    socket, plus an HTTP response reader that stops exactly at the end of
    one response (status line + headers up to CRLFCRLF + Content-Length
    body), so keep-alive rounds can be driven one request at a time. }
  THTTPTestClient = class
  private
    FClient: TTLS13Client;
    FError: string;
  public
    constructor Create;
    destructor Destroy; override;
    { Performs the handshake on an already connected socket, authenticating
      the server chain against a trust store holding ATrustDER. False — the
      handshake failed and Error carries the reason. }
    function Handshake(ASocket: TInetSocket;
      const ATrustDER: TBytes): Boolean;
    { Sends request bytes over the encrypted channel. }
    procedure Send(const ARequest: RawByteString);
    { Reads exactly one HTTP response: blocks until the header block ended
      and Content-Length body bytes arrived, or the peer closed early
      (False then). The whole response, header block included, comes back
      in AText. }
    function ReadResponse(out AText: RawByteString): Boolean;
    { One Recv: > 0 bytes, 0 — clean close (close_notify or EOF), < 0 —
      error. Used to observe the server's close after Connection: close. }
    function RecvOnce: LongInt;
    { Sends close_notify. }
    procedure Shutdown;
    property Error: string read FError;
  end;

  { One running server plus its throwaway credential, the fixture every test
    method builds: the key, its self-signed certificate and the THTTPServer
    bound to a free loopback port. Released in the same order the server
    docs require — Stop and Free before the borrowed key. }
  THTTPFixture = class
  private
    FKey: TRSAKey;
    FCert: TBytes;
    FConfig: THTTPServerConfig;
    FServer: THTTPServer;
    FHandler: TScriptedHandler;
  public
    { Binds a free port on 127.0.0.1 and starts the server. ATimeoutMs is
      the per-connection readiness bound the tests need (the silent-client
      test uses a short one). Raises on any setup failure — the caller
      frees a nil fixture. }
    constructor Create(ATimeoutMs: LongInt);
    destructor Destroy; override;
    property Server: THTTPServer read FServer;
    property Handler: TScriptedHandler read FHandler;
    property Cert: TBytes read FCert;
    property Port: Word read FConfig.Port;
  end;

  THTTPServerTests = class(TTestCase)
  private
    { Connects to 127.0.0.1:APort with the bounded per-attempt timeout
      e2e_support uses (>= 1000 ms; FPC 3.2.2 truncates a connect timeout
      to whole seconds — see AGENTS.md) and connects it. Raises on
      failure. }
    function ConnectLoopback(APort: Word): TInetSocket;
    { Whether the peer's end of ASocket is gone within ATimeoutMs: the
      pattern test_tlsserversocket.pas uses — select says readable and
      recv says the connection ended (EOF or a reset counts). }
    function PeerClosedSocket(ASocket: TInetSocket;
      ATimeoutMs: LongInt): Boolean;
    { The GET request the tests send, with or without Connection: close,
      as HTTP/1.1 against Host localhost. }
    function GetRequest(const ATarget: string; AClose: Boolean): RawByteString;
    { One pass over the served-connection paths for the heap-neutrality
      check: server start/stop with a GET round and a keep-alive round.
      Raises instead of asserting so no message string survives a pass. }
    procedure RunHeapNeutralCycle;
  published
    procedure TestGetReturns200;
    procedure TestPostEchoBody;
    procedure TestParallelConnections;
    procedure TestKeepAliveMultipleRequests;
    procedure TestSilentClientTimesOutAndServerSurvives;
    procedure TestGarbageHandshakeServerSurvives;
    procedure TestVanishingClientServerSurvives;
    procedure TestServerNoLeak;
    procedure TestOpenSSLClientGet;
  end;

implementation

uses
  { fpSend/fprecv for the raw peer probes and SocketError for their error
    codes — the same wrappers test_tlsserversocket.pas uses. }
  Sockets,
  e2e_support,
  tls.x509, tls.certstore, tls.tlssocket,
  { TTTLSServerConfig and ServerConfigClear for the fixture's TLS half. }
  tls.tlsserversocket;

const
  { The listener binds the loopback address only. }
  LoopbackBindHost = '127.0.0.1';

  { The SNI host and the CN/SAN the throwaway certificate carries. }
  SNIHost = 'localhost';

  { Total budget for the TCP connect; the per-attempt bound inside
    ConnectLocal stays >= 1000 ms (FPC 3.2.2 truncation, AGENTS.md). }
  LoopbackConnectTimeoutMs = 15000;

  { Budget for the peer-close select after a broken connection. }
  PeerCloseWaitMs = 3000;

  { The per-connection readiness bound of the normal fixtures: a slow
    machine still completes a handshake inside it. }
  DefaultTimeoutMs = 10000;

  { The readiness bound of the silent-client fixture: the test waits past
    it and checks the server lives on. It must leave room for a full
    handshake — the same session bound serves the post-timeout probe —
    also under the -gh heaptrc slowdown of `make leaktest`, where the
    handshake's certificate work can take seconds; 2000 ms was not
    enough there and made the post-timeout probe fail spuriously. }
  SilentTimeoutMs = 10000;

  { How long the silent-client test waits past the readiness bound before
    probing the server again: the worker must have ended by then. }
  SilentWaitMs = 13000;

{$ifdef TLS_HEAPTRACE}
  { Bytes of growth one full cycle may keep: one retained object is far
    above this bound (a 1024-bit RSA key alone holds about 1.7 KB). The
    helper is the same one tests/test_tlsserversocket.pas uses — the heap
    status is a counter, safe to read at any time. }
  LEAK_BOUND = 2048;

function HeapUsedBytes: PtrUInt;
var
  status: TFPCHeapStatus;
begin
  status := GetFPCHeapStatus;
  Result := status.CurrHeapUsed;
end;
{$endif TLS_HEAPTRACE}

{ --- byte/string helpers ------------------------------------------------- }

{AnsiString to bytes, for request payloads.}
function StrBytes(const S: RawByteString): TBytes;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Length(S));
  for I := 1 to Length(S) do
    Result[I - 1] := Ord(S[I]);
end;

{Bytes to a string, for the handler's record of a request body. Empty
  stays empty (a nil buffer would fault).}
function BytesToStr(const B: TBytes): string;
begin
  if Length(B) = 0 then
    Exit('');
  SetString(Result, PAnsiChar(@B[0]), Length(B));
end;

{Case-insensitive substring search over RawByteString (RFC 7230 header
  names); the local scan avoids the PosEx availability question (AGENTS.md).}
function PosI(const ASub, AIn: RawByteString): Integer;
  function LowerCh(C: Char): Char;
  begin
    if (C >= 'A') and (C <= 'Z') then
      Result := Char(Ord(C) + 32)
    else
      Result := C;
  end;
var
  I, J: Integer;
begin
  Result := 0;
  if Length(AIn) = 0 then
    Exit;
  if Length(ASub) = 0 then
    Exit(1);
  if Length(ASub) > Length(AIn) then
    Exit;
  for I := 1 to Length(AIn) - Length(ASub) + 1 do
  begin
    if LowerCh(AIn[I]) <> LowerCh(ASub[1]) then
      Continue;
    J := 1;
    while (J <= Length(ASub)) and
      (LowerCh(AIn[I + J - 1]) = LowerCh(ASub[J])) do
      Inc(J);
    if J > Length(ASub) then
      Exit(I);
  end;
end;

{Content-Length of an HTTP header block (head ends at the CRLFCRLF, not
  included); 0 when the header is absent. The server always serializes a
  framed response, so the tests only ever parse its own output.}
function HeaderContentLength(const AHead: RawByteString): Integer;
var
  P: Integer;
begin
  Result := 0;
  P := PosI('Content-Length:', AHead);
  if P = 0 then
    Exit;
  Inc(P, Length('Content-Length:'));
  while (P <= Length(AHead)) and (AHead[P] in [' ', #9]) do
    Inc(P);
  while (P <= Length(AHead)) and (AHead[P] in ['0'..'9']) do
  begin
    Result := Result * 10 + (Ord(AHead[P]) - Ord('0'));
    Inc(P);
  end;
end;

{Trust store holding ACertDER as its only root, the pattern the loopback
  server tests use: the store owns the parsed certificate.}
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

{ ==================================================================== }
{ TScriptedHandler                                                      }
{ ==================================================================== }

procedure TScriptedHandler.HandleRequest(const ARequest: THTTPServerRequest;
  out AResponse: THTTPServerResponse);
begin
  Inc(FCount);
  FLastMethod := ARequest.Method;
  FLastTarget := ARequest.Target;
  FLastBody := BytesToStr(ARequest.Body);

  { Every managed field is set explicitly: an out record starts undefined. }
  AResponse.StatusCode := 404;
  AResponse.ReasonPhrase := 'Not Found';
  AResponse.Headers.Clear;
  AResponse.Body := nil;
  AResponse.KeepAlive := ARequest.WantsKeepAlive;

  if (ARequest.Method = 'GET') and (ARequest.Target = '/hello') then
  begin
    AResponse.StatusCode := 200;
    AResponse.ReasonPhrase := 'OK';
    AResponse.Headers.Add('Content-Type', 'text/plain');
    AResponse.Body := StrBytes('hello world');
  end
  else if (ARequest.Method = 'POST') and (ARequest.Target = '/echo') then
  begin
    AResponse.StatusCode := 200;
    AResponse.ReasonPhrase := 'OK';
    AResponse.Headers.Add('Content-Type', 'text/plain');
    { Echo exactly what the core read by Content-Length. }
    AResponse.Body := ARequest.Body;
  end
  else if (ARequest.Method = 'GET') and (ARequest.Target = '/interop') then
  begin
    AResponse.StatusCode := 200;
    AResponse.ReasonPhrase := 'OK';
    AResponse.Headers.Add('Content-Type', 'text/plain');
    AResponse.Body := StrBytes('interop-ok');
  end;
  { Anything else keeps the 404 default, bodyless — WriteResponse then
    frames it with Connection: close. }
end;

{ ==================================================================== }
{ THTTPTestClient                                                       }
{ ==================================================================== }

constructor THTTPTestClient.Create;
begin
  inherited Create;
  FClient := TTLS13Client.Create;
  FError := '';
end;

destructor THTTPTestClient.Destroy;
begin
  FClient.Free;
  inherited Destroy;
end;

function THTTPTestClient.Handshake(ASocket: TInetSocket;
  const ATrustDER: TBytes): Boolean;
var
  Store: TCertStore;
  Options: TTLS13ClientHelloOptions;
  Transport: TTLSInetSocketTransport;
begin
  Result := False;
  FError := '';
  Store := nil;
  try
    { The client borrows the trust store — it is needed only during
      Connect — so the wrapper releases it afterwards. }
    if ATrustDER <> nil then
      Store := TrustStoreForCertificate(ATrustDER);
    FClient.TrustStore := Store;
    Options := DefaultTLS13ClientHelloOptions;
    Options.ServerName := SNIHost;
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
      Result := False;
    end;
  end;
  Store.Free;
end;

procedure THTTPTestClient.Send(const ARequest: RawByteString);
begin
  FClient.Send(StrBytes(ARequest));
end;

function THTTPTestClient.RecvOnce: LongInt;
var
  Buf: array[0..15] of Byte;
begin
  Result := FClient.Recv(Buf[0], SizeOf(Buf));
end;

function THTTPTestClient.ReadResponse(out AText: RawByteString): Boolean;
var
  Sep, CL, N: Integer;
  Buf: array[0..8191] of Byte;
  Done: Boolean;
begin
  Result := False;
  AText := '';
  Sep := 0;
  CL := 0;
  Done := False;
  repeat
    N := FClient.Recv(Buf[0], SizeOf(Buf));
    if N <= 0 then
      Break;
    SetLength(AText, Length(AText) + N);
    Move(Buf[0], AText[Length(AText) - N + 1], N);
    { Re-evaluate the completeness of the response with every chunk: the
      header block may end mid-chunk and the body may arrive split. }
    Sep := Pos(#13#10#13#10, AText);
    if Sep > 0 then
    begin
      CL := HeaderContentLength(Copy(AText, 1, Sep - 1));
      { The CRLFCRLF at Sep..Sep+3 ends the header block, so the body
        starts at Sep+4 and a complete response holds exactly
        Sep+3+CL bytes — requiring one byte more would wait for a byte
        the server never sends. }
      Done := Length(AText) >= Sep + 3 + CL;
    end;
  until Done;
  Result := Done;
end;

procedure THTTPTestClient.Shutdown;
begin
  FClient.Shutdown;
end;

{ ==================================================================== }
{ THTTPFixture                                                          }
{ ==================================================================== }

constructor THTTPFixture.Create(ATimeoutMs: LongInt);
var
  TLSCfg: TTTLSServerConfig;
begin
  inherited Create;
  FKey := nil;
  FCert := nil;
  FHandler := nil;
  FServer := nil;
  FConfig.BindHost := LoopbackBindHost;
  FConfig.Port := 0;
  FConfig.TimeoutMs := ATimeoutMs;
  try
    { Throwaway credential built by the library itself (task 21): a
      1024-bit key and a CA:TRUE self-signed certificate for localhost.
      The key is BORROWED by the configuration and cloned per connection,
      so it must outlive the server — the destructor frees it last. }
    FKey := TRSAKey.Create;
    FKey.Generate(1024);
    FCert := BuildSelfSignedCertificate(FKey,
      MakeCertSpec(SNIHost, SNIHost, True));

    { The TLS half exactly as the loopback server tests build it; the HTTP
      half binds loopback on a free port with the given bound. }
    TLSCfg.Certificates := nil;
    TLSCfg.ALPN := nil;
    TLSCfg.Host := '';
    TLSCfg.RSAKey := nil;
    TLSCfg.ECKey := nil;
    SetLength(TLSCfg.Certificates, 1);
    TLSCfg.Certificates[0].Data := FCert;
    TLSCfg.RSAKey := FKey;
    TLSCfg.Host := SNIHost;
    FConfig.TLS := TLSCfg;
    ServerConfigClear(TLSCfg);

    FConfig.Port := FindFreeLocalPort;
    FHandler := TScriptedHandler.Create;
    FServer := THTTPServer.Create(FConfig, FHandler);
    FServer.Start;
  except
    Free;
    raise;
  end;
end;

destructor THTTPFixture.Destroy;
begin
  { Stop joins every connection worker, so no worker can still borrow the
    key when it is freed; then the server, the configuration copies and
    the credential go in the order the server docs require. }
  if FServer <> nil then
  begin
    FServer.Stop;
    FServer.Free;
  end;
  FServer := nil;
  HTTPServerConfigClear(FConfig);
  FHandler := nil;
  FCert := nil;
  FKey.Free;
  FKey := nil;
  inherited Destroy;
end;

{ ==================================================================== }
{ THTTPServerTests helpers                                              }
{ ==================================================================== }

function THTTPServerTests.ConnectLoopback(APort: Word): TInetSocket;
var
  LastErr: string;
begin
  { ConnectLocal connects for us: TInetSocket.Create(host, port, timeout)
    with no handler calls Connect itself, retrying until the deadline with
    the bounded per-attempt timeout e2e_support sets (>= 1000 ms — FPC
    3.2.2 truncates anything smaller to a zero timeout). A second Connect
    here would fail with WSAEISCONN, so none is issued. }
  Result := ConnectLocal(APort, LoopbackConnectTimeoutMs, LastErr);
  if Result = nil then
    Fail('loopback connect failed: ' + LastErr);
end;

function THTTPServerTests.PeerClosedSocket(ASocket: TInetSocket;
  ATimeoutMs: LongInt): Boolean;
var
  FD: LongInt;
  ReadySet: TFDSet;
  SetPtr: PFDSet;
  TV: TTimeVal;
  Ret: Integer;
  Deadline: QWord;
  Buf: array[0..15] of Byte;
  Got: LongInt;
begin
  { A refusing server writes its alert (and a graceful close writes a
    close_notify) before it closes the accepted socket, so the first recv
    may well return those bytes. The check therefore drains whatever the
    peer sent within ATimeoutMs — select says readable, recv consumes it —
    and decides on the end state: recv returning 0 (a clean FIN) or a
    reset/error means the peer closed; a socket that stays unreadable
    past the deadline means it was left open. }
  Result := False;
  if ASocket = nil then
    Exit;
  FD := LongInt(ASocket.Handle);
  if FD < 0 then
    Exit;
  Deadline := GetTickCount64 + QWord(ATimeoutMs);
  repeat
    TV.tv_sec := LongInt((Deadline - GetTickCount64) div 1000);
    TV.tv_usec := ((Deadline - GetTickCount64) mod 1000) * 1000;
    if TV.tv_sec < 0 then
    begin
      TV.tv_sec := 0;
      TV.tv_usec := 0;
    end;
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
    Got := fprecv(ASocket.Handle, @Buf[0], SizeOf(Buf), 0);
{$ifdef unix}
    if (Got = 0) or ((Got < 0) and ((SocketError = ESysECONNRESET) or
      (SocketError = ESysEPIPE))) then
{$else}
    { Winsock reports a peer that is gone as an error (WSAECONNRESET); this
      socket is ours and still open, so any non-positive recv means the
      connection ended. }
    if Got <= 0 then
{$endif}
    begin
      Result := True;
      Exit;
    end;
  until GetTickCount64 >= Deadline;
end;
function THTTPServerTests.GetRequest(const ATarget: string;
  AClose: Boolean): RawByteString;
begin
  Result := 'GET ' + ATarget + ' HTTP/1.1'#13#10 + 'Host: ' + SNIHost +
    #13#10;
  if AClose then
    Result := Result + 'Connection: close'#13#10;
  Result := Result + #13#10;
end;

{ ==================================================================== }
{ Tests                                                                  }
{ ==================================================================== }

{ GET /hello -> 200 with the exact body, and the handler saw the parsed
  method and target. }
procedure THTTPServerTests.TestGetReturns200;
var
  Fixture: THTTPFixture;
  Socket: TInetSocket;
  Client: THTTPTestClient;
  Resp: RawByteString;
begin
  Fixture := THTTPFixture.Create(DefaultTimeoutMs);
  Socket := nil;
  Client := nil;
  try
    Socket := ConnectLoopback(Fixture.Port);
    Client := THTTPTestClient.Create;
    AssertTrue('TLS handshake against the HTTP server',
      Client.Handshake(Socket, Fixture.Cert));
    Client.Send(GetRequest('/hello', True));
    AssertTrue('the response arrived whole', Client.ReadResponse(Resp));
    AssertEquals('status line', True,
      Pos('HTTP/1.1 200 OK', Resp) > 0);
    AssertTrue('body is the handler''s text',
      Pos('hello world', Resp) > 0);
    AssertEquals('handler saw GET', 'GET', Fixture.Handler.LastMethod);
    AssertEquals('handler saw the target', '/hello',
      Fixture.Handler.LastTarget);
    AssertEquals('one request served', 1, Fixture.Handler.Requests);
  finally
    Client.Free;
    Socket.Free;
    Fixture.Free;
  end;
end;

{ POST with a body -> 200 with the body echoed back. }
procedure THTTPServerTests.TestPostEchoBody;
const
  Ping = 'ping-1234';
var
  Fixture: THTTPFixture;
  Socket: TInetSocket;
  Client: THTTPTestClient;
  Req: RawByteString;
  Resp: RawByteString;
begin
  Fixture := THTTPFixture.Create(DefaultTimeoutMs);
  Socket := nil;
  Client := nil;
  try
    Socket := ConnectLoopback(Fixture.Port);
    Client := THTTPTestClient.Create;
    AssertTrue('TLS handshake against the HTTP server',
      Client.Handshake(Socket, Fixture.Cert));
    Req := 'POST /echo HTTP/1.1'#13#10 + 'Host: ' + SNIHost + #13#10 +
      'Content-Type: text/plain'#13#10 +
      'Content-Length: ' + IntToStr(Length(Ping)) + #13#10 +
      'Connection: close'#13#10#13#10 + Ping;
    Client.Send(Req);
    AssertTrue('the response arrived whole', Client.ReadResponse(Resp));
    AssertTrue('status is 200', Pos('HTTP/1.1 200 OK', Resp) > 0);
    AssertTrue('body echoed exactly', Pos(Ping, Resp) > 0);
    AssertEquals('handler saw POST', 'POST', Fixture.Handler.LastMethod);
    AssertEquals('handler saw the body', Ping, Fixture.Handler.LastBody);
  finally
    Client.Free;
    Socket.Free;
    Fixture.Free;
  end;
end;

{ Two connections at once: client A completes the handshake and then stays
  silent while client B gets a full round. A server whose accept loop
  blocked on A would never serve B. }
procedure THTTPServerTests.TestParallelConnections;
var
  Fixture: THTTPFixture;
  SocketA, SocketB: TInetSocket;
  ClientA, ClientB: THTTPTestClient;
  Resp: RawByteString;
begin
  Fixture := THTTPFixture.Create(DefaultTimeoutMs);
  SocketA := nil;
  SocketB := nil;
  ClientA := nil;
  ClientB := nil;
  try
    SocketA := ConnectLoopback(Fixture.Port);
    ClientA := THTTPTestClient.Create;
    AssertTrue('handshake of the first client',
      ClientA.Handshake(SocketA, Fixture.Cert));
    { A is now a live, idle, encrypted connection: the worker serving A is
      blocked reading its first request. }

    SocketB := ConnectLoopback(Fixture.Port);
    ClientB := THTTPTestClient.Create;
    AssertTrue('handshake of the second client',
      ClientB.Handshake(SocketB, Fixture.Cert));
    ClientB.Send(GetRequest('/hello', True));
    AssertTrue('the second client got its response while the first was ' +
      'idle', ClientB.ReadResponse(Resp));
    AssertTrue('the second response is 200',
      Pos('HTTP/1.1 200 OK', Resp) > 0);

    { Releasing A ends its worker (EOF), so Fixture's destructor joins it. }
    ClientA.Free;
    ClientA := nil;
    SocketA.Free;
    SocketA := nil;
  finally
    ClientB.Free;
    ClientA.Free;
    SocketB.Free;
    SocketA.Free;
    Fixture.Free;
  end;
end;

{ Several requests on one connection; the server closes only after the one
  that said Connection: close. }
procedure THTTPServerTests.TestKeepAliveMultipleRequests;
var
  Fixture: THTTPFixture;
  Socket: TInetSocket;
  Client: THTTPTestClient;
  Resp: RawByteString;
  I: Integer;
begin
  Fixture := THTTPFixture.Create(DefaultTimeoutMs);
  Socket := nil;
  Client := nil;
  try
    Socket := ConnectLoopback(Fixture.Port);
    Client := THTTPTestClient.Create;
    AssertTrue('TLS handshake against the HTTP server',
      Client.Handshake(Socket, Fixture.Cert));

    { Three keep-alive requests — HTTP/1.1 defaults to keep-alive, no
      Connection header sent. }
    for I := 1 to 3 do
    begin
      Client.Send(GetRequest('/hello', False));
      AssertTrue('keep-alive response ' + IntToStr(I) + ' arrived',
        Client.ReadResponse(Resp));
      AssertTrue('keep-alive response ' + IntToStr(I) + ' is 200',
        Pos('HTTP/1.1 200 OK', Resp) > 0);
    end;
    AssertEquals('all three requests served', 3, Fixture.Handler.Requests);

    { The fourth says close: answered, then the server ends the stream. }
    Client.Send(GetRequest('/hello', True));
    AssertTrue('the closing response arrived', Client.ReadResponse(Resp));
    AssertTrue('the closing response is 200',
      Pos('HTTP/1.1 200 OK', Resp) > 0);
    { The server closes with close_notify on the graceful path, so the
      next Recv reports a clean end of stream, not an error. }
    AssertTrue('the server closed the connection after Connection: close',
      Client.RecvOnce >= 0);
  finally
    Client.Free;
    Socket.Free;
    Fixture.Free;
  end;
end;

{ A client that connects and says nothing: the connection worker ends at
  TimeoutMs and closes the socket, and the server keeps accepting. }
procedure THTTPServerTests.TestSilentClientTimesOutAndServerSurvives;
var
  Fixture: THTTPFixture;
  Silent, Socket: TInetSocket;
  Client: THTTPTestClient;
  Resp: RawByteString;
  Ok: Boolean;
  Msg: string;
begin
  Fixture := THTTPFixture.Create(SilentTimeoutMs);
  Silent := nil;
  Socket := nil;
  Client := nil;
  try
    Silent := ConnectLoopback(Fixture.Port);
    { No TLS, no request — just an open socket. The worker serving it
      waits for a ClientHello and ends when the readiness bound expires. }
    Sleep(SilentWaitMs);
    AssertTrue('the timed-out connection was closed',
      PeerClosedSocket(Silent, PeerCloseWaitMs));
    Silent.Free;
    Silent := nil;

    { The server lives on: a fresh round still gets its 200. The client's
      error text joins the message so a failure says why. }
    Socket := ConnectLoopback(Fixture.Port);
    Client := THTTPTestClient.Create;
    Ok := Client.Handshake(Socket, Fixture.Cert);
    Msg := 'TLS handshake after the timeout';
    if not Ok then
      Msg := Msg + ': ' + Client.Error;
    AssertTrue(Msg, Ok);
    Client.Send(GetRequest('/hello', True));
    AssertTrue('the server still serves', Client.ReadResponse(Resp));
    AssertTrue('the post-timeout response is 200',
      Pos('HTTP/1.1 200 OK', Resp) > 0);
  finally
    Client.Free;
    Socket.Free;
    Silent.Free;
    Fixture.Free;
  end;
end;

{ Garbage where a ClientHello should be: the handshake fails with a typed
  error, the worker swallows it, and the server keeps accepting. }
procedure THTTPServerTests.TestGarbageHandshakeServerSurvives;
const
  { A complete, well-framed TLS record (the length matches the body, so
    the server never waits for more bytes) whose handshake message is an
    invalid type: the record decodes, the handshake message does not. }
  Garbage: array[0..20] of Byte =
    ($16,               { content type: handshake }
     $03, $01,          { legacy record version }
     $00, $10,          { length: exactly the 16 body bytes below }
     $FF,               { handshake type: not a valid message type }
     $FF, $FF, $FF,     { length: larger than any handshake message }
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
var
  Fixture: THTTPFixture;
  Bad, Socket: TInetSocket;
  Client: THTTPTestClient;
  Resp: RawByteString;
begin
  Fixture := THTTPFixture.Create(DefaultTimeoutMs);
  Bad := nil;
  Socket := nil;
  Client := nil;
  try
    Bad := ConnectLoopback(Fixture.Port);
    { A record frame whose handshake message is nonsense: the refusing
      session raises, the worker thread swallows it, and the accepted
      socket ends. }
    fpSend(Bad.Handle, @Garbage[0], SizeOf(Garbage), 0);
    Sleep(500);
    AssertTrue('the refused handshake closed the socket',
      PeerClosedSocket(Bad, PeerCloseWaitMs));
    Bad.Free;
    Bad := nil;

    Socket := ConnectLoopback(Fixture.Port);
    Client := THTTPTestClient.Create;
    AssertTrue('TLS handshake after the garbage',
      Client.Handshake(Socket, Fixture.Cert));
    Client.Send(GetRequest('/hello', True));
    AssertTrue('the server still serves', Client.ReadResponse(Resp));
    AssertTrue('the post-garbage response is 200',
      Pos('HTTP/1.1 200 OK', Resp) > 0);
  finally
    Client.Free;
    Socket.Free;
    Bad.Free;
    Fixture.Free;
  end;
end;

{ A client that vanishes mid-handshake (connect, then close with nothing
  sent): the worker sees EOF and ends, and the server keeps accepting. }
procedure THTTPServerTests.TestVanishingClientServerSurvives;
var
  Fixture: THTTPFixture;
  Socket: TInetSocket;
  Client: THTTPTestClient;
  Resp: RawByteString;
begin
  Fixture := THTTPFixture.Create(DefaultTimeoutMs);
  Socket := nil;
  Client := nil;
  try
    Socket := ConnectLoopback(Fixture.Port);
    { The connection is queued, the worker accepts it and reads EOF from a
      socket closed right here. }
    Socket.Free;
    Socket := nil;
    Sleep(500);

    Socket := ConnectLoopback(Fixture.Port);
    Client := THTTPTestClient.Create;
    AssertTrue('TLS handshake after the vanishing client',
      Client.Handshake(Socket, Fixture.Cert));
    Client.Send(GetRequest('/hello', True));
    AssertTrue('the server still serves', Client.ReadResponse(Resp));
    AssertTrue('the post-vanish response is 200',
      Pos('HTTP/1.1 200 OK', Resp) > 0);
  finally
    Client.Free;
    Socket.Free;
    Fixture.Free;
  end;
end;

{ One pass over the served-connection paths, everything released before it
  returns; raises instead of asserting (an assertion's message string would
  be retained by the framework and read as heap growth). }
procedure THTTPServerTests.RunHeapNeutralCycle;
var
  Fixture: THTTPFixture;
  Socket: TInetSocket;
  Client: THTTPTestClient;
  Resp: RawByteString;
begin
  Fixture := nil;
  Socket := nil;
  Client := nil;
  try
    Fixture := THTTPFixture.Create(DefaultTimeoutMs);
    Socket := ConnectLoopback(Fixture.Port);
    Client := THTTPTestClient.Create;
    if not Client.Handshake(Socket, Fixture.Cert) then
      raise Exception.Create('heap cycle: handshake failed: ' +
        Client.Error);
    { A keep-alive request, then a closing one — both paths of one
      connection. }
    Client.Send(GetRequest('/hello', False));
    if not Client.ReadResponse(Resp) then
      raise Exception.Create('heap cycle: first response incomplete');
    Resp := '';
    Client.Send(GetRequest('/hello', True));
    if not Client.ReadResponse(Resp) then
      raise Exception.Create('heap cycle: closing response incomplete');
    Resp := '';
    Client.Shutdown;
  finally
    Client.Free;
    Socket.Free;
    { Fixture frees the server (joining every worker), the configuration
      copies and the credential. }
    Fixture.Free;
  end;
end;

{ Heap neutrality of the served-connection paths (`make leaktest`): a
  server start/stop with a request round must leave no session, worker
  thread, key clone, ephemeral pair, transport or socket behind. Without
  heap tracing there is nothing to measure, but the cycle still runs so the
  paths stay exercised. }
procedure THTTPServerTests.TestServerNoLeak;
{$ifdef TLS_HEAPTRACE}
var
  before, after: PtrUInt;
  I: Integer;
{$endif}
begin
  { Warm-up pass first: one-time allocations (the RNG state, curve
    constants, the thread manager) must happen before the baseline. }
  RunHeapNeutralCycle;
{$ifdef TLS_HEAPTRACE}
  for I := 1 to 2 do
  begin
    before := HeapUsedBytes;
    RunHeapNeutralCycle;
    after := HeapUsedBytes;
    AssertTrue('no heap growth from a served HTTP connection cycle',
      Int64(after) - Int64(before) < LEAK_BOUND);
  end;
{$else}
  { Not built with heap tracing: the check runs under `make leaktest`. }
{$endif}
end;

{ Interop: `openssl s_client` against the running server gets the 200
  response. Skipped when the openssl CLI is unavailable (AGENTS.md rule 3:
  skipped here, never weakened or deleted). }
procedure THTTPServerTests.TestOpenSSLClientGet;
const
  RequestText = 'GET /interop HTTP/1.1'#13#10 + 'Host: localhost'#13#10 +
    'Connection: close'#13#10#13#10;
var
  Fixture: THTTPFixture;
  PemPath, PemBlock: RawByteString;
  Stream: TFileStream;
  ClientRun: TE2EClientRun;
  Args: array of string;
begin
  if not OpenSSLAvailable then
  begin
    { The documented skip: the CLI is simply not there. }
    Exit;
  end;
  Fixture := THTTPFixture.Create(DefaultTimeoutMs);
  try
    { The self-signed certificate as PEM, so s_client can pin it: the
      throwaway credential never touches the repository. A random name
      keeps two concurrent runs (or a stale leftover) apart; the file is
      deleted below. }
    PemBlock := CertificatePEM(Fixture.Cert);
    PemPath := IncludeTrailingPathDelimiter(GetEnvironmentVariable('TMP')) +
      'tls_httpserver_ca_' + IntToStr(Random($7FFFFFFF)) + '.pem';
    Stream := TFileStream.Create(string(PemPath), fmCreate);
    try
      Stream.WriteBuffer(PemBlock[1], Length(PemBlock));
    finally
      Stream.Free;
    end;
    try
      SetLength(Args, 4);
      Args[0] := '-CAfile';
      Args[1] := string(PemPath);
      Args[2] := '-servername';
      Args[3] := SNIHost;
      if not RunOpenSSLClient(Fixture.Port, Args, RequestText,
        ClientRun) then
        Exit;   { openssl vanished between the check and the run }
      AssertFalse('the s_client run did not hang', ClientRun.TimedOut);
      AssertTrue('s_client output shows the 200 response: ' +
        string(ClientRun.Output),
        Pos('HTTP/1.1 200', string(ClientRun.Output)) > 0);
      AssertTrue('s_client output shows the body: ' +
        string(ClientRun.Output),
        Pos('interop-ok', string(ClientRun.Output)) > 0);
      AssertEquals('s_client exited cleanly', 0, ClientRun.ExitCode);
    finally
      DeleteFile(string(PemPath));
    end;
  finally
    Fixture.Free;
  end;
end;

initialization
  RegisterTest(THTTPServerTests);

end.