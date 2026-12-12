{ SPDX-License-Identifier: Apache-2.0 }
unit tls.httpserver;

{$mode objfpc}{$H+}
{$modeswitch advancedrecords}

{HTTPS server integration (layer 4, task 27 — docs/tasks/27-http-server.md),
 stage S7 of docs/plan-server.md.

  This unit wires the transport-independent HTTP/1.1 core (tls.httpcore) to
  the TLS server stack of tls.tlsserversocket: configuration binding, the
  handler callback, the per-connection worker and the accept loop. Like the
  rest of layer 4 it is the only place on the HTTP side that touches a
  socket, and every protocol byte is still parsed and serialized by
  tls.httpcore, never here.

  Configuration follows tls.tlsserversocket exactly: THTTPServerConfig binds
  a TTTLSServerConfig (certificate chain in DER leaf-first, borrowed
  RSAKey/ECKey, expected SNI Host, advertised-only ALPN) with the bind
  host/port and the per-connection TimeoutMs. Key material enters only
  through this configuration — the keys are borrowed references owned by the
  caller, cloned by the TLS session per connection, and never serialized
  back out or logged. }

interface

uses
  Classes, SysUtils, ssockets,
  tls.httpcore, tls.tlsserversocket;

{--- Configuration --------------------------------------------------------}

type
  { Typed error of this unit: a bad HTTP-layer configuration (bind address,
    listening port, connection timeout). Configuration problems of the TLS
    half are reported unchanged as ETLSServerSocketError by
    ServerConfigValidate, so the caller sees one typed error per layer. }
  EHTTPServerError = class(Exception);

  { Configuration of one HTTPS endpoint, passed in by the consumer — the
    library reads no files and no configuration of its own.

    TLS is the TLS half exactly as tls.tlsserversocket defines it: the DER
    certificate chain (leaf first, owned by the record), the borrowed
    RSAKey/ECKey pair (exactly one set, never freed here), the expected SNI
    Host and the advertised-only ALPN list. Because TLS is a managed record,
    assigning a configuration copies the chain and the ALPN list.

    BindHost/Port are where TTLSTCPServerListener binds: BindHost is the
    IPv4 address ('0.0.0.0' for all interfaces, '127.0.0.1' for loopback),
    Port the listening port (1..65535). BindHost is a plain IPv4 dotted
    quad here, not an SNI name: it is never sent on the wire.

    TimeoutMs bounds one readiness wait of every accepted connection's TLS
    transport, exactly as TTLSServerSession.TimeoutMs, so a stalled or
    malicious peer cannot hang a connection (and, in the threaded server,
    an accept-loop slot) forever. }
  THTTPServerConfig = record
    { TLS half: chain, keys, SNI host, ALPN. }
    TLS: TTTLSServerConfig;
    { Bind address for TTLSTCPServerListener; '0.0.0.0' by default. }
    BindHost: string;
    { Listening port; 0 means unset and fails validation. }
    Port: Word;
    { Readiness bound per connection in milliseconds (0 waits
      indefinitely); defaults to the TLS session default. }
    TimeoutMs: LongInt;
  end;

{ Resets a configuration to the untouched state: the TLS half is emptied
  through ServerConfigClear (the certificate chain and ALPN list are
  released; the key objects are NOT freed — they belong to the caller),
  BindHost becomes '', Port becomes 0 and TimeoutMs goes back to
  TLSServerSocketDefaultTimeoutMs. A cleared configuration fails
  HTTPServerConfigValidate until it is filled in again. Calling it twice
  is harmless. }
procedure HTTPServerConfigClear(var AConfig: THTTPServerConfig);

{ Validates a whole configuration before it is used: the TLS half through
  ServerConfigValidate (chain, key, SNI host, ALPN — a problem there is
  raised unchanged as ETLSServerSocketError), then the HTTP half: BindHost
  must be a non-empty IPv4 dotted quad of four 0..255 parts or a DNS host
  name the listener accepts, Port must be 1..65535, and TimeoutMs must be
  non-negative. A problem in the HTTP half raises EHTTPServerError. Running
  this before a socket is opened keeps a misconfigured endpoint from
  binding a port it cannot serve. }
procedure HTTPServerConfigValidate(const AConfig: THTTPServerConfig);

{--- Handler --------------------------------------------------------------}

type
  { PREFERRED handler form: one interface method per request. Implementing
    the handler as an interface (instead of a class with a virtual method)
    keeps the consumer's object out of the library's ownership: the server
    only ever holds an interface reference, which it releases when the
    connection ends.

    HandleRequest receives one fully parsed request (tls.httpcore has
    already enforced every limit and refused chunked/CONNECT/Upgrade/
    pipelining, so the handler sees a well-formed THTTPServerRequest) and
    must fill AResponse completely: StatusCode is set by the handler and
    validated by WriteResponse (outside 100..599 raises
    ecInvalidStatus). Headers, Body and KeepAlive are whatever the handler
    wants; the server overrides KeepAlive with the request's own
    WantsKeepAlive decision, because keep-alive is a protocol fact the
    handler must not renegotiate.

    Raising an EHTTPError from the handler is answered with the matching
    error response (see ServeHTTPConnection); any other exception ends the
    connection and propagates to the caller after the session is released. }
  IHTTPHandler = interface
    ['{3F6A1D2C-84B7-4E59-A0C3-91D7E2B8F4A6}']
    procedure HandleRequest(const ARequest: THTTPServerRequest;
      out AResponse: THTTPServerResponse);
  end;

  { Procedural convenience form of the same contract: a plain (non-anonymous
    — FPC 3.2.2 has no anonymous methods) procedure with exactly the shape
    of IHTTPHandler.HandleRequest. Wrap it with HTTPHandler to get an
    IHTTPHandler; for stateful handlers prefer implementing IHTTPHandler
    directly. }
  THTTPHandlerFunc = procedure(const ARequest: THTTPServerRequest;
    out AResponse: THTTPServerResponse);

  { Adapter: hands the call through to a THTTPHandlerFunc. TInterfacedObject,
    so the connection keeps it alive through its interface reference and it
    is released when the connection ends. A nil function is a programming
    mistake and is refused by the HTTPHandler factory (not by every call). }
  THTTPFuncHandler = class(TInterfacedObject, IHTTPHandler)
  private
    FFunc: THTTPHandlerFunc;
  public
    constructor Create(AFunc: THTTPHandlerFunc);
    procedure HandleRequest(const ARequest: THTTPServerRequest;
      out AResponse: THTTPServerResponse);
    property Func: THTTPHandlerFunc read FFunc;
  end;

{ Wraps a procedural handler into the preferred IHTTPHandler interface.
  A nil function raises EHTTPServerError here, before any connection can
  reach it. }
function HTTPHandler(AFunc: THTTPHandlerFunc): IHTTPHandler;

{--- Per-connection serving -----------------------------------------------}

type
  { IHTTPByteTransport over a completed TTLSServerSession: Read delegates
    to Session.Recv and Write to Session.Send, so the whole HTTP core runs
    on the encrypted channel without knowing anything about TLS.

    Two semantic notes, both matching the tls.httpcore contract:

      - Recv reports a timeout exactly like an EOF (0 bytes), which the
        core reads as a clean stream closure: an idle keep-alive connection
        closes quietly, and a timeout mid-request surfaces as the core's
        ecUnexpectedEOF. That is why ServeHTTPConnection needs no separate
        timeout path.
      - Send raises a typed TLS error (ETLS13Error/ETLS12Error) when the
        write fails instead of returning a short count, so Write here lets
        it propagate unchanged; the core's ecWriteFailed covers only a
        refusal this adapter itself can express (nothing to send).

    The session is BORROWED: ServeHTTPConnection owns it and frees it. }
  THTTPSessionTransport = class(TInterfacedObject, IHTTPByteTransport)
  private
    FSession: TTLSServerSession;
  public
    constructor Create(ASession: TTLSServerSession);
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    property Session: TTLSServerSession read FSession;
  end;

{ Serves one accepted connection end to end: builds a TTLSServerSession
  from AConfig.TLS with the configured TimeoutMs, runs the handshake on
  AStream (which the session takes ownership of, exactly as
  TTLSServerSession.Accept documents), then loops
  parse -> AHandler.HandleRequest -> WriteResponse over the encrypted
  channel for as long as the request wants keep-alive (tls.httpcore
  DecideKeepAlive decides, not the handler), until:

    - a clean idle close (the peer closed an idle keep-alive connection, or
      TimeoutMs expired — Recv reports a timeout as end of stream);
    - Connection: close / an HTTP/1.0 client without keep-alive;
    - a malformed or refused request: the EHTTPError is answered with a
      matching 4xx/5xx text response and Connection: close (a refused
      request makes the rest of the stream unparseable, so the connection
      ends after the error); ecWriteFailed instead closes without a
      response — there is no channel left to answer on;
    - a failed handshake: the exception propagates after cleanup, with the
      layer-3 alert already sent by the refusing server (TTLSServerSession
      guarantees the connection is released, never half-open).

  Whatever happened, the session is freed in a finally block, so no key
  clone, ephemeral pair, transport or socket survives a served connection.
  The connection is closed with close_notify (Session.Shutdown) on every
  path that still has a working channel; a broken one uses Close instead.
  A handler exception other than EHTTPError ends the connection and
  propagates to the caller after the session is released — the worker
  thread (the accept-loop side) decides what a broken handler means for
  the server. }
procedure ServeHTTPConnection(const AConfig: THTTPServerConfig;
  AStream: TSocketStream; AHandler: IHTTPHandler);
{--- Threaded server --------------------------------------------------------}

type
  { One accepted connection served on its own thread — the "thread per
    connection" the task spec asks for, so the accept loop never blocks on a
    slow client.

    The thread runs ServeHTTPConnection end to end: TLS handshake, the
    parse -> HandleRequest -> WriteResponse loop for as long as the
    connection lives, and the graceful close. It owns AStream from the
    moment the constructor returns: ServeHTTPConnection hands the stream to
    the session, and the session frees it on every path — including a failed
    handshake and a handler that raises — so nothing (socket, key clone,
    ephemeral pair, secret) outlives the thread.

    No exception ever escapes Execute: a connection that breaks mid-request,
    a refused handshake (ETLSServerSocketError, after the layer-3 alert has
    already gone out) or a handler failure is swallowed, because an
    exception crossing a thread boundary would reach the RTL's default
    handling and could take the whole server down. The library logs nothing
    about peers, by design. }
  THTTPConnectionThread = class(TThread)
  private
    { Configuration copy: the certificate chain and the ALPN list are managed
      dynamic arrays, so the assignment gives this thread its own copy; the
      key objects stay borrowed and must outlive the thread (the server's
      Stop joins every worker before it returns). }
    FConfig: THTTPServerConfig;
    FStream: TSocketStream;
    FHandler: IHTTPHandler;
  protected
    procedure Execute; override;
  public
    { Validates AStream, AHandler and the configuration (ServerConfigValidate
      plus the non-negative TimeoutMs that ServeHTTPConnection relies on to
      hand the stream to the session on every path) before anything is
      owned: when the constructor raises, AStream is still the caller's and
      must be freed by it. On success the thread owns AStream and starts
      running immediately. }
    constructor Create(const AConfig: THTTPServerConfig;
      AStream: TSocketStream; AHandler: IHTTPHandler);
  end;

  { A thread-per-connection HTTPS endpoint: TTLSTCPServerListener accepts,
    every connection is handed to a THTTPConnectionThread, and Stop shuts
    the whole thing down.

    Start validates the configuration, binds and opens the listener, and
    starts the accept loop on its own internal thread, so Start returns at
    once and the caller stays free (the loop thread is private plumbing —
    THTTPServer holds it as a plain TThread and joins it in Stop).

    Stop is idempotent: it asks the accept loop to end, wakes a loop that is
    blocked in fpAccept with a best-effort loopback connect, closes the
    listener, joins the accept-loop thread and reaps every worker thread —
    the loop thread's cleanup waits for each connection thread, so after
    Stop returns no thread, socket, session or key clone of the server is
    left. A worker serving a live keep-alive connection is waited for until
    that connection ends, so a finite TimeoutMs is what bounds Stop in the
    presence of silent peers. Restart is not supported (TTLSTCPServerListener
    is terminal once closed): create a fresh instance instead —
    SO_REUSEADDR lets it bind the same port.

    Thread-safety: Start is called once, and Stop may be called from any
    thread (typically the one that wants the server gone); concurrent Stop
    calls are the caller's concern. }
  THTTPServer = class
  private
    { Configuration copy; validated in Start, before the port is bound. }
    FConfig: THTTPServerConfig;
    FHandler: IHTTPHandler;
    FListener: TTLSTCPServerListener;
    { The accept-loop engine (THTTPServerLoopThread, an internal class of
      the implementation section), created by Start and joined and freed by
      Stop; typed as the base so the internal class stays out of the API. }
    FLoop: TThread;
    { Set by Stop, checked to make it idempotent and by Destroy. }
    FStopped: Boolean;
    function GetListening: Boolean;
  public
    { Takes copies of the configuration and the handler reference; nothing
      is validated or bound here — Start does that, so a THTTPServer can be
      built long before it is started. }
    constructor Create(const AConfig: THTTPServerConfig;
      AHandler: IHTTPHandler);
    { Stops the server if it is still running (as Stop documents) and frees
      the listener. Safe on a server that was never started. }
    destructor Destroy; override;

    { Validates the configuration, binds, listens and starts the accept loop
      on its own thread. Raises EHTTPServerError (HTTP half) or
      ETLSServerSocketError (TLS half and bind failures) and leaves no
      listening socket behind on any failure. Starting twice raises
      EHTTPServerError. }
    procedure Start;

    { Ends the server: stops the accept loop, closes the listener, joins the
      loop thread and frees every worker thread it started. Idempotent and
      safe before Start. }
    procedure Stop;

    { True between a successful Start and the listener closing. }
    property Listening: Boolean read GetListening;
    { The configured listening port (FConfig.Port). }
    property Port: Word read FConfig.Port;
  end;

implementation

{ Bind address check: the same conservative ASCII character set
  ServerConfigCheckHost applies to an SNI name — letters, digits, '-' and
  '.' only — with no leading or trailing '.' or '-' and no empty label
  (".."). On top of that, a value that looks like a dotted quad (three
  dots, every other byte a digit) must be a real IPv4 address: four parts
  of 1..3 digits, each 0..255. Anything else that passes the character
  rules is treated as a host name; a value the listener cannot actually
  bind is refused later, loudly, by TTLSTCPServerListener. }
function HTTPCheckBindHost(const AHost: string): Boolean;
  function AllDigits(const S: string): Boolean;
  var
    K: Integer;
  begin
    Result := False;
    if S = '' then
      Exit;
    Result := True;
    for K := 1 to Length(S) do
      if not (S[K] in ['0'..'9']) then
        Exit(False);
  end;

var
  I, K, Dots, Parts, Start, Len: Integer;
  S: string;
  Valid: Boolean;
begin
  Result := False;
  if (AHost = '') or (Length(AHost) > TLSServerHostMaxLen) then
    Exit;
  for I := 1 to Length(AHost) do
    if not (AHost[I] in ['a'..'z', 'A'..'Z', '0'..'9', '-', '.']) then
      Exit;
  if (AHost[1] in ['.', '-']) or (AHost[Length(AHost)] in ['.', '-']) then
    Exit;
  if Pos('..', AHost) > 0 then
    Exit;

  { Dotted-quad shape? Then it must be a valid IPv4 address. }
  Dots := 0;
  for I := 1 to Length(AHost) do
    if AHost[I] = '.' then
      Inc(Dots);
  if Dots = 3 then
  begin
    { Split on the dots and validate every part; three dots guarantee four
      parts, but a part may still be empty (checked by Len >= 1 below). }
    Parts := 0;
    Start := 1;
    Valid := True;
    for K := 1 to Length(AHost) + 1 do
      if (K > Length(AHost)) or (AHost[K] = '.') then
      begin
        Inc(Parts);
        Len := K - Start;
        S := Copy(AHost, Start, Len);
        Start := K + 1;
        if (Len < 1) or (Len > 3) or (not AllDigits(S)) or
           (StrToInt(S) > 255) then
          Valid := False;
      end;
    Result := Valid and (Parts = 4);
    Exit;
  end;

  { Not quad-shaped: the character and label rules above already accept
    it as a host name. }
  Result := True;
end;

procedure HTTPServerConfigClear(var AConfig: THTTPServerConfig);
begin
  ServerConfigClear(AConfig.TLS);
  AConfig.BindHost := '';
  AConfig.Port := 0;
  AConfig.TimeoutMs := TLSServerSocketDefaultTimeoutMs;
end;

procedure HTTPServerConfigValidate(const AConfig: THTTPServerConfig);
begin
  { TLS half first, so the caller sees the TLS layer's own typed error. }
  ServerConfigValidate(AConfig.TLS);

  if not HTTPCheckBindHost(AConfig.BindHost) then
    raise EHTTPServerError.CreateFmt(
      'Bind address "%s" is not a valid IPv4 dotted quad or host name',
      [AConfig.BindHost]);
  if AConfig.Port < 1 then
    raise EHTTPServerError.CreateFmt(
      'Listening port %d is out of range 1..65535', [AConfig.Port]);
  if AConfig.TimeoutMs < 0 then
    raise EHTTPServerError.CreateFmt(
      'Connection timeout %d ms is negative', [AConfig.TimeoutMs]);
end;

{--- Handler implementation ------------------------------------------------}

constructor THTTPFuncHandler.Create(AFunc: THTTPHandlerFunc);
begin
  if not Assigned(AFunc) then
    raise EHTTPServerError.Create('Handler function must not be nil');
  FFunc := AFunc;
  inherited Create;
end;

procedure THTTPFuncHandler.HandleRequest(const ARequest: THTTPServerRequest;
  out AResponse: THTTPServerResponse);
begin
  { out parameter: the caller gets a zeroed record, the function must fill
    it completely — the same contract as IHTTPHandler.HandleRequest. }
  FFunc(ARequest, AResponse);
end;

function HTTPHandler(AFunc: THTTPHandlerFunc): IHTTPHandler;
begin
  Result := THTTPFuncHandler.Create(AFunc);
end;

{--- Session transport implementation --------------------------------------}

constructor THTTPSessionTransport.Create(ASession: TTLSServerSession);
begin
  if ASession = nil then
    raise EHTTPServerError.Create('Session must not be nil');
  FSession := ASession;
  inherited Create;
end;

function THTTPSessionTransport.Read(var ABuffer; ACount: LongInt): LongInt;
begin
  { Recv returns 0 both at end of stream and on a TimeoutMs expiry — the
    core treats either as a clean closure, which is exactly the idle
    keep-alive close behaviour wanted here. }
  Result := FSession.Recv(ABuffer, ACount);
end;

function THTTPSessionTransport.Write(const ABuffer; ACount: LongInt): LongInt;
var
  Data: TBytes;
begin
  Data := nil;
  if ACount <= 0 then
    Exit(0);
  SetLength(Data, ACount);
  Move(ABuffer, Data[0], ACount);
  { Send raises a typed TLS error on failure (it never returns a short
    count), so a write failure propagates unchanged to the caller. }
  FSession.Send(Data);
  Result := ACount;
end;

{--- Error responses --------------------------------------------------------}

{ Maps a refused request to the status code and reason phrase of the error
  response. The mapping follows RFC 7231 semantics for the kinds the core
  can raise; anything unexpected falls back to 500 so a new EHTTPError kind
  never silently produces a 2xx. }
function HTTPErrorStatus(AKind: THTTPErrorKind): Integer;
begin
  case AKind of
    ecUnsupportedMethod:                 Result := 405;
    ecUnsupportedVersion:                Result := 505;
    ecTooManyHeaders,
    ecHeaderTooLarge:                    Result := 431;
    ecTargetTooLong:                     Result := 414;
    ecBodyTooLarge:                      Result := 413;
    ecUnsupportedTransferEncoding,
    ecUpgradeUnsupported:                Result := 501;
    ecMultipartBody:                     Result := 415;
    ecMalformedRequestLine,
    ecMalformedHeader,
    ecInvalidContentLength,
    ecPipelining,
    ecUnexpectedEOF:                     Result := 400;
  else
    Result := 500;
  end;
end;

function HTTPErrorReason(AKind: THTTPErrorKind): string;
begin
  case AKind of
    ecUnsupportedMethod:                 Result := 'Method Not Allowed';
    ecUnsupportedVersion:                Result := 'HTTP Version Not Supported';
    ecTooManyHeaders,
    ecHeaderTooLarge:                    Result := 'Request Header Fields Too Large';
    ecTargetTooLong:                     Result := 'URI Too Long';
    ecBodyTooLarge:                      Result := 'Content Too Large';
    ecUnsupportedTransferEncoding,
    ecUpgradeUnsupported:                Result := 'Not Implemented';
    ecMultipartBody:                     Result := 'Unsupported Media Type';
    ecMalformedRequestLine,
    ecMalformedHeader,
    ecInvalidContentLength,
    ecPipelining,
    ecUnexpectedEOF:                     Result := 'Bad Request';
  else
    Result := 'Internal Server Error';
  end;
end;

{ The error message as plain ASCII bytes for the response body. The typed
  messages of this library are English ASCII; the conversion exists only to
  feed THTTPServerResponse.Body. }
function HTTPMessageBytes(const S: string): TBytes;
var
  Data: TBytes;
begin
  Data := nil;
  SetLength(Data, Length(S));
  if Length(S) > 0 then
    Move(S[1], Data[0], Length(S));
  Result := Data;
end;

{--- Connection serving -----------------------------------------------------}

procedure ServeHTTPConnection(const AConfig: THTTPServerConfig;
  AStream: TSocketStream; AHandler: IHTTPHandler);
var
  Session: TTLSServerSession;
  Transport: IHTTPByteTransport;
  Request: THTTPServerRequest;
  Response: THTTPServerResponse;
begin
  if AStream = nil then
    raise EHTTPServerError.Create('Connection stream must not be nil');
  if AHandler = nil then
    raise EHTTPServerError.Create('Handler must not be nil');

  { One session per connection: it clones the configured key, runs the
    handshake and owns the stream; freeing it releases the key clone, the
    ephemeral (EC)DHE pair, every secret, the transport and the socket. }
  Session := TTLSServerSession.Create(AConfig.TLS, AConfig.TimeoutMs);
  try
    { Takes ownership of AStream; on failure it releases everything itself
      and re-raises the original typed error, so nothing is left here to
      clean beyond the session object itself. }
    Session.Accept(AStream);
    Transport := THTTPSessionTransport.Create(Session);

    while True do
    begin
      { Fresh response per iteration: a var/out callee only guarantees the
        managed fields it writes, so no value may leak from the previous
        request through the ones the handler leaves untouched. }
      Response.StatusCode := 0;
      Response.ReasonPhrase := '';
      Response.Headers.Clear;
      Response.Body := nil;
      Response.KeepAlive := False;
      try
        { ProcessRequest returns False only on a clean idle close (EOF or
          TimeoutMs expiry before the first byte); every other end of
          stream raises EHTTPError. }
        if not ProcessRequest(Transport, Request) then
          Break;

        AHandler.HandleRequest(Request, Response);
        { Keep-alive is the protocol's decision, not the handler's. }
        Response.KeepAlive := Request.WantsKeepAlive;
        WriteResponse(Transport, Response);
        if not Request.WantsKeepAlive then
          Break;
      except
        on E: EHTTPError do
        begin
          if E.ErrorCode = ecWriteFailed then
          begin
            { No channel left to answer on: Close never raises, Shutdown
              after Close is a no-op. }
            Session.Close;
            Break;
          end;
          { Refused or malformed request: answer with the matching error
            and Connection: close, then end the connection — the bytes
            after a malformed request cannot be parsed reliably. }
          try
            Response.StatusCode := HTTPErrorStatus(E.ErrorCode);
            Response.ReasonPhrase := HTTPErrorReason(E.ErrorCode);
            Response.Headers.Clear;
            Response.Headers.Add('Content-Type', 'text/plain');
            Response.Headers.Add('Connection', 'close');
            Response.Body := HTTPMessageBytes(E.Message);
            Response.KeepAlive := False;
            WriteResponse(Transport, Response);
          except
            { The peer is gone or the write failed: stop without another
              attempt, Close skips the close_notify that cannot go out. }
            Session.Close;
          end;
          Break;
        end;
      end;
    end;

    { Graceful end on every path that still has a working channel. }
    Session.Shutdown;
  finally
    Session.Free;
  end;
end;

{--- Connection worker thread ------------------------------------------------}

constructor THTTPConnectionThread.Create(const AConfig: THTTPServerConfig;
  AStream: TSocketStream; AHandler: IHTTPHandler);
begin
  { Validation happens before anything is owned, so a refused connection
    leaves AStream with the caller: the accept loop frees it and keeps
    serving. Validating the same configuration ServeHTTPConnection will
    validate again also guarantees that everything it does before handing
    the stream to the session succeeds — the session re-validates its copy,
    and its transport only refuses a negative timeout — so from the
    constructor's return on, the session owns (and frees) the stream on
    every path, failed handshake included. }
  if AStream = nil then
    raise EHTTPServerError.Create('Connection stream must not be nil');
  if AHandler = nil then
    raise EHTTPServerError.Create('Handler must not be nil');
  ServerConfigValidate(AConfig.TLS);
  if AConfig.TimeoutMs < 0 then
    raise EHTTPServerError.CreateFmt(
      'Connection timeout %d ms is negative', [AConfig.TimeoutMs]);

  { Created suspended so the managed fields below are in place before the
    thread runs; Start resumes it. }
  inherited Create(True);
  FConfig := AConfig;
  FStream := AStream;
  FHandler := AHandler;
  Start;
end;

procedure THTTPConnectionThread.Execute;
begin
  try
    { Handshake, request loop and graceful close. The session inside frees
      the stream, the key clone, the ephemeral pair and every secret on
      every path — including every failure the except below swallows. }
    ServeHTTPConnection(FConfig, FStream, FHandler);
  except
    { A broken connection, a refused handshake (ETLSServerSocketError, after
      the layer-3 alert has already gone out) or a raising handler must
      never take the server down: nothing may escape Execute into the RTL's
      default exception handling. Everything ServeHTTPConnection can fail
      on is already released by its finally block, so the failure is simply
      dropped — the library logs nothing about peers, by design. }
  end;
end;

{--- Accept-loop engine (internal to THTTPServer) -----------------------------}

type
  { The accept loop of one THTTPServer: AcceptConnection on the listener,
    one THTTPConnectionThread per connection, a stop request that another
    thread may raise at any time, and the reaping of every worker before
    this thread is freed. THTTPServer holds it as a plain TThread, so the
    class stays out of the public API of the unit. }
  THTTPServerLoopThread = class(TThread)
  private
    { Configuration copy: the certificate chain and the ALPN list are
      managed dynamic arrays, so the assignment gives this thread its own
      copy; the key objects stay borrowed and must outlive the server. }
    FConfig: THTTPServerConfig;
    FHandler: IHTTPHandler;
    { Borrowed listener: THTTPServer owns it and frees it only after this
      thread has been joined, so using it here is safe. }
    FListener: TTLSTCPServerListener;
    { Workers started so far, owned here. Only this thread touches the list
      while it runs (Stop joins the thread before it reads anything else),
      so no lock is needed. }
    FWorkers: TList;
    { 1 once RequestStop has been called from another thread; read through
      InterlockedExchange so the write is visible without a lock. }
    FStopRequested: LongInt;
    { True once RequestStop has been called (interlocked read). }
    function StopRequested: Boolean;
    { Frees workers that have finished, without waiting for the live ones;
      keeps a long-running server from accumulating one TThread per past
      connection. }
    procedure ReapFinishedWorkers;
    { Waits for every worker to finish and frees it; runs from Execute's
      cleanup, so the thread is always freed with an empty worker list. }
    procedure FinishWorkers;
  public
    { Validates the handler and the listener, takes configuration copies and
      starts running. }
    constructor Create(const AConfig: THTTPServerConfig;
      AHandler: IHTTPHandler; AListener: TTLSTCPServerListener);
    destructor Destroy; override;
    procedure Execute; override;
    { Asks the loop to end; thread-safe and idempotent. }
    procedure RequestStop;
  end;

constructor THTTPServerLoopThread.Create(const AConfig: THTTPServerConfig;
  AHandler: IHTTPHandler; AListener: TTLSTCPServerListener);
begin
  if AListener = nil then
    raise EHTTPServerError.Create('Listener must not be nil');
  if AHandler = nil then
    raise EHTTPServerError.Create('Handler must not be nil');
  { Created suspended: the managed fields below are assigned before the
    thread runs. }
  inherited Create(True);
  FConfig := AConfig;
  FHandler := AHandler;
  FListener := AListener;
  FWorkers := nil;
  FStopRequested := 0;
  Start;
end;

destructor THTTPServerLoopThread.Destroy;
begin
  { Execute's cleanup already reaped every worker, so the list is empty
    here; it is freed for the path where Execute never ran. }
  FWorkers.Free;
  FWorkers := nil;
  inherited Destroy;
end;

procedure THTTPServerLoopThread.RequestStop;
begin
  InterlockedExchange(FStopRequested, 1);
end;

function THTTPServerLoopThread.StopRequested: Boolean;
begin
  { InterlockedExchange with the current value acts as an interlocked read;
    a plain field read would race the write from Stop's thread. }
  Result := InterlockedExchange(FStopRequested, 0) <> 0;
end;

procedure THTTPServerLoopThread.ReapFinishedWorkers;
var
  I: Integer;
  Worker: TThread;
begin
  I := 0;
  while I < FWorkers.Count do
  begin
    Worker := TThread(FWorkers[I]);
    if Worker.Finished then
    begin
      { Finished means Execute ran to its end, so WaitFor returns at once
        and the thread object is ours to free. }
      Worker.WaitFor;
      FWorkers.Delete(I);
      Worker.Free;
    end
    else
      Inc(I);
  end;
end;

procedure THTTPServerLoopThread.FinishWorkers;
var
  I: Integer;
  Worker: TThread;
begin
  if FWorkers = nil then
    Exit;
  for I := 0 to FWorkers.Count - 1 do
  begin
    Worker := TThread(FWorkers[I]);
    { A worker still serving a live connection is waited for until that
      connection ends — bounded by the session TimeoutMs for a silent
      peer, open-ended for one that keeps the channel alive. }
    Worker.WaitFor;
    Worker.Free;
  end;
  FWorkers.Clear;
end;

procedure THTTPServerLoopThread.Execute;
var
  Stream: TSocketStream;
  Worker: THTTPConnectionThread;
begin
  FWorkers := TList.Create;
  try
    try
      while not StopRequested do
      begin
        Stream := nil;
        try
          Stream := FListener.AcceptConnection;
        except
          on E: ETLSServerSocketError do
          begin
            { Both ends land here: the listener Stop has already closed
              (the race this loop is built for) and a transient accept
              failure. On the stop request the loop ends at once; anything
              else is ignored and the loop keeps serving — one bad accept
              never takes the server down. }
            if StopRequested then
              Break;
            TThread.Sleep(1);
            Continue;
          end;
        end;
        if StopRequested then
        begin
          { A connection accepted after the stop request is dropped unread;
            Free(nil) covers the OnConnectQuery refusal path (no handler is
            installed, so Stream is normally non-nil here). }
          Stream.Free;
          Break;
        end;
        if Stream = nil then
          Continue;
        try
          { Takes ownership of Stream. The constructor validates before it
            can raise, so a raise here leaves the stream to the handler
            below, never half-owned. }
          Worker := THTTPConnectionThread.Create(FConfig, Stream, FHandler);
          FWorkers.Add(Worker);
        except
          { Only a programming mistake can reach this: Start validated the
            configuration and the handler. Keep serving; the stream is
            ours to free. }
          Stream.Free;
        end;
        ReapFinishedWorkers;
      end;
    except
      { Nothing in the loop is expected to raise: every accept failure is
        the ETLSServerSocketError handled above, and the worker constructor
        validates what Start already validated. Should something still
        escape (a failed allocation, a stream breaking its contract), the
        loop ends instead of crashing the process; Stop still joins this
        thread and reaps the workers, so the server shuts down cleanly. }
    end;
    { End every connection this server accepted, whatever ended the loop. }
    FinishWorkers;
  finally
    FWorkers.Free;
    FWorkers := nil;
  end;
end;

{ Best-effort wake of a loop blocked in fpAccept: a loopback connect makes
  the blocked accept return at once, so Stop never waits on a listening
  socket that will not become readable again (closing a listening socket
  under a blocked accept does not reliably wake it on every platform).
  Every failure here is irrelevant: the loop also ends when AcceptConnection
  raises after the listener is closed, and the stop request is checked
  between accepts. }
procedure HTTPWakeListener(const ABindHost: string; APort: Word);
var
  Target: string;
  S: TInetSocket;
begin
  Target := ABindHost;
  if (Target = '') or (Target = '0.0.0.0') then
    Target := '127.0.0.1';
  try
    { TInetSocket.Create connects when no handler is given; per AGENTS.md a
      sub-second connect timeout would round down to zero, so 2000 ms is
      used — the smallest honoured value in this repository. }
    S := TInetSocket.Create(Target, APort, 2000);
    S.Free;
  except
    { A listener that is already closed, or a connect nobody answers: there
      is nothing to wake and nothing to do. }
  end;
end;

{--- THTTPServer ---------------------------------------------------------------}

constructor THTTPServer.Create(const AConfig: THTTPServerConfig;
  AHandler: IHTTPHandler);
begin
  inherited Create;
  FConfig := AConfig;
  FHandler := AHandler;
  FListener := nil;
  FLoop := nil;
  FStopped := False;
end;

function THTTPServer.GetListening: Boolean;
begin
  Result := (FListener <> nil) and FListener.Listening;
end;

destructor THTTPServer.Destroy;
begin
  Stop;
  if FListener <> nil then
  begin
    { Stop already closed it; closing an open one covers the (unsupported)
      path where the server is destroyed without Stop ever running — the
      join inside Stop still happens first. }
    FListener.Close;
    FListener.Free;
    FListener := nil;
  end;
  inherited Destroy;
end;

procedure THTTPServer.Start;
begin
  if (FListener <> nil) or (FLoop <> nil) then
    raise EHTTPServerError.Create(
      'server already started; a closed listener cannot be reopened — '
      + 'create a fresh instance (SO_REUSEADDR lets it bind the same port)');
  if FHandler = nil then
    raise EHTTPServerError.Create('Handler must not be nil');
  { Validated before the port is bound, so a misconfigured endpoint never
    leaves a listening socket behind. }
  HTTPServerConfigValidate(FConfig);
  FListener := TTLSTCPServerListener.Create(FConfig.BindHost, FConfig.Port);
  try
    FListener.Open;
  except
    FreeAndNil(FListener);
    raise;
  end;
  FStopped := False;
  { The accept loop runs on its own thread so Start returns at once; Stop
    joins the loop thread, and the loop's cleanup reaps every worker. }
  FLoop := THTTPServerLoopThread.Create(FConfig, FHandler, FListener);
end;

procedure THTTPServer.Stop;
begin
  if FStopped then
    Exit;
  FStopped := True;
  if (FListener = nil) and (FLoop = nil) then
    Exit; { never started, or Start failed before binding }
  if FLoop <> nil then
  begin
    { Ask the loop to end first, so it stops accepting before the listener
      goes away, then wake it if it is blocked in fpAccept. }
    THTTPServerLoopThread(FLoop).RequestStop;
    HTTPWakeListener(FConfig.BindHost, FConfig.Port);
  end;
  if FListener <> nil then
    FListener.Close;
  if FLoop <> nil then
  begin
    { Joining the loop thread also reaps every worker: the loop's cleanup
      waits for each connection thread before it is freed, so after this
      returns no thread, socket, session or key clone of this server is
      left. }
    FLoop.WaitFor;
    FreeAndNil(FLoop);
  end;
end;

end.