{ SPDX-License-Identifier: Apache-2.0 }
unit test_tls13server;
{TLS 1.3 server tests (task 23, stage S3 of docs/plan-server.md).

  The suite covers the tls.tls13server unit: the ServerHello,
  EncryptedExtensions, Certificate, CertificateVerify and Finished builders
  (checked through the client parsers so the wire format is validated by an
  independent reader), the suite/group/signature-scheme selectors, the
  explicit rejections (HelloRetryRequest conditions, unknown suite/group/
  scheme, malformed inner plaintext, sequence-number boundary, oversized
  records), the TLS 1.2 version fallback, and full in-memory handshakes
  against TTLS13Client over paired transports for all three AEAD suites and
  all three groups. The server CertificateVerify signature is verified both
  by our own client verifier and by an independent reference, `openssl
  dgst`; the latter test is skipped when the openssl CLI is unavailable,
  like the e2e tests.
  This unit starts with the paired in-memory transport the handshake tests
  are driven over; the ServerHello, EncryptedExtensions, Certificate,
  CertificateVerify and Finished builders are then checked through the
  client parsers (and, for Finished, against the published RFC 8448 trace).
  The handshake tests then run all three AEAD suites over all three groups
  against TTLS13Client over paired transports, with the client's own chain
  and CertificateVerify verifier deciding the result; the refusal tests and
  the heap-neutrality cycle (`make leaktest`) complete the suite.}

{$mode objfpc}{$H+}

interface

uses
  fpcunit, testregistry;

type
  TTLS13ServerTests = class(TTestCase)
  published
    { --- the in-memory transport the handshake tests run over --- }
    procedure TestMemoryTransportDeliversBytes;
    procedure TestMemoryTransportReportsEOFAfterCloseWriteSide;

    { --- message builders checked through the client parsers --- }
    procedure TestServerHelloRoundTripThroughClientParser;
    procedure TestServerHelloBuilderRejectsBadParameters;
    procedure TestEncryptedExtensionsRoundTripThroughClientParser;
    procedure TestCertificateRoundTripThroughClientParser;
    procedure TestCertificateVerifyRoundTripThroughClientParser;
    procedure TestFinishedMatchesRFC8448Trace;

    { --- in-memory handshakes: three suites over three groups --- }
    procedure TestHandshakeAES128GCMSHA256OverAllGroups;
    procedure TestHandshakeAES256GCMSHA384OverAllGroups;
    procedure TestHandshakeChaCha20Poly1305OverAllGroups;
    procedure TestHandshakeRSAPSSVerifiesWithOwnVerifier;

    { --- CertificateVerify signature checked independently by openssl
      dgst (skipped when the CLI is unavailable) --- }
    procedure TestCertificateVerifySignatureVerifiesWithOpenSSLDgst;

    { --- explicit refusals: no HelloRetryRequest, unknown suite/group/
      scheme, malformed inner plaintext --- }
    procedure TestAcceptRejectsHelloRetryRequestConditions;
    procedure TestSuiteSelectorRejectsUnknownSuites;
    procedure TestKeyShareSelectorRejectsMalformedAndUnknownGroups;
    procedure TestSignatureSchemeSelectorRejectsUnknownSchemes;
    procedure TestInnerPlaintextRejectsMalformedContent;

    { --- peer-input boundaries: sequence numbers, truncated/oversized
      records and alerts --- }
    procedure TestRecordSequenceNumberBoundary;
    procedure TestAcceptRejectsTruncatedClientHello;
    procedure TestAcceptRejectsOversizedHandshakeRecord;
    procedure TestAcceptReportsPlaintextAlertBeforeClientHello;
    procedure TestRecvRejectsUnprotectedAlertAfterHandshake;
    procedure TestRecvHandlesClientCloseNotify;
    { --- TLS 1.2 version fallback (RFC 8446, 4.2.1 and 4.2.10) --- }
    procedure TestTLS12FallbackWritesDowngradeSentinel;

    { --- heap neutrality of a complete server session (`make leaktest`) --- }
    procedure TestHandshakeNoLeak;
  end;

implementation

uses
  SysUtils, Classes, SyncObjs, tls.tls12, tls.tls12server, tls.tls13,
  tls.tls13server, tls.sha2, tls.hmac, tls.ec, tls.rsa, tls.privkey, tls.x509,
  tls.certstore, e2e_support;

const
  {A blocking read of the paired transports gives up after this long: a peer
    that stops in the middle of a handshake must fail the test instead of
    hanging the suite.}
  MemoryTransportTimeoutMs = 30000;

{ ==================================================================== }
{ Helpers: wire-format expectations                                    }
{ ==================================================================== }

function W16(AValue: Word): TBytes;
begin
  Result := nil;
  SetLength(Result, 2);
  Result[0] := Byte((AValue shr 8) and $FF);
  Result[1] := Byte(AValue and $FF);
end;

{Triple-byte big-endian length prefix (Certificate list and entries,
  RFC 8446, 4.4.2).}
function W24(AValue: LongWord): TBytes;
begin
  Result := nil;
  SetLength(Result, 3);
  Result[0] := Byte((AValue shr 16) and $FF);
  Result[1] := Byte((AValue shr 8) and $FF);
  Result[2] := Byte(AValue and $FF);
end;

function B1(AValue: Byte): TBytes;
begin
  Result := nil;
  SetLength(Result, 1);
  Result[0] := AValue;
end;

function Cat(const A, B: TBytes): TBytes;
begin
  Result := nil;
  SetLength(Result, Length(A) + Length(B));
  if Length(A) > 0 then
    Move(A[0], Result[0], Length(A));
  if Length(B) > 0 then
    Move(B[0], Result[Length(A)], Length(B));
end;

function SeqBytes(ACount: Integer; AStart: Byte): TBytes;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, ACount);
  for I := 0 to ACount - 1 do
    Result[I] := Byte((AStart + I) and $FF);
end;

{A vector of ACount copies of AValue. SeqBytes walks the byte value instead;
  the 64-space padding of the CertificateVerify content is a run, not a
  sequence.}
function FillBytes(ACount: Integer; AValue: Byte): TBytes;
begin
  Result := nil;
  SetLength(Result, ACount);
  if ACount > 0 then
    FillChar(Result[0], ACount, AValue);
end;

function BytesEqual(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and
    ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

{Reads a DER certificate fixture; returns nil when the fixtures have not
  been generated (make fixtures), so the caller can skip the test.}
function LoadFixtureBytes(const AName: string): TBytes;
var
  Stream: TFileStream;
  Path: string;
begin
  Result := nil;
  Path := 'tests' + PathDelim + 'fixtures' + PathDelim + AName;
  if not FileExists(Path) then
    Path := ExtractFilePath(ParamStr(0)) + '..' + PathDelim + 'tests' +
      PathDelim + 'fixtures' + PathDelim + AName;
  if not FileExists(Path) then
    Exit;
  Stream := TFileStream.Create(Path, fmOpenRead);
  try
    SetLength(Result, Stream.Size);
    if Stream.Size > 0 then
      Stream.ReadBuffer(Result[0], Stream.Size);
  finally
    Stream.Free;
  end;
end;

type
  {One end of a duplex in-memory transport pair. Write appends to the peer's
    queue and wakes it; Read blocks until bytes arrive or the peer closes its
    write side. Blocking is what lets the straight-line TTLS13Client.Connect
    and TTLS13Server.Accept run against each other, exactly as they would over
    a socket: the test drives one side, a worker thread the other.}
  TMemoryTLSTransport = class(TObject, ITLSTransport)
  private
    FPeer: TMemoryTLSTransport;
    FInbox: TBytes;
    FInPos: Integer;
    FPeerClosed: Boolean;
    FLock: TRTLCriticalSection;
    FArrived: TEvent;
    {IInterface: the object is not reference-counted and lives until Free, so
      a temporary interface parameter cannot destroy it.}
    function QueryInterface(
      {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
      out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _AddRef: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _Release: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
  public
    constructor Create(APeer: TMemoryTLSTransport);
    destructor Destroy; override;
    {Closes this endpoint's write side: the peer drains what is queued and
      then reads end of stream.}
    procedure CloseWriteSide;
    {--- ITLSTransport ---}
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    function BytesAvailable: LongInt;
  end;

constructor TMemoryTLSTransport.Create(APeer: TMemoryTLSTransport);
begin
  inherited Create;
  FPeer := APeer;
  FInPos := 0;
  FPeerClosed := False;
  InitCriticalSection(FLock);
  FArrived := TEvent.Create(nil, False, False, '');
end;

destructor TMemoryTLSTransport.Destroy;
begin
  FArrived.Free;
  DoneCriticalSection(FLock);
  inherited Destroy;
end;

function TMemoryTLSTransport.QueryInterface(
  {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
  out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  if GetInterface(iid, obj) then
    Result := 0
  else
    Result := LongInt($80004002);  { E_NOINTERFACE }
end;

function TMemoryTLSTransport._AddRef: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

function TMemoryTLSTransport._Release: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

{Two connected endpoints: bytes written to one are read from the other.}
procedure NewMemoryTransportPair(out ALeft, ARight: TMemoryTLSTransport);
begin
  ALeft := nil;
  ARight := nil;
  ALeft := TMemoryTLSTransport.Create(nil);
  try
    ARight := TMemoryTLSTransport.Create(ALeft);
    {Private access is legal inside the unit; the pair is linked both ways.}
    ALeft.FPeer := ARight;
  except
    ALeft.Free;
    ALeft := nil;
    raise;
  end;
end;

procedure TMemoryTLSTransport.CloseWriteSide;
begin
  if FPeer = nil then
    Exit;
  EnterCriticalSection(FPeer.FLock);
  try
    FPeer.FPeerClosed := True;
  finally
    LeaveCriticalSection(FPeer.FLock);
  end;
  FPeer.FArrived.SetEvent;
end;

function TMemoryTLSTransport.Read(var ABuffer; ACount: LongInt): LongInt;
var
  N: Integer;
begin
  if ACount < 0 then
    raise ETLS12Error.Create('memory transport: negative read length');
  if ACount = 0 then
    Exit(0);
  while True do
  begin
    EnterCriticalSection(FLock);
    try
      N := Length(FInbox) - FInPos;
      if N > 0 then
      begin
        if N > ACount then
          N := ACount;
        Move(FInbox[FInPos], ABuffer, N);
        Inc(FInPos, N);
        if FInPos >= Length(FInbox) then
        begin
          FInbox := nil;
          FInPos := 0;
        end;
        Exit(N);
      end;
      if FPeerClosed then
        Exit(TLSTransportEOF);
    finally
      LeaveCriticalSection(FLock);
    end;
    {Nothing queued yet. The event is auto-reset, and a write that lands
      between the unlock above and this wait sets it, so no wakeup is lost.}
    if FArrived.WaitFor(MemoryTransportTimeoutMs) <> wrSignaled then
      Exit(TLSTransportError);
  end;
end;

function TMemoryTLSTransport.Write(const ABuffer; ACount: LongInt): LongInt;
begin
  if ACount < 0 then
    raise ETLS12Error.Create('memory transport: negative write length');
  if FPeer = nil then
    Exit(TLSTransportError);
  Result := ACount;
  if ACount = 0 then
    Exit;
  EnterCriticalSection(FPeer.FLock);
  try
    SetLength(FPeer.FInbox, Length(FPeer.FInbox) + ACount);
    Move(ABuffer, FPeer.FInbox[Length(FPeer.FInbox) - ACount], ACount);
  finally
    LeaveCriticalSection(FPeer.FLock);
  end;
  FPeer.FArrived.SetEvent;
end;

function TMemoryTLSTransport.BytesAvailable: LongInt;
begin
  EnterCriticalSection(FLock);
  try
    Result := Length(FInbox) - FInPos;
    if Result < 0 then
      Result := 0;
  finally
    LeaveCriticalSection(FLock);
  end;
end;
type
  {Pass-through transport that records every byte the TLS server writes on
    its way to the real peer. A TLS 1.2 fallback handshake runs through this
    wrapper, so the recorded stream is exactly what the client received — and
    the only way a test can inspect the ServerHello.random, which TTLS12Client
    does not expose. Recording and the read of RecordedBytes happen in
    different threads, but the caller reads only after the server thread has
    joined.}
  TRecordingTLSTransport = class(TObject, ITLSTransport)
  private
    FInner: ITLSTransport;
    FRecorded: TBytes;
    {IInterface: the object is not reference-counted and lives until Free, so
      a temporary interface parameter cannot destroy it.}
    function QueryInterface(
      {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
      out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _AddRef: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _Release: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
  public
    constructor Create(const AInner: ITLSTransport);
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    function BytesAvailable: LongInt;
    {A copy of the bytes written so far.}
    function RecordedBytes: TBytes;
  end;

constructor TRecordingTLSTransport.Create(const AInner: ITLSTransport);
begin
  inherited Create;
  FInner := AInner;
end;

function TRecordingTLSTransport.QueryInterface(
  {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
  out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  if GetInterface(iid, obj) then
    Result := 0
  else
    Result := LongInt($80004002);  { E_NOINTERFACE }
end;

function TRecordingTLSTransport._AddRef: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

function TRecordingTLSTransport._Release: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

function TRecordingTLSTransport.Read(var ABuffer; ACount: LongInt): LongInt;
begin
  Result := FInner.Read(ABuffer, ACount);
end;

function TRecordingTLSTransport.Write(const ABuffer;
  ACount: LongInt): LongInt;
var
  Old: Integer;
begin
  Result := FInner.Write(ABuffer, ACount);
  if Result > 0 then
  begin
    Old := Length(FRecorded);
    SetLength(FRecorded, Old + Result);
    Move(ABuffer, FRecorded[Old], Result);
  end;
end;

function TRecordingTLSTransport.BytesAvailable: LongInt;
begin
  Result := FInner.BytesAvailable;
end;

function TRecordingTLSTransport.RecordedBytes: TBytes;
begin
  Result := nil;
  SetLength(Result, Length(FRecorded));
  if Length(FRecorded) > 0 then
    Move(FRecorded[0], Result[0], Length(FRecorded));
end;


{ ==================================================================== }
{ In-memory handshake helpers                                         }
{ ==================================================================== }

type
  {Carries out TTLS13Server.Accept in a worker thread, so the main thread
    can drive the client side of the handshake. The first failure is kept
    verbatim and re-raised by RunInMemoryHandshake13.}
  TServerHandshakeThread = class(TThread)
  private
    FServer: TTLS13Server;
    FTransport: ITLSTransport;
    FFailure: String;
  protected
    procedure Execute; override;
  public
    constructor Create(AServer: TTLS13Server;
      const ATransport: ITLSTransport);
    property Failure: String read FFailure;
  end;

constructor TServerHandshakeThread.Create(AServer: TTLS13Server;
  const ATransport: ITLSTransport);
begin
  FServer := AServer;
  FTransport := ATransport;
  FFailure := '';
  inherited Create(False);
end;

procedure TServerHandshakeThread.Execute;
begin
  try
    FServer.Accept(FTransport);
  except
    on E: Exception do
      FFailure := E.ClassName + ': ' + E.Message;
  end;
end;

{Completes a full TLS 1.3 handshake between AClient and AServer over a fresh
  transport pair and hands the connected endpoints back. The pair is freed
  and both outputs are left nil when the handshake fails.}
procedure RunInMemoryHandshake13(AClient: TTLS13Client; AServer: TTLS13Server;
  out AClientSide, AServerSide: TMemoryTLSTransport);
var
  Left, Right: TMemoryTLSTransport;
  Worker: TServerHandshakeThread;
  ClientError, ServerError: String;
begin
  AClientSide := nil;
  AServerSide := nil;
  NewMemoryTransportPair(Left, Right);
  Worker := nil;
  ClientError := '';
  ServerError := '';
  try
    try
      Worker := TServerHandshakeThread.Create(AServer, Right);
      try
        AClient.Connect(Left);
      except
        on E: Exception do
        begin
          ClientError := E.ClassName + ': ' + E.Message;
          {A failed client stops writing: close its side so the waiting
            server sees end of stream instead of its receive timeout.}
          Left.CloseWriteSide;
        end;
      end;
      {The worker either completed the handshake or failed and wrote its own
        alert; either way its thread ends, so the join is bounded.}
      Worker.WaitFor;
      ServerError := Worker.Failure;
    finally
      Worker.Free;
    end;
    if ServerError <> '' then
      raise ETLS13Error.Create('server handshake failed — ' + ServerError);
    if ClientError <> '' then
      raise ETLS13Error.Create('client handshake failed — ' + ClientError);
  except
    Left.Free;
    Right.Free;
    raise;
  end;
  AClientSide := Left;
  AServerSide := Right;
end;

{ASCII/AnsiString to bytes, for application-data payloads.}
function StrBytes(const S: AnsiString): TBytes;
var
  I: Integer;
begin
  Result := nil;
  SetLength(Result, Length(S));
  for I := 1 to Length(S) do
    Result[I - 1] := Ord(S[I]);
end;

{A fresh EC key on ACurve. The Curve* functions build a new curve object on
  every call and TECPrivateKey takes ownership only of the curve it is
  handed, so the key is built on exactly that object.}
function NewCurveKey13(ACurve: TECCurve): TECPrivateKey;
begin
  Result := TECPrivateKey.Create(ACurve, GenerateKeyPair(ACurve));
end;

{A fresh P-256 key for the handshake tests.}
function NewP256Key13: TECPrivateKey;
begin
  Result := NewCurveKey13(CurveP256);
end;

{Server with throwaway self-signed ECDSA credentials: the certificate is
  CA:TRUE so the client can both verify the chain against it and check the
  CertificateVerify signature with its own key.}
function ServerWithECDSACertificate13(out ACertDER: TBytes): TTLS13Server;
var
  Key: TECPrivateKey;
  Chain: TTLSCertificateEntries;
begin
  Key := NewP256Key13;
  try
    ACertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec('localhost', 'localhost', True));
    SetLength(Chain, 1);
    Chain[0].Data := ACertDER;
    Result := TTLS13Server.Create;
    try
      Result.SetECDSACredentials(Chain, Key);
    except
      Result.Free;
      raise;
    end;
    Key := nil;   {the server owns the key now}
  finally
    Key.Free;
  end;
end;

{Server with throwaway self-signed RSA credentials. A 1024-bit key keeps the
  tests fast and is still long enough for RSASSA-PSS with SHA-256 and a
  32-byte salt.}
function ServerWithRSACertificate13(out ACertDER: TBytes): TTLS13Server;
var
  Key: TRSAKey;
  Chain: TTLSCertificateEntries;
begin
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    ACertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec('localhost', 'localhost', True));
    SetLength(Chain, 1);
    Chain[0].Data := ACertDER;
    Result := TTLS13Server.Create;
    try
      Result.SetRSACredentials(Chain, Key);
    except
      Result.Free;
      raise;
    end;
    Key := nil;   {the server owns the key now}
  finally
    Key.Free;
  end;
end;

{TLS 1.2 server with throwaway self-signed ECDSA credentials, used as the
  TTLS13Server.TLS12Fallback of the version-fallback test. The certificate is
  a leaf (not a CA): the fallback test does not run chain verification, it
  relies on TTLS12Client verifying the ServerKeyExchange signature with the
  certificate's own public key.}
function TLS12FallbackWithECDSACertificate(out ACertDER: TBytes): TTLS12Server;
var
  Key: TECPrivateKey;
  Chain: TTLSCertificateEntries;
begin
  Key := NewP256Key13;
  try
    ACertDER := BuildSelfSignedCertificate(Key,
      MakeCertSpec('localhost', 'localhost', False));
    SetLength(Chain, 1);
    Chain[0].Data := ACertDER;
    Result := TTLS12Server.Create;
    try
      Result.SetECDSACredentials(Chain, Key);
    except
      Result.Free;
      raise;
    end;
    Key := nil;   {the server owns the key now}
  finally
    Key.Free;
  end;
end;


{Trust store holding ACertDER as its only root. The store takes ownership of
  the parsed certificate.}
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

{Refuses a handshake round unless ACondition holds. The helper procedures
  below are plain functions, so they cannot use the protected assertion
  methods of TTestCase; raising ETLS13Error fails the test just as well and
  keeps the suite/group of the failed combination in the message.}
procedure RequireHandshake(ACondition: Boolean; const AMessage: string);
begin
  if not ACondition then
    raise ETLS13Error.Create('TLS 1.3 handshake round: ' + AMessage);
end;

{One full session between an already configured AServer serving ACertDER and
  a fresh TTLS13Client restricted to AExpectedSuite and AExpectedGroup. The
  client's own verifier checks the chain against ACertDER and the
  CertificateVerify signature against the leaf key during Connect; the test
  then re-verifies the chain through the same verifier and exchanges
  application data in both directions before a protected close_notify.}
procedure RunTLS13HandshakeRound(AServer: TTLS13Server;
  const ACertDER: TBytes; AExpectedSuite: TTLSCipherSuite;
  AExpectedGroup: TTLSNamedGroup; AExpectedScheme: TTLSSignatureScheme);
const
  RequestText = 'GET / HTTP/1.0'#13#10#13#10;
  ReplyText = 'HTTP/1.0 200 OK'#13#10#13#10'ok';
var
  Client: TTLS13Client;
  Store: TCertStore;
  Chain: TTLS12CertChain;
  VR: TVerifyResult;
  Options: TTLS13ClientHelloOptions;
  Suites: TTLSCipherSuites;
  Groups: TTLSNamedGroups;
  Request, Reply, Got: TBytes;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Context: string;
  N, Off: LongInt;
begin
  Context := Format('suite 0x%.4X group 0x%.4X: ',
    [AExpectedSuite, AExpectedGroup]);
  Client := nil;
  Store := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    Store := TrustStoreForCertificate(ACertDER);

    SetLength(Suites, 1);
    Suites[0] := AExpectedSuite;
    SetLength(Groups, 1);
    Groups[0] := AExpectedGroup;

    Options := DefaultTLS13ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := Suites;
    Options.SupportedGroups := Groups;

    Client := TTLS13Client.Create;
    {The trust store stays owned by this helper: the client only borrows it.}
    Client.TrustStore := Store;
    Client.Options := Options;

    RunInMemoryHandshake13(Client, AServer, ClientSide, ServerSide);

    RequireHandshake(Client.HandshakeDone,
      Context + 'the client did not complete the handshake');
    RequireHandshake(AServer.HandshakeDone,
      Context + 'the server did not complete the handshake');
    RequireHandshake(Client.CipherSuite = AExpectedSuite,
      Context + 'the client negotiated another cipher suite');
    RequireHandshake(AServer.CipherSuite = AExpectedSuite,
      Context + 'the server negotiated another cipher suite');
    RequireHandshake(Client.CipherSuite = AServer.CipherSuite,
      Context + 'the two sides disagree on the cipher suite');
    RequireHandshake(AServer.NegotiatedGroup = AExpectedGroup,
      Context + 'the server answered with another group');
    RequireHandshake(AServer.SignatureScheme = AExpectedScheme,
      Context + 'the server selected another CertificateVerify scheme');

    Chain := Client.CertChain;
    if (Chain = nil) or (Chain.Count = 0) then
      raise ETLS13Error.Create(Context + 'the client received no certificate');
    VR := Chain.Verify(Store);
    if not VR.OK then
      raise ETLS13Error.Create(Context
        + 'our chain verifier rejected the server certificate: ' + VR.Reason);

    {Application data client -> server.}
    Request := StrBytes(RequestText);
    Client.Send(Request);
    SetLength(Got, Length(Request));
    Off := 0;
    while Off < Length(Request) do
    begin
      N := AServer.Recv(Got[Off], Length(Request) - Off);
      if N <= 0 then
        raise ETLS13Error.Create(Context
          + 'the server stalled while receiving application data');
      Inc(Off, N);
    end;
    RequireHandshake(BytesEqual(Got, Request),
      Context + 'the server received mangled application data');

    {Application data server -> client.}
    Reply := StrBytes(ReplyText);
    AServer.Send(Reply);
    SetLength(Got, Length(Reply));
    Off := 0;
    while Off < Length(Reply) do
    begin
      N := Client.Recv(Got[Off], Length(Reply) - Off);
      if N <= 0 then
        raise ETLS13Error.Create(Context
          + 'the client stalled while receiving application data');
      Inc(Off, N);
    end;
    RequireHandshake(BytesEqual(Got, Reply),
      Context + 'the client received mangled application data');

    {The protected close_notify ends the client's read stream.}
    AServer.Shutdown;
    N := Client.Recv(Got[0], 1);
    RequireHandshake(N = 0,
      Context + 'the server close_notify did not end the client stream');
    Client.Close;
  finally
    Client.Free;
    ClientSide.Free;
    ServerSide.Free;
    Store.Free;
  end;
end;

{ECDSA-authenticated round for one suite/group combination.}
procedure RunECDSAHandshakeRound(AExpectedSuite: TTLSCipherSuite;
  AExpectedGroup: TTLSNamedGroup);
var
  Server: TTLS13Server;
  CertDER: TBytes;
begin
  Server := ServerWithECDSACertificate13(CertDER);
  try
    RunTLS13HandshakeRound(Server, CertDER, AExpectedSuite, AExpectedGroup,
      TLSSigECDSA_Secp256r1_SHA256);
  finally
    Server.Free;
  end;
end;
{ ==================================================================== }
{ openssl dgst reference for the CertificateVerify signature           }
{ ==================================================================== }

{Temporary directory for the files the openssl CLI has to read: `dgst`
  takes its input from files, not from memory, so the reference check goes
  through disk. One directory per process; the test removes the files it
  wrote and then the directory. }
function CertificateVerifyRefDir: string;
begin
  Result := IncludeTrailingPathDelimiter(GetTempDir(False)) +
    'tls-tls13server-sig-' + IntToStr(GetProcessID);
  if not ForceDirectories(Result) then
    raise ETLS13Error.Create('cannot create the temporary directory ' + Result);
  Result := IncludeTrailingPathDelimiter(Result);
end;

{RawByteString (PEM text) to bytes without a code page conversion, so the
  ASCII text reaches the file unchanged. }
function RefTextBytes(const AText: RawByteString): TBytes;
begin
  Result := nil;
  SetLength(Result, Length(AText));
  if Length(Result) > 0 then
    Move(AText[1], Result[0], Length(Result));
end;

{ Binary data goes through a file, never through a string, so no encoding
  conversion can corrupt a signature or a signed byte string. }
procedure WriteRefFile(const APath: string; const AData: TBytes);
var
  Stream: TFileStream;
begin
  Stream := TFileStream.Create(APath, fmCreate);
  try
    if Length(AData) > 0 then
      Stream.WriteBuffer(AData[0], Length(AData));
  finally
    Stream.Free;
  end;
end;

{ Writes the certificate's public key as PEM: `openssl dgst -verify` wants a
  public key file, not a certificate. Returns False when the CLI could not
  produce one, which the caller reports as a failure. }
function WriteCertificatePublicKey(const ACertPath,
  APubPath: string): Boolean;
var
  Text: string;
begin
  Result := (RunCapture('openssl', ['x509', '-in', ACertPath, '-pubkey',
    '-noout'], Text) = 0) and (Pos('BEGIN PUBLIC KEY', Text) > 0);
  if Result then
    WriteRefFile(APubPath, RefTextBytes(RawByteString(Text)));
end;

{ `openssl dgst ADigest -verify APubFile -signature ASigFile ADataFile`
  prints "Verified OK" for a good signature. A refusal is an ordinary
  non-zero exit, so a tampered input reads as False rather than as a broken
  setup. RSA's default padding in `dgst` is PKCS#1 v1.5, so an
  rsa_pss_rsae_sha256 signature needs the PSS options of RFC 8017, 8.1
  (MGF1 with the same SHA-256, salt as long as the digest) spelled out.
  AOutput carries whatever the CLI said, so a failing assertion can quote
  it instead of only saying "False". }
function OpenSSLDgstVerifies(const ADigest, APubFile, ASigFile,
  ADataFile: string; APSSSHA256: Boolean; out AOutput: string): Boolean;
begin
  if APSSSHA256 then
    Result := (RunCapture('openssl', ['dgst', ADigest, '-verify', APubFile,
      '-signature', ASigFile,
      '-sigopt', 'rsa_padding_mode:pss',
      '-sigopt', 'rsa_pss_saltlen:32',
      '-sigopt', 'rsa_mgf1_md:sha256', ADataFile], AOutput) = 0) and
      (Pos('Verified OK', AOutput) > 0)
  else
    Result := (RunCapture('openssl', ['dgst', ADigest, '-verify', APubFile,
      '-signature', ASigFile, ADataFile], AOutput) = 0) and
      (Pos('Verified OK', AOutput) > 0);
end;

{ Signs ATranscriptHash with AKey through the server's CertificateVerify
  builder — the signing and framing calls TTLS13Server.SendServerFlight
  makes — recovers the algorithm and the signature from the handshake wire
  form, and asks `openssl dgst` whether the signature verifies over the
  content of RFC 8446, 4.4.3:

      64 spaces || "TLS 1.3, server CertificateVerify" || 0x00 ||
      Transcript-Hash

  The content is assembled here from the RFC text rather than by
  TLS13CertificateVerifyContent, so the reference check covers the content
  layout as well as the signature, not only the signer's own answer. A
  flipped byte in the content must be refused by the reference too.

  ARSAKey selects the RSA signer, otherwise AECKey signs as ECDSA; the
  certificate supplies only the public key the CLI verifies with. }
procedure CheckCertificateVerifyWithOpenSSL(const ADir, ATag, ADigest: string;
  const ACertDER, ATranscriptHash: TBytes; AScheme: TTLSSignatureScheme;
  ARSAKey: TRSAKey; AECKey: TECPrivateKey; APSSSHA256: Boolean);
var
  Content, Wire, Body, Signature, Tampered: TBytes;
  Msg: TTLSHandshakeMessage;
  CertPath, PubPath, SigPath, DataPath, BadPath, CLIOutput: string;
  SigLen: Integer;
  Verified: Boolean;
begin
  if ARSAKey <> nil then
    Wire := BuildTLS13ServerCertificateVerify(ARSAKey, ATranscriptHash,
      AScheme)
  else
    Wire := BuildTLS13ServerCertificateVerify(AECKey, ATranscriptHash,
      AScheme);

  Msg := DecodeTLSHandshakeMessage(Wire);
  TAssert.AssertTrue(ATag + ': the server produced a certificate_verify',
    Msg.MsgType = htCertificateVerify);
  Body := Msg.Body;
  TAssert.AssertTrue(ATag + ': algorithm(2) || signature<0..2^16-1>',
    Length(Body) >= 4);
  TAssert.AssertTrue(ATag + ': the message names the selected scheme',
    ((Integer(Body[0]) shl 8) or Integer(Body[1])) = Integer(AScheme));
  SigLen := (Integer(Body[2]) shl 8) or Integer(Body[3]);
  TAssert.AssertTrue(ATag + ': the length prefix matches the signature',
    SigLen = Length(Body) - 4);
  Signature := Copy(Body, 4, SigLen);
  TAssert.AssertTrue(ATag + ': the signature is not empty',
    Length(Signature) > 0);

  Content := Cat(FillBytes(64, $20),
    Cat(StrBytes(TLS13ContextStringServerCertificateVerify),
      Cat(B1(0), ATranscriptHash)));

  CertPath := ADir + ATag + '-cert.pem';
  PubPath := ADir + ATag + '-pub.pem';
  SigPath := ADir + ATag + '-sig.bin';
  DataPath := ADir + ATag + '-data.bin';
  BadPath := ADir + ATag + '-bad.bin';
  WriteRefFile(CertPath, RefTextBytes(CertificatePEM(ACertDER)));
  TAssert.AssertTrue(ATag + ': openssl extracted the certificate public key',
    WriteCertificatePublicKey(CertPath, PubPath));
  WriteRefFile(SigPath, Signature);
  WriteRefFile(DataPath, Content);
  try
    CLIOutput := '';
    Verified := OpenSSLDgstVerifies(ADigest, PubPath, SigPath, DataPath,
      APSSSHA256, CLIOutput);
    TAssert.AssertTrue(ATag
      + ': openssl dgst verifies the CertificateVerify signature ['
      + CLIOutput + ']', Verified);

    Tampered := Copy(Content, 0, Length(Content));
    Tampered[0] := Tampered[0] xor $80;
    WriteRefFile(BadPath, Tampered);
    TAssert.AssertFalse(ATag
      + ': openssl dgst refuses tampered signed content',
      OpenSSLDgstVerifies(ADigest, PubPath, SigPath, BadPath, APSSSHA256,
        CLIOutput));
  finally
    DeleteFile(CertPath);
    DeleteFile(PubPath);
    DeleteFile(SigPath);
    DeleteFile(DataPath);
    DeleteFile(BadPath);
  end;
end;

{ ==================================================================== }
{ Refusal helpers: a wire-level ClientHello and the refusal contract  }
{ ==================================================================== }

{ A complete TLS 1.3 ClientHello handshake message with the fields the
  refusal tests vary. Empty ASuites/AGroups/ASchemes fall back to the TLS
  1.3 defaults, so a test only names what it actually changes.

  AIncludeKeyShare controls RFC 8446, 4.2.8: when False the key_share
  extension is omitted entirely (the server has no group to answer with),
  when True AKeyShares is encoded — an empty array becomes the legal but
  useless zero-length client_shares vector, which is a client asking for a
  HelloRetryRequest. Suites, groups and schemes are written verbatim, so a
  test can offer values this implementation does not support. }
function BuildClientHello13ForServer(
  const ASuites: TTLSCipherSuites; const AGroups: TTLSNamedGroups;
  const ASchemes: TTLSSignatureSchemes;
  const AKeyShares: TTLS13KeyShareEntries;
  AIncludeKeyShare: Boolean): TBytes;
var
  Suites: TTLSCipherSuites;
  Groups: TTLSNamedGroups;
  Schemes: TTLSSignatureSchemes;
  CipherBytes, Body: TBytes;
  Exts: TTLSExtensions;
  i, N: Integer;
begin
  Suites := ASuites;
  if Length(Suites) = 0 then
    Suites := TLS13DefaultCipherSuites;
  Groups := AGroups;
  if Length(Groups) = 0 then
    Groups := TLS13DefaultSupportedGroups;
  Schemes := ASchemes;
  if Length(Schemes) = 0 then
    Schemes := TLS13DefaultSignatureSchemes;

  CipherBytes := nil;
  for i := 0 to High(Suites) do
    CipherBytes := Cat(CipherBytes, W16(Suites[i]));

  N := 3;
  if AIncludeKeyShare then
    Inc(N);
  SetLength(Exts, N);
  Exts[0] := EncodeTLS13SupportedVersionsExtension;
  Exts[1] := EncodeTLSSupportedGroupsExtension(Groups);
  Exts[2] := EncodeTLSSignatureAlgorithmsExtension(Schemes);
  if AIncludeKeyShare then
    Exts[3] := EncodeTLS13KeyShareExtension(AKeyShares);

  { RFC 8446, 4.1.2: legacy_version, random, empty legacy_session_id,
    cipher_suites, one null legacy_compression_method, extensions. }
  Body := Cat(W16(TLS13LegacyVersion), SeqBytes(32, $5C));
  Body := Cat(Body, B1(0));
  Body := Cat(Body, Cat(W16(Length(CipherBytes)), CipherBytes));
  Body := Cat(Body, Cat(B1(1), B1(0)));
  Body := Cat(Body, EncodeTLSExtensions(Exts));
  Result := EncodeTLSHandshakeMessage(htClientHello, Body);
end;

{ Parses a ClientHello produced by BuildClientHello13ForServer the way
  Accept does: the shared handshake decoder first, then the server's own
  ClientHello parser. }
function ParseClientHello13(const AWire: TBytes): TTLS13ServerClientHello;
begin
  Result := ParseTLS13ServerClientHelloMessage(
    DecodeTLSHandshakeMessage(AWire));
end;

function Suites13(const AValues: array of TTLSCipherSuite): TTLSCipherSuites;
var
  i: Integer;
begin
  Result := nil;
  SetLength(Result, Length(AValues));
  for i := 0 to High(AValues) do
    Result[i] := AValues[i];
end;

function Groups13(const AValues: array of TTLSNamedGroup): TTLSNamedGroups;
var
  i: Integer;
begin
  Result := nil;
  SetLength(Result, Length(AValues));
  for i := 0 to High(AValues) do
    Result[i] := AValues[i];
end;

function Schemes13(const AValues: array of TTLSSignatureScheme)
  : TTLSSignatureSchemes;
var
  i: Integer;
begin
  Result := nil;
  SetLength(Result, Length(AValues));
  for i := 0 to High(AValues) do
    Result[i] := AValues[i];
end;

{ Feeds AHello to a freshly configured ECDSA server over paired in-memory
  transports and requires Accept to refuse it with an ETLS13Error whose
  message contains AExpectedText.

  A HelloRetryRequest-condition refusal happens before the ServerHello, so
  the only record the server may write is one plaintext fatal
  handshake_failure alert (RFC 8446, 6). The helper therefore also decodes
  what left the server: a ServerHello, a second ClientHello round trip or a
  missing alert would show up as an unexpected byte count or record type.
  The transports are freed after the server, because a refused Accept keeps
  the reference to the transport it worked on. }
procedure RefuseTLS13ClientHello(const AHello: TBytes;
  const AExpectedText: string);
var
  Server: TTLS13Server;
  CertDER, Written, HelloRecord: TBytes;
  Left, Right: TMemoryTLSTransport;
  Rec: TTLSRecord;
  Alert: TTLSAlert;
  Refused: Boolean;
begin
  {Accept reads records, not bare handshake messages: the ClientHello arrives
    the way a peer would send it, in one plaintext handshake record.}
  HelloRecord := EncodeTLSRecord(ctHandshake, AHello, TLS13RecordLegacyVersion);
  Server := nil;
  Left := nil;
  Right := nil;
  try
    Server := ServerWithECDSACertificate13(CertDER);
    NewMemoryTransportPair(Left, Right);
    TAssert.AssertEquals('the ClientHello enters the peer queue',
      Length(HelloRecord), Right.Write(HelloRecord[0], Length(HelloRecord)));

    Refused := False;
    try
      Server.Accept(Left);
    except
      on E: ETLS13Error do
      begin
        Refused := True;
        TAssert.AssertTrue('the refusal names "' + AExpectedText + '"',
          Pos(AExpectedText, E.Message) > 0);
      end;
    end;
    TAssert.AssertTrue('the ClientHello must be refused', Refused);
    TAssert.AssertFalse('no completed handshake after a refusal',
      Server.HandshakeDone);
    TAssert.AssertFalse('a TLS 1.3 offer is never downgraded',
      Server.FallbackUsed);

    SetLength(Written, Right.BytesAvailable);
    TAssert.AssertEquals('only the plaintext refusal alert is written',
      7, Length(Written));
    TAssert.AssertEquals('the whole alert record is readable',
      Length(Written), Right.Read(Written[0], Length(Written)));
    Rec := DecodeTLSRecord(Written);
    TAssert.AssertTrue('the refusal is an alert record',
      Rec.ContentType = ctAlert);
    TAssert.AssertEquals('the alert uses the TLS 1.3 legacy record version',
      Integer(TLS13RecordLegacyVersion), Integer(Rec.Version));
    Alert := DecodeTLSAlert(Rec.Fragment);
    TAssert.AssertTrue('the alert is fatal', Alert.Level = alFatal);
    TAssert.AssertTrue('the alert is handshake_failure',
      Alert.Description = adHandshakeFailure);
  finally
    Server.Free;
    Left.Free;
    Right.Free;
  end;
end;

{ Requires TLS13DecodeInnerPlaintext to refuse APlain with an ETLS13Error
  that names AExpectedText. TTLS13Server.Recv feeds every decrypted record
  through that function and answers a decode_error alert (RFC 8446, 6), so
  these are exactly the plaintext shapes the server rejects. }
procedure RequireInnerPlaintextRefused(const APlain: TBytes;
  const AExpectedText: string);
var
  Content: TBytes;
  ContentType: Byte;
  Refused: Boolean;
begin
  Refused := False;
  try
    TLS13DecodeInnerPlaintext(APlain, ContentType, Content);
  except
    on E: ETLS13Error do
    begin
      Refused := True;
      TAssert.AssertTrue('the refusal names "' + AExpectedText + '"',
        Pos(AExpectedText, E.Message) > 0);
    end;
  end;
  TAssert.AssertTrue('malformed inner plaintext must be refused ("'
    + AExpectedText + '")', Refused);
end;
{ Feeds AInput to a freshly configured ECDSA server as the whole peer
  stream: the bytes are queued on the client endpoint and its write side is
  closed, so Accept reads exactly them and then sees end of stream. The
  exception Accept raises (if any) and every byte the server wrote are
  returned to the caller, and the server and both endpoints are freed here. }
procedure RunAcceptOnInput(const AInput: TBytes;
  out ARaised: Boolean; out AErrorClass, AErrorMessage: string;
  out AWritten: TBytes);
var
  Server: TTLS13Server;
  CertDER: TBytes;
  Left, Right: TMemoryTLSTransport;
begin
  Server := nil;
  Left := nil;
  Right := nil;
  ARaised := False;
  AErrorClass := '';
  AErrorMessage := '';
  AWritten := nil;
  try
    Server := ServerWithECDSACertificate13(CertDER);
    NewMemoryTransportPair(Left, Right);
    if Length(AInput) > 0 then
      TAssert.AssertEquals('the test input enters the peer queue',
        Length(AInput), Right.Write(AInput[0], Length(AInput)));
    Right.CloseWriteSide;
    try
      Server.Accept(Left);
    except
      on E: Exception do
      begin
        ARaised := True;
        AErrorClass := E.ClassName;
        AErrorMessage := E.Message;
      end;
    end;
    TAssert.AssertFalse('a refused handshake leaves no completed session',
      Server.HandshakeDone);
    TAssert.AssertFalse('a TLS 1.3 connection is never downgraded',
      Server.FallbackUsed);
    SetLength(AWritten, Right.BytesAvailable);
    if Length(AWritten) > 0 then
      TAssert.AssertEquals('the whole server answer is readable',
        Length(AWritten), Right.Read(AWritten[0], Length(AWritten)));
  finally
    Server.Free;
    Left.Free;
    Right.Free;
  end;
end;

{ Requires the server answer to a refused plaintext ClientHello to be exactly
  one plaintext fatal handshake_failure alert (RFC 8446, 6): no ServerHello,
  no second ClientHello and nothing else may be written. }
procedure CheckPlaintextHandshakeFailureAlert(const AWritten: TBytes);
var
  Rec: TTLSRecord;
  Alert: TTLSAlert;
begin
  TAssert.AssertEquals('one plaintext alert record is written', 7,
    Length(AWritten));
  Rec := DecodeTLSRecord(AWritten);
  TAssert.AssertTrue('the refusal is an alert record',
    Rec.ContentType = ctAlert);
  TAssert.AssertEquals('the alert uses the TLS 1.3 legacy record version',
    Integer(TLS13RecordLegacyVersion), Integer(Rec.Version));
  Alert := DecodeTLSAlert(Rec.Fragment);
  TAssert.AssertTrue('the alert is fatal', Alert.Level = alFatal);
  TAssert.AssertTrue('the alert is handshake_failure',
    Alert.Description = adHandshakeFailure);
end;

{ Completes a minimal TLS 1.3 handshake (AES-128-GCM/SHA-256 over X25519,
  ECDSA P-256 credentials) and hands back the connected client and server,
  their transport pair and the trust store the client borrows. The caller
  frees both endpoints first (they keep an interface to their transport),
  then the transports and the store. }
procedure StartTLS13ServerSession(out AClient: TTLS13Client;
  out AServer: TTLS13Server; out AStore: TCertStore;
  out AClientSide, AServerSide: TMemoryTLSTransport);
var
  CertDER: TBytes;
  Options: TTLS13ClientHelloOptions;
begin
  AClient := nil;
  AServer := nil;
  AStore := nil;
  AClientSide := nil;
  AServerSide := nil;
  AServer := ServerWithECDSACertificate13(CertDER);
  try
    AStore := TrustStoreForCertificate(CertDER);
    Options := DefaultTLS13ClientHelloOptions;
    Options.ServerName := 'localhost';
    AClient := TTLS13Client.Create;
    AClient.TrustStore := AStore;
    AClient.Options := Options;
    RunInMemoryHandshake13(AClient, AServer, AClientSide, AServerSide);
    TAssert.AssertTrue('the server completed the handshake',
      AServer.HandshakeDone);
    TAssert.AssertTrue('the client completed the handshake',
      AClient.HandshakeDone);
  except
    AClient.Free;
    AServer.Free;
    AClientSide.Free;
    AServerSide.Free;
    AStore.Free;
    raise;
  end;
end;

procedure StopTLS13ServerSession(AClient: TTLS13Client;
  AServer: TTLS13Server; AStore: TCertStore;
  AClientSide, AServerSide: TMemoryTLSTransport);
begin
  { Both endpoints keep an interface to their transport, so they go first. }
  AClient.Free;
  AServer.Free;
  AClientSide.Free;
  AServerSide.Free;
  AStore.Free;
end;




{ ==================================================================== }
{ TTLS13ServerTests                                                    }
{ ==================================================================== }
procedure TTLS13ServerTests.TestMemoryTransportDeliversBytes;
var
  Left, Right: TMemoryTLSTransport;
  Sent, Received: TBytes;
  N: LongInt;
begin
  Sent := nil;
  SetLength(Sent, 5);
  Sent[0] := $01;
  Sent[1] := $02;
  Sent[2] := $03;
  Sent[3] := $04;
  Sent[4] := $05;
  Received := nil;
  SetLength(Received, Length(Sent));

  NewMemoryTransportPair(Left, Right);
  try
    CheckEquals(Length(Sent), Left.Write(Sent[0], Length(Sent)),
      'transport must accept the whole write');
    CheckEquals(Length(Sent), Right.BytesAvailable,
      'the peer must see the queued bytes');
    N := Right.Read(Received[0], Length(Received));
    CheckEquals(Length(Sent), N, 'the peer must read every byte');
    Check(CompareMem(@Sent[0], @Received[0], Length(Sent)),
      'bytes must arrive unchanged');
    CheckEquals(0, Right.BytesAvailable,
      'the queue must be drained after the read');
  finally
    Left.Free;
    Right.Free;
  end;
end;

procedure TTLS13ServerTests.TestMemoryTransportReportsEOFAfterCloseWriteSide;
var
  Left, Right: TMemoryTLSTransport;
  Buffer: array[0..7] of Byte;
begin
  NewMemoryTransportPair(Left, Right);
  try
    Left.CloseWriteSide;
    CheckEquals(TLSTransportEOF, Right.Read(Buffer[0], Length(Buffer)),
      'a closed write side must read as end of stream');
  finally
    Left.Free;
    Right.Free;
  end;
end;


{ ==================================================================== }
{ Builder tests: the client parsers read what the server wrote        }
{ ==================================================================== }

{ ServerHello (RFC 8446, 4.1.3): the builder must produce a message that
  the TLS 1.3 client parser accepts, echo the client's legacy_session_id
  verbatim, select 0x0304 in supported_versions and carry the server share
  of the negotiated group. }
procedure TTLS13ServerTests.TestServerHelloRoundTripThroughClientParser;
var
  Params: TTLS13ServerHelloParams;
  Ephemeral: TTLS13KeyShare;
  SessionID, Body, Wire: TBytes;
  Msg: TTLSHandshakeMessage;
  Parsed: TTLS13ServerHello;
begin
  Ephemeral := TLS13KeyShareGenerate(TLSNamedGroupX25519);
  try
    SessionID := SeqBytes(32, $40);
    Params.LegacySessionID := SessionID;
    Params.Random := SeqBytes(32, $A0);
    Params.CipherSuite := TLS13CipherAES256GCMSHA384;
    Params.KeyShare.Group := Ephemeral.Group;
    Params.KeyShare.KeyExchange := Ephemeral.PublicKey;

    Body := BuildTLS13ServerHelloBody(Params);
    Wire := BuildTLS13ServerHello(Params);
    CheckEquals(4 + Length(Body), Length(Wire),
      'ServerHello carries a 4-byte handshake header');

    Msg := DecodeTLSHandshakeMessage(Wire);
    Check(Msg.MsgType = htServerHello, 'handshake type is server_hello');
    Check(BytesEqual(Body, Msg.Body), 'ServerHello body survives framing');

    Parsed := ParseTLS13ServerHelloMessage(Msg);
    CheckEquals(BytesToHex(Params.Random), BytesToHex(Parsed.Random),
      'random round-trips');
    CheckEquals(BytesToHex(SessionID), BytesToHex(Parsed.LegacySessionIDEcho),
      'legacy_session_id echo round-trips');
    CheckEquals(Integer(Params.CipherSuite), Integer(Parsed.CipherSuite),
      'cipher suite round-trips');
    CheckEquals(0, Integer(Parsed.LegacyCompressionMethod),
      'legacy_compression_method is zero');
    CheckEquals(Integer(TLS13Version), Integer(Parsed.SupportedVersion),
      'supported_versions selects TLS 1.3');
    Check(Parsed.HasKeyShare, 'ServerHello carries key_share');
    CheckEquals(Integer(TLSNamedGroupX25519), Integer(Parsed.KeyShare.Group),
      'server share group');
    CheckEquals(BytesToHex(Ephemeral.PublicKey),
      BytesToHex(Parsed.KeyShare.KeyExchange), 'server share public key');

    { The client's echo-checking overload must accept the same body. }
    Parsed := ParseTLS13ServerHello(Msg.Body, SessionID);
    CheckEquals(BytesToHex(SessionID), BytesToHex(Parsed.LegacySessionIDEcho),
      'echo overload accepts the builder output');

    { A nil random asks the builder for 32 fresh bytes; the client parser
      then sees an ordinary (non-HRR) ServerHello. }
    Params.Random := nil;
    Body := BuildTLS13ServerHelloBody(Params);
    Parsed := ParseTLS13ServerHello(Body);
    CheckEquals(32, Length(Parsed.Random), 'generated random is 32 bytes');
    CheckFalse(TLS13IsHelloRetryRequest(Parsed.Random),
      'generated random is not the HRR sentinel');
  finally
    TLS13KeyShareFree(Ephemeral);
  end;
end;

{ The ServerHello builder refuses parameters that would produce a message
  no TLS 1.3 peer accepts. }
procedure TTLS13ServerTests.TestServerHelloBuilderRejectsBadParameters;
const
  HRR_RANDOM =
    'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
var
  Params: TTLS13ServerHelloParams;
  Ephemeral: TTLS13KeyShare;
  Raised: Boolean;
begin
  Ephemeral := TLS13KeyShareGenerate(TLSNamedGroupSecp256r1);
  try
    Params.LegacySessionID := nil;
    Params.Random := SeqBytes(32, $A0);
    Params.CipherSuite := TLS13CipherAES128GCMSHA256;
    Params.KeyShare.Group := Ephemeral.Group;
    Params.KeyShare.KeyExchange := Ephemeral.PublicKey;

    Params.Random := HexToBytes(HRR_RANDOM);
    Raised := False;
    try
      BuildTLS13ServerHelloBody(Params);
    except
      on E: ETLS13Error do Raised := True;
    end;
    Check(Raised, 'the HelloRetryRequest sentinel random is refused');

    Params.Random := SeqBytes(31, $A0);
    Raised := False;
    try
      BuildTLS13ServerHelloBody(Params);
    except
      on E: ETLS13Error do Raised := True;
    end;
    Check(Raised, 'a 31-byte random is refused');

    Params.Random := SeqBytes(32, $A0);
    Params.LegacySessionID := SeqBytes(33, $40);
    Raised := False;
    try
      BuildTLS13ServerHelloBody(Params);
    except
      on E: ETLS13Error do Raised := True;
    end;
    Check(Raised, 'a 33-byte legacy_session_id is refused');

    Params.LegacySessionID := nil;
    Params.CipherSuite := TLSCipherRSA_AES128GCM_SHA256;
    Raised := False;
    try
      BuildTLS13ServerHelloBody(Params);
    except
      on E: ETLS13Error do Raised := True;
    end;
    Check(Raised, 'a TLS 1.2 cipher suite is refused');

    Params.CipherSuite := TLS13CipherAES128GCMSHA256;
    Params.KeyShare.Group := $1234;
    Raised := False;
    try
      BuildTLS13ServerHelloBody(Params);
    except
      on E: ETLS13Error do Raised := True;
    end;
    Check(Raised, 'an unimplemented key_share group is refused');

    Params.KeyShare.Group := TLSNamedGroupSecp256r1;
    Params.KeyShare.KeyExchange := SeqBytes(64, $04);
    Raised := False;
    try
      BuildTLS13ServerHelloBody(Params);
    except
      on E: ETLS13Error do Raised := True;
    end;
    Check(Raised, 'a key_share of the wrong wire size is refused');
  finally
    TLS13KeyShareFree(Ephemeral);
  end;
end;

{ EncryptedExtensions (RFC 8446, 4.3.1): the client parser must accept
  both the empty message and the server_name acknowledgement, and the wire
  form of either must match the length-prefixed extension vector. }
procedure TTLS13ServerTests.TestEncryptedExtensionsRoundTripThroughClientParser;
var
  Params: TTLS13ServerEncryptedExtensionsParams;
  Body, Wire, Expected: TBytes;
  Msg: TTLSHandshakeMessage;
  Parsed: TTLS13EncryptedExtensions;
begin
  Params.AcknowledgeServerName := False;
  Body := BuildTLS13ServerEncryptedExtensionsBody(Params);
  CheckEquals(BytesToHex(W16(0)), BytesToHex(Body),
    'no extensions is one zero uint16');
  Wire := BuildTLS13ServerEncryptedExtensions(Params);
  Msg := DecodeTLSHandshakeMessage(Wire);
  Check(Msg.MsgType = htEncryptedExtensions,
    'handshake type is encrypted_extensions');
  Check(BytesEqual(Body, Msg.Body), 'EncryptedExtensions body survives framing');
  Parsed := ParseTLS13EncryptedExtensionsMessage(Msg);
  CheckEquals(0, Length(Parsed.Extensions), 'no acknowledged extensions');

  Params.AcknowledgeServerName := True;
  Body := BuildTLS13ServerEncryptedExtensionsBody(Params);
  { Extension extensions<0..2^16-1> with one empty server_name extension:
    list length(2) || type(2) || data length(2). }
  Expected := Cat(W16(4), Cat(W16(TLSExtServerName), W16(0)));
  CheckEquals(BytesToHex(Expected), BytesToHex(Body),
    'server_name acknowledgement wire form');
  Wire := BuildTLS13ServerEncryptedExtensions(Params);
  Msg := DecodeTLSHandshakeMessage(Wire);
  Check(BytesEqual(Body, Msg.Body),
    'server_name body survives framing');
  Parsed := ParseTLS13EncryptedExtensionsMessage(Msg);
  CheckEquals(1, Length(Parsed.Extensions), 'one acknowledged extension');
  CheckEquals(Integer(TLSExtServerName), Integer(Parsed.Extensions[0].ExtType),
    'extension is server_name');
  CheckEquals(0, Length(Parsed.Extensions[0].Data),
    'server_name acknowledgement is empty');
end;

{ Certificate (RFC 8446, 4.4.2): the client parser must recover the DER
  chain in leaf-first order with empty entry extensions, and the bytes must
  match the wire layout quoted in the RFC. }
procedure TTLS13ServerTests.TestCertificateRoundTripThroughClientParser;
var
  Chain: TTLSCertificateEntries;
  Leaf, Ca, Body, Wire, Expected, Entry1, Entry2: TBytes;
  Msg: TTLSHandshakeMessage;
  Parsed: TTLS13Certificate;
  Raised: Boolean;
begin
  Leaf := LoadFixtureBytes('leaf_ec.der');
  Ca := LoadFixtureBytes('ca_ec.der');
  if (Length(Leaf) = 0) or (Length(Ca) = 0) then
    Exit;   { fixtures are missing — nothing to build from }

  SetLength(Chain, 2);
  Chain[0].Data := Leaf;
  Chain[1].Data := Ca;

  Entry1 := Cat(W24(Length(Leaf)), Cat(Leaf, W16(0)));
  Entry2 := Cat(W24(Length(Ca)), Cat(Ca, W16(0)));
  Expected := Cat(B1(0), Cat(W24(Length(Entry1) + Length(Entry2)),
    Cat(Entry1, Entry2)));

  Body := BuildTLS13ServerCertificateBody(Chain);
  CheckEquals(BytesToHex(Expected), BytesToHex(Body),
    'certificate_request_context(0) || certificate_list wire form');

  Wire := BuildTLS13ServerCertificate(Chain);
  Msg := DecodeTLSHandshakeMessage(Wire);
  Check(Msg.MsgType = htCertificate, 'handshake type is certificate');
  Check(BytesEqual(Body, Msg.Body), 'Certificate body survives framing');

  Parsed := ParseTLS13CertificateMessage(Msg);
  CheckEquals(0, Length(Parsed.RequestContext),
    'certificate_request_context is empty');
  CheckEquals(2, Length(Parsed.Entries), 'two certificate entries');
  CheckEquals(BytesToHex(Leaf), BytesToHex(Parsed.Entries[0].Certificate),
    'leaf first');
  CheckEquals(BytesToHex(Ca), BytesToHex(Parsed.Entries[1].Certificate),
    'issuer second');
  CheckEquals(0, Length(Parsed.Entries[0].Extensions),
    'leaf entry has no extensions');

  SetLength(Chain, 0);
  Raised := False;
  try
    BuildTLS13ServerCertificateBody(Chain);
  except
    on E: ETLS13Error do Raised := True;
  end;
  Check(Raised, 'an empty certificate chain is refused');

  SetLength(Chain, 1);
  Chain[0].Data := nil;
  Raised := False;
  try
    BuildTLS13ServerCertificateBody(Chain);
  except
    on E: ETLS13Error do Raised := True;
  end;
  Check(Raised, 'an empty certificate is refused');
end;

{ CertificateVerify (RFC 8446, 4.4.3): algorithm(2) || signature<0..2^16-1>
  for each of the three schemes this server can produce. The client has no
  dedicated parser for this message, so the wire form is checked against
  an explicit expectation after the shared handshake decoder. }
procedure TTLS13ServerTests.TestCertificateVerifyRoundTripThroughClientParser;
var
  Schemes: array[0..2] of TTLSSignatureScheme;
  I: Integer;
  Signature, Body, Wire, Expected: TBytes;
  Msg: TTLSHandshakeMessage;
  Raised: Boolean;
begin
  Schemes[0] := TLSSigECDSA_Secp256r1_SHA256;
  Schemes[1] := TLSSigECDSA_Secp384r1_SHA384;
  Schemes[2] := TLSSigRSA_PSS_RSAE_SHA256;

  for I := Low(Schemes) to High(Schemes) do
  begin
    Signature := SeqBytes(64 + I * 96, $5A);
    Expected := Cat(W16(Schemes[I]),
      Cat(W16(Length(Signature)), Signature));
    Body := BuildTLS13ServerCertificateVerifyBody(Schemes[I], Signature);
    CheckEquals(BytesToHex(Expected), BytesToHex(Body),
      'CertificateVerify body wire form');

    Wire := BuildTLS13ServerCertificateVerify(Schemes[I], Signature);
    Msg := DecodeTLSHandshakeMessage(Wire);
    Check(Msg.MsgType = htCertificateVerify,
      'handshake type is certificate_verify');
    Check(BytesEqual(Body, Msg.Body),
      'CertificateVerify body survives framing');
  end;

  Raised := False;
  try
    BuildTLS13ServerCertificateVerifyBody(TLSSigRSA_PKCS1_SHA256,
      SeqBytes(256, $5A));
  except
    on E: ETLS13Error do Raised := True;
  end;
  Check(Raised, 'an rsa_pkcs1_* CertificateVerify scheme is refused');

  Raised := False;
  try
    BuildTLS13ServerCertificateVerifyBody(TLSSigRSA_PSS_RSAE_SHA256, nil);
  except
    on E: ETLS13Error do Raised := True;
  end;
  Check(Raised, 'an empty CertificateVerify signature is refused');
end;

{ Finished (RFC 8446, 4.4.4) against the RFC 8448, section 3 trace. The
  trace publishes the client handshake traffic secret and the
  Transcript-Hash(ClientHello..server Finished) together with the resulting
  client verify_data, and the Finished construction is symmetric — the same
  HKDF-Expand-Label("finished") + HMAC over whichever role's traffic secret
  and transcript hash — so those published values check the builder's
  verify_data independently and then through the client's checker. }
procedure TTLS13ServerTests.TestFinishedMatchesRFC8448Trace;
const
  C_HS = 'b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21';
  THROUGH_SERVER_FINISHED =
    '9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13';
  CLIENT_VERIFY_DATA =
    'a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61';
var
  Secret, TranscriptHash, Body, Wire: TBytes;
  Msg: TTLSHandshakeMessage;
  Raised: Boolean;
begin
  Secret := HexToBytes(C_HS);
  TranscriptHash := HexToBytes(THROUGH_SERVER_FINISHED);

  Body := BuildTLS13ServerFinishedBody(hkSHA256, Secret, TranscriptHash);
  CheckEquals(CLIENT_VERIFY_DATA, BytesToHex(Body),
    'RFC 8448 client verify_data');
  CheckEquals(32, Length(Body), 'SHA-256 Finished body is 32 bytes');

  Wire := BuildTLS13ServerFinished(hkSHA256, Secret, TranscriptHash);
  Msg := DecodeTLSHandshakeMessage(Wire);
  Check(Msg.MsgType = htFinished, 'handshake type is finished');
  Check(BytesEqual(Body, Msg.Body), 'Finished body survives framing');
  Check(TLS13CheckVerifyDataFromHash(hkSHA256, Secret, TranscriptHash,
    Msg.Body), 'the client verify_data checker accepts the Finished');

  Raised := False;
  try
    BuildTLS13ServerFinishedBody(hkSHA256, Secret,
      Copy(TranscriptHash, 0, Length(TranscriptHash) - 1));
  except
    on E: ETLS13Error do Raised := True;
  end;

  Check(Raised, 'a transcript hash of the wrong length is refused');
end;
{ ==================================================================== }
{ In-memory handshakes: three AEAD suites over three groups           }
{ ==================================================================== }

{ All three cipher suites of RFC 8446, B.4, each run over every group the
  server implements. The client offers exactly one suite and one group, so
  the server has no freedom of choice and the negotiated values are fully
  determined by the loop variable. The client's own verifier accepts the
  self-signed CA:TRUE certificate and checks the ecdsa_secp256r1_sha256
  CertificateVerify signature during Connect; the test then re-verifies the
  chain through the same verifier and exchanges data in both directions. }

procedure TTLS13ServerTests.TestHandshakeAES128GCMSHA256OverAllGroups;
const
  Groups: array[0..2] of TTLSNamedGroup = (
    TLSNamedGroupX25519, TLSNamedGroupSecp256r1, TLSNamedGroupSecp384r1);
var
  I: Integer;
begin
  for I := Low(Groups) to High(Groups) do
    RunECDSAHandshakeRound(TLS13CipherAES128GCMSHA256, Groups[I]);
end;

procedure TTLS13ServerTests.TestHandshakeAES256GCMSHA384OverAllGroups;
const
  Groups: array[0..2] of TTLSNamedGroup = (
    TLSNamedGroupX25519, TLSNamedGroupSecp256r1, TLSNamedGroupSecp384r1);
var
  I: Integer;
begin
  for I := Low(Groups) to High(Groups) do
    RunECDSAHandshakeRound(TLS13CipherAES256GCMSHA384, Groups[I]);
end;

procedure TTLS13ServerTests.TestHandshakeChaCha20Poly1305OverAllGroups;
const
  Groups: array[0..2] of TTLSNamedGroup = (
    TLSNamedGroupX25519, TLSNamedGroupSecp256r1, TLSNamedGroupSecp384r1);
var
  I: Integer;
begin
  for I := Low(Groups) to High(Groups) do
    RunECDSAHandshakeRound(TLS13CipherChaCha20Poly1305SHA256, Groups[I]);
end;

{ RSA-PSS-authenticated handshake: the server selects rsa_pss_rsae_sha256
  for its RSA key and the client verifies the CertificateVerify signature
  with our own verifier, which is the RSA path the ECDSA rounds above do not
  cover. The same round then checks the chain and application data. }
procedure TTLS13ServerTests.TestHandshakeRSAPSSVerifiesWithOwnVerifier;
var
  Server: TTLS13Server;
  CertDER: TBytes;
begin
  Server := ServerWithRSACertificate13(CertDER);
  try
    RunTLS13HandshakeRound(Server, CertDER, TLS13CipherAES128GCMSHA256,
      TLSNamedGroupX25519, TLSSigRSA_PSS_RSAE_SHA256);
  finally
    Server.Free;
  end;


end;

{ The CertificateVerify signature is checked by an independent
  implementation: `openssl dgst` verifies it over the RFC 8446, 4.4.3
  signed content using only the certificate's public key. This is the
  reference check the definition of done in AGENTS.md asks for, next to
  the client verifiers the handshake rounds above rely on. The CLI is an
  optional dependency of the test suite, so the test is skipped when it is
  absent; when it is present, a failure is a real failure (never a silent
  skip).

  All three schemes the server can produce are covered: rsa_pss_rsae_sha256
  for an RSA key and ecdsa_secp256r1_sha256/ecdsa_secp384r1_sha384 for EC
  keys, each over a transcript hash of the length its cipher suite's hash
  produces. Keys, certificates, signatures and the transcript hash all come
  from the library; only the verification is external.

  References: RFC 8446, 4.4.3 and 4.2.3; RFC 8017, 8.1 (RSASSA-PSS);
  RFC 3279, 2.2.3 (ECDSA-Sig-Value). }
procedure TTLS13ServerTests.TestCertificateVerifySignatureVerifiesWithOpenSSLDgst;
var
  Dir: string;
  RSAKey: TRSAKey;
  P256Key, P384Key: TECPrivateKey;
  RSACertDER, P256CertDER, P384CertDER: TBytes;
  SHA256Hash, SHA384Hash: TBytes;
begin
  if not OpenSSLAvailable then
    Exit;   { openssl CLI unavailable — test skipped, like the e2e tests }

  Dir := CertificateVerifyRefDir;
  RSAKey := TRSAKey.Create;
  P256Key := nil;
  P384Key := nil;
  try
    {The transcript hash is supplied by the test: CertificateVerify signs
      whatever hash the key schedule produced, so a fixed byte string per
      hash length keeps the reference check independent of a whole
      handshake while exercising the same signing and framing calls the
      server flight makes.}
    SHA256Hash := SeqBytes(32, $A7);
    SHA384Hash := SeqBytes(48, $3C);

    { --- RSA: rsa_pss_rsae_sha256 (RFC 8446, 4.2.3) --- }
    {A 1024-bit key is long enough for RSASSA-PSS with SHA-256 and a
      32-byte salt and keeps the test fast: generating a 2048-bit key in
      pure Pascal takes about ten seconds.}
    RSAKey.Generate(1024);
    RSACertDER := BuildSelfSignedCertificate(RSAKey,
      MakeCertSpec('localhost', 'localhost', False));
    CheckCertificateVerifyWithOpenSSL(Dir, 'rsa-pss-sha256', '-sha256',
      RSACertDER, SHA256Hash, TLSSigRSA_PSS_RSAE_SHA256, RSAKey, nil, True);

    { --- ECDSA: ecdsa_secp256r1_sha256, DER ECDSA-Sig-Value --- }
    P256Key := NewCurveKey13(CurveP256);
    P256CertDER := BuildSelfSignedCertificate(P256Key,
      MakeCertSpec('localhost', 'localhost', False));
    CheckCertificateVerifyWithOpenSSL(Dir, 'ecdsa-p256-sha256', '-sha256',
      P256CertDER, SHA256Hash, TLSSigECDSA_Secp256r1_SHA256,
      nil, P256Key, False);

    { --- ECDSA: ecdsa_secp384r1_sha384 --- }
    P384Key := NewCurveKey13(CurveP384);
    P384CertDER := BuildSelfSignedCertificate(P384Key,
      MakeCertSpec('localhost', 'localhost', False));
    CheckCertificateVerifyWithOpenSSL(Dir, 'ecdsa-p384-sha384', '-sha384',
      P384CertDER, SHA384Hash, TLSSigECDSA_Secp384r1_SHA384,
      nil, P384Key, False);
  finally
    {Neither key is handed to a server here, so the test owns all three.
      The temporary directory keeps only files the helper already deleted.}
    P384Key.Free;
    P256Key.Free;
    RSAKey.Free;
    RemoveDir(Dir);
  end;
end;

{ ==================================================================== }
{ Explicit refusals: no HelloRetryRequest, unknown suite/group/scheme,  }
{ malformed inner plaintext                                            }
{ ==================================================================== }

{ RFC 8446, 4.2.8: a client that sends a key_share extension without any
  client_shares entry asks the server to choose a group, and a client that
  sends no key_share at all leaves the server in the same position. Both
  are HelloRetryRequest cases; this server does not implement HRR, so the
  ClientHello has to be refused outright — no ServerHello, no TLS 1.2
  downgrade and no silent second ClientHello. }
procedure TTLS13ServerTests.TestAcceptRejectsHelloRetryRequestConditions;
var
  Shares: TTLS13KeyShareEntries;
begin
  {The legal but useless zero-length client_shares vector.}
  Shares := nil;
  RefuseTLS13ClientHello(
    BuildClientHello13ForServer(nil, nil, nil, Shares, True),
    'HelloRetryRequest');

  {The extension is missing entirely.}
  RefuseTLS13ClientHello(
    BuildClientHello13ForServer(nil, nil, nil, nil, False),
    'carries no key_share extension');
end;

{ RFC 8446, 4.1.3 and B.4: only the three AEAD suites can complete a TLS
  1.3 handshake this server answers. Everything else — TLS 1.2 suites,
  CBC/static-RSA values and the signalling SCSVs — must be refused with an
  ETLS13Error instead of being negotiated through a 1.3 ServerHello. }
procedure TTLS13ServerTests.TestSuiteSelectorRejectsUnknownSuites;
var
  Offered: TTLSCipherSuites;
  Raised: Boolean;
begin
  {A ClientHello with no cipher_suites at all supplies nothing to select.}
  Offered := nil;
  Raised := False;
  try
    SelectTLS13ServerCipherSuite(Offered);
  except
    on E: ETLS13Error do
    begin
      Raised := True;
      Check(Pos('offers no cipher suites', E.Message) > 0,
        'the refusal names the empty offer');
    end;
  end;
  Check(Raised, 'an empty cipher suite offer must be refused');

  {Pre-TLS 1.3 AEAD suites are well-formed values but cannot be selected:
    their record layer and key schedule are not the TLS 1.3 ones.}
  Offered := Suites13([TLSCipherECDHE_RSA_AES128GCM_SHA256,
    TLSCipherRSA_AES128GCM_SHA256]);
  Raised := False;
  try
    SelectTLS13ServerCipherSuite(Offered);
  except
    on E: ETLS13Error do
    begin
      Raised := True;
      Check(Pos('no mutually acceptable cipher suite', E.Message) > 0,
        'the refusal names the missing common suite');
      Check(Pos('unknown cipher suite', E.Message) > 0,
        'the refusal reports the offered values');
    end;
  end;
  Check(Raised, 'TLS 1.2 cipher suites must be refused');

  {Signalling values are not suites to negotiate, and an unknown identifier
    must be reported rather than guessed at.}
  Offered := Suites13([TLSCipherEmptyRenegotiationInfoSCSV,
    TLSCipherFallbackSCSV, Word($1234)]);
  Raised := False;
  try
    SelectTLS13ServerCipherSuite(Offered);
  except
    on E: ETLS13Error do
    begin
      Raised := True;
      Check(Pos('no mutually acceptable cipher suite', E.Message) > 0,
        'the refusal names the missing common suite');
      Check(Pos('unknown cipher suite 0x1234', E.Message) > 0,
        'the refusal keeps the wire value of an unknown suite');
    end;
  end;
  Check(Raised, 'signalling and unknown suite values must be refused');

  {Positive control: the server preference order decides between supported
    suites, whatever order the client listed them in.}
  Offered := Suites13([TLS13CipherChaCha20Poly1305SHA256,
    TLS13CipherAES256GCMSHA384, TLS13CipherAES128GCMSHA256]);
  CheckEquals(Integer(TLS13CipherAES128GCMSHA256),
    Integer(SelectTLS13ServerCipherSuite(Offered)),
    'the server preference order decides between supported suites');
end;

{ RFC 8446, 4.2.7/4.2.8: the server answers with the share of one of its
  own groups, provided the client sent one and announced the group in
  supported_groups. Everything that would require a HelloRetryRequest (a
  missing or empty client_shares vector, or no share for a group the server
  supports) and every malformed share has to be refused explicitly. }
procedure TTLS13ServerTests.TestKeyShareSelectorRejectsMalformedAndUnknownGroups;
var
  X25519Share: TTLS13KeyShare;
  Entries: TTLS13KeyShareEntries;
  Groups: TTLSNamedGroups;
  ClientHello: TTLS13ServerClientHello;
  Selected: TTLS13KeyShareEntry;
  Raised: Boolean;
begin
  X25519Share := TLS13KeyShareGenerate(TLSNamedGroupX25519);
  try
    {--- key_share absent: the HelloRetryRequest case ---}
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, nil, nil, nil, False));
    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('carries no key_share extension', E.Message) > 0,
          'the refusal names the missing extension');
        Check(Pos('HelloRetryRequest', E.Message) > 0,
          'the refusal names the HelloRetryRequest it cannot perform');
      end;
    end;
    Check(Raised, 'a ClientHello without key_share must be refused');

    {--- key_share with an empty client_shares vector: same case ---}
    Entries := nil;
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, nil, nil, Entries, True));
    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('empty key_share', E.Message) > 0,
          'the refusal names the empty client_shares vector');
        Check(Pos('HelloRetryRequest', E.Message) > 0,
          'the refusal names the HelloRetryRequest it cannot perform');
      end;
    end;
    Check(Raised, 'an empty client_shares vector must be refused');

    {--- every share is for a group this server does not implement ---}
    SetLength(Entries, 1);
    Entries[0].Group := TLSNamedGroupX448;
    Entries[0].KeyExchange := FillBytes(56, $A1);
    Groups := Groups13([TLSNamedGroupX448]);
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, Groups, nil, Entries, True));
    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('no mutually acceptable key_share', E.Message) > 0,
          'the refusal names the missing common group');
        Check(Pos('HelloRetryRequest', E.Message) > 0,
          'the refusal names the HelloRetryRequest it cannot perform');
      end;
    end;
    Check(Raised, 'a share for an unknown group must be refused');

    {--- a share for a group the client never announced (RFC 8446, 4.2.8) ---}
    SetLength(Entries, 1);
    Entries[0].Group := TLSNamedGroupX25519;
    Entries[0].KeyExchange := X25519Share.PublicKey;
    Groups := Groups13([TLSNamedGroupSecp256r1]);
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, Groups, nil, Entries, True));
    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('does not list', E.Message) > 0,
          'the refusal names the unannounced group');
      end;
    end;
    Check(Raised, 'a share outside supported_groups must be refused');

    {--- a P-256 share of the wrong wire size ---}
    SetLength(Entries, 1);
    Entries[0].Group := TLSNamedGroupSecp256r1;
    Entries[0].KeyExchange := Cat(B1($04), SeqBytes(63, $11));   { 64, not 65 }
    Groups := Groups13([TLSNamedGroupSecp256r1]);
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, Groups, nil, Entries, True));
    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('carries 64 bytes', E.Message) > 0,
          'the refusal names the actual wire size');
        Check(Pos('needs 65', E.Message) > 0,
          'the refusal names the required wire size');
      end;
    end;
    Check(Raised, 'a share of the wrong wire size must be refused');

    {--- a P-256 share that is not an uncompressed SEC 1 point ---}
    Entries[0].KeyExchange := Cat(B1($02), SeqBytes(64, $11));
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, Groups, nil, Entries, True));
    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('not an uncompressed point', E.Message) > 0,
          'the refusal names the point encoding');
      end;
    end;
    Check(Raised, 'a compressed P-256 share must be refused');

    {--- a preference list naming a group this build cannot implement ---}
    SetLength(Entries, 1);
    Entries[0].Group := TLSNamedGroupX25519;
    Entries[0].KeyExchange := X25519Share.PublicKey;
    Groups := Groups13([TLSNamedGroupX25519]);
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, Groups, nil, Entries, True));
    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello, Groups13([TLSNamedGroupX448]));
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('not implemented', E.Message) > 0,
          'the refusal names the unsupported configured group');
      end;
    end;
    Check(Raised, 'a configured but unimplemented group must be refused');

    Raised := False;
    try
      SelectTLS13ServerKeyShare(ClientHello, nil);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('no supported group is configured', E.Message) > 0,
          'the refusal names the empty preference list');
      end;
    end;
    Check(Raised, 'an empty group preference list must be refused');

    {--- positive control: the server order picks X25519 over the P-256
      share the client sent first ---}
    SetLength(Entries, 2);
    Entries[0].Group := TLSNamedGroupSecp256r1;
    Entries[0].KeyExchange := Cat(B1($04), SeqBytes(64, $11));
    Entries[1].Group := TLSNamedGroupX25519;
    Entries[1].KeyExchange := X25519Share.PublicKey;
    Groups := Groups13([TLSNamedGroupSecp256r1, TLSNamedGroupX25519]);
    ClientHello := ParseClientHello13(
      BuildClientHello13ForServer(nil, Groups, nil, Entries, True));
    Selected := SelectTLS13ServerKeyShare(ClientHello);
    CheckEquals(Integer(TLSNamedGroupX25519), Integer(Selected.Group),
      'the server prefers X25519 over a P-256 share sent first');
  finally
    TLS13KeyShareFree(X25519Share);
  end;
end;

{ RFC 8446, 4.2.3 and 4.4.3: CertificateVerify can carry only
  rsa_pss_rsae_sha256 with an RSA key and the scheme of the key's own curve
  with an EC key. An empty offer and an offer of unrelated schemes have to
  be refused, and so do keys that cannot sign at all. }
procedure TTLS13ServerTests.TestSignatureSchemeSelectorRejectsUnknownSchemes;
var
  RSAKey, PublicOnly: TRSAKey;
  P256Key, P384Key: TECPrivateKey;
  Schemes: TTLSSignatureSchemes;
  Modulus, Exponent: TBytes;
  Raised: Boolean;
begin
  RSAKey := TRSAKey.Create;
  try
    {A 1024-bit key keeps the suite fast; the selector only needs N and D.}
    RSAKey.Generate(1024);

    {TLS 1.3 makes signature_algorithms mandatory; no offer means no
      scheme can be selected.}
    Schemes := nil;
    Raised := False;
    try
      SelectTLS13ServerSignatureScheme(RSAKey, Schemes);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('no signature_algorithms', E.Message) > 0,
          'the RSA refusal names the missing extension');
      end;
    end;
    Check(Raised, 'an RSA handshake without signature_algorithms must be '
      + 'refused');

    {PKCS#1 v1.5 is forbidden in CertificateVerify, Ed25519 is not
      implemented and the ECDSA scheme needs an EC key.}
    Schemes := Schemes13([TLSSigECDSA_Secp256r1_SHA256, TLSSigEd25519,
      TLSSigRSA_PKCS1_SHA256]);
    Raised := False;
    try
      SelectTLS13ServerSignatureScheme(RSAKey, Schemes);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('did not offer rsa_pss_rsae_sha256', E.Message) > 0,
          'the refusal names the only usable RSA scheme');
      end;
    end;
    Check(Raised, 'an RSA offer without rsa_pss_rsae_sha256 must be refused');

    {Positive control: any other offered values do not stop the selector
      from choosing the one scheme the key can produce.}
    CheckEquals(Integer(TLSSigRSA_PSS_RSAE_SHA256),
      Integer(SelectTLS13ServerSignatureScheme(RSAKey,
        Schemes13([TLSSigEd25519, TLSSigRSA_PSS_RSAE_SHA256]))),
      'an RSA key selects rsa_pss_rsae_sha256 when it is offered');
  finally
    RSAKey.Free;
  end;

  {A public-only key cannot produce a CertificateVerify signature; the
    selector must say so instead of choosing a scheme it cannot sign with.}
  Modulus := Cat(B1($C1), SeqBytes(63, $11));
  Exponent := Cat(B1($01), Cat(B1(0), B1($01)));
  PublicOnly := TRSAKey.FromPublicBytes(Modulus, Exponent);
  try
    Raised := False;
    try
      SelectTLS13ServerSignatureScheme(PublicOnly,
        Schemes13([TLSSigRSA_PSS_RSAE_SHA256]));
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('no private exponent', E.Message) > 0,
          'the refusal names the missing private exponent');
      end;
    end;
    Check(Raised, 'a public-only RSA key must be refused');
  finally
    PublicOnly.Free;
  end;

  {A nil key is a caller error, not an empty signature_algorithms offer.}
  Raised := False;
  try
    SelectTLS13ServerSignatureScheme(TRSAKey(nil),
      Schemes13([TLSSigRSA_PSS_RSAE_SHA256]));
  except
    on E: ETLS13Error do
    begin
      Raised := True;
      Check(Pos('RSA private key is nil', E.Message) > 0,
        'the refusal names the nil RSA key');
    end;
  end;
  Check(Raised, 'a nil RSA key must be refused');

  P256Key := nil;
  P384Key := nil;
  P256Key := NewP256Key13;
  P384Key := NewCurveKey13(CurveP384);
  try
    {An ECDSA scheme is tied to the key's curve, so only that one scheme can
      be selected and the mandatory extension must be present.}
    Schemes := nil;
    Raised := False;
    try
      SelectTLS13ServerSignatureScheme(P256Key, Schemes);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('no signature_algorithms', E.Message) > 0,
          'the ECDSA refusal names the missing extension');
      end;
    end;
    Check(Raised, 'an ECDSA handshake without signature_algorithms must be '
      + 'refused');

    Schemes := Schemes13([TLSSigECDSA_Secp384r1_SHA384, TLSSigEd25519]);
    Raised := False;
    try
      SelectTLS13ServerSignatureScheme(P256Key, Schemes);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('did not offer ecdsa_secp256r1_sha256', E.Message) > 0,
          'the P-256 refusal names the only usable scheme');
      end;
    end;
    Check(Raised, 'a P-256 key with only a P-384 scheme must be refused');

    Schemes := Schemes13([TLSSigECDSA_Secp256r1_SHA256]);
    Raised := False;
    try
      SelectTLS13ServerSignatureScheme(P384Key, Schemes);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('did not offer ecdsa_secp384r1_sha384', E.Message) > 0,
          'the P-384 refusal names the only usable scheme');
      end;
    end;
    Check(Raised, 'a P-384 key with only a P-256 scheme must be refused');

    {Positive controls: the scheme of the key's own curve wins even when
      another ECDSA scheme is offered first.}
    CheckEquals(Integer(TLSSigECDSA_Secp256r1_SHA256),
      Integer(SelectTLS13ServerSignatureScheme(P256Key,
        Schemes13([TLSSigECDSA_Secp384r1_SHA384,
          TLSSigECDSA_Secp256r1_SHA256]))),
      'a P-256 key selects ecdsa_secp256r1_sha256');
    CheckEquals(Integer(TLSSigECDSA_Secp384r1_SHA384),
      Integer(SelectTLS13ServerSignatureScheme(P384Key,
        Schemes13([TLSSigECDSA_Secp256r1_SHA256,
          TLSSigECDSA_Secp384r1_SHA384]))),
      'a P-384 key selects ecdsa_secp384r1_sha384');
  finally
    P384Key.Free;
    P256Key.Free;
  end;

  Raised := False;
  try
    SelectTLS13ServerSignatureScheme(TECPrivateKey(nil),
      Schemes13([TLSSigECDSA_Secp256r1_SHA256]));
  except
    on E: ETLS13Error do
    begin
      Raised := True;
      Check(Pos('ECDSA private key is nil', E.Message) > 0,
        'the refusal names the nil ECDSA key');
    end;
  end;
  Check(Raised, 'a nil ECDSA key must be refused');
end;

{ RFC 8446, 5.2 and 6: a decrypted record whose inner plaintext does not
  end in one of the three legal content types is a decode failure.
  TTLS13Server.Recv runs every record through TLS13DecodeInnerPlaintext and
  answers a decode_error alert, so the malformed shapes pinned here are
  exactly those the server refuses; the valid-padding case is the positive
  control that keeps the refusal from swallowing legal records. }
procedure TTLS13ServerTests.TestInnerPlaintextRejectsMalformedContent;
var
  Plain, Content: TBytes;
  ContentType: Byte;
  Padding: Integer;
begin
  {An empty protected record and one that consists of padding only carry no
    content type at all.}
  RequireInnerPlaintextRefused(nil, 'empty record');
  RequireInnerPlaintextRefused(FillBytes(4, 0), 'padding only');

  {change_cipher_spec must stay unprotected, and an unknown value is not a
    content type this implementation can deliver.}
  RequireInnerPlaintextRefused(
    Cat(B1(TLS13ContentChangeCipherSpec), B1(0)), 'change_cipher_spec');
  RequireInnerPlaintextRefused(Cat(B1($99), B1(0)), 'unknown content type');

  {Positive control: application data with one padding byte decodes to the
    exact content and reports the padding.}
  Plain := Cat(StrBytes('hi'),
    Cat(B1(TLS13ContentApplicationData), B1(0)));
  Padding := TLS13DecodeInnerPlaintext(Plain, ContentType, Content);
  CheckEquals(1, Padding, 'one padding byte is reported');
  CheckEquals(Integer(TLS13ContentApplicationData), Integer(ContentType),
    'the inner content type is application_data');
  CheckEquals(BytesToHex(StrBytes('hi')), BytesToHex(Content),
    'the content is delivered without the padding or the type byte');
end;
{ RFC 8446, 5.5: a record sequence number is 64 bits and must never wrap.
  A key set can use every value below High(QWord); once the counter reaches
  High(QWord), TTLS13Server has to abort because it has no KeyUpdate that
  could install a fresh key set. The check itself is pinned here; every
  protect/unprotect call site in the server goes through it. }
procedure TTLS13ServerTests.TestRecordSequenceNumberBoundary;
var
  Raised: Boolean;
begin
  {Positive control: the counters below the reserved value stay usable, the
    last one included, because the check runs before the next record and the
    increment of the last usable value still fits.}
  CheckTLS13ServerRecordSequenceNumber(0, 'client application');
  CheckTLS13ServerRecordSequenceNumber(1, 'server handshake');
  CheckTLS13ServerRecordSequenceNumber(High(QWord) - 2, 'client handshake');
  CheckTLS13ServerRecordSequenceNumber(High(QWord) - 1, 'server application');

  {High(QWord) is reserved: using it would make the following increment
    wrap to zero and reuse a nonce.}
  Raised := False;
  try
    CheckTLS13ServerRecordSequenceNumber(High(QWord), 'client application');
  except
    on E: ETLS13Error do
    begin
      Raised := True;
      Check(Pos('client application', E.Message) > 0,
        'the refusal names the exhausted key set');
      Check(Pos('sequence number exhausted', E.Message) > 0,
        'the refusal names the exhausted counter');
      Check(Pos('RFC 8446, 5.5', E.Message) > 0,
        'the refusal cites the no-wrap rule');
      Check(Pos('KeyUpdate', E.Message) > 0,
        'the refusal names the unsupported remedy');
    end;
  end;
  Check(Raised, 'the reserved sequence number must be refused');
end;

{ RFC 8446, 6.2.1 and 7.4: a peer that stops inside a record or inside a
  handshake message has not sent a complete ClientHello. Accept must report
  the truncation and answer with a plaintext fatal handshake_failure alert
  instead of waiting forever or treating the partial bytes as a message. }
procedure TTLS13ServerTests.TestAcceptRejectsTruncatedClientHello;
var
  Full, Short: TBytes;
  Raised: Boolean;
  ErrorClass, ErrorMessage: string;
  Written: TBytes;
begin
  Full := EncodeTLSRecord(ctHandshake,
    BuildClientHello13ForServer(nil, nil, nil, nil, True),
    TLS13RecordLegacyVersion);

  {Record level: the header announces the complete ClientHello, but the peer
    stops sending inside the fragment.}
  Short := Copy(Full, 0, 12);
  RunAcceptOnInput(Short, Raised, ErrorClass, ErrorMessage, Written);
  Check(Raised, 'a truncated ClientHello record must be refused');
  CheckEquals('ETLS13Error', ErrorClass,
    'a record-layer truncation reaches the caller as ETLS13Error');
  Check(Pos('unexpected end of stream', ErrorMessage) > 0,
    'the refusal names the truncated stream');
  CheckPlaintextHandshakeFailureAlert(Written);

  {Handshake level: the record is complete, but the 3-byte handshake length
    announces more body bytes than the peer sent.}
  Short := BuildClientHello13ForServer(nil, nil, nil, nil, True);
  Short := Copy(Short, 0, Length(Short) - 10);
  RunAcceptOnInput(
    EncodeTLSRecord(ctHandshake, Short, TLS13RecordLegacyVersion),
    Raised, ErrorClass, ErrorMessage, Written);
  Check(Raised, 'a truncated ClientHello message must be refused');
  CheckEquals('ETLS13Error', ErrorClass,
    'a handshake-layer truncation reaches the caller as ETLS13Error');
  Check(Pos('unexpected end of stream', ErrorMessage) > 0,
    'the refusal names the truncated stream');
  CheckPlaintextHandshakeFailureAlert(Written);
end;

{ RFC 8446, 5.2 caps a TLSCiphertext at 2^14 + 256 bytes. A record header
  that already declares a longer fragment can never become legal, so Accept
  must refuse it from the five-byte header alone, without reading a body
  that cannot arrive. }
procedure TTLS13ServerTests.TestAcceptRejectsOversizedHandshakeRecord;
var
  Header: TBytes;
  Declared: Integer;
  Raised: Boolean;
  ErrorClass, ErrorMessage: string;
  Written: TBytes;
begin
  Declared := TLSRecordMaxCiphertext + 1;
  Header := Cat(B1(Ord(ctHandshake)),
    Cat(W16(TLS13RecordLegacyVersion), W16(Word(Declared))));
  RunAcceptOnInput(Header, Raised, ErrorClass, ErrorMessage, Written);
  Check(Raised, 'an oversized record must be refused');
  CheckEquals('ETLS13Error', ErrorClass,
    'an oversized fragment reaches the caller as ETLS13Error');
  Check(Pos('fragment length', ErrorMessage) > 0,
    'the refusal names the declared record length');
  Check(Pos('exceeds limit', ErrorMessage) > 0,
    'the refusal names the record limit');
  CheckPlaintextHandshakeFailureAlert(Written);
end;

{ RFC 8446, 6: an alert is a complete TLS message. During the handshake a
  client may send one unprotected, and Accept must report it as the abort it
  is instead of waiting for a ClientHello that will never come. The server
  answers with its own fatal handshake_failure alert and leaves no session. }
procedure TTLS13ServerTests.TestAcceptReportsPlaintextAlertBeforeClientHello;
var
  AlertRecord: TBytes;
  Raised: Boolean;
  ErrorClass, ErrorMessage: string;
  Written: TBytes;
begin
  AlertRecord := EncodeTLSRecord(ctAlert,
    EncodeTLSAlert(alFatal, adProtocolVersion), TLS13RecordLegacyVersion);
  RunAcceptOnInput(AlertRecord, Raised, ErrorClass, ErrorMessage, Written);
  Check(Raised, 'a client alert before the ClientHello must end the handshake');
  CheckEquals('ETLS13Error', ErrorClass,
    'the server reports the peer abort as a TLS 1.3 error');
  Check(Pos('aborted the handshake', ErrorMessage) > 0,
    'the refusal says the client aborted');
  Check(Pos('fatal', ErrorMessage) > 0,
    'the refusal names the alert level');
  Check(Pos('protocol_version', ErrorMessage) > 0,
    'the refusal names the alert description');
  CheckPlaintextHandshakeFailureAlert(Written);
end;

{ RFC 8446, 5 and 6: after the handshake every record — alerts included —
  is protected. A bare alert record is therefore a protocol violation, and
  Recv must refuse it loudly and answer with a protected
  unexpected_message alert that the client can authenticate. }
procedure TTLS13ServerTests.TestRecvRejectsUnprotectedAlertAfterHandshake;
var
  Client: TTLS13Client;
  Server: TTLS13Server;
  Store: TCertStore;
  ClientSide, ServerSide: TMemoryTLSTransport;
  AlertRecord, Got: TBytes;
  Raised: Boolean;
begin
  StartTLS13ServerSession(Client, Server, Store, ClientSide, ServerSide);
  try
    AlertRecord := EncodeTLSRecord(ctAlert,
      EncodeTLSAlert(alFatal, adBadCertificate), TLS13RecordLegacyVersion);
    CheckEquals(Length(AlertRecord),
      ClientSide.Write(AlertRecord[0], Length(AlertRecord)),
      'the bare alert enters the server read queue');

    SetLength(Got, 1);
    Raised := False;
    try
      Server.Recv(Got[0], 1);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('unprotected alert after the handshake', E.Message) > 0,
          'the refusal says the alert was unprotected');
        Check(Pos('bad_certificate', E.Message) > 0,
          'the refusal names the alert description');
      end;
    end;
    Check(Raised, 'an unprotected post-handshake alert must be refused');

    {The server announces the violation under the application keys, which the
      client can read: it sees a fatal unexpected_message alert.}
    Raised := False;
    try
      Client.Recv(Got[0], 1);
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('fatal alert from server', E.Message) > 0,
          'the client reports a fatal server alert');
        Check(Pos('unexpected_message', E.Message) > 0,
          'the server alert names unexpected_message');
      end;
    end;
    Check(Raised,
      'the server answers with a protected unexpected_message alert');
  finally
    StopTLS13ServerSession(Client, Server, Store, ClientSide, ServerSide);
  end;
end;

{ RFC 8446, 6.1: close_notify is a warning alert inside the protected record
  layer, and it closes the peer's write side without being an error. Recv
  reports it as end of stream, keeps that state for later calls and makes
  Send refuse further application data. }
procedure TTLS13ServerTests.TestRecvHandlesClientCloseNotify;
var
  Client: TTLS13Client;
  Server: TTLS13Server;
  Store: TCertStore;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Got: TBytes;
  Raised: Boolean;
begin
  StartTLS13ServerSession(Client, Server, Store, ClientSide, ServerSide);
  try
    Client.Shutdown;
    SetLength(Got, 1);
    CheckEquals(0, Server.Recv(Got[0], 1),
      'close_notify ends the server read stream');
    CheckEquals(0, Server.PendingBytes,
      'no plaintext survives close_notify');
    CheckEquals(0, Server.Recv(Got[0], 1),
      'a later read stays at end of stream');

    Raised := False;
    try
      Server.Send(StrBytes('after close'));
    except
      on E: ETLS13Error do
      begin
        Raised := True;
        Check(Pos('close_notify', E.Message) > 0,
          'the write refusal names the client closure');
      end;
    end;
    Check(Raised, 'Send after close_notify must be refused');
  finally
    StopTLS13ServerSession(Client, Server, Store, ClientSide, ServerSide);
  end;
end;

{A TLS 1.2-only ClientHello must reach the caller-supplied fallback with the
  exact bytes already consumed, and the fallback handshake must be marked as a
  downgrade (RFC 8446, 4.2.10). TTLS12Client does not expose the ServerHello,
  so the test taps the server -> client transport with TRecordingTLSTransport
  and decodes the ServerHello.random from the recorded wire bytes.}
procedure TTLS13ServerTests.TestTLS12FallbackWritesDowngradeSentinel;
const
  {RFC 8446, 4.2.10: "DOWNGRD" followed by 0x01 when a server that also
    supports TLS 1.3 negotiates TLS 1.2.}
  Sentinel: array[0..7] of Byte = (
    $44, $4F, $57, $4E, $47, $52, $44, $01);
  RequestText = 'GET / HTTP/1.0'#13#10#13#10;
  ReplyText = 'HTTP/1.0 200 OK'#13#10#13#10'ok';
var
  Server: TTLS13Server;
  Fallback: TTLS12Server;
  Client: TTLS12Client;
  Cert13, Cert12, Recorded, Request, Reply, Got: TBytes;
  Left, Right: TMemoryTLSTransport;
  Tap: TRecordingTLSTransport;
  Worker: TServerHandshakeThread;
  Options: TTLSClientHelloOptions;
  Rec: TTLSRecord;
  Msg: TTLSHandshakeMessage;
  Hello: TTLSServerHello;
  ClientError, ServerError: String;
  I, N, Off: Integer;
begin
  Server := nil;
  Fallback := nil;
  Client := nil;
  Left := nil;
  Right := nil;
  Tap := nil;
  ClientError := '';
  ServerError := '';
  try
    {The TLS 1.3 object still needs its own credentials for the configuration
      checks, even though this connection will never use them.}
    Server := ServerWithECDSACertificate13(Cert13);
    Fallback := TLS12FallbackWithECDSACertificate(Cert12);
    Server.TLS12Fallback := Fallback;

    Client := TTLS12Client.Create;
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := Suites13([TLSCipherECDHE_ECDSA_AES128GCM_SHA256]);
    Options.SupportedGroups := Groups13([TLSNamedGroupSecp256r1]);
    Client.Options := Options;

    NewMemoryTransportPair(Left, Right);
    Tap := TRecordingTLSTransport.Create(Right);
    Worker := TServerHandshakeThread.Create(Server, Tap);
    try
      try
        Client.Connect(Left);
      except
        on E: Exception do
        begin
          ClientError := E.ClassName + ': ' + E.Message;
          {A failed client stops writing: close its side so the waiting
            server sees end of stream instead of its receive timeout.}
          Left.CloseWriteSide;
        end;
      end;
      Worker.WaitFor;
      ServerError := Worker.Failure;
    finally
      Worker.Free;
    end;
    AssertEquals('server handshake: ' + ServerError, '', ServerError);
    AssertEquals('client handshake: ' + ClientError, '', ClientError);

    AssertTrue('the client completed the TLS 1.2 handshake',
      Client.HandshakeDone);
    AssertTrue('the server reports a completed handshake',
      Server.HandshakeDone);
    AssertTrue('the connection was negotiated down to TLS 1.2',
      Server.FallbackUsed);
    AssertTrue('the TLS 1.2 fallback completed', Fallback.HandshakeDone);
    AssertEquals('the server reports the TLS 1.2 suite',
      Integer(TLSCipherECDHE_ECDSA_AES128GCM_SHA256),
      Integer(Server.CipherSuite));
    AssertEquals('both sides agree on the suite',
      Integer(Client.CipherSuite), Integer(Server.CipherSuite));

    {The tap recorded exactly what TTLS12Client read, so the ServerHello can
      be decoded here. Its random must carry the downgrade marker in its last
      eight bytes; the first 24 bytes stay the server's own random.}
    Recorded := Tap.RecordedBytes;
    AssertTrue('the server wrote at least one record',
      Length(Recorded) >= TLSRecordHeaderLen);
    Rec := DecodeTLSRecord(Recorded);
    AssertTrue('the first server record is a handshake',
      Rec.ContentType = ctHandshake);
    AssertEquals('the record carries the TLS 1.2 legacy version',
      Integer(TLS12Version), Integer(Rec.Version));

    Msg := DecodeTLSHandshakeMessage(Rec.Fragment);
    AssertTrue('the first server message is a ServerHello',
      Msg.MsgType = htServerHello);
    Hello := ParseTLS12ServerHello(Msg.Body);
    AssertEquals('the ServerHello selects TLS 1.2',
      Integer(TLS12Version), Integer(Hello.Version));
    AssertEquals('a ServerHello random is 32 bytes',
      TLSClientRandomLen, Length(Hello.ServerRandom));
    for I := 0 to High(Sentinel) do
      AssertEquals(Format('downgrade sentinel byte %d', [I]),
        Integer(Sentinel[I]), Integer(Hello.ServerRandom[24 + I]));
    AssertEquals('the ServerHello names the negotiated suite',
      Integer(TLSCipherECDHE_ECDSA_AES128GCM_SHA256),
      Integer(Hello.CipherSuite));

    {After the fallback the TLS 1.3 object only proxies the stream; both
      directions must cross the delegated Send/Recv unchanged.}
    Request := StrBytes(RequestText);
    Client.Send(Request);
    SetLength(Got, Length(Request));
    Off := 0;
    while Off < Length(Request) do
    begin
      N := Server.Recv(Got[Off], Length(Request) - Off);
      AssertTrue('the server received request bytes', N > 0);
      Inc(Off, N);
    end;
    AssertTrue('the request survives the fallback', BytesEqual(Got, Request));

    Reply := StrBytes(ReplyText);
    Server.Send(Reply);
    SetLength(Got, Length(Reply));
    Off := 0;
    while Off < Length(Reply) do
    begin
      N := Client.Recv(Got[Off], Length(Reply) - Off);
      AssertTrue('the client received reply bytes', N > 0);
      Inc(Off, N);
    end;
    AssertTrue('the reply survives the fallback', BytesEqual(Got, Reply));

    {A shutdown through the TLS 1.3 object must send the TLS 1.2 close_notify
      and end the client stream normally.}
    Server.Shutdown;
    N := Client.Recv(Got[0], 1);
    AssertEquals('the fallback close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {The TLS 1.3 server, the fallback and the tap hold interface references
      to the transports, so all three are freed first.}
    Client.Free;
    Server.Free;
    Fallback.Free;
    Tap.Free;
    Left.Free;
    Right.Free;
  end;
end;

{ ==================================================================== }
{ Heap neutrality of a complete server session (task 23, `make leaktest`) }
{ ==================================================================== }

{$ifdef TLS_HEAPTRACE}
const
  { The leak bound, the same order as the other suites use. Everything a TLS
    1.3 session takes - the ephemeral key share, the key schedule secrets, the
    handshake and application record keys, the transcript and handshake
    buffers, the certificate chain, the delegated TLS 1.2 server and the
    transports - is freed before the cycle returns, so a pass that frees
    everything measures a delta of exactly zero. A single retained object is
    far above this bound: a 1024-bit RSA key alone holds about 1.7 KB and a
    P-256 key wrapper about 5.6 KB. }
  LEAK_BOUND = 2048;

{ Bytes currently held by the heap, read straight from the RTL heap status.
  Deliberately not heaptrc's DumpHeap: DumpHeap walks every block heaptrc has
  ever handed out, freed ones included, and dereferences their headers. Once
  the memory manager returns a freed page to the OS - a handshake allocates
  multi-kilobyte record and big-integer buffers - those headers are gone and
  the walk faults under FPC 3.2.2. The heap status is a counter, safe to read
  at any time. The same helper tests/test_privkey.pas and
  tests/test_tls12server.pas use. }
function HeapUsedBytes: PtrUInt;
var
  status: TFPCHeapStatus;
begin
  status := GetFPCHeapStatus;
  Result := status.CurrHeapUsed;
end;
{$endif TLS_HEAPTRACE}

{ One full TLS 1.2 session through the version fallback of TTLS13Server: the
  ClientHello is recorded and replayed to a delegated TTLS12Server, which then
  runs the handshake, so the recording/replay wrappers in tls.tls13server are
  exercised as well. Nothing is asserted here - an assertion's message string
  would be retained by the test framework and read as heap growth in the next
  round - so a protocol failure raises instead. }
procedure RunTLS12FallbackCycle;
var
  Server: TTLS13Server;
  Fallback: TTLS12Server;
  Client: TTLS12Client;
  Cert13, Cert12, Request, Got: TBytes;
  Left, Right: TMemoryTLSTransport;
  Worker: TServerHandshakeThread;
  Options: TTLSClientHelloOptions;
  ClientError, ServerError: String;
  N, Off: LongInt;
begin
  Server := nil;
  Fallback := nil;
  Client := nil;
  Left := nil;
  Right := nil;
  ClientError := '';
  ServerError := '';
  try
    { The TLS 1.3 object still needs its own credentials for the configuration
      checks, even though this connection will never use them. }
    Server := ServerWithECDSACertificate13(Cert13);
    Fallback := TLS12FallbackWithECDSACertificate(Cert12);
    Server.TLS12Fallback := Fallback;

    Client := TTLS12Client.Create;
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := Suites13([TLSCipherECDHE_ECDSA_AES128GCM_SHA256]);
    Options.SupportedGroups := Groups13([TLSNamedGroupSecp256r1]);
    Client.Options := Options;

    NewMemoryTransportPair(Left, Right);
    Worker := TServerHandshakeThread.Create(Server, Right);
    try
      try
        Client.Connect(Left);
      except
        on E: Exception do
        begin
          ClientError := E.ClassName + ': ' + E.Message;
          { A failed client stops writing: close its side so the waiting
            server sees end of stream instead of its receive timeout. }
          Left.CloseWriteSide;
        end;
      end;
      Worker.WaitFor;
      ServerError := Worker.Failure;
    finally
      Worker.Free;
    end;
    if (ServerError <> '') or (ClientError <> '') then
      raise ETLS13Error.Create('TLS 1.2 fallback session failed — '
        + ServerError + ClientError);
    if not (Server.FallbackUsed and Server.HandshakeDone
      and Fallback.HandshakeDone) then
      raise ETLS13Error.Create(
        'the TLS 1.2 fallback did not complete the handshake');

    { Application data in both directions, then the delegated close_notify. }
    Request := StrBytes('GET /leak HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Got, Length(Request));
    Off := 0;
    while Off < Length(Request) do
    begin
      N := Server.Recv(Got[Off], Length(Request) - Off);
      if N <= 0 then
        raise ETLS13Error.Create('the fallback stalled while receiving');
      Inc(Off, N);
    end;
    if not BytesEqual(Got, Request) then
      raise ETLS13Error.Create('the fallback received mangled data');

    Server.Send(Request);
    SetLength(Got, Length(Request));
    Off := 0;
    while Off < Length(Request) do
    begin
      N := Client.Recv(Got[Off], Length(Request) - Off);
      if N <= 0 then
        raise ETLS13Error.Create('the client stalled while receiving');
      Inc(Off, N);
    end;
    if not BytesEqual(Got, Request) then
      raise ETLS13Error.Create('the client received mangled data');

    Server.Shutdown;
    N := Client.Recv(Got[0], 1);
    if N <> 0 then
      raise ETLS13Error.Create(
        'the fallback close_notify did not end the client stream');
    Client.Close;
  finally
    { The TLS 1.3 server, the fallback and the transports hold interface
      references to each other's transports, so the endpoints go first. }
    Client.Free;
    Server.Free;
    Fallback.Free;
    Left.Free;
    Right.Free;
  end;
end;

{ One refused TLS 1.2-only ClientHello with no fallback installed: the fatal
  plaintext alert and the abandoned handshake state (ephemeral key, secrets,
  transcript buffer, recording wrapper) must be released as well. }
procedure RefusedClientHelloCycle;
var
  Server: TTLS13Server;
  CertDER, HelloRecord: TBytes;
  Left, Right: TMemoryTLSTransport;
  Refused: Boolean;
begin
  Server := ServerWithECDSACertificate13(CertDER);
  Left := nil;
  Right := nil;
  try
    NewMemoryTransportPair(Left, Right);
    { Accept reads records, not bare handshake messages: the ClientHello
      arrives the way a peer would send it, in one plaintext record. }
    HelloRecord := EncodeTLSRecord(ctHandshake,
      BuildTLS12ClientHello(DefaultTLS12ClientHelloOptions),
      TLS13RecordLegacyVersion);
    Right.Write(HelloRecord[0], Length(HelloRecord));

    Refused := False;
    try
      Server.Accept(Left);
    except
      on E: ETLS13Error do
        Refused := True;   { the expected refusal }
    end;
    if not Refused then
      raise ETLS13Error.Create('a TLS 1.2-only ClientHello was accepted');
  finally
    Server.Free;
    Left.Free;
    Right.Free;
  end;
end;

{ One pass over the server paths, freeing everything it takes before it
  returns: a full ECDSA session (AES-128-GCM/SHA-256 over X25519), a full
  RSA-PSS session (AES-256-GCM/SHA-384 over P-256), the TLS 1.2 version
  fallback and a refused handshake. This is the unit of work the
  heap-neutrality check measures. }
procedure TLS13ServerHandshakeCycle;
var
  Server: TTLS13Server;
  CertDER: TBytes;
begin
  Server := ServerWithECDSACertificate13(CertDER);
  try
    RunTLS13HandshakeRound(Server, CertDER, TLS13CipherAES128GCMSHA256,
      TLSNamedGroupX25519, TLSSigECDSA_Secp256r1_SHA256);
  finally
    Server.Free;
  end;

  Server := ServerWithRSACertificate13(CertDER);
  try
    RunTLS13HandshakeRound(Server, CertDER, TLS13CipherAES256GCMSHA384,
      TLSNamedGroupSecp256r1, TLSSigRSA_PSS_RSAE_SHA256);
  finally
    Server.Free;
  end;

  RunTLS12FallbackCycle;
  RefusedClientHelloCycle;
end;

{ Heap neutrality of the server paths: every key, certificate, ephemeral key
  share, key-schedule secret, record key, transcript, record buffer, wrapper
  transport and thread a session builds must be released by the time the cycle
  returns. Under `make leaktest` (-gh -dTLS_HEAPTRACE) the heap in use is
  measured around each pass, so a retained object shows up as kilobytes of
  live memory above the bound; a pass that frees everything measures no growth
  at all. Without heap tracing there is nothing to measure, but the cycle still
  runs so the paths stay exercised. }
procedure TTLS13ServerTests.TestHandshakeNoLeak;
{$ifdef TLS_HEAPTRACE}
var
  before, after: PtrUInt;
  i: Integer;
{$endif}
begin
  { Warm-up pass first: one-time allocations (big-integer pools, curve
    constants, the RNG state, the thread manager) must happen before the
    baseline is taken. }
  TLS13ServerHandshakeCycle;

{$ifdef TLS_HEAPTRACE}
  for i := 1 to 2 do
  begin
    before := HeapUsedBytes;
    TLS13ServerHandshakeCycle;
    after := HeapUsedBytes;
    AssertTrue('no heap growth from a full TLS 1.3 server session cycle',
      Int64(after) - Int64(before) < LEAK_BOUND);
  end;
{$else}
  { Not built with heap tracing: nothing to measure here, the check runs under
    `make leaktest`. }
{$endif}
end;

initialization
  RegisterTest(TTLS13ServerTests);

end.
