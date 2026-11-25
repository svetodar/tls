{ SPDX-License-Identifier: Apache-2.0 }
unit test_tls12server;
{TLS 1.2 server tests (task 22, stage S2 of docs/plan-server.md).

  The suite covers the tls.tls12server unit: the ServerHello, Certificate,
  ServerKeyExchange and ServerHelloDone builders (checked through the client
  parsers so the wire format is validated by an independent reader), the
  suite/signature-scheme/group selectors, the extension negotiation and the
  downgrade sentinel, the refusal of malformed input (a truncated ClientHello,
  a broken ClientKeyExchange, an oversized record), the TTLS12Server object
  lifecycle, and full in-memory handshakes against TTLS12Client over paired
  transports. The ServerKeyExchange signature is verified both by our own
  VerifyTLS12Signature and by an independent reference, `openssl dgst`; the
  latter test is skipped when the openssl CLI is unavailable, like the e2e
  tests.

  Handshake tests use the mock transport of test_tls12 where a canned peer
  reply is needed and paired memory streams where both sides run our code:
  every supported suite (ECDHE and DHE key exchange, AES-GCM and
  ChaCha20-Poly1305) over every group the server negotiates from
  supported_groups: P-256 and P-384 for ECDHE, ffdhe2048 and ffdhe3072 for
  DHE. The ECDHE tests and the FFDHE group tests additionally read both
  flights back from the wire, so the negotiated named curve or ServerDHParams
  prime, the signature scheme and the ServerKeyExchange signature are checked
  against the bytes the server sent — the prime against the published RFC 3526
  constants — and not only against the client's own view of the handshake. A
  dedicated set of handshake tests drives an explicit security-extension offer
  (server_name, extended_master_secret, renegotiation_info and its SCSV
  signal) and asserts the negotiation flags on the wire in both directions:
  the offer as the client wrote it and the echoes as the server sent them,
  with the payloads RFC 6066, 3, RFC 7627, 5.2 and RFC 5746, 3.4/3.6 define.}

{$mode objfpc}{$H+}

interface

uses
  fpcunit, testregistry, tls.tls12;

type
  {The certificate an in-memory ECDHE handshake is authenticated with: an RSA
    leaf (rsa_pkcs1_sha256 ServerKeyExchange, RFC 5246, 7.4.1.4.1 and A.5) or
    an ECDSA one on P-256 or P-384, whose scheme the curve selects
    (ecdsa_secp256r1_sha256 / ecdsa_secp384r1_sha384, RFC 5246, 7.4.1.4.1 and
    RFC 4492, 5.4).}
  TServerCredentialKind = (ckRSA, ckECDSA256, ckECDSA384);

  TTLS12ServerTests = class(TTestCase)
  private
    {One full DHE-RSA session over paired memory transports, asserted from the
      test object so the assertions report as this suite's failures. See the
      implementation for what it drives.}
    procedure RunDHERSAHandshakeRoundTrip(ASuite: TTLSCipherSuite;
      const AGroups: TTLSNamedGroups; ABulkFromClient: Boolean;
      ACodePoint: Integer);
    {One full ECDHE session over paired memory transports, likewise asserted
      from the test object, with the server flight read back from the wire so
      the negotiated group, the signature scheme and the ServerKeyExchange
      signature are checked against the bytes the server sent.}
    procedure RunECDHEHandshakeRoundTrip(ASuite: TTLSCipherSuite;
      const AGroups: TTLSNamedGroups; ABulkFromClient: Boolean;
      ACodePoint: Integer; ANamedGroup: TTLSNamedGroup;
      ASignatureScheme: TTLSSignatureScheme; APointLength: Integer;
      ACredentials: TServerCredentialKind);
    {One full DHE-RSA session pinned to one published FFDHE group, likewise
      asserted from the test object, with both flights read back from the wire
      so the ServerDHParams prime, generator and public value are checked
      against the published RFC 3526 constants and the ServerKeyExchange
      signature against the leaf's own RSA key.}
    procedure RunFFDHEGroupHandshakeRoundTrip(ASuite: TTLSCipherSuite;
      const AGroups: TTLSNamedGroups; ABulkFromClient: Boolean;
      ACodePoint: Integer; AGroup: TTLSNamedGroup; APrimeBits: Integer);
    {One full handshake with an explicit security-extension offer, asserted
      from the test object against the bytes both peers wrote: the ClientHello
      carries exactly the server_name / extended_master_secret /
      renegotiation_info (or the TLS_EMPTY_RENEGOTIATION_INFO_SCSV signal) the
      caller asked for, and the ServerHello echoes each one exactly once, in
      the order the client offered them, with the empty payloads RFC 6066, 3,
      RFC 7627, 5.2 and RFC 5746, 3.4/3.6 define. The handshake then completes
      and application data travels in both directions, which is what proves
      both peers derived the master secret the same way — the session-hash one
      under extended_master_secret (RFC 7627, 5.2), the classic one without it
      (RFC 5246, 6.3).}
    procedure RunSecurityExtensionsHandshakeRoundTrip(
      ASuite: TTLSCipherSuite; ACredentials: TServerCredentialKind;
      const AServerName: string; AOfferExtendedMasterSecret,
      AOfferRenegotiationInfo, AOfferRenegotiationInfoSCSV: Boolean;
      AExpectServerNameAcknowledged, AExpectExtendedMasterSecret,
      AExpectRenegotiationInfo: Boolean);
  published
    { --- TTLS12Server lifecycle --- }
    procedure TestNewServerHasNoCredentials;
    procedure TestSupportsTLS13DefaultsToFalse;

    { --- message builders checked through the client parsers --- }
    procedure TestServerHelloRoundTripThroughClientParser;
    procedure TestServerHelloDefaultsThroughClientParser;
    procedure TestCertificateRoundTripThroughClientParser;
    procedure TestECDHEServerKeyExchangeRoundTripThroughClientParser;
    procedure TestDHEServerKeyExchangeRoundTripThroughClientParser;
    procedure TestServerHelloDoneRoundTripThroughClientParser;
    procedure TestServerFlightRoundTripThroughClientParser;

    { --- downgrade sentinel when the deployment also serves TLS 1.3 --- }
    procedure TestSupportsTLS13AddsDowngradeSentinel;

    { --- key exchange round trips through the client's CKE parser --- }
    procedure TestECDHEKeyExchangeRoundTripThroughClientKeyExchangeParser;
    procedure TestDHEKeyExchangeRoundTripThroughClientKeyExchangeParser;
    { --- ServerKeyExchange signatures checked by VerifyTLS12Signature and
      independently by the openssl CLI (skipped without it) --- }
    procedure TestServerKeyExchangeSignatureVerifiesWithTLS12Verifier;
    procedure TestServerKeyExchangeSignatureVerifiesWithOpenSSLDgst;

    { --- negative selection: unsupported suites and schemes --- }
    procedure TestSuiteSelectorRejectsEmptyOffer;
    procedure TestSuiteSelectorRejectsCBCAndStaticRSA;
    procedure TestSuiteSelectorRejectsSignallingSuites;
    procedure TestSuiteSelectorSkipsUnsupportedPreferences;
    procedure TestSuiteSelectorRejectsWrongAuthKind;
    procedure TestSignatureSchemeSelectorRejectsMissingSigAlgs;

    { --- negative boundary cases: truncated/oversized peer input --- }
    procedure TestAcceptRejectsTruncatedClientHello;
    procedure TestAcceptRejectsBadClientKeyExchange;
    procedure TestAcceptRejectsOversizedRecord;

    { --- a refused handshake is announced and leaves nothing half-open --- }
    procedure TestAcceptFailureSendsAlertAndLeavesNoSession;

    { --- a complete server session leaves the heap allocation-neutral --- }
    procedure TestHandshakeNoLeak;

    { --- in-memory handshake between TTLS12Client and TTLS12Server --- }
    procedure TestHandshakeECDHERSAWithAESGCM;
    procedure TestHandshakeECDHECDSAWithAESGCM;
    procedure TestHandshakeECDHERSAWithChaCha20Poly1305;
    procedure TestHandshakeECDHECDSAWithChaCha20Poly1305;
    procedure TestHandshakeDHERSAWithAES128GCM;
    procedure TestHandshakeDHERSAWithAES256GCM;
    { --- in-memory ECDHE handshakes: AES-256-GCM suites and P-384 groups --- }
    procedure TestHandshakeECDHECDSAWithAES256GCM;
    procedure TestHandshakeECDHECDSAWithAES256GCMOnP384;
    procedure TestHandshakeECDHERSAWithAES256GCMOnP384;
    { --- in-memory DHE handshakes over the published FFDHE groups --- }
    procedure TestHandshakeDHERSAWithAES128GCMOnFFDHE2048;
    procedure TestHandshakeDHERSAWithAES256GCMOnFFDHE3072;
    { --- security-extension negotiation asserted on the wire of a completed
      handshake: the offer as the client wrote it and the echoes as the server
      sent them (RFC 6066, 3; RFC 7627, 5.2; RFC 5746, 3.4/3.6) --- }
    procedure TestHandshakeNegotiatesSNIEMSAndRI;
    procedure TestHandshakeNegotiatesEMSOnDHEWithoutRenegotiation;
    procedure TestHandshakeEchoesRenegotiationInfoFromSCSVOnly;
    { --- a handshake where the client offers none of them --- }
    procedure TestHandshakeWithoutSNIEMSAndRenegotiation;
    { --- SNI is acknowledged even for a host the certificate does not name --- }
    procedure TestHandshakeAcknowledgesSNIForAnyHostName;
  end;

implementation

uses
  SysUtils, Classes, SyncObjs, tls.tls12server,
  tls.rsa, tls.ec, tls.bn, tls.x509, tls.privkey, e2e_support;

{ ==================================================================== }
{ Helpers: wire-format fixtures                                        }
{ ==================================================================== }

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
  i: Integer;
begin
  Result := nil;
  SetLength(Result, ACount);
  for i := 0 to ACount - 1 do
    Result[i] := Byte((AStart + i) and $FF);
end;

function BytesEqual(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and
    ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

{ASCII/AnsiString to bytes, for application-data payloads.}
function StrBytes(const S: AnsiString): TBytes;
var
  i: Integer;
begin
  Result := nil;
  SetLength(Result, Length(S));
  for i := 1 to Length(S) do
    Result[i - 1] := Ord(S[i]);
end;

{Triple-byte big-endian length prefix (Certificate list and entries,
  RFC 5246, 7.4.2).}
function Triple(AValue: Integer): TBytes;
begin
  Result := nil;
  SetLength(Result, 3);
  Result[0] := Byte((AValue shr 16) and $FF);
  Result[1] := Byte((AValue shr 8) and $FF);
  Result[2] := Byte(AValue and $FF);
end;

{Whether every byte of AData is zero; used to show that the builder really
  generated a random rather than leaving the field blank.}
function AllZero(const AData: TBytes): Boolean;
var
  i: Integer;
begin
  Result := True;
  for i := 0 to High(AData) do
    if AData[i] <> 0 then
      Exit(False);
end;

{Offer/preference list of cipher suites, in the given order.}
function SuiteList(const AValues: array of TTLSCipherSuite): TTLSCipherSuites;
var
  i: Integer;
begin
  SetLength(Result, Length(AValues));
  for i := 0 to High(AValues) do
    Result[i] := AValues[i];
end;

{Offer list of signature schemes, in the given order.}
function SchemeList(
  const AValues: array of TTLSSignatureScheme): TTLSSignatureSchemes;
var
  i: Integer;
begin
  SetLength(Result, Length(AValues));
  for i := 0 to High(AValues) do
    Result[i] := AValues[i];
end;

type
  {Scripted ITLSTransport: the test preloads what the peer would send and
    inspects what the server wrote. Once the queue is drained Read returns
    TLSTransportEOF, which is how a peer that stops in the middle of a record
    or of a handshake message is modelled.}
  TScriptedTLSTransport = class(TObject, ITLSTransport)
  private
    FReadData: TBytes;
    FReadPos: Integer;
    FWriteData: TBytes;
    {IInterface: the object is not reference-counted and lives until Free, so
      a temporary interface parameter cannot destroy it.}
    function QueryInterface(
      {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
      out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _AddRef: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _Release: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
  public
    {Appends bytes to the read queue (the "incoming" direction).}
    procedure Preload(const AData: TBytes);
    {Bytes the server has written so far ("outgoing" direction).}
    function WrittenData: TBytes;
    {--- ITLSTransport ---}
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    function BytesAvailable: LongInt;
  end;

function TScriptedTLSTransport.QueryInterface(
  {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
  out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  if GetInterface(iid, obj) then
    Result := 0
  else
    Result := LongInt($80004002);  { E_NOINTERFACE }
end;

function TScriptedTLSTransport._AddRef: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

function TScriptedTLSTransport._Release: LongInt;
  {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
begin
  Result := -1;
end;

procedure TScriptedTLSTransport.Preload(const AData: TBytes);
begin
  FReadData := Cat(FReadData, AData);
end;

function TScriptedTLSTransport.WrittenData: TBytes;
begin
  Result := FWriteData;
end;

function TScriptedTLSTransport.Read(var ABuffer; ACount: LongInt): LongInt;
begin
  if ACount < 0 then
    raise ETLS12Error.Create('scripted transport: negative read length');
  if ACount = 0 then
    Exit(0);
  if FReadPos >= Length(FReadData) then
    Exit(TLSTransportEOF);
  Result := Length(FReadData) - FReadPos;
  if Result > ACount then
    Result := ACount;
  Move(FReadData[FReadPos], ABuffer, Result);
  Inc(FReadPos, Result);
end;

function TScriptedTLSTransport.Write(const ABuffer; ACount: LongInt): LongInt;
begin
  if ACount < 0 then
    raise ETLS12Error.Create('scripted transport: negative write length');
  Result := ACount;
  if Result = 0 then
    Exit;
  SetLength(FWriteData, Length(FWriteData) + Result);
  Move(ABuffer, FWriteData[Length(FWriteData) - Result], Result);
end;

function TScriptedTLSTransport.BytesAvailable: LongInt;
begin
  Result := Length(FReadData) - FReadPos;
  if Result < 0 then
    Result := 0;
end;

{ A fresh P-256 key for the tests. CurveP256 builds a new curve object on every
  call, and TECPrivateKey takes ownership only of the curve it is handed:
  passing a second, freshly built curve to GenerateKeyPair would leave that
  object unreferenced, which the heap check in TestHandshakeNoLeak reads as
  growth. Building the pair on the same object the key takes over keeps the
  call leak-free. }
function NewP256Key: TECPrivateKey;
var
  Curve: TECCurve;
begin
  Curve := CurveP256;
  try
    Result := TECPrivateKey.Create(Curve, GenerateKeyPair(Curve));
    Curve := nil;   {the key owns it now}
  finally
    Curve.Free;
  end;
end;

{A fresh P-384 key, built the same way as NewP256Key: the curve object the
  key pair is generated on is the one TECPrivateKey takes over, so
  GenerateKeyPair leaves nothing unreferenced for the heap check to read as
  growth.}
function NewP384Key: TECPrivateKey;
var
  Curve: TECCurve;
begin
  Curve := CurveP384;
  try
    Result := TECPrivateKey.Create(Curve, GenerateKeyPair(Curve));
    Curve := nil;   {the key owns it now}
  finally
    Curve.Free;
  end;
end;

{Server with throwaway P-256 credentials. The boundary tests fail before the
  certificate contents matter: the server only requires a non-empty chain and
  a signable private key.}
function ServerWithECDSAKey: TTLS12Server;
var
  Chain: TTLSCertificateEntries;
  Key: TECPrivateKey;
begin
  Result := TTLS12Server.Create;
  try
    Key := NewP256Key;
    SetLength(Chain, 1);
    Chain[0].Data := SeqBytes(16, $30);
    Result.SetECDSACredentials(Chain, Key);
    Key := nil;   {the server owns the key now}
  except
    Result.Free;
    raise;
  end;
end;

{ ==================================================================== }
{ In-memory duplex transport and handshake driver                      }
{ ==================================================================== }

const
  {A blocking read of the paired transports gives up after this long: a peer
    that stops in the middle of a handshake must fail the test instead of
    hanging the suite.}
  MemoryTransportTimeoutMs = 30000;

type
  {One end of a duplex in-memory transport pair. Write appends to the peer's
    queue and wakes it; Read blocks until bytes arrive or the peer closes its
    write side. Blocking is what lets the straight-line TTLS12Client.Connect
    and TTLS12Server.Accept run against each other, exactly as they would over
    a socket: the test drives one side, TServerHandshakeThread the other.}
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

  {Carries out TTLS12Server.Accept in a worker thread, so the main thread can
    feed the client side of the handshake. The first failure is kept verbatim
    and re-raised by RunInMemoryHandshake.}
  TServerHandshakeThread = class(TThread)
  private
    FServer: TTLS12Server;
    FTransport: ITLSTransport;
    FFailure: String;
  protected
    procedure Execute; override;
  public
    constructor Create(AServer: TTLS12Server; const ATransport: ITLSTransport);
    property Failure: String read FFailure;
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

constructor TServerHandshakeThread.Create(AServer: TTLS12Server;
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

type
  {ITLSTransport wrapper that keeps a verbatim copy of everything the wrapped
    side wrote. The handshake tests place it on the server endpoint to read
    the server flight back with the client parsers: ServerHello, Certificate
    and ServerKeyExchange travel in plaintext before the server's
    ChangeCipherSpec (RFC 5246, 7.4), so the negotiated group, the signature
    scheme and the signature can be checked against the bytes the server sent
    rather than only against the client's own view of the handshake.}
  TRecordingTLSTransport = class(TObject, ITLSTransport)
  private
    FInner: ITLSTransport;
    FWritten: TBytes;
    {IInterface: the wrapped endpoint is not reference-counted and lives until
      its owner frees it, so a temporary interface parameter cannot destroy it.}
    function QueryInterface(
      {$IFDEF FPC_HAS_CONSTREF}constref{$ELSE}const{$ENDIF} iid: TGuid;
      out obj): LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _AddRef: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
    function _Release: LongInt; {$IFNDEF WINDOWS}cdecl{$ELSE}stdcall{$ENDIF};
  public
    constructor Create(const AInner: ITLSTransport);
    {Bytes the wrapped side has written so far.}
    function Written: TBytes;
    {--- ITLSTransport ---}
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
    function BytesAvailable: LongInt;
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

constructor TRecordingTLSTransport.Create(const AInner: ITLSTransport);
begin
  FInner := AInner;
  FWritten := nil;
end;

function TRecordingTLSTransport.Written: TBytes;
begin
  Result := FWritten;
end;

function TRecordingTLSTransport.Read(var ABuffer; ACount: LongInt): LongInt;
begin
  Result := FInner.Read(ABuffer, ACount);
end;

function TRecordingTLSTransport.Write(const ABuffer; ACount: LongInt): LongInt;
begin
  Result := FInner.Write(ABuffer, ACount);
  if Result > 0 then
  begin
    SetLength(FWritten, Length(FWritten) + Result);
    Move(ABuffer, FWritten[Length(FWritten) - Result], Result);
  end;
end;

function TRecordingTLSTransport.BytesAvailable: LongInt;
begin
  Result := FInner.BytesAvailable;
end;

{The handshake messages a peer wrote in plaintext: the records of content type
  handshake up to the first record that is not one — the ChangeCipherSpec ends
  the plaintext flight (RFC 5246, 7.1) — split into messages the way a record
  reader splits them (RFC 5246, 7.4: one record may carry several messages).
  Only whole messages are returned, which is what a server flight consists of;
  malformed framing raises ETLS12Error through the record and message parsers.}
function PlaintextHandshakeMessages(const ARaw: TBytes): TTLSHandshakeMessages;
var
  Pos, Used, Inside: Integer;
  Hdr: TTLSRecordHeader;
  Rec: TTLSRecord;
  Msg: TTLSHandshakeMessage;
  Frag: TBytes;
begin
  Result := nil;
  Pos := 0;
  while Pos < Length(ARaw) do
  begin
    if Pos + 5 > Length(ARaw) then
      Break;   {a partial record header: nothing more to read}
    Hdr := DecodeTLSRecordHeader(Copy(ARaw, Pos, 5));
    if Hdr.ContentType <> ctHandshake then
      Break;
    if Pos + 5 + Integer(Hdr.Length) > Length(ARaw) then
      Break;   {a record whose promised body never arrived}
    Rec := DecodeTLSRecord(Copy(ARaw, Pos, 5 + Integer(Hdr.Length)));
    Pos := Pos + 5 + Integer(Hdr.Length);

    Frag := Rec.Fragment;
    Inside := 0;
    while Inside < Length(Frag) do
    begin
      if Inside + 4 > Length(Frag) then
        Break;   {a message header cut by the record boundary}
      Msg := DecodeTLSHandshakeMessage(
        Copy(Frag, Inside, Length(Frag) - Inside), Used);
      SetLength(Result, Length(Result) + 1);
      Result[Length(Result) - 1] := Msg;
      Inc(Inside, Used);
    end;
  end;
end;

{Drives AClient over AClientTransport and AServer over AServerTransport to a
  completed handshake. Raises ETLS12Error when either side fails and frees
  nothing: both transports stay owned by the caller, which is what lets a test
  wrap either endpoint (see TRecordingTLSTransport) before the handshake runs.
  AClientEndpoint is the concrete client-side endpoint behind AClientTransport:
  it is the one whose write side is closed when the client fails, so the
  waiting server sees end of stream instead of its receive timeout.}
procedure RunHandshakeOverTransports(AClient: TTLS12Client;
  AServer: TTLS12Server; AClientEndpoint: TMemoryTLSTransport;
  const AClientTransport, AServerTransport: ITLSTransport);
var
  Worker: TServerHandshakeThread;
  ClientError, ServerError: String;
begin
  Worker := nil;
  ClientError := '';
  ServerError := '';
  try
    Worker := TServerHandshakeThread.Create(AServer, AServerTransport);
    try
      AClient.Connect(AClientTransport);
    except
      on E: Exception do
      begin
        ClientError := E.ClassName + ': ' + E.Message;
        {A failed client stops writing: close its side so the waiting
          server sees end of stream instead of its receive timeout.}
        AClientEndpoint.CloseWriteSide;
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
    raise ETLS12Error.Create('server handshake failed — ' + ServerError);
  if ClientError <> '' then
    raise ETLS12Error.Create('client handshake failed — ' + ClientError);
end;

{Completes a full TLS 1.2 handshake between AClient and AServer over a fresh
  transport pair and hands the connected endpoints back. The pair is freed and
  both outputs are left nil when the handshake fails.}
procedure RunInMemoryHandshake(AClient: TTLS12Client; AServer: TTLS12Server;
  out AClientSide, AServerSide: TMemoryTLSTransport);
var
  Left, Right: TMemoryTLSTransport;
begin
  AClientSide := nil;
  AServerSide := nil;
  NewMemoryTransportPair(Left, Right);
  try
    {Neither side is wrapped here: the endpoints themselves are the transports.}
    RunHandshakeOverTransports(AClient, AServer, Left, Left, Right);
  except
    Left.Free;
    Right.Free;
    raise;
  end;
  AClientSide := Left;
  AServerSide := Right;
end;

{RSA credentials for the handshake tests: a small key and a real, self-signed
  certificate for it. The client verifies the ServerKeyExchange signature with
  the certificate's own public key, so an opaque DER blob would not do.}
function ServerWithRSACertificate: TTLS12Server;
var
  Key: TRSAKey;
  Chain: TTLSCertificateEntries;
begin
  {A 1024-bit key keeps the handshake tests fast: generating a 2048-bit key in
    pure Pascal takes about ten seconds. RSA PKCS#1 v1.5 over SHA-256 needs 62
    bytes and fits a 128-byte modulus, which is all this handshake uses it
    for.}
  Key := TRSAKey.Create;
  try
    Key.Generate(1024);
    SetLength(Chain, 1);
    Chain[0].Data := BuildSelfSignedCertificate(Key,
      MakeCertSpec('localhost', 'localhost', False));
    Result := TTLS12Server.Create;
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

{ECDSA credentials for the handshake tests: a P-256 key and a real,
  self-signed certificate made with that key, so the client verifies the
  ServerKeyExchange signature (ecdsa_secp256r1_sha256, RFC 5289) with the
  leaf's own public key instead of an opaque DER blob.}
function ServerWithECDSACertificate: TTLS12Server;
var
  Key: TECPrivateKey;
  Chain: TTLSCertificateEntries;
begin
  Key := NewP256Key;
  try
    SetLength(Chain, 1);
    Chain[0].Data := BuildSelfSignedCertificate(Key,
      MakeCertSpec('localhost', 'localhost', False));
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

{ECDSA credentials on P-384: a secp384r1 key and a self-signed certificate
  made with it, signed with ecdsa-with-SHA384 as the curve selects. The server
  then signs ServerKeyExchange with ecdsa_secp384r1_sha384 (RFC 5246,
  7.4.1.4.1 ties the scheme to the curve of the key) and the client verifies
  that signature with the P-384 key the certificate published.}
function ServerWithP384ECDSACertificate: TTLS12Server;
var
  Key: TECPrivateKey;
  Chain: TTLSCertificateEntries;
begin
  Key := NewP384Key;
  try
    SetLength(Chain, 1);
    Chain[0].Data := BuildSelfSignedCertificate(Key,
      MakeCertSpec('localhost', 'localhost', False));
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

{ ==================================================================== }
{ TTLS12Server lifecycle                                               }
{ ==================================================================== }
procedure TTLS12ServerTests.TestNewServerHasNoCredentials;
var
  Server: TTLS12Server;
begin
  Server := TTLS12Server.Create;
  try
    AssertFalse('no RSA key before SetRSACredentials',
      Server.HasRSACredentials);
    AssertFalse('no ECDSA key before SetECDSACredentials',
      Server.HasECDSACredentials);
    AssertEquals('empty certificate chain', 0, Server.CertificateCount);
    AssertFalse('no handshake before Accept', Server.HandshakeDone);
  finally
    Server.Free;
  end;
end;

procedure TTLS12ServerTests.TestSupportsTLS13DefaultsToFalse;
var
  Server: TTLS12Server;
begin
  Server := TTLS12Server.Create;
  try
    {A plain TLS 1.2 server must not mark its server_random with the RFC 8446,
      4.2.10 downgrade sentinel; only a deployment that also serves TLS 1.3
      opts in.}
    AssertFalse('TLS 1.2-only deployment by default', Server.SupportsTLS13);
    Server.SupportsTLS13 := True;
    AssertTrue('the flag is writable', Server.SupportsTLS13);
  finally
    Server.Free;
  end;
end;

{ ==================================================================== }
{ Message builders through the client parsers                          }
{ ==================================================================== }

procedure TTLS12ServerTests.TestServerHelloRoundTripThroughClientParser;
var
  Options: TTLS12ServerHelloOptions;
  Exts: TTLSExtensions;
  Random, Body, Wire: TBytes;
  Msg: TTLSHandshakeMessage;
  Hello: TTLSServerHello;
begin
  Random := SeqBytes(32, $41);
  SetLength(Exts, 3);
  Exts[0] := EncodeTLSEmptyServerNameExtension;
  Exts[1] := EncodeTLSExtendedMasterSecretExtension;
  Exts[2] := EncodeTLSRenegotiationInfoExtension(nil);

  Options := DefaultTLS12ServerHelloOptions(
    TLSCipherECDHE_RSA_AES128GCM_SHA256);
  Options.ServerRandom := Random;
  Options.SessionID := BuildTLS12ServerEmptySessionID;
  Options.Extensions := Exts;

  Body := BuildTLS12ServerHelloBody(Options);
  Wire := BuildTLS12ServerHello(Options);
  AssertEquals('full message = header + body',
    Integer(4 + Length(Body)), Integer(Length(Wire)));

  Msg := DecodeTLSHandshakeMessage(Wire);
  AssertTrue('handshake type is server_hello', Msg.MsgType = htServerHello);
  AssertTrue('decoded body is the builder body', BytesEqual(Body, Msg.Body));

  Hello := ParseTLS12ServerHello(Msg.Body);
  AssertEquals('version', Integer(TLS12Version), Integer(Hello.Version));
  AssertTrue('random survives', BytesEqual(Random, Hello.ServerRandom));
  AssertEquals('empty session_id', 0, Integer(Length(Hello.SessionID)));
  AssertEquals('cipher suite',
    Integer(TLSCipherECDHE_RSA_AES128GCM_SHA256), Integer(Hello.CipherSuite));
  AssertEquals('null compression', 0, Integer(Hello.CompressionMethod));
  AssertEquals('three extensions', 3, Integer(Length(Hello.Extensions)));
  AssertTrue('SNI acknowledged', Hello.ServerNameAcknowledged);
  AssertTrue('EMS echoed', Hello.ExtendedMasterSecret);
  AssertTrue('RI echoed', Hello.RenegotiationInfo);
  AssertEquals('empty renegotiated_connection', 0,
    Integer(Length(Hello.RenegotiationInfoData)));
  AssertFalse('no session ticket', Hello.SessionTicket);
end;

procedure TTLS12ServerTests.TestServerHelloDefaultsThroughClientParser;
var
  Options: TTLS12ServerHelloOptions;
  Hello: TTLSServerHello;
begin
  Options := DefaultTLS12ServerHelloOptions(
    TLSCipherECDHE_ECDSA_AES256GCM_SHA384);
  Hello := ParseTLS12ServerHello(BuildTLS12ServerHelloBody(Options));

  AssertEquals('default version', Integer(TLS12Version),
    Integer(Hello.Version));
  AssertEquals('generated 32-byte random', 32,
    Integer(Length(Hello.ServerRandom)));
  AssertFalse('random is not left blank', AllZero(Hello.ServerRandom));
  AssertEquals('no session id by default', 0,
    Integer(Length(Hello.SessionID)));
  AssertEquals('default suite',
    Integer(TLSCipherECDHE_ECDSA_AES256GCM_SHA384),
    Integer(Hello.CipherSuite));
  AssertEquals('null compression by default', 0,
    Integer(Hello.CompressionMethod));
  AssertEquals('no extensions by default', 0,
    Integer(Length(Hello.Extensions)));
  AssertFalse('no SNI acknowledgement by default',
    Hello.ServerNameAcknowledged);
  AssertFalse('no EMS by default', Hello.ExtendedMasterSecret);
  AssertFalse('no RI by default', Hello.RenegotiationInfo);
end;

procedure TTLS12ServerTests.TestSupportsTLS13AddsDowngradeSentinel;
const
  {RFC 8446, 4.2.10: "DOWNGRD" followed by 0x01 when TLS 1.2 was negotiated
    by a server that also speaks TLS 1.3. The 0x00 variant belongs to TLS 1.1
    and is out of scope.}
  Expected: array[0..7] of Byte = (
    $44, $4F, $57, $4E, $47, $52, $44, $01);
var
  Options: TTLS12ServerHelloOptions;
  Random, Marked, Body: TBytes;
  Hello: TTLSServerHello;
  I: Integer;
  Refused: Boolean;
  Refusal: String;
begin
  AssertEquals('sentinel length', 8, Length(TLS12DowngradeSentinel));
  for I := 0 to High(Expected) do
    AssertEquals(Format('sentinel byte %d', [I]),
      Integer(Expected[I]), Integer(TLS12DowngradeSentinel[I]));

  Random := SeqBytes(32, $A0);

  {The helper returns a marked copy and leaves its argument untouched.}
  Marked := ApplyTLS12DowngradeSentinel(Random);
  AssertEquals('marked random keeps 32 bytes', 32, Length(Marked));
  AssertTrue('marked random preserves bytes 0..23',
    CompareMem(@Random[0], @Marked[0], 24));
  for I := 0 to High(Expected) do
    AssertEquals(Format('helper writes sentinel byte %d', [I]),
      Integer(Expected[I]), Integer(Marked[24 + I]));
  AssertFalse('helper works on a copy, not in place',
    CompareMem(@Random[24], @Expected[0], 8));

  Options := DefaultTLS12ServerHelloOptions(
    TLSCipherECDHE_RSA_AES128GCM_SHA256);
  AssertFalse('default options describe a TLS 1.2-only deployment',
    Options.SupportsTLS13);

  Options.ServerRandom := Random;
  Hello := ParseTLS12ServerHello(BuildTLS12ServerHelloBody(Options));
  AssertTrue('a TLS 1.2-only server keeps the whole random',
    BytesEqual(Random, Hello.ServerRandom));

  {With the flag set the builder marks an explicitly supplied random.}
  Options.SupportsTLS13 := True;
  Body := BuildTLS12ServerHelloBody(Options);
  Hello := ParseTLS12ServerHello(Body);
  AssertEquals('marked random is 32 bytes', 32,
    Integer(Length(Hello.ServerRandom)));
  AssertTrue('builder keeps the first 24 bytes of the supplied random',
    CompareMem(@Random[0], @Hello.ServerRandom[0], 24));
  for I := 0 to High(Expected) do
    AssertEquals(Format('builder writes sentinel byte %d', [I]),
      Integer(Expected[I]), Integer(Hello.ServerRandom[24 + I]));

  {A generated random is marked as well, so a TLS 1.3-capable deployment
    cannot forget the sentinel when it leaves the random to the builder.}
  Options.ServerRandom := nil;
  Hello := ParseTLS12ServerHello(BuildTLS12ServerHelloBody(Options));
  AssertEquals('generated marked random is 32 bytes', 32,
    Integer(Length(Hello.ServerRandom)));
  AssertFalse('generated random is not left blank',
    AllZero(Hello.ServerRandom));
  for I := 0 to High(Expected) do
    AssertEquals(Format('generated random sentinel byte %d', [I]),
      Integer(Expected[I]), Integer(Hello.ServerRandom[24 + I]));

  {The marker needs a full 32-byte random; anything shorter is refused.}
  Refused := False;
  Refusal := '';
  try
    ApplyTLS12DowngradeSentinel(SeqBytes(24, $11));
  except
    on E: ETLS12Error do
    begin
      Refused := True;
      Refusal := E.Message;
    end;
  end;
  AssertTrue('a random shorter than 32 bytes is refused', Refused);
  AssertTrue('the refusal names the random',
    Pos('random', LowerCase(Refusal)) > 0);
end;


procedure TTLS12ServerTests.TestCertificateRoundTripThroughClientParser;
var
  Chain: TTLSCertificateEntries;
  Cert1, Cert2, Body, Wire, Expected: TBytes;
  Msg: TTLSHandshakeMessage;
  Parsed: TTLSCertificateMessage;
begin
  Cert1 := SeqBytes(5, $30);
  Cert2 := SeqBytes(3, $A0);
  SetLength(Chain, 2);
  Chain[0].Data := Cert1;
  Chain[1].Data := Cert2;

  Body := BuildTLS12CertificateBody(Chain);
  {Independent wire expectation: certificate_list length(3), then
    length(3) || DER per certificate (RFC 5246, 7.4.2).}
  Expected := Triple(3 + Length(Cert1) + 3 + Length(Cert2));
  Expected := Cat(Expected, Cat(Triple(Length(Cert1)), Cert1));
  Expected := Cat(Expected, Cat(Triple(Length(Cert2)), Cert2));
  AssertTrue('certificate_list wire form', BytesEqual(Expected, Body));

  Wire := BuildTLS12Certificate(Chain);
  Msg := DecodeTLSHandshakeMessage(Wire);
  AssertTrue('handshake type is certificate', Msg.MsgType = htCertificate);
  AssertTrue('certificate body survives framing', BytesEqual(Body, Msg.Body));

  Parsed := ParseTLS12Certificate(Msg.Body);
  AssertEquals('two certificates', 2,
    Integer(Length(Parsed.Certificates)));
  AssertTrue('leaf survives', BytesEqual(Cert1, Parsed.Certificates[0].Data));
  AssertTrue('issuer survives',
    BytesEqual(Cert2, Parsed.Certificates[1].Data));
end;

procedure TTLS12ServerTests.TestECDHEServerKeyExchangeRoundTripThroughClientParser;
var
  Options: TTLS12ServerKeyExchangeOptions;
  Point, Params, Sig, Body, Wire: TBytes;
  Msg: TTLSHandshakeMessage;
  Parsed: TTLSServerKeyExchange;
begin
  Point := SeqBytes(65, $31);
  Point[0] := 4;
  Params := BuildTLS12ECDHEServerKeyExchangeParams(
    TLSNamedGroupSecp256r1, Point);
  Sig := SeqBytes(256, $5A);

  Options.Params := Params;
  Options.SignatureScheme := TLSSigRSA_PKCS1_SHA256;
  Options.Signature := Sig;

  Body := BuildTLS12ServerKeyExchangeBody(Options);
  Wire := BuildTLS12ServerKeyExchange(Options);
  Msg := DecodeTLSHandshakeMessage(Wire);
  AssertTrue('handshake type is server_key_exchange',
    Msg.MsgType = htServerKeyExchange);
  AssertTrue('SKE body survives framing', BytesEqual(Body, Msg.Body));

  {Auto-detection reads curve_type = 3 as ECDHE.}
  Parsed := ParseTLS12ServerKeyExchange(Msg.Body);
  AssertTrue('auto-detected ECDHE', Parsed.Algorithm = keaECDHE);
  AssertEquals('curve_type is named_curve',
    Integer(TLSNamedCurveTypeNamedCurve), Integer(Parsed.CurveType));
  AssertEquals('named_curve is secp256r1',
    Integer(TLSNamedGroupSecp256r1), Integer(Parsed.NamedCurve));
  AssertTrue('public point survives',
    BytesEqual(Point, Parsed.ECDHEPublicKey));
  AssertEquals('signature scheme in SKE',
    Integer(TLSSigRSA_PKCS1_SHA256), Integer(Parsed.SignatureAlgorithm));
  AssertTrue('signature survives', BytesEqual(Sig, Parsed.Signature));
  AssertTrue('signed params are the ServerECDHParams',
    BytesEqual(Params, Parsed.SignedParams));

  {The explicit-algorithm overload must agree with auto-detection.}
  Parsed := ParseTLS12ServerKeyExchange(Msg.Body, keaECDHE);
  AssertTrue('explicit ECDHE parses the same params',
    BytesEqual(Params, Parsed.SignedParams));
  AssertTrue('explicit ECDHE parses the same point',
    BytesEqual(Point, Parsed.ECDHEPublicKey));
end;

procedure TTLS12ServerTests.TestDHEServerKeyExchangeRoundTripThroughClientParser;
var
  Options: TTLS12ServerKeyExchangeOptions;
  Prime, Generator, PublicValue, Params, Sig, Body, Wire: TBytes;
  Msg: TTLSHandshakeMessage;
  Parsed: TTLSServerKeyExchange;
begin
  Prime := SeqBytes(32, $C0);
  Generator := B1(2);
  {dh_Ys may carry leading zero padding up to the length of dh_p.}
  PublicValue := Cat(B1(0), SeqBytes(31, $10));
  Params := BuildTLS12DHEServerKeyExchangeParams(Prime, Generator,
    PublicValue);
  Sig := SeqBytes(128, $77);

  Options.Params := Params;
  Options.SignatureScheme := TLSSigRSA_PKCS1_SHA384;
  Options.Signature := Sig;

  Body := BuildTLS12ServerKeyExchangeBody(Options);
  Wire := BuildTLS12ServerKeyExchange(Options);
  Msg := DecodeTLSHandshakeMessage(Wire);
  AssertTrue('handshake type is server_key_exchange',
    Msg.MsgType = htServerKeyExchange);
  AssertTrue('SKE body survives framing', BytesEqual(Body, Msg.Body));

  {Auto-detection: the first byte is the high byte of dh_p's length, not 3.}
  Parsed := ParseTLS12ServerKeyExchange(Msg.Body);
  AssertTrue('auto-detected DHE', Parsed.Algorithm = keaDHE);
  AssertTrue('dh_p survives', BytesEqual(Prime, Parsed.DHPrime));
  AssertTrue('dh_g survives', BytesEqual(Generator, Parsed.DHGenerator));
  AssertTrue('dh_Ys padding survives',
    BytesEqual(PublicValue, Parsed.DHPublic));
  AssertEquals('signature scheme in SKE',
    Integer(TLSSigRSA_PKCS1_SHA384), Integer(Parsed.SignatureAlgorithm));
  AssertTrue('signature survives', BytesEqual(Sig, Parsed.Signature));
  AssertTrue('signed params are the ServerDHParams',
    BytesEqual(Params, Parsed.SignedParams));

  Parsed := ParseTLS12ServerKeyExchange(Msg.Body, keaDHE);
  AssertTrue('explicit DHE parses the same prime',
    BytesEqual(Prime, Parsed.DHPrime));
  AssertTrue('explicit DHE parses the same public value',
    BytesEqual(PublicValue, Parsed.DHPublic));
end;

procedure TTLS12ServerTests.TestECDHEKeyExchangeRoundTripThroughClientKeyExchangeParser;
var
  ServerKey, ClientKey: TTLS12ECDHEKey;
  Options: TTLS12ServerKeyExchangeOptions;
  Params, Body, CKEBody, ClientPoint: TBytes;
  Parsed: TTLSServerKeyExchange;
  ServerPremaster, ClientPremaster: TBytes;
begin
  {Server side: an ephemeral P-256 pair, its public point in ServerECDHParams
    and a ServerKeyExchange with a placeholder signature (the signature itself
    is covered by a separate test).}
  ServerKey := TTLS12ECDHEKey.Create(TLSNamedGroupSecp256r1);
  try
    Params := BuildTLS12ECDHEServerKeyExchangeParams(
      ServerKey.NamedGroup, ServerKey.PublicPoint);
    Options.Params := Params;
    Options.SignatureScheme := TLSSigRSA_PKCS1_SHA256;
    Options.Signature := SeqBytes(256, $5A);
    Body := BuildTLS12ServerKeyExchangeBody(Options);

    {Client side: reads the SKE back through the client parser, exactly as
      TTLS12Client does in its handshake.}
    Parsed := ParseTLS12ServerKeyExchange(Body, keaECDHE);
    AssertEquals('negotiated curve', Integer(TLSNamedGroupSecp256r1),
      Integer(Parsed.NamedCurve));
    AssertTrue('server public point travels in the signed params',
      BytesEqual(ServerKey.PublicPoint, Parsed.ECDHEPublicKey));

    {The client generates its own pair for the negotiated curve and sends the
      ClientKeyExchange body, which the server parses.}
    ClientKey := TTLS12ECDHEKey.Create(Parsed.NamedCurve);
    try
      CKEBody := ClientKey.KeyExchangeBody;
      AssertTrue('client key exchange parses',
        ParseTLS12ClientKeyExchange(CKEBody, keaECDHE, ClientPoint));
      AssertTrue('parsed client point is the client public point',
        BytesEqual(ClientKey.PublicPoint, ClientPoint));

      ClientPremaster := ClientKey.PremasterSecret(Parsed.ECDHEPublicKey);
      ServerPremaster := ServerKey.PremasterSecret(ClientPoint);
    finally
      ClientKey.Free;
    end;
  finally
    ServerKey.Free;
  end;

  {Both sides must derive the same X-coordinate, padded to the field size
    (RFC 4492, 5.10).}
  AssertEquals('premaster secret has the P-256 field size', 32,
    Integer(Length(ServerPremaster)));
  AssertTrue('server and client derive the same premaster secret',
    BytesEqual(ServerPremaster, ClientPremaster));
  AssertFalse('premaster secret is not left blank', AllZero(ServerPremaster));
end;

procedure TTLS12ServerTests.TestDHEKeyExchangeRoundTripThroughClientKeyExchangeParser;
var
  ServerKey, ClientKey: TTLS12DHEKey;
  Options: TTLS12ServerKeyExchangeOptions;
  Params, Body, CKEBody, ClientPublic: TBytes;
  Parsed: TTLSServerKeyExchange;
  ServerPremaster, ClientPremaster: TBytes;
begin
  ServerKey := TTLS12DHEKey.Create(TLSNamedGroupFFDHE2048);
  try
    Params := BuildTLS12DHEServerKeyExchangeParams(ServerKey);
    Options.Params := Params;
    Options.SignatureScheme := TLSSigRSA_PKCS1_SHA384;
    Options.Signature := SeqBytes(256, $6B);
    Body := BuildTLS12ServerKeyExchangeBody(Options);

    Parsed := ParseTLS12ServerKeyExchange(Body, keaDHE);
    AssertEquals('auto-detected DHE', Integer(Ord(keaDHE)),
      Integer(Ord(Parsed.Algorithm)));
    AssertTrue('dh_p survives the round trip',
      BytesEqual(ServerKey.Prime, Parsed.DHPrime));
    AssertTrue('dh_g survives the round trip',
      BytesEqual(ServerKey.Generator, Parsed.DHGenerator));
    AssertTrue('dh_Ys survives the round trip',
      BytesEqual(ServerKey.PublicKey, Parsed.DHPublic));
    AssertEquals('dh_Ys is padded to the length of dh_p',
      Integer(Length(Parsed.DHPrime)), Integer(Length(Parsed.DHPublic)));

    {The client derives its own pair from the transmitted p and g.}
    ClientKey := TTLS12DHEKey.Create;
    try
      ClientKey.InitFromParams(Parsed.DHPrime, Parsed.DHGenerator);
      CKEBody := ClientKey.KeyExchangeBody;
      AssertTrue('client key exchange parses',
        ParseTLS12ClientKeyExchange(CKEBody, keaDHE, ClientPublic));
      AssertTrue('parsed dh_Yc is the client public value',
        BytesEqual(ClientKey.PublicKey, ClientPublic));

      ClientPremaster := ClientKey.PremasterSecret(Parsed.DHPublic);
      ServerPremaster := ServerKey.PremasterSecret(ClientPublic);
    finally
      ClientKey.Free;
    end;
  finally
    ServerKey.Free;
  end;

  {The shared secret is the same on both sides, at most as long as dh_p and
    shortened by the stripped leading zero bytes (RFC 5246, 8.1.2).}
  AssertTrue('premaster secret fits in dh_p',
    (Length(ServerPremaster) > 0) and
    (Length(ServerPremaster) <= 256));
  AssertTrue('server and client derive the same premaster secret',
    BytesEqual(ServerPremaster, ClientPremaster));
  AssertFalse('premaster secret is not left blank', AllZero(ServerPremaster));
end;

{The ServerKeyExchange signature is verifiable outside the client handshake:
  VerifyTLS12Signature over the RFC 5246, 7.4.3 signed data
  (client_random || server_random || ServerECDHParams) accepts the signatures
  the server builders produce for both certificate types and rejects them when
  the randoms, the params, the signature or the certificate key type do not
  match. The signed byte string is assembled here from the RFC definition
  instead of through BuildTLS12ServerKeyExchangeSignedData, so the verifier is
  checked against the specification rather than against the signer's own
  helper.
  References: RFC 5246, 7.4.3 (signed data, signature formats);
  RFC 5246, 7.4.1.4.1 and RFC 8017, 8.2 (RSA PKCS#1 v1.5);
  RFC 4492, 5.4 and RFC 3279, 2.2.3 (ECDSA-Sig-Value).}
procedure TTLS12ServerTests.TestServerKeyExchangeSignatureVerifiesWithTLS12Verifier;
var
  RSAKey: TRSAKey;
  ECKey: TECPrivateKey;
  ECDHEKey: TTLS12ECDHEKey;
  RSACert, ECCert: TX509Cert;
  Chain: TTLSCertificateEntries;
  ClientRandom, ServerRandom, Params, SignedData, Signature, Corrupted: TBytes;
  Ske: TTLSServerKeyExchange;
begin
  ClientRandom := SeqBytes(32, $11);
  ServerRandom := SeqBytes(32, $C3);
  ECDHEKey := TTLS12ECDHEKey.Create(TLSNamedGroupSecp256r1);
  RSAKey := TRSAKey.Create;
  ECKey := nil;
  RSACert := nil;
  ECCert := nil;
  try
    Params := BuildTLS12ECDHEServerKeyExchangeParams(
      ECDHEKey.NamedGroup, ECDHEKey.PublicPoint);
    {client_random(32) || server_random(32) || ServerECDHParams — the exact
      bytes RFC 5246, 7.4.3 puts under the signature.}
    SignedData := Cat(ClientRandom, Cat(ServerRandom, Params));
    AssertEquals('signed data is two randoms plus the params',
      Integer(32 + 32 + Length(Params)), Integer(Length(SignedData)));

    { --- RSA: rsa_pkcs1_sha256 over the signed data --- }
    RSAKey.Generate(1024);
    SetLength(Chain, 1);
    Chain[0].Data := BuildSelfSignedCertificate(RSAKey,
      MakeCertSpec('localhost', 'localhost', False));
    RSACert := ParseCertificate(Chain[0].Data);
    Signature := SignTLS12ServerKeyExchangeRSA(RSAKey, SignedData,
      TLSSigRSA_PKCS1_SHA256);
    {TLS carries an RSA signature as an opaque vector the size of the modulus
      (RFC 5246, 7.4.3), so the 1024-bit key produces 128 bytes.}
    AssertEquals('an RSA signature is padded to the modulus length', 128,
      Integer(Length(Signature)));
    AssertTrue('the rsa_pkcs1_sha256 signature verifies with the leaf key',
      VerifyTLS12Signature(RSACert, SignedData, Signature,
        TLSSigRSA_PKCS1_SHA256));

    {The SKE-level verifier rebuilds the same signed data from the two
      randoms and the parsed params, so it must agree.}
    Ske.Algorithm := keaECDHE;
    Ske.CurveType := Byte(TLSNamedCurveTypeNamedCurve);
    Ske.NamedCurve := ECDHEKey.NamedGroup;
    Ske.ECDHEPublicKey := ECDHEKey.PublicPoint;
    Ske.SignatureAlgorithm := TLSSigRSA_PKCS1_SHA256;
    Ske.Signature := Signature;
    Ske.SignedParams := Params;
    AssertTrue('the SKE verifier accepts the same RSA signature',
      VerifyTLS12ServerKeyExchange(RSACert, ClientRandom, ServerRandom, Ske));

    {Negatives: any change to the signed bytes must invalidate the
      signature.}
    AssertFalse('another client_random breaks the signature',
      VerifyTLS12ServerKeyExchange(RSACert, SeqBytes(32, $12), ServerRandom,
        Ske));
    AssertFalse('another server_random breaks the signature',
      VerifyTLS12ServerKeyExchange(RSACert, ClientRandom, SeqBytes(32, $C4),
        Ske));
    Corrupted := Copy(Params, 0, Length(Params));
    Corrupted[Length(Corrupted) - 1] :=
      Corrupted[Length(Corrupted) - 1] xor $01;
    AssertFalse('another ServerECDHParams breaks the signature',
      VerifyTLS12Signature(RSACert, Cat(ClientRandom,
        Cat(ServerRandom, Corrupted)), Signature, TLSSigRSA_PKCS1_SHA256));
    Corrupted := Copy(Signature, 0, Length(Signature));
    Corrupted[High(Corrupted)] := Corrupted[High(Corrupted)] xor $01;
    AssertFalse('a corrupted RSA signature is rejected',
      VerifyTLS12Signature(RSACert, SignedData, Corrupted,
        TLSSigRSA_PKCS1_SHA256));
    AssertFalse('an empty signature is rejected',
      VerifyTLS12Signature(RSACert, SignedData, nil,
        TLSSigRSA_PKCS1_SHA256));

    { --- ECDSA: ecdsa_secp256r1_sha256, DER ECDSA-Sig-Value --- }
    ECKey := NewP256Key;
    Chain[0].Data := BuildSelfSignedCertificate(ECKey,
      MakeCertSpec('localhost', 'localhost', False));
    ECCert := ParseCertificate(Chain[0].Data);
    Signature := SignTLS12ServerKeyExchangeECDSA(ECKey, SignedData,
      TLSSigECDSA_Secp256r1_SHA256);
    AssertTrue('the ecdsa_secp256r1_sha256 signature is DER encoded',
      (Length(Signature) >= 8) and (Signature[0] = $30));
    AssertTrue('the ecdsa_secp256r1_sha256 signature verifies',
      VerifyTLS12Signature(ECCert, SignedData, Signature,
        TLSSigECDSA_Secp256r1_SHA256));

    Corrupted := Copy(Signature, 0, Length(Signature));
    Corrupted[High(Corrupted)] := Corrupted[High(Corrupted)] xor $01;
    AssertFalse('a corrupted ECDSA signature is rejected',
      VerifyTLS12Signature(ECCert, SignedData, Corrupted,
        TLSSigECDSA_Secp256r1_SHA256));
    Corrupted := Copy(SignedData, 0, Length(SignedData));
    Corrupted[0] := Corrupted[0] xor $80;
    AssertFalse('a changed client_random fails the ECDSA signature too',
      VerifyTLS12Signature(ECCert, Corrupted, Signature,
        TLSSigECDSA_Secp256r1_SHA256));

    {The certificate key type is part of the check (RFC 5246, 7.4.1.4.1):
      an RSA certificate must not verify an ECDSA signature and vice versa.}
    AssertFalse('an RSA certificate does not verify an ECDSA signature',
      VerifyTLS12Signature(RSACert, SignedData, Signature,
        TLSSigECDSA_Secp256r1_SHA256));
    Signature := SignTLS12ServerKeyExchangeRSA(RSAKey, SignedData,
      TLSSigRSA_PKCS1_SHA256);
    AssertFalse('an ECDSA certificate does not verify an RSA signature',
      VerifyTLS12Signature(ECCert, SignedData, Signature,
        TLSSigRSA_PKCS1_SHA256));
  finally
    {Every parsed certificate is owned by the test; neither the keys nor the
      certificate DER are handed over to anybody. The DER buffers of Chain are
      managed and released with the local record array.}
    ECCert.Free;
    RSACert.Free;
    ECKey.Free;
    RSAKey.Free;
    ECDHEKey.Free;
  end;
end;

{ ==================================================================== }
{ openssl dgst reference for the ServerKeyExchange signature           }
{ ==================================================================== }

{Temporary directory for the files the openssl CLI has to read: `dgst` takes
  its input from files, not from memory, so the reference check goes through
  disk. One directory per process; the test removes the files it wrote and
  then the directory. }
function SignatureRefDir: string;
begin
  Result := IncludeTrailingPathDelimiter(GetTempDir(False)) +
    'tls-tls12server-sig-' + IntToStr(GetProcessID);
  if not ForceDirectories(Result) then
    raise ETLS12Error.Create('cannot create the temporary directory ' + Result);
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
  fs: TFileStream;
begin
  fs := TFileStream.Create(APath, fmCreate);
  try
    if Length(AData) > 0 then
      fs.WriteBuffer(AData[0], Length(AData));
  finally
    fs.Free;
  end;
end;

{ Writes the certificate's public key as PEM: `openssl dgst -verify` wants a
  public key file, not a certificate. Returns False when the CLI could not
  produce one, which the caller reports as a failure. }
function WriteCertificatePublicKey(const ACertPath,
  APubPath: string): Boolean;
var
  text: string;
begin
  Result := (RunCapture('openssl', ['x509', '-in', ACertPath, '-pubkey',
    '-noout'], text) = 0) and (Pos('BEGIN PUBLIC KEY', text) > 0);
  if Result then
    WriteRefFile(APubPath, RefTextBytes(RawByteString(text)));
end;

{ `openssl dgst ADigest -verify APubFile -signature ASigFile ADataFile`
  prints "Verified OK" for a good signature. A refusal is an ordinary non-zero
  exit, so a tampered input reads as False rather than as a broken setup. }
function OpenSSLDgstVerifies(const ADigest, APubFile, ASigFile,
  ADataFile: string): Boolean;
var
  text: string;
begin
  Result := (RunCapture('openssl', ['dgst', ADigest, '-verify', APubFile,
    '-signature', ASigFile, ADataFile], text) = 0) and
    (Pos('Verified OK', text) > 0);
end;

{ Signs ServerECDHParams with the server signer for AScheme, rebuilds the full
  ServerKeyExchange message and recovers the signature through the client
  parser, then asks `openssl dgst` whether that signature verifies over
  client_random || server_random || ServerECDHParams (RFC 5246, 7.4.3). The
  check is independent of tls.tls12's verifier and of the signer's own answer:
  the signed byte string is assembled from the RFC definition, and only the
  certificate's public key reaches the CLI. A flipped byte in the signed data
  must be refused by the reference too.

  ARSAKey selects the RSA signer, otherwise AECKey signs as ECDSA. }
procedure CheckSKESignatureWithOpenSSL(const ADir, ATag, ADigest: string;
  const ACertDER, AClientRandom, AServerRandom, AParams: TBytes;
  AScheme: TTLSSignatureScheme; ARSAKey: TRSAKey; AECKey: TECPrivateKey);
var
  Options: TTLS12ServerKeyExchangeOptions;
  Signature, SignedData, Tampered: TBytes;
  Parsed: TTLSServerKeyExchange;
  CertPath, PubPath, SigPath, DataPath, BadPath: string;
begin
  if ARSAKey <> nil then
    Signature := BuildTLS12ServerKeyExchangeRSASignature(ARSAKey,
      AClientRandom, AServerRandom, AParams, AScheme)
  else
    Signature := BuildTLS12ServerKeyExchangeECDSASignature(AECKey,
      AClientRandom, AServerRandom, AParams, AScheme);
  TAssert.AssertTrue(ATag + ': the signer produced a signature',
    Length(Signature) > 0);

  { The verified bytes are what the client parser recovers from the message the
    server would actually send, so the framing of the signature vector is part
    of the check too. }
  Options.Params := AParams;
  Options.SignatureScheme := AScheme;
  Options.Signature := Signature;
  Parsed := ParseTLS12ServerKeyExchange(
    DecodeTLSHandshakeMessage(BuildTLS12ServerKeyExchange(Options)).Body);
  TAssert.AssertTrue(ATag + ': the parser recovers the same signature',
    BytesEqual(Parsed.Signature, Signature));
  TAssert.AssertTrue(ATag + ': the parser recovers the signed params',
    BytesEqual(Parsed.SignedParams, AParams));

  SignedData := Cat(AClientRandom, Cat(AServerRandom, AParams));

  CertPath := ADir + ATag + '-cert.pem';
  PubPath := ADir + ATag + '-pub.pem';
  SigPath := ADir + ATag + '-sig.bin';
  DataPath := ADir + ATag + '-data.bin';
  BadPath := ADir + ATag + '-bad.bin';
  WriteRefFile(CertPath, RefTextBytes(CertificatePEM(ACertDER)));
  TAssert.AssertTrue(ATag + ': openssl extracted the certificate public key',
    WriteCertificatePublicKey(CertPath, PubPath));
  WriteRefFile(SigPath, Parsed.Signature);
  WriteRefFile(DataPath, SignedData);
  try
    TAssert.AssertTrue(ATag + ': openssl dgst verifies the SKE signature',
      OpenSSLDgstVerifies(ADigest, PubPath, SigPath, DataPath));

    Tampered := Copy(SignedData, 0, Length(SignedData));
    Tampered[0] := Tampered[0] xor $80;
    WriteRefFile(BadPath, Tampered);
    TAssert.AssertFalse(ATag + ': openssl dgst refuses a tampered signed data',
      OpenSSLDgstVerifies(ADigest, PubPath, SigPath, BadPath));
  finally
    DeleteFile(CertPath);
    DeleteFile(PubPath);
    DeleteFile(SigPath);
    DeleteFile(DataPath);
    DeleteFile(BadPath);
  end;
end;

{ The ServerKeyExchange signature is checked by an independent implementation:
  `openssl dgst` verifies it over the RFC 5246, 7.4.3 signed data using only
  the certificate's public key. This is the reference check the definition of
  done in AGENTS.md asks for, next to our own VerifyTLS12Signature. The CLI is
  an optional dependency of the test suite, so the test is skipped when it is
  absent; when it is present, a failure is a real failure (never a silent
  skip). Keys, certificates and signatures all come from the library here.
  References: RFC 5246, 7.4.3 and 7.4.1.4.1; RFC 8017, 8.2 (RSA PKCS#1 v1.5);
  RFC 4492, 5.4 and RFC 3279, 2.2.3 (ECDSA-Sig-Value). }
procedure TTLS12ServerTests.TestServerKeyExchangeSignatureVerifiesWithOpenSSLDgst;
var
  Dir: string;
  RSAKey: TRSAKey;
  ECKey: TECPrivateKey;
  ECDHEKey: TTLS12ECDHEKey;
  RSACertDER, ECCertDER: TBytes;
  ClientRandom, ServerRandom, Params: TBytes;
begin
  if not OpenSSLAvailable then
    Exit;   { openssl CLI unavailable — test skipped, like the e2e tests }

  Dir := SignatureRefDir;
  RSAKey := TRSAKey.Create;
  ECKey := nil;
  ECDHEKey := nil;
  try
    ClientRandom := SeqBytes(32, $11);
    ServerRandom := SeqBytes(32, $C3);
    ECDHEKey := TTLS12ECDHEKey.Create(TLSNamedGroupSecp256r1);
    Params := BuildTLS12ECDHEServerKeyExchangeParams(ECDHEKey.NamedGroup,
      ECDHEKey.PublicPoint);

    { --- RSA: rsa_pkcs1_sha256 and rsa_pkcs1_sha384 --- }
    {A 1024-bit key is enough for PKCS#1 v1.5 over SHA-256 and SHA-384 (the
      DigestInfo plus the digest stays below the modulus) and keeps the test
      fast: generating a 2048-bit key in pure Pascal takes about ten seconds.}
    RSAKey.Generate(1024);
    RSACertDER := BuildSelfSignedCertificate(RSAKey,
      MakeCertSpec('localhost', 'localhost', False));
    CheckSKESignatureWithOpenSSL(Dir, 'rsa-sha256', '-sha256', RSACertDER,
      ClientRandom, ServerRandom, Params, TLSSigRSA_PKCS1_SHA256, RSAKey, nil);
    CheckSKESignatureWithOpenSSL(Dir, 'rsa-sha384', '-sha384', RSACertDER,
      ClientRandom, ServerRandom, Params, TLSSigRSA_PKCS1_SHA384, RSAKey, nil);

    { --- ECDSA: ecdsa_secp256r1_sha256, DER ECDSA-Sig-Value --- }
    ECKey := NewP256Key;
    ECCertDER := BuildSelfSignedCertificate(ECKey,
      MakeCertSpec('localhost', 'localhost', False));
    CheckSKESignatureWithOpenSSL(Dir, 'ecdsa-sha256', '-sha256', ECCertDER,
      ClientRandom, ServerRandom, Params, TLSSigECDSA_Secp256r1_SHA256, nil,
      ECKey);
  finally
    {Neither key is handed to a server here, so the test owns both; the
      certificate DER buffers are managed with the local variables. The
      temporary directory keeps only files the helper already deleted.}
    ECDHEKey.Free;
    ECKey.Free;
    RSAKey.Free;
    RemoveDir(Dir);
  end;
end;

procedure TTLS12ServerTests.TestServerHelloDoneRoundTripThroughClientParser;
var
  Body, Wire, Expected: TBytes;
  Msg: TTLSHandshakeMessage;
begin
  Body := BuildTLS12ServerHelloDoneBody;
  AssertEquals('server_hello_done has an empty body', 0,
    Integer(Length(Body)));

  Wire := BuildTLS12ServerHelloDone;
  Expected := Cat(B1(Ord(htServerHelloDone)),
    Cat(B1(0), Cat(B1(0), B1(0))));
  AssertTrue('server_hello_done wire form 0E 00 00 00',
    BytesEqual(Expected, Wire));

  Msg := DecodeTLSHandshakeMessage(Wire);
  AssertTrue('handshake type is server_hello_done',
    Msg.MsgType = htServerHelloDone);
  AssertEquals('framed body is empty', 0, Integer(Length(Msg.Body)));

  {The client's check accepts the empty body and rejects anything else.}
  CheckTLS12ServerHelloDone(Msg.Body);
  try
    CheckTLS12ServerHelloDone(B1(0));
    Fail('non-empty ServerHelloDone body must be rejected');
  except
    on ETLS12Error do
      ;
  end;
end;

procedure TTLS12ServerTests.TestServerFlightRoundTripThroughClientParser;
var
  HelloOptions: TTLS12ServerHelloOptions;
  SkeOptions: TTLS12ServerKeyExchangeOptions;
  Chain: TTLSCertificateEntries;
  Point, Params, Sig: TBytes;
  Messages: TTLSHandshakeMessages;
  Hello: TTLSServerHello;
  ParsedCerts: TTLSCertificateMessage;
  ParsedSke: TTLSServerKeyExchange;
  HasCerts, HasSke: Boolean;
begin
  Point := SeqBytes(65, $80);
  Point[0] := 4;
  Params := BuildTLS12ECDHEServerKeyExchangeParams(
    TLSNamedGroupSecp256r1, Point);
  Sig := SeqBytes(64, $AA);

  HelloOptions := DefaultTLS12ServerHelloOptions(
    TLSCipherECDHE_ECDSA_AES128GCM_SHA256);
  HelloOptions.ServerRandom := SeqBytes(32, $11);
  HelloOptions.Extensions := BuildTLS12ServerSecurityExtensions(
    NegotiateTLS12ServerSecurityExtensions(
      ParseTLS12ClientHello(BuildTLS12ClientHelloBody(
        DefaultTLS12ClientHelloOptions))));

  SetLength(Chain, 1);
  Chain[0].Data := SeqBytes(6, $30);

  SkeOptions.Params := Params;
  SkeOptions.SignatureScheme := TLSSigECDSA_Secp256r1_SHA256;
  SkeOptions.Signature := Sig;

  {Assemble exactly the first server flight, as Accept sends it.}
  SetLength(Messages, 4);
  Messages[0].MsgType := htServerHello;
  Messages[0].Body := BuildTLS12ServerHelloBody(HelloOptions);
  Messages[1].MsgType := htCertificate;
  Messages[1].Body := BuildTLS12CertificateBody(Chain);
  Messages[2].MsgType := htServerKeyExchange;
  Messages[2].Body := BuildTLS12ServerKeyExchangeBody(SkeOptions);
  Messages[3].MsgType := htServerHelloDone;
  Messages[3].Body := BuildTLS12ServerHelloDoneBody;

  AssertTrue('client recognises the server flight',
    ParseTLS12ServerFlight(Messages, Hello, ParsedCerts, ParsedSke,
      HasCerts, HasSke));
  AssertTrue('certificate message seen', HasCerts);
  AssertTrue('ServerKeyExchange seen', HasSke);
  AssertEquals('suite in the parsed flight',
    Integer(HelloOptions.CipherSuite), Integer(Hello.CipherSuite));
  AssertEquals('certificate in the parsed flight', 1,
    Integer(Length(ParsedCerts.Certificates)));
  AssertTrue('SKE point in the parsed flight',
    BytesEqual(Point, ParsedSke.ECDHEPublicKey));
  AssertEquals('SKE scheme in the parsed flight',
    Integer(SkeOptions.SignatureScheme),
    Integer(ParsedSke.SignatureAlgorithm));
end;

{ ==================================================================== }
{ Negative selection: unsupported suites and schemes                   }
{ ==================================================================== }

procedure TTLS12ServerTests.TestSuiteSelectorRejectsEmptyOffer;
var
  Offered: TTLSCipherSuites;
  Options: TTLS12ServerSuiteOptions;
begin
  Offered := nil;
  Options := DefaultTLS12ServerSuiteOptions;
  try
    SelectTLS12ServerCipherSuite(Offered, Options);
    Fail('an empty cipher suite offer must be refused');
  except
    on E: ETLS12Error do
      AssertTrue('error names the empty offer',
        Pos('no cipher suites', E.Message) > 0);
  end;
end;

procedure TTLS12ServerTests.TestSuiteSelectorRejectsCBCAndStaticRSA;
var
  Offered: TTLSCipherSuites;
  Options: TTLS12ServerSuiteOptions;
begin
  Options := DefaultTLS12ServerSuiteOptions;
  {A client that offers only CBC suites and static-RSA key transport (the
    latter recognised by name, including the AES-GCM variants) has nothing
    this implementation can complete (RFC 5246 A.5/A.6).}
  Offered := SuiteList([
    TLSCipherECDHE_RSA_AES128CBC_SHA,
    TLSCipherECDHE_ECDSA_AES256CBC_SHA,
    TLSCipherDHE_RSA_AES128CBC_SHA,
    TLSCipherRSA_AES128GCM_SHA256,
    TLSCipherRSA_AES256GCM_SHA384]);
  try
    SelectTLS12ServerCipherSuite(Offered, Options);
    Fail('CBC and static-RSA suites must not be negotiated');
  except
    on E: ETLS12Error do
    begin
      AssertTrue('refusal names CBC', Pos('CBC', E.Message) > 0);
      AssertTrue('refusal names static-RSA', Pos('static-RSA', E.Message) > 0);
    end;
  end;
end;

procedure TTLS12ServerTests.TestSuiteSelectorRejectsSignallingSuites;
var
  Offered: TTLSCipherSuites;
  Options: TTLS12ServerSuiteOptions;
begin
  Options := DefaultTLS12ServerSuiteOptions;
  {Signalling values are not cipher suites to negotiate, and an unknown
    identifier must be skipped rather than guessed at.}
  Offered := SuiteList([TLSCipherEmptyRenegotiationInfoSCSV,
    TLSCipherFallbackSCSV, Word($1234)]);
  try
    SelectTLS12ServerCipherSuite(Offered, Options);
    Fail('signalling and unknown suite values must not be negotiated');
  except
    on E: ETLS12Error do
      AssertTrue('refusal names the absence of a supported suite',
        Pos('no supported cipher suite', E.Message) > 0);
  end;
end;

procedure TTLS12ServerTests.TestSuiteSelectorSkipsUnsupportedPreferences;
var
  Offered: TTLSCipherSuites;
  Options: TTLS12ServerSuiteOptions;
  Choice: TTLS12ServerSuiteChoice;
begin
  {A misconfigured preference list that names CBC and static-RSA suites
    first must still fall through to the supported AEAD suite the client
    offered.}
  Options := DefaultTLS12ServerSuiteOptions;
  Options.Preferences := SuiteList([
    TLSCipherECDHE_RSA_AES128CBC_SHA,
    TLSCipherRSA_AES128GCM_SHA256,
    TLSCipherECDHE_RSA_AES128GCM_SHA256]);
  Offered := SuiteList([
    TLSCipherECDHE_RSA_AES128CBC_SHA,
    TLSCipherRSA_AES128GCM_SHA256,
    TLSCipherECDHE_RSA_AES128GCM_SHA256]);

  Choice := SelectTLS12ServerCipherSuite(Offered, Options);
  AssertEquals('unsupported preference entries are skipped',
    Integer(TLSCipherECDHE_RSA_AES128GCM_SHA256),
    Integer(Choice.CipherSuite));
  AssertEquals('chosen suite keeps its client position', 2,
    Choice.ClientIndex);
  AssertTrue('ephemeral ECDHE key exchange',
    Choice.KeyExchange = keaECDHE);
  AssertTrue('RSA authentication', Choice.AuthKind = akRSA);
end;

procedure TTLS12ServerTests.TestSuiteSelectorRejectsWrongAuthKind;
var
  Offered: TTLSCipherSuites;
  Options: TTLS12ServerSuiteOptions;
begin
  {An RSA certificate cannot complete an ECDSA-authenticated suite: the
    selector must refuse the whole offer instead of choosing a suite whose
    ServerKeyExchange the server cannot sign.}
  Options := DefaultTLS12ServerSuiteOptions;
  Options.RequiredAuthKind := akRSA;
  Offered := SuiteList([
    TLSCipherECDHE_ECDSA_AES128GCM_SHA256,
    TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256]);
  try
    SelectTLS12ServerCipherSuite(Offered, Options);
    Fail('a suite authenticated with the other key type must be refused');
  except
    on E: ETLS12Error do
      AssertTrue('refusal names the authentication mismatch',
        Pos('authentication type', E.Message) > 0);
  end;
end;

procedure TTLS12ServerTests.TestSignatureSchemeSelectorRejectsMissingSigAlgs;
var
  RSAKey: TRSAKey;
  ECKey: TECPrivateKey;
  Curve: TECCurve;
  KeyPair: TECKeypair;
  Schemes: TTLSSignatureSchemes;
  Modulus, Exponent: TBytes;
begin
  {A public-only RSA key is enough for scheme selection: only its modulus
    length is consulted.}
  Modulus := Cat(B1($C1), SeqBytes(63, $11));
  Exponent := Cat(B1($01), Cat(B1(0), B1($01)));
  RSAKey := TRSAKey.FromPublicBytes(Modulus, Exponent);
  try
    {No signature_algorithms extension: TLS 1.2 implies SHA-1 (RFC 5246,
      7.4.1.4.1), which this implementation cannot sign with.}
    Schemes := nil;
    try
      SelectTLS12ServerSignatureScheme(RSAKey, Schemes);
      Fail('an RSA handshake without signature_algorithms must be refused');
    except
      on E: ETLS12Error do
        AssertTrue('RSA refusal names signature algorithms',
          Pos('no signature algorithms', E.Message) > 0);
    end;

    {rsa_pss_* and ed25519 are not TLS 1.2 ServerKeyExchange schemes here, so
      an offer containing only them leaves no usable scheme.}
    Schemes := SchemeList([TLSSigRSA_PSS_RSAE_SHA256,
      TLSSigRSA_PSS_RSAE_SHA384, TLSSigEd25519]);
    try
      SelectTLS12ServerSignatureScheme(RSAKey, Schemes);
      Fail('an offer without an RSA PKCS#1 v1.5 scheme must be refused');
    except
      on E: ETLS12Error do
        AssertTrue('RSA refusal names the acceptable schemes',
          Pos('rsa_pkcs1_sha256', E.Message) > 0);
    end;
  finally
    RSAKey.Free;
  end;

  {The ECDSA selector refuses the missing extension as well. The scheme is
    tied to the key's curve, so no offer can make P-256 sign with SHA-384.}
  Curve := CurveP256;
  KeyPair := GenerateKeyPair(Curve);
  ECKey := TECPrivateKey.Create(Curve, KeyPair);
  try
    Schemes := nil;
    try
      SelectTLS12ServerSignatureScheme(ECKey, Schemes);
      Fail('an ECDSA handshake without signature_algorithms must be refused');
    except
      on E: ETLS12Error do
        AssertTrue('ECDSA refusal names signature algorithms',
          Pos('no signature algorithms', E.Message) > 0);
    end;
  finally
    ECKey.Free;
  end;
end;

{ ==================================================================== }
{ Negative boundary cases: truncated and oversized peer input         }
{ ==================================================================== }

procedure TTLS12ServerTests.TestAcceptRejectsTruncatedClientHello;
var
  Server: TTLS12Server;
  First, Second: TScriptedTLSTransport;
  Full, Short: TBytes;
begin
  Server := ServerWithECDSAKey;
  {The scripted transports do not implement reference counting, while the
    server keeps the interface of the last transport it worked with; freeing
    them after the server is what keeps a second Accept off a dangling
    reference.}
  First := TScriptedTLSTransport.Create;
  Second := TScriptedTLSTransport.Create;
  try
    {Record level: the record header promises a complete ClientHello (RFC
      5246, 6.2.1) but the peer stops sending inside the fragment.}
    Full := EncodeTLSRecord(ctHandshake,
      BuildTLS12ClientHello(DefaultTLS12ClientHelloOptions));
    First.Preload(Copy(Full, 0, 12));
    try
      Server.Accept(First);
      Fail('a truncated ClientHello record must be refused');
    except
      on E: ETLS12Error do
        AssertTrue('refusal reports the truncated stream',
          Pos('unexpected end of stream', E.Message) > 0);
    end;
    AssertFalse('no handshake after a truncated record',
      Server.HandshakeDone);

    {Handshake level: the record is complete, but the 3-byte handshake
      length announces more body bytes than the peer sent (RFC 5246, 7.4).}
    Short := BuildTLS12ClientHello(DefaultTLS12ClientHelloOptions);
    Short := Copy(Short, 0, Length(Short) - 10);
    Second.Preload(EncodeTLSRecord(ctHandshake, Short));
    try
      Server.Accept(Second);
      Fail('a truncated ClientHello handshake message must be refused');
    except
      on E: ETLS12Error do
        AssertTrue('refusal reports the truncated stream',
          Pos('unexpected end of stream', E.Message) > 0);
    end;
    AssertFalse('no handshake after a truncated message',
      Server.HandshakeDone);
  finally
    Server.Free;
    First.Free;
    Second.Free;
  end;
end;

procedure TTLS12ServerTests.TestAcceptRejectsBadClientKeyExchange;
var
  Server: TTLS12Server;
  Transport: TScriptedTLSTransport;
  BrokenCKE: TBytes;
  Data: TBytes;
begin
  Server := ServerWithECDSAKey;
  Transport := TScriptedTLSTransport.Create;
  try
    {A complete, well-formed ClientHello: the server answers it, so the
      failure below happens in the second half of the handshake.}
    Data := EncodeTLSRecord(ctHandshake,
      BuildTLS12ClientHello(DefaultTLS12ClientHelloOptions));
    {The ECPoint vector of a ClientKeyExchange (RFC 4492, 5.7) announces 32
      bytes but carries 5: the handshake framing is valid, the body is not.}
    BrokenCKE := Cat(B1(32), SeqBytes(5, $04));
    Data := Cat(Data, EncodeTLSRecord(ctHandshake,
      EncodeTLSHandshakeMessage(htClientKeyExchange, BrokenCKE)));
    Transport.Preload(Data);

    try
      Server.Accept(Transport);
      Fail('a malformed ClientKeyExchange must be refused');
    except
      on E: ETLS12Error do
        AssertTrue('refusal names the malformed ClientKeyExchange',
          Pos('malformed ClientKeyExchange', E.Message) > 0);
    end;
    AssertFalse('no handshake after a malformed ClientKeyExchange',
      Server.HandshakeDone);
  finally
    Server.Free;
    Transport.Free;
  end;
end;

procedure TTLS12ServerTests.TestAcceptRejectsOversizedRecord;
var
  Server: TTLS12Server;
  Transport: TScriptedTLSTransport;
  Header: TBytes;
  Declared: Integer;
begin
  Server := ServerWithECDSAKey;
  Transport := TScriptedTLSTransport.Create;
  try
    {RFC 5246, 6.2.3 caps the ciphertext fragment at 2^14 + 2048 bytes; the
      record header alone already declares one byte more, so the server must
      refuse before reading a body that cannot be legal.}
    Declared := TLSRecordMaxCiphertext + 1;
    Header := Cat(B1(Ord(ctHandshake)),
      Cat(B1(Byte(TLS12Version shr 8)), B1(Byte(TLS12Version and $FF))));
    Header := Cat(Header,
      Cat(B1(Byte(Declared shr 8)), B1(Byte(Declared and $FF))));
    Transport.Preload(Header);

    try
      Server.Accept(Transport);
      Fail('an oversized record must be refused');
    except
      on E: ETLS12Error do
      begin
        AssertTrue('refusal names the record length',
          Pos('fragment length', E.Message) > 0);
        AssertTrue('refusal names the limit', Pos('exceeds limit',
          E.Message) > 0);
      end;
    end;
    AssertFalse('no handshake after an oversized record',
      Server.HandshakeDone);
  finally
    Server.Free;
    Transport.Free;
  end;
end;

{ ==================================================================== }
{ A refused handshake is announced and leaves no half-open session    }
{ ==================================================================== }

procedure TTLS12ServerTests.TestAcceptFailureSendsAlertAndLeavesNoSession;
var
  Server: TTLS12Server;
  First, Second: TScriptedTLSTransport;
  Truncated, Written: TBytes;
  Rec: TTLSRecord;
  Alert: TTLSAlert;
begin
  Server := ServerWithECDSAKey;
  {Both transports must outlive the server: the failed Accept keeps the
    interface of the transport it was working with, and the scripted
    transport does not implement reference counting.}
  First := TScriptedTLSTransport.Create;
  Second := TScriptedTLSTransport.Create;
  try
    Truncated := Copy(EncodeTLSRecord(ctHandshake,
      BuildTLS12ClientHello(DefaultTLS12ClientHelloOptions)), 0, 12);
    First.Preload(Truncated);
    try
      Server.Accept(First);
      Fail('a truncated ClientHello record must be refused');
    except
      on E: ETLS12Error do
        AssertTrue('the original handshake error reaches the caller',
          Pos('unexpected end of stream', E.Message) > 0);
    end;

    {The peer is told why the connection ends: exactly one plaintext fatal
      handshake_failure alert (RFC 5246, 7.2) and nothing else, because no
      server flight follows a refused ClientHello.}
    Written := First.WrittenData;
    AssertEquals('one alert record is written', 7, Length(Written));
    Rec := DecodeTLSRecord(Written);
    AssertTrue('the refusal is an alert record', Rec.ContentType = ctAlert);
    AssertEquals('the alert carries the TLS 1.2 record version',
      Integer(TLS12Version), Integer(Rec.Version));
    AssertEquals('the alert body is level and description', 2,
      Length(Rec.Fragment));
    Alert := DecodeTLSAlert(Rec.Fragment);
    AssertTrue('the alert is fatal', Alert.Level = alFatal);
    AssertTrue('the alert is handshake_failure',
      Alert.Description = adHandshakeFailure);

    {No half-open session survives the refusal: the handshake flag is clear, no
      suite is reported, and application data is refused.}
    AssertFalse('no completed handshake after a refusal',
      Server.HandshakeDone);
    AssertEquals('no negotiated suite after a refusal', 0,
      Integer(Server.CipherSuite));
    try
      Server.Send(B1($41));
      Fail('a refused connection must not send application data');
    except
      on E: ETLS12Error do
        AssertTrue('Send names the unfinished handshake',
          Pos('before handshake complete', E.Message) > 0);
    end;

    {The object is closed rather than left half-open, so a fresh Accept runs
      the handshake again; the same refusal and the same alert repeat.}
    Second.Preload(Truncated);
    try
      Server.Accept(Second);
      Fail('the second truncated ClientHello must be refused as well');
    except
      on E: ETLS12Error do
      begin
        AssertTrue('the retry starts a new handshake, not an open one',
          Pos('already open', E.Message) = 0);
        AssertTrue('the retry reports the truncated stream',
          Pos('unexpected end of stream', E.Message) > 0);
      end;
    end;
    AssertEquals('the retry also answers with one alert record', 7,
      Length(Second.WrittenData));
    AssertFalse('still no handshake after the retry', Server.HandshakeDone);
  finally
    Server.Free;
    First.Free;
    Second.Free;
  end;
end;

{ ==================================================================== }
{ Full in-memory handshake: TTLS12Client <-> TTLS12Server              }
{ ==================================================================== }

procedure TTLS12ServerTests.TestHandshakeECDHERSAWithAESGCM;
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Options: TTLSClientHelloOptions;
  Request, Reply, Received, Response: TBytes;
  N: LongInt;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    Client := TTLS12Client.Create;
    Server := ServerWithRSACertificate;

    {The client offers exactly one suite, the one this test is about: the
      server has to pick it and authenticate it with the installed RSA
      certificate (ECDHE_RSA_AES_128_GCM_SHA256, RFC 5289).}
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := SuiteList([TLSCipherECDHE_RSA_AES128GCM_SHA256]);
    Client.Options := Options;

    RunInMemoryHandshake(Client, Server, ClientSide, ServerSide);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('client negotiated the offered suite',
      Integer(TLSCipherECDHE_RSA_AES128GCM_SHA256),
      Integer(Client.CipherSuite));
    AssertEquals('server negotiated the same suite',
      Integer(TLSCipherECDHE_RSA_AES128GCM_SHA256),
      Integer(Server.CipherSuite));
    {The client parsed the Certificate message and verified the
      ServerKeyExchange signature with the leaf key on the way; a chain it
      could not read would have failed Connect.}
    AssertTrue('client parsed the server certificate chain',
      Client.CertChain <> nil);
    AssertEquals('one certificate in the chain', 1,
      Client.CertChain.Count);

    {Application data client -> server.}
    Request := StrBytes('GET / HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('request survives the AES-GCM record layer',
      BytesEqual(Request, Received));

    {Application data server -> client.}
    Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'hello');
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('reply survives the AES-GCM record layer',
      BytesEqual(Reply, Response));

    {Normal closure: the server's close_notify reaches the client as end of
      stream (RFC 5246, 7.2.1).}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {The client and the server keep an interface to their transport, so both
      are freed before the endpoints: clearing a dangling interface field
      would call _Release on a freed object.}
    Client.Free;
    Server.Free;
    ClientSide.Free;
    ServerSide.Free;
  end;
end;

{The same handshake authenticated by an ECDSA certificate: the suite is
  ECDHE_ECDSA_AES_128_GCM_SHA256 (RFC 5289), so the client must accept the
  ecdsa_secp256r1_sha256 ServerKeyExchange signature over the P-256 key and
  drive the identical AES-GCM record layer.}
procedure TTLS12ServerTests.TestHandshakeECDHECDSAWithAESGCM;
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Options: TTLSClientHelloOptions;
  Request, Reply, Received, Response: TBytes;
  N: LongInt;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    Client := TTLS12Client.Create;
    Server := ServerWithECDSACertificate;

    {One suite on offer, authenticated by the installed ECDSA certificate.}
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := SuiteList([TLSCipherECDHE_ECDSA_AES128GCM_SHA256]);
    Client.Options := Options;

    RunInMemoryHandshake(Client, Server, ClientSide, ServerSide);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('client negotiated the offered suite',
      Integer(TLSCipherECDHE_ECDSA_AES128GCM_SHA256),
      Integer(Client.CipherSuite));
    AssertEquals('server negotiated the same suite',
      Integer(TLSCipherECDHE_ECDSA_AES128GCM_SHA256),
      Integer(Server.CipherSuite));
    {VerifyTLS12Signature inside Connect accepted the ECDSA ServerKeyExchange
      signature with the leaf's EC public key; a rejected signature would have
      aborted the handshake before this point.}
    AssertTrue('client parsed the server certificate chain',
      Client.CertChain <> nil);
    AssertEquals('one certificate in the chain', 1,
      Client.CertChain.Count);

    {Application data client -> server.}
    Request := StrBytes('PUT /ecdsa HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('request survives the AES-GCM record layer',
      BytesEqual(Request, Received));

    {Application data server -> client.}
    Reply := StrBytes('HTTP/1.0 204 No Content'#13#10#13#10);
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('reply survives the AES-GCM record layer',
      BytesEqual(Reply, Response));

    {Normal closure over the ECDSA-authenticated session.}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {Freed in this order for the same reason as in the RSA test: neither side
      may touch a freed endpoint.}
    Client.Free;
    Server.Free;
    ClientSide.Free;
    ServerSide.Free;
  end;
end;

{The ChaCha20-Poly1305 flavour of the RSA-authenticated handshake: RFC 7905
  suites 0xCCA8/0xCCA9 are the stream-cipher AEAD alternative to AES-GCM, and
  they differ in the record layer in a way this test exercises — the write IV
  is a full 12-byte fixed_iv with no explicit nonce in the record, the nonce
  is fixed_iv xor (0^4 || seq_num), and the fragment is just
  ciphertext || tag(16). So the same session has to carry a payload spanning
  three records, which only works if the sequence number feeds the per-record
  nonce correctly (RFC 7905, section 2).}
procedure TTLS12ServerTests.TestHandshakeECDHERSAWithChaCha20Poly1305;
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Options: TTLSClientHelloOptions;
  Request, Reply, Received, Response, Bulk, Got: TBytes;
  N, ReceivedSoFar, i: LongInt;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    Client := TTLS12Client.Create;
    Server := ServerWithRSACertificate;

    {One suite on offer, authenticated by the installed RSA certificate
      (TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, RFC 7905).}
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites :=
      SuiteList([TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256]);
    Client.Options := Options;

    RunInMemoryHandshake(Client, Server, ClientSide, ServerSide);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('client negotiated the offered suite',
      Integer(TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256),
      Integer(Client.CipherSuite));
    AssertEquals('server negotiated the same suite',
      Integer(TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256),
      Integer(Server.CipherSuite));
    {The suite really is the RFC 7905 identifier 0xCCA8, not a look-alike.}
    AssertEquals('suite is the RFC 7905 ChaCha20-Poly1305 code point', $CCA8,
      Integer(Client.CipherSuite));
    {VerifyTLS12Signature inside Connect accepted the RSA ServerKeyExchange
      signature (rsa_pkcs1_sha256 over client_random||server_random||params);
      a rejected signature would have aborted the handshake earlier.}
    AssertTrue('client parsed the server certificate chain',
      Client.CertChain <> nil);
    AssertEquals('one certificate in the chain', 1, Client.CertChain.Count);

    {Application data client -> server.}
    Request := StrBytes('GET /chacha HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('request survives the ChaCha20-Poly1305 record layer',
      BytesEqual(Request, Received));

    {Application data server -> client.}
    Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'chacha');
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('reply survives the ChaCha20-Poly1305 record layer',
      BytesEqual(Reply, Response));

    {A payload larger than one record: Send splits it into 2^14-byte
      fragments and each carries the next sequence number, so the three
      records use three different nonces derived from the single fixed_iv.}
    SetLength(Bulk, 2 * TLSRecordMaxPayload + 137);
    for i := 0 to High(Bulk) do
      Bulk[i] := Byte((i * 7 + 11) and $FF);
    Server.Send(Bulk);
    SetLength(Got, Length(Bulk));
    ReceivedSoFar := 0;
    while ReceivedSoFar < Length(Bulk) do
    begin
      N := Client.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar);
      AssertTrue('the bulk transfer keeps making progress', N > 0);
      if N <= 0 then
        Break;
      Inc(ReceivedSoFar, N);
    end;
    AssertEquals('the client received the whole multi-record payload',
      Length(Bulk), ReceivedSoFar);
    AssertTrue('payload spanning three records survives the record layer',
      BytesEqual(Bulk, Got));

    {Normal closure: the server's close_notify is the third protected record of
      this direction and still authenticates (RFC 5246, 7.2.1).}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {Same free order as the other handshake tests: both endpoints keep an
      interface to their transport.}
    Client.Free;
    Server.Free;
    ClientSide.Free;
    ServerSide.Free;
  end;
end;

{The two dimensions combined: an ECDSA-authenticated ECDHE handshake over
  the RFC 7905 stream-cipher AEAD. The suite is
  TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (0xCCA9), so the client must
  verify the ecdsa_secp256r1_sha256 ServerKeyExchange signature with the P-256
  leaf key and then drive a record layer whose nonce is
  fixed_iv xor (0^4 || seq_num) with no explicit nonce on the wire. The
  multi-record payload travels client -> server here, which exercises the
  client's ChaCha20-Poly1305 sequence handling (the RSA test covers the
  opposite direction).}
procedure TTLS12ServerTests.TestHandshakeECDHECDSAWithChaCha20Poly1305;
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Options: TTLSClientHelloOptions;
  Request, Reply, Received, Response, Bulk, Got: TBytes;
  N, ReceivedSoFar, i: LongInt;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    Client := TTLS12Client.Create;
    Server := ServerWithECDSACertificate;

    {One suite on offer, authenticated by the installed ECDSA certificate
      (TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, RFC 7905).}
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites :=
      SuiteList([TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256]);
    Client.Options := Options;

    RunInMemoryHandshake(Client, Server, ClientSide, ServerSide);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('client negotiated the offered suite',
      Integer(TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256),
      Integer(Client.CipherSuite));
    AssertEquals('server negotiated the same suite',
      Integer(TLSCipherECDHE_ECDSA_CHACHA20POLY1305_SHA256),
      Integer(Server.CipherSuite));
    {The suite really is the RFC 7905 ECDSA identifier 0xCCA9, the sibling of
      the RSA one, so the record layer parameters are the same.}
    AssertEquals('suite is the RFC 7905 ECDSA ChaCha20-Poly1305 code point',
      $CCA9, Integer(Client.CipherSuite));
    {VerifyTLS12Signature inside Connect accepted the ECDSA ServerKeyExchange
      signature (ecdsa_secp256r1_sha256 over client_random||server_random||
      params) with the leaf's EC public key.}
    AssertTrue('client parsed the server certificate chain',
      Client.CertChain <> nil);
    AssertEquals('one certificate in the chain', 1, Client.CertChain.Count);

    {Application data client -> server.}
    Request := StrBytes('POST /ecdsa-chacha HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('request survives the ChaCha20-Poly1305 record layer',
      BytesEqual(Request, Received));

    {Application data server -> client.}
    Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'ecdsa-chacha');
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('reply survives the ChaCha20-Poly1305 record layer',
      BytesEqual(Reply, Response));

    {A client payload larger than one record: the client's Send splits it into
      2^14-byte fragments and each fragment uses the next sequence number in
      its nonce, so three different ChaCha20 nonces must be derived from the
      single fixed_iv (RFC 7905, section 2).}
    SetLength(Bulk, 2 * TLSRecordMaxPayload + 137);
    for i := 0 to High(Bulk) do
      Bulk[i] := Byte((i * 13 + 5) and $FF);
    Client.Send(Bulk);
    SetLength(Got, Length(Bulk));
    ReceivedSoFar := 0;
    while ReceivedSoFar < Length(Bulk) do
    begin
      N := Server.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar);
      AssertTrue('the bulk transfer keeps making progress', N > 0);
      if N <= 0 then
        Break;
      Inc(ReceivedSoFar, N);
    end;
    AssertEquals('the server received the whole multi-record payload',
      Length(Bulk), ReceivedSoFar);
    AssertTrue('client payload spanning three records survives the record layer',
      BytesEqual(Bulk, Got));

    {Normal closure over the ECDSA/ChaCha20 session.}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {Same free order as the other handshake tests: both endpoints keep an
      interface to their transport.}
    Client.Free;
    Server.Free;
    ClientSide.Free;
    ServerSide.Free;
  end;
end;

{ ==================================================================== }
{ In-memory DHE-RSA handshakes (task 25: every supported suite/group)  }
{ ==================================================================== }

{A one-suite offer, so the negotiated suite is exactly the one under test.}
function SingleSuiteList(ASuite: TTLSCipherSuite): TTLSCipherSuites;
begin
  Result := nil;
  SetLength(Result, 1);
  Result[0] := ASuite;
end;

{A one-group supported_groups offer. RFC 8422, 5.1.1 and RFC 7919, 4 forbid
  the server from picking a group the client did not list, so a single-group
  offer pins the group the handshake must use.}
function SingleGroupList(AGroup: TTLSNamedGroup): TTLSNamedGroups;
begin
  Result := nil;
  SetLength(Result, 1);
  Result[0] := AGroup;
end;

{One full DHE-RSA session over paired memory transports: the handshake with
  ASuite as the only suite on offer and AGroups as the only advertised group,
  application data in both directions, a payload larger than one record in the
  direction ABulkFromClient chooses, and a protected close_notify. ACodePoint
  pins the IANA identifier of the suite, so a look-alike code point cannot
  pass as it.

  DHE is the key exchange the ECDHE tests do not cover: the server generates an
  ephemeral finite-field pair from tls.rand over an RFC 3526 MODP prime, sends
  ServerDHParams (dh_p || dh_g || dh_Ys) in ServerKeyExchange and signs
  client_random || server_random || ServerDHParams with the certificate's RSA
  key (rsa_pkcs1_sha256/384/512, RFC 5246, 7.4.3), and the client generates its
  own share and derives the premaster secret from the prime and generator it
  read back. A wrong prime, generator, public value or signature aborts at the
  Finished step, so HandshakeDone on both sides is the assertion that the DHE
  parameters, the ServerKeyExchange signature and the derived key block agree.}
procedure TTLS12ServerTests.RunDHERSAHandshakeRoundTrip(
  ASuite: TTLSCipherSuite;
  const AGroups: TTLSNamedGroups; ABulkFromClient: Boolean;
  ACodePoint: Integer);
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Options: TTLSClientHelloOptions;
  Request, Reply, Received, Response, Bulk, Got: TBytes;
  N, ReceivedSoFar, i: LongInt;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    Client := TTLS12Client.Create;
    {A DHE_RSA suite is authenticated by an RSA certificate (RFC 5246, A.5):
      its ServerKeyExchange signature is the RSA PKCS#1 v1.5 one.}
    Server := ServerWithRSACertificate;

    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := SingleSuiteList(ASuite);
    Options.SupportedGroups := AGroups;
    Client.Options := Options;

    RunInMemoryHandshake(Client, Server, ClientSide, ServerSide);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('client negotiated ' + TLSCipherSuiteName(ASuite),
      Integer(ASuite), Integer(Client.CipherSuite));
    AssertEquals('server negotiated the same suite',
      Integer(ASuite), Integer(Server.CipherSuite));
    AssertEquals('suite is the published IANA code point', ACodePoint,
      Integer(Client.CipherSuite));
    {VerifyTLS12Signature inside Connect accepted the RSA ServerKeyExchange
      signature over client_random || server_random || ServerDHParams with the
      leaf's own public key; a rejected signature or mangled ServerDHParams
      would have aborted the handshake before this point.}
    AssertTrue('client parsed the server certificate chain',
      Client.CertChain <> nil);
    AssertEquals('one certificate in the chain', 1, Client.CertChain.Count);

    {Application data client -> server.}
    Request := StrBytes('GET /dhe HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('request survives the DHE record layer',
      BytesEqual(Request, Received));

    {Application data server -> client.}
    Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'dhe');
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('reply survives the DHE record layer',
      BytesEqual(Reply, Response));

    {A payload larger than one record: Send splits it into 2^14-byte fragments,
      each carrying the next sequence number of its direction (RFC 5246,
      6.2.1/6.2.3). The direction is chosen by the caller so the two tests
      together exercise both record counters of a DHE session.}
    SetLength(Bulk, 2 * TLSRecordMaxPayload + 137);
    for i := 0 to High(Bulk) do
      Bulk[i] := Byte((i * 7 + 11) and $FF);
    if ABulkFromClient then
      Client.Send(Bulk)
    else
      Server.Send(Bulk);
    SetLength(Got, Length(Bulk));
    ReceivedSoFar := 0;
    while ReceivedSoFar < Length(Bulk) do
    begin
      if ABulkFromClient then
        N := Server.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar)
      else
        N := Client.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar);
      AssertTrue('the bulk transfer keeps making progress', N > 0);
      if N <= 0 then
        Break;
      Inc(ReceivedSoFar, N);
    end;
    AssertEquals('the whole multi-record payload arrived', Length(Bulk),
      ReceivedSoFar);
    AssertTrue('payload spanning three records survives the record layer',
      BytesEqual(Bulk, Got));

    {Normal closure: the server's close_notify is protected like application
      data with the server write key and its current sequence number, and ends
      the client's stream (RFC 5246, 6.2.3/7.2.1).}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {Same free order as the other handshake tests: both endpoints keep an
      interface to their transport.}
    Client.Free;
    Server.Free;
    ClientSide.Free;
    ServerSide.Free;
  end;
end;

{TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (IANA 0x009E): finite-field DHE with an
  RSA-authenticated ServerKeyExchange and AES-128-GCM/SHA-256 as the record
  layer. The default supported_groups offer names the ECDHE curves first and
  the FFDHE groups after them, so this is the case where the server picks its
  own group: TLS12ServerKeyExchangeGroups(keaDHE) prefers ffdhe2048 (RFC 7919,
  4 / RFC 3526, 3), which the client did list, and the ECDHE entries are simply
  irrelevant for a DHE suite. The bulk payload travels server -> client.}
procedure TTLS12ServerTests.TestHandshakeDHERSAWithAES128GCM;
begin
  RunDHERSAHandshakeRoundTrip(TLSCipherDHE_RSA_AES128GCM_SHA256,
    TLS12DefaultSupportedGroups, False, $009E);
end;

{TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 (IANA 0x009F): the AES-256-GCM/SHA-384
  sibling, so the PRF hash of the key block and of Finished is SHA-384 while
  the ServerKeyExchange signature scheme stays whatever the client offered
  (rsa_pkcs1_sha256 by server preference, RFC 5246, 7.4.1.4.1). Here
  supported_groups is pinned to ffdhe3072 alone, which forces the 3072-bit
  MODP group (RFC 7919, 4 / RFC 3526, 5): a server that ignored the extension
  would answer with ffdhe2048 and the client would abort. The bulk payload
  travels client -> server, covering the client's record counter on a DHE
  session.}
procedure TTLS12ServerTests.TestHandshakeDHERSAWithAES256GCM;
begin
  RunDHERSAHandshakeRoundTrip(TLSCipherDHE_RSA_AES256GCM_SHA384,
    SingleGroupList(TLSNamedGroupFFDHE3072), True, $009F);
end;

{ ==================================================================== }
{ In-memory DHE handshakes over the published FFDHE groups (task 25)   }
{ ==================================================================== }

{The published RFC 3526 MODP primes the two FFDHE named groups denote: §3 is
  the 2048-bit group (ffdhe2048) and §5 the 3072-bit one (ffdhe3072), both
  with generator g = 2. The hex strings are transcribed from the RFC text, so
  the prime comparison below checks the wire against the published constant
  rather than against whatever prime tls.dh happens to carry. A group this
  test does not cover raises ETLS12Error.}
function RFC3526PrimeBytes(AGroup: TTLSNamedGroup): TBytes;
const
  {RFC 3526, 3: the prime of the 2048-bit MODP group, 256 bytes.}
  MODP_PRIME_2048 =
    'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' +
    '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' +
    '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
    'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' +
    '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' +
    '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
    'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' +
    '3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF';
  {RFC 3526, 5: the prime of the 3072-bit MODP group, 384 bytes.}
  MODP_PRIME_3072 =
    'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' +
    '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' +
    '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
    'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' +
    '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' +
    '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
    'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' +
    '3995497CEA956AE515D2261898FA051015728E5A8AACAA68AD33170D04507A33' +
    'A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' +
    'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864' +
    'D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2' +
    '08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF';
var
  Prime: TBN;
begin
  case AGroup of
    TLSNamedGroupFFDHE2048: Prime := TBN.CreateFromHex(MODP_PRIME_2048);
    TLSNamedGroupFFDHE3072: Prime := TBN.CreateFromHex(MODP_PRIME_3072);
  else
    raise ETLS12Error.Create('FFDHE group not covered by this test');
  end;
  try
    Result := Prime.ToBytes(True);
  finally
    Prime.Free;
  end;
end;

{Whether AGroup appears in the client's advertised supported_groups list.
  RFC 8422, 5.1.1 and RFC 7919, 4 forbid the server from picking a group the
  client did not list, so the offer is what makes the negotiated group a
  statement the test can check.}
function GroupInList(const AList: TTLSNamedGroups;
  AGroup: TTLSNamedGroup): Boolean;
var
  i: Integer;
begin
  Result := False;
  for i := 0 to High(AList) do
    if AList[i] = AGroup then
      Exit(True);
end;

{Whether ADHValue is a usable finite-field public value for the prime APrime:
  2 <= value <= p-2, the small-subgroup check RFC 5246, 7.4.3 and RFC 7919, 4
  imply and tls.dh implements. A value of 0, 1 or p-1 would expose the private
  exponent or land in a trivial subgroup, so a handshake that carried one
  would be broken even though the Finished values still matched.}
function DHValueInRange(const ADHValue, APrime: TBytes): Boolean;
var
  Value, Prime, Two, Limit: TBN;
begin
  if Length(ADHValue) = 0 then
    Exit(False);
  Value := TBN.CreateFromBytes(ADHValue, True);
  Prime := TBN.CreateFromBytes(APrime, True);
  Two := TBN.CreateFromQWord(2);
  Limit := Prime.Sub(Two);
  try
    Result := (Value.Compare(Two) >= 0) and (Value.Compare(Limit) <= 0);
  finally
    Value.Free;
    Prime.Free;
    Two.Free;
    Limit.Free;
  end;
end;

{One full DHE-RSA session pinned to one published FFDHE group, over paired
  memory transports with both endpoints recorded. ASuite is the only suite on
  offer and AGroups the only advertised group, so the negotiated pair is
  exactly the one under test; AGroup names that group and APrimeBits its
  published bit length.

  Unlike RunDHERSAHandshakeRoundTrip, this driver reads both flights back from
  the wire and checks the finite-field exchange against the published
  constants: ServerKeyExchange must carry ServerDHParams whose dh_p is the
  RFC 3526 prime of AGroup and whose dh_g is the generator 2 that same section
  names, dh_Ys and the client's dh_Yc must be public values in [2, p-2], the
  signed byte string must be exactly client_random || server_random ||
  ServerDHParams (RFC 5246, 7.4.3), and the rsa_pkcs1_sha256 signature must
  verify with the leaf's own RSA key and break on a changed byte. Application
  data runs in both directions and a payload larger than one record in the
  direction ABulkFromClient chooses; the session ends with a protected
  close_notify.}
procedure TTLS12ServerTests.RunFFDHEGroupHandshakeRoundTrip(
  ASuite: TTLSCipherSuite; const AGroups: TTLSNamedGroups;
  ABulkFromClient: Boolean; ACodePoint: Integer;
  AGroup: TTLSNamedGroup; APrimeBits: Integer);
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  ClientRecorder, Recorder: TRecordingTLSTransport;
  Options: TTLSClientHelloOptions;
  Prime, ClientShare, ClientRandom, Modulus: TBytes;
  Request, Reply, Received, Response, Bulk, Got: TBytes;
  Signed, Tampered, Expected: TBytes;
  Messages, ClientMessages: TTLSHandshakeMessages;
  Offer: TTLSClientHello;
  Hello: TTLSServerHello;
  CertMsg: TTLSCertificateMessage;
  SKE: TTLSServerKeyExchange;
  Leaf: TX509Cert;
  N, ReceivedSoFar, i: LongInt;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  ClientRecorder := nil;
  Recorder := nil;
  try
    Client := TTLS12Client.Create;
    {A DHE_RSA suite is authenticated by an RSA certificate (RFC 5246, A.5).}
    Server := ServerWithRSACertificate;

    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := SingleSuiteList(ASuite);
    Options.SupportedGroups := AGroups;
    Client.Options := Options;

    {Both endpoints are wrapped, so both flights can be read back afterwards.}
    NewMemoryTransportPair(ClientSide, ServerSide);
    ClientRecorder := TRecordingTLSTransport.Create(ClientSide);
    Recorder := TRecordingTLSTransport.Create(ServerSide);
    RunHandshakeOverTransports(Client, Server, ClientSide, ClientRecorder,
      Recorder);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('client negotiated ' + TLSCipherSuiteName(ASuite),
      Integer(ASuite), Integer(Client.CipherSuite));
    AssertEquals('server negotiated the same suite',
      Integer(ASuite), Integer(Server.CipherSuite));
    AssertEquals('suite is the published IANA code point', ACodePoint,
      Integer(Client.CipherSuite));

    {The published prime of the group under test; its width is pinned before
      any wire byte is read, so a prime of the wrong size cannot pass.}
    Prime := RFC3526PrimeBytes(AGroup);
    AssertEquals('the published RFC 3526 prime has the group width',
      APrimeBits div 8, Integer(Length(Prime)));

    {The client's plaintext flight: ClientHello and ClientKeyExchange. The
      offer pins the suite and the group; the ClientKeyExchange carries the
      client's dh_Yc for the prime the server chose (RFC 5246, 7.4.7.1).}
    ClientMessages := PlaintextHandshakeMessages(ClientRecorder.Written);
    AssertEquals('the client sent two plaintext handshake messages', 2,
      Integer(Length(ClientMessages)));
    if Length(ClientMessages) = 2 then
    begin
      AssertTrue('first client message is ClientHello',
        ClientMessages[0].MsgType = htClientHello);
      AssertTrue('second client message is ClientKeyExchange',
        ClientMessages[1].MsgType = htClientKeyExchange);
      Offer := ParseTLS12ClientHello(ClientMessages[0].Body);
      {The client_random the ServerKeyExchange signature is built over.}
      ClientRandom := Offer.ClientRandom;
      AssertEquals('client_random is 32 bytes', 32,
        Integer(Length(Offer.ClientRandom)));
      AssertFalse('client_random is not left blank',
        AllZero(Offer.ClientRandom));
      AssertEquals('the offer carries exactly the suite under test', 1,
        Integer(Length(Offer.CipherSuites)));
      if Length(Offer.CipherSuites) = 1 then
        AssertEquals('the offered suite is the one under test',
          Integer(ASuite), Integer(Offer.CipherSuites[0]));
      AssertTrue('the offer advertises the FFDHE group under test',
        GroupInList(Offer.SupportedGroups, AGroup));

      AssertTrue('the ClientKeyExchange parses as DHE',
        ParseTLS12ClientKeyExchange(ClientMessages[1].Body, keaDHE,
          ClientShare));
      {dh_Yc is padded to the length of p, the form OpenSSL sends.}
      AssertEquals('the client share has the width of the group prime',
        Integer(Length(Prime)), Integer(Length(ClientShare)));
      AssertFalse('the client dh_Yc is not left blank',
        AllZero(ClientShare));
      AssertTrue('the client dh_Yc is a public value in [2, p-2]',
        DHValueInRange(ClientShare, Prime));
    end;

    {The certificate the client received: an RSA leaf, the key the
      ServerKeyExchange signature is verified with.}
    AssertTrue('client parsed the server certificate chain',
      Client.CertChain <> nil);
    AssertEquals('one certificate in the chain', 1, Client.CertChain.Count);
    Leaf := Client.CertChain.Leaf;
    AssertTrue('the leaf carries a public key', Leaf <> nil);
    if Leaf <> nil then
      AssertTrue('the RSA leaf publishes an RSA key',
        Leaf.SPKI.KeyType = pkRSA);

    {The server flight as it travelled on the wire: ServerHello, Certificate,
      ServerKeyExchange and ServerHelloDone in plaintext, and nothing past the
      server's ChangeCipherSpec (RFC 5246, 7.1/7.4).}
    Messages := PlaintextHandshakeMessages(Recorder.Written);
    AssertEquals('four plaintext handshake messages', 4,
      Integer(Length(Messages)));
    if Length(Messages) = 4 then
    begin
      AssertTrue('first message is ServerHello',
        Messages[0].MsgType = htServerHello);
      AssertTrue('second message is Certificate',
        Messages[1].MsgType = htCertificate);
      AssertTrue('third message is ServerKeyExchange',
        Messages[2].MsgType = htServerKeyExchange);
      AssertTrue('fourth message is ServerHelloDone',
        Messages[3].MsgType = htServerHelloDone);

      Hello := ParseTLS12ServerHello(Messages[0].Body);
      AssertEquals('ServerHello names the negotiated suite',
        Integer(ASuite), Integer(Hello.CipherSuite));
      AssertEquals('ServerHello random is 32 bytes', 32,
        Integer(Length(Hello.ServerRandom)));
      AssertFalse('ServerHello random is not left blank',
        AllZero(Hello.ServerRandom));

      CertMsg := ParseTLS12Certificate(Messages[1].Body);
      AssertEquals('Certificate carries one entry', 1,
        Integer(Length(CertMsg.Certificates)));

      SKE := ParseTLS12ServerKeyExchange(Messages[2].Body, keaDHE);
      AssertTrue('ServerKeyExchange is DHE', SKE.Algorithm = keaDHE);
      {The group is identified by its prime: dh_p equal to the published RFC
        3526 constant is what proves the server used the group the client
        asked for, not merely a prime of the right size.}
      AssertTrue('dh_p is the published RFC 3526 prime of the group',
        BytesEqual(Prime, SKE.DHPrime));
      AssertTrue('dh_g is the generator 2 RFC 3526 names',
        BytesEqual(B1(2), SKE.DHGenerator));
      AssertEquals('dh_Ys has the width of the group prime',
        Integer(Length(Prime)), Integer(Length(SKE.DHPublic)));
      AssertFalse('dh_Ys is not left blank', AllZero(SKE.DHPublic));
      AssertTrue('the server dh_Ys is a public value in [2, p-2]',
        DHValueInRange(SKE.DHPublic, Prime));
      AssertEquals('signature scheme is rsa_pkcs1_sha256',
        Integer(TLSSigRSA_PKCS1_SHA256), Integer(SKE.SignatureAlgorithm));
      AssertTrue('the signature is not empty', Length(SKE.Signature) > 0);
      {TLS carries an RSA signature as an opaque vector the size of the
        modulus (RFC 5246, 7.4.3).}
      if (Leaf <> nil) and (Leaf.SPKI <> nil) and
        (Leaf.SPKI.RSAModulus <> nil) then
      begin
        Modulus := Leaf.SPKI.RSAModulus.ToBytes(True);
        AssertEquals('the RSA signature is the modulus size',
          Integer(Length(Modulus)), Integer(Length(SKE.Signature)));
      end;

      {ServerDHParams on the wire (RFC 5246, 7.4.3): dh_p<1..2^16-1> ||
        dh_g<1..2^16-1> || dh_Ys<1..2^16-1>, rebuilt here from the parsed
        fields rather than through the server's own builder.}
      Expected := B1(Byte(Integer(Length(SKE.DHPrime)) shr 8));
      Expected := Cat(Expected, B1(Byte(Integer(Length(SKE.DHPrime)) and $FF)));
      Expected := Cat(Expected, SKE.DHPrime);
      Expected := Cat(Expected, B1(Byte(Length(SKE.DHGenerator) shr 8)));
      Expected := Cat(Expected, B1(Byte(Length(SKE.DHGenerator) and $FF)));
      Expected := Cat(Expected, SKE.DHGenerator);
      Expected := Cat(Expected, B1(Byte(Length(SKE.DHPublic) shr 8)));
      Expected := Cat(Expected, B1(Byte(Length(SKE.DHPublic) and $FF)));
      Expected := Cat(Expected, SKE.DHPublic);
      AssertTrue('signed params are the ServerDHParams',
        BytesEqual(Expected, SKE.SignedParams));
      AssertEquals('signed params carry the three fields with their lengths',
        Integer(Length(Prime)) * 2 + Integer(Length(SKE.DHGenerator)) + 6,
        Integer(Length(SKE.SignedParams)));

      {The signature over the RFC 5246, 7.4.3 signed data, with the byte
        string assembled here from the RFC rather than from the signer's
        helper: a changed byte must break it.}
      Signed := Cat(Cat(ClientRandom, Hello.ServerRandom), SKE.SignedParams);
      AssertEquals('signed data is the two randoms and ServerDHParams',
        64 + Integer(Length(SKE.SignedParams)), Integer(Length(Signed)));
      AssertTrue('ServerKeyExchange signature verifies with the leaf key',
        VerifyTLS12Signature(Leaf, Signed, SKE.Signature,
          TLSSigRSA_PKCS1_SHA256));
      Tampered := Copy(Signed);
      Tampered[0] := Tampered[0] xor $01;
      AssertFalse('a changed client_random breaks the signature',
        VerifyTLS12Signature(Leaf, Tampered, SKE.Signature,
          TLSSigRSA_PKCS1_SHA256));
      Tampered := Copy(Signed);
      Tampered[Length(Tampered) - 1] := Tampered[Length(Tampered) - 1] xor $01;
      AssertFalse('a changed dh_Ys breaks the signature',
        VerifyTLS12Signature(Leaf, Tampered, SKE.Signature,
          TLSSigRSA_PKCS1_SHA256));
    end;

    {Application data client -> server.}
    Request := StrBytes('GET /ffdhe HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('request survives the DHE record layer',
      BytesEqual(Request, Received));

    {Application data server -> client.}
    Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'ffdhe');
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('reply survives the DHE record layer',
      BytesEqual(Reply, Response));

    {A payload larger than one record: Send splits it into 2^14-byte
      fragments, each carrying the next sequence number of its direction
      (RFC 5246, 6.2.1/6.2.3). The direction is chosen by the caller so the
      two tests together exercise both record counters.}
    SetLength(Bulk, 2 * TLSRecordMaxPayload + 137);
    for i := 0 to High(Bulk) do
      Bulk[i] := Byte((i * 13 + 5) and $FF);
    if ABulkFromClient then
      Client.Send(Bulk)
    else
      Server.Send(Bulk);
    SetLength(Got, Length(Bulk));
    ReceivedSoFar := 0;
    while ReceivedSoFar < Length(Bulk) do
    begin
      if ABulkFromClient then
        N := Server.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar)
      else
        N := Client.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar);
      AssertTrue('the bulk transfer keeps making progress', N > 0);
      if N <= 0 then
        Break;
      Inc(ReceivedSoFar, N);
    end;
    AssertEquals('the whole multi-record payload arrived', Length(Bulk),
      ReceivedSoFar);
    AssertTrue('payload spanning three records survives the record layer',
      BytesEqual(Bulk, Got));

    {Normal closure: the server's close_notify ends the client's stream
      (RFC 5246, 6.2.3/7.2.1).}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {The client and the server keep an interface to their transport, and each
      recorder keeps one to the endpoint it wraps: everything the handshake
      referenced goes before the endpoints it wrapped.}
    Client.Free;
    Server.Free;
    ClientRecorder.Free;
    Recorder.Free;
    ClientSide.Free;
    ServerSide.Free;
  end;
end;

{TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (IANA 0x009E) over ffdhe2048: the
  supported_groups offer names ffdhe2048 alone, so the server must use the
  2048-bit RFC 3526 group (§3) and put exactly that published prime in
  ServerDHParams — a server that ignored the extension would answer with its
  own default list and the client would abort. The ServerKeyExchange is signed
  rsa_pkcs1_sha256 over client_random || server_random || ServerDHParams
  (RFC 5246, 7.4.3), and both ephemeral shares must be public values in
  [2, p-2]. The bulk payload travels server -> client.}
procedure TTLS12ServerTests.TestHandshakeDHERSAWithAES128GCMOnFFDHE2048;
begin
  RunFFDHEGroupHandshakeRoundTrip(TLSCipherDHE_RSA_AES128GCM_SHA256,
    SingleGroupList(TLSNamedGroupFFDHE2048), False, $009E,
    TLSNamedGroupFFDHE2048, 2048);
end;

{TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 (IANA 0x009F) over ffdhe3072: the offer
  pins the 3072-bit RFC 3526 group (§5), so the prime on the wire is the
  published 384-byte one while the record layer and the PRF hash of the key
  block and Finished are the AES-256-GCM/SHA-384 ones. The ServerKeyExchange
  signature scheme stays rsa_pkcs1_sha256: the suite hash does not select it,
  the intersection with the client's signature_algorithms does (RFC 5246,
  7.4.1.4.1). The bulk payload travels client -> server.}
procedure TTLS12ServerTests.TestHandshakeDHERSAWithAES256GCMOnFFDHE3072;
begin
  RunFFDHEGroupHandshakeRoundTrip(TLSCipherDHE_RSA_AES256GCM_SHA384,
    SingleGroupList(TLSNamedGroupFFDHE3072), True, $009F,
    TLSNamedGroupFFDHE3072, 3072);
end;

{ ==================================================================== }
{ In-memory ECDHE handshakes: AES-256-GCM suites and the P-384 group   }
{ ==================================================================== }

{One full ECDHE session over paired memory transports. ASuite is the only
  suite on offer and AGroups the only advertised group (or the default offer,
  which leaves the choice to the server's preference order), so the negotiated
  pair is exactly the one under test. Unlike the DHE driver, this one also
  reads the server flight back from the wire through the client parsers: the
  ServerHello names the suite, and the ServerKeyExchange carries the
  negotiated named curve, the public point of that curve, the
  SignatureAndHashAlgorithm and the signature over
  client_random || server_random || ServerECDHParams (RFC 5246, 7.4.3;
  RFC 4492, 5.4). ACodePoint pins the IANA identifier of the suite,
  ANamedGroup the group identifier, ASignatureScheme the scheme the
  certificate's key type and curve select (RFC 5246, 7.4.1.4.1) and
  APointLength the uncompressed SEC 1 point size of that curve (P-256: 65
  bytes, P-384: 97). Application data runs in both directions and a payload
  larger than one record in the direction ABulkFromClient chooses; the session
  ends with a protected close_notify.

  Both sides are recorded, so the signed byte string can be rebuilt exactly
  as RFC 5246, 7.4.3 defines it: client_random comes from the ClientHello the
  client actually sent (TTLS12Client generates it itself), server_random from
  the ServerHello, and the parameters from the ServerKeyExchange. The
  signature is then checked with VerifyTLS12Signature, not only through the
  client's own view of the handshake.}
procedure TTLS12ServerTests.RunECDHEHandshakeRoundTrip(
  ASuite: TTLSCipherSuite; const AGroups: TTLSNamedGroups;
  ABulkFromClient: Boolean; ACodePoint: Integer;
  ANamedGroup: TTLSNamedGroup; ASignatureScheme: TTLSSignatureScheme;
  APointLength: Integer; ACredentials: TServerCredentialKind);
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  ClientRecorder, Recorder: TRecordingTLSTransport;
  Options: TTLSClientHelloOptions;
  ClientRandom, ClientShare: TBytes;
  Request, Reply, Received, Response, Bulk, Got: TBytes;
  Signed, Tampered, Expected: TBytes;
  Messages, ClientMessages: TTLSHandshakeMessages;
  Offer: TTLSClientHello;
  Hello: TTLSServerHello;
  CertMsg: TTLSCertificateMessage;
  SKE: TTLSServerKeyExchange;
  Leaf: TX509Cert;
  Curve: TECCurve;
  Point, ClientPoint: TECPoint;
  N, ReceivedSoFar, i: LongInt;
  Decoded: Boolean;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  ClientRecorder := nil;
  Recorder := nil;
  Curve := nil;
  Point := nil;
  ClientPoint := nil;
  try
    Client := TTLS12Client.Create;
    case ACredentials of
      ckRSA: Server := ServerWithRSACertificate;
      ckECDSA384: Server := ServerWithP384ECDSACertificate;
    else
      Server := ServerWithECDSACertificate;
    end;

    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := SingleSuiteList(ASuite);
    Options.SupportedGroups := AGroups;
    Client.Options := Options;

    {Both endpoints are wrapped, so both flights can be read back afterwards.}
    NewMemoryTransportPair(ClientSide, ServerSide);
    ClientRecorder := TRecordingTLSTransport.Create(ClientSide);
    Recorder := TRecordingTLSTransport.Create(ServerSide);
    RunHandshakeOverTransports(Client, Server, ClientSide, ClientRecorder,
      Recorder);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('client negotiated ' + TLSCipherSuiteName(ASuite),
      Integer(ASuite), Integer(Client.CipherSuite));
    AssertEquals('server negotiated the same suite',
      Integer(ASuite), Integer(Server.CipherSuite));
    AssertEquals('suite is the published IANA code point', ACodePoint,
      Integer(Client.CipherSuite));

    {The curve the negotiated group names, used to check both ephemeral
      shares: the group identifier on the wire alone would not prove the key
      exchange actually used it.}
    if ANamedGroup = TLSNamedGroupSecp384r1 then
      Curve := CurveP384
    else
      Curve := CurveP256;

    {The client's plaintext flight: ClientHello and ClientKeyExchange, the two
      handshake records before its ChangeCipherSpec. TTLS12Client generates its
      own client_random, so the test reads the value off the wire rather than
      assuming one — that is the random the ServerKeyExchange signature covers.
      The offer is checked too: it carries exactly the suite and the groups the
      test asked for, which is what makes the negotiated pair meaningful, and
      the ClientKeyExchange carries a share on the negotiated curve.}
    ClientMessages := PlaintextHandshakeMessages(ClientRecorder.Written);
    AssertEquals('the client sent two plaintext handshake messages', 2,
      Integer(Length(ClientMessages)));
    if Length(ClientMessages) = 2 then
    begin
      AssertTrue('first client message is ClientHello',
        ClientMessages[0].MsgType = htClientHello);
      AssertTrue('second client message is ClientKeyExchange',
        ClientMessages[1].MsgType = htClientKeyExchange);
      Offer := ParseTLS12ClientHello(ClientMessages[0].Body);
      {The client_random the ServerKeyExchange signature is built over.}
      ClientRandom := Offer.ClientRandom;
      AssertEquals('client_random is 32 bytes', 32,
        Integer(Length(Offer.ClientRandom)));
      AssertFalse('client_random is not left blank',
        AllZero(Offer.ClientRandom));
      AssertEquals('the offer carries exactly the suite under test', 1,
        Integer(Length(Offer.CipherSuites)));
      if Length(Offer.CipherSuites) = 1 then
        AssertEquals('the offered suite is the one under test',
          Integer(ASuite), Integer(Offer.CipherSuites[0]));
      AssertEquals('the offer advertises the groups the test asked for',
        Integer(Length(AGroups)), Integer(Length(Offer.SupportedGroups)));

      {The client generated its share for the group the server picked, so both
      sides of the exchange sit on that curve (RFC 4492, 5.7).}
      AssertTrue('the ClientKeyExchange parses as ECDHE',
        ParseTLS12ClientKeyExchange(ClientMessages[1].Body, keaECDHE,
          ClientShare));
      AssertEquals('the client share has the field size of the group',
        APointLength, Integer(Length(ClientShare)));
      if Length(ClientShare) > 0 then
        AssertEquals('the client share is the uncompressed SEC 1 form', 4,
          Integer(ClientShare[0]));
      Decoded := False;
      try
        ClientPoint := DecodePoint(Curve, ClientShare);
        Decoded := True;
      except
        on E: Exception do
          Fail('the client ECDHE share does not decode: ' + E.Message);
      end;
      AssertTrue('the client share decodes on the negotiated curve', Decoded);
      if Decoded then
        AssertTrue('the client share lies on the negotiated curve',
          IsOnCurve(Curve, ClientPoint));
    end;

    {The certificate the client received: one leaf whose key type and curve
      are the ones the negotiated signature scheme needs.}
    AssertTrue('client parsed the server certificate chain',
      Client.CertChain <> nil);
    AssertEquals('one certificate in the chain', 1, Client.CertChain.Count);
    Leaf := Client.CertChain.Leaf;
    AssertTrue('the leaf carries a public key', Leaf <> nil);
    if Leaf <> nil then
    begin
      if ACredentials = ckRSA then
      begin
        AssertTrue('the RSA leaf publishes an RSA key',
          Leaf.SPKI.KeyType = pkRSA);
        AssertEquals('the RSA leaf is signed with sha256WithRSAEncryption',
          '1.2.840.113549.1.1.11', Leaf.SignatureAlgorithm);
      end
      else
      begin
        AssertTrue('the ECDSA leaf publishes an EC key',
          Leaf.SPKI.KeyType = pkEC);
        if ACredentials = ckECDSA384 then
        begin
          AssertEquals('the P-384 leaf names secp384r1', '1.3.132.0.34',
            Leaf.SPKI.CurveOID);
          AssertEquals('the P-384 leaf is signed with ecdsa-with-SHA384',
            '1.2.840.10045.4.3.3', Leaf.SignatureAlgorithm);
        end
        else
        begin
          AssertEquals('the P-256 leaf names prime256v1',
            '1.2.840.10045.3.1.7', Leaf.SPKI.CurveOID);
          AssertEquals('the P-256 leaf is signed with ecdsa-with-SHA256',
            '1.2.840.10045.4.3.2', Leaf.SignatureAlgorithm);
        end;
      end;
    end;

    {The server flight as it travelled on the wire: ServerHello, Certificate,
      ServerKeyExchange and ServerHelloDone in plaintext, and nothing past the
      server's ChangeCipherSpec (RFC 5246, 7.1/7.4).}
    Messages := PlaintextHandshakeMessages(Recorder.Written);
    AssertEquals('four plaintext handshake messages', 4,
      Integer(Length(Messages)));
    if Length(Messages) = 4 then
    begin
      AssertTrue('first message is ServerHello',
        Messages[0].MsgType = htServerHello);
      AssertTrue('second message is Certificate',
        Messages[1].MsgType = htCertificate);
      AssertTrue('third message is ServerKeyExchange',
        Messages[2].MsgType = htServerKeyExchange);
      AssertTrue('fourth message is ServerHelloDone',
        Messages[3].MsgType = htServerHelloDone);

      Hello := ParseTLS12ServerHello(Messages[0].Body);
      AssertEquals('ServerHello names the negotiated suite',
        Integer(ASuite), Integer(Hello.CipherSuite));
      AssertEquals('ServerHello random is 32 bytes', 32,
        Integer(Length(Hello.ServerRandom)));
      AssertFalse('ServerHello random is not left blank',
        AllZero(Hello.ServerRandom));

      CertMsg := ParseTLS12Certificate(Messages[1].Body);
      AssertEquals('Certificate carries one entry', 1,
        Integer(Length(CertMsg.Certificates)));

      SKE := ParseTLS12ServerKeyExchange(Messages[2].Body, keaECDHE);
      AssertTrue('ServerKeyExchange is ECDHE', SKE.Algorithm = keaECDHE);
      AssertEquals('curve_type is named_curve',
        Integer(TLSNamedCurveTypeNamedCurve), Integer(SKE.CurveType));
      AssertEquals('named_curve is the negotiated group',
        Integer(ANamedGroup), Integer(SKE.NamedCurve));
      AssertEquals('public point has the field size of the negotiated group',
        APointLength, Integer(Length(SKE.ECDHEPublicKey)));
      if Length(SKE.ECDHEPublicKey) > 0 then
        AssertEquals('public point is the uncompressed SEC 1 form', 4,
          Integer(SKE.ECDHEPublicKey[0]));
      AssertEquals('signature scheme matches the certificate',
        Integer(ASignatureScheme), Integer(SKE.SignatureAlgorithm));
      AssertTrue('the signature is not empty', Length(SKE.Signature) > 0);

      {ServerECDHParams on the wire (RFC 4492, 5.4): curve_type(1) ||
        named_curve(2) || ECPoint<1..2^8-1>, rebuilt here from the parsed
        fields rather than through the server's own builder.}
      Expected := B1(Byte(TLSNamedCurveTypeNamedCurve));
      Expected := Cat(Expected, B1(Byte(ANamedGroup shr 8)));
      Expected := Cat(Expected, B1(Byte(ANamedGroup and $FF)));
      Expected := Cat(Expected, B1(Byte(Length(SKE.ECDHEPublicKey))));
      Expected := Cat(Expected, SKE.ECDHEPublicKey);
      AssertTrue('signed params are the ServerECDHParams',
        BytesEqual(Expected, SKE.SignedParams));
      AssertEquals('signed params carry the point only',
        APointLength + 4, Integer(Length(SKE.SignedParams)));

      {The server's ephemeral share is a point of the curve the negotiated
      group names — the same curve the client picked its share on.}
      Decoded := False;
      try
        Point := DecodePoint(Curve, SKE.ECDHEPublicKey);
        Decoded := True;
      except
        on E: Exception do
          Fail('the ECDHE share does not decode: ' + E.Message);
      end;
      AssertTrue('the ECDHE share decodes on the negotiated curve', Decoded);
      if Decoded then
        AssertTrue('the ECDHE share lies on the negotiated curve',
          IsOnCurve(Curve, Point));

      {The signature over the RFC 5246, 7.4.3 signed data, checked with the
        leaf's own key. The byte string is assembled here from the RFC, not
        from the signer's helper, and a changed byte must break it.}
      Signed := Cat(Cat(ClientRandom, Hello.ServerRandom), SKE.SignedParams);
      AssertEquals('signed data is the two randoms and the params',
        64 + APointLength + 4, Integer(Length(Signed)));
      AssertTrue('ServerKeyExchange signature verifies with the leaf key',
        VerifyTLS12Signature(Leaf, Signed, SKE.Signature, ASignatureScheme));
      Tampered := Copy(Signed);
      Tampered[0] := Tampered[0] xor $01;
      AssertFalse('a changed client_random breaks the signature',
        VerifyTLS12Signature(Leaf, Tampered, SKE.Signature, ASignatureScheme));
      Tampered := Copy(Signed);
      Tampered[Length(Tampered) - 1] := Tampered[Length(Tampered) - 1] xor $01;
      AssertFalse('a changed ServerECDHParams breaks the signature',
        VerifyTLS12Signature(Leaf, Tampered, SKE.Signature, ASignatureScheme));
    end;

    {Application data client -> server.}
    Request := StrBytes('GET /ecdhe HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('request survives the ECDHE record layer',
      BytesEqual(Request, Received));

    {Application data server -> client.}
    Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'ecdhe');
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('reply survives the ECDHE record layer',
      BytesEqual(Reply, Response));

    {A payload larger than one record: Send splits it into 2^14-byte
      fragments, each carrying the next sequence number of its direction
      (RFC 5246, 6.2.1/6.2.3). The direction is chosen by the caller so the
      tests together exercise both record counters.}
    SetLength(Bulk, 2 * TLSRecordMaxPayload + 137);
    for i := 0 to High(Bulk) do
      Bulk[i] := Byte((i * 11 + 3) and $FF);
    if ABulkFromClient then
      Client.Send(Bulk)
    else
      Server.Send(Bulk);
    SetLength(Got, Length(Bulk));
    ReceivedSoFar := 0;
    while ReceivedSoFar < Length(Bulk) do
    begin
      if ABulkFromClient then
        N := Server.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar)
      else
        N := Client.Recv(Got[ReceivedSoFar], Length(Bulk) - ReceivedSoFar);
      AssertTrue('the bulk transfer keeps making progress', N > 0);
      if N <= 0 then
        Break;
      Inc(ReceivedSoFar, N);
    end;
    AssertEquals('the whole multi-record payload arrived', Length(Bulk),
      ReceivedSoFar);
    AssertTrue('payload spanning three records survives the record layer',
      BytesEqual(Bulk, Got));

    {Normal closure: the server's close_notify ends the client's stream
      (RFC 5246, 6.2.3/7.2.1).}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {The client and the server keep an interface to their transport, and each
      recorder keeps one to the endpoint it wraps: everything the handshake
      referenced goes before the endpoints it wrapped.}
    Client.Free;
    Server.Free;
    ClientRecorder.Free;
    Recorder.Free;
    ClientSide.Free;
    ServerSide.Free;
    Point.Free;
    ClientPoint.Free;
    Curve.Free;
  end;
end;

{TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (IANA 0xC02C, RFC 5289): an ECDSA
  certificate on P-256 authenticates the ServerKeyExchange with
  ecdsa_secp256r1_sha256 while the record layer and the PRF hash of the key
  block and Finished are the AES-256-GCM/SHA-384 ones. The default
  supported_groups offer lists P-256 first, so this is the case where the
  server picks its own ECDHE group (TLS12ServerKeyExchangeGroups prefers
  secp256r1, RFC 8422, 5.1.1 / RFC 7919, 4). The bulk payload travels
  server -> client.}
procedure TTLS12ServerTests.TestHandshakeECDHECDSAWithAES256GCM;
begin
  RunECDHEHandshakeRoundTrip(TLSCipherECDHE_ECDSA_AES256GCM_SHA384,
    TLS12DefaultSupportedGroups, False, $C02C, TLSNamedGroupSecp256r1,
    TLSSigECDSA_Secp256r1_SHA256, 65, ckECDSA256);
end;

{The same suite authenticated by a P-384 certificate: the signature scheme is
  forced to ecdsa_secp384r1_sha384 because RFC 5246, 7.4.1.4.1 ties an ECDSA
  scheme to the curve of the key, and supported_groups is pinned to secp384r1
  alone, which forces the 384-bit curve for the ephemeral share (RFC 8422,
  5.1.1 forbids a group the client did not list). The ServerKeyExchange
  therefore carries a 97-byte uncompressed point of P-384 and a DER
  ECDSA-Sig-Value verified against the secp384r1 key the certificate published
  (RFC 4492, 5.4; RFC 3279, 2.2.3). The bulk payload travels client -> server.}
procedure TTLS12ServerTests.TestHandshakeECDHECDSAWithAES256GCMOnP384;
begin
  RunECDHEHandshakeRoundTrip(TLSCipherECDHE_ECDSA_AES256GCM_SHA384,
    SingleGroupList(TLSNamedGroupSecp384r1), True, $C02C,
    TLSNamedGroupSecp384r1, TLSSigECDSA_Secp384r1_SHA384, 97, ckECDSA384);
end;

{TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (IANA 0xC030, RFC 5288) over the P-384
  group: the authentication stays RSA (rsa_pkcs1_sha256 ServerKeyExchange,
  RFC 5246, 7.4.1.4.1 and A.5) while the ephemeral share is an ECDHE point on
  secp384r1 — the group and the certificate key are independent choices, and
  pinning supported_groups proves the server honours the extension for an
  RSA-authenticated suite too. The bulk payload travels server -> client.}
procedure TTLS12ServerTests.TestHandshakeECDHERSAWithAES256GCMOnP384;
begin
  RunECDHEHandshakeRoundTrip(TLSCipherECDHE_RSA_AES256GCM_SHA384,
    SingleGroupList(TLSNamedGroupSecp384r1), False, $C030,
    TLSNamedGroupSecp384r1, TLSSigRSA_PKCS1_SHA256, 97, ckRSA);
end;

{ ==================================================================== }
{ Security-extension negotiation asserted on a completed handshake     }
{ ==================================================================== }

{How many extensions of one type a parsed hello carries. The finders report
  only the first match, so a duplicate of the same type — a protocol error the
  parsers would not notice — is caught by counting instead of looking up.}
function CountExtensions(const AExtensions: TTLSExtensions;
  AExtType: Word): Integer;
var
  i: Integer;
begin
  Result := 0;
  for i := 0 to High(AExtensions) do
    if AExtensions[i].ExtType = AExtType then
      Inc(Result);
end;

{Extension AIndex of the list; ExtType is $FFFF when the list is shorter than
  that index, so a test that expects an extension at a given position fails on
  a hello that does not carry it.}
function ExtensionAtIndex(const AExtensions: TTLSExtensions;
  AIndex: Integer): TTLSExtension;
begin
  Result.ExtType := $FFFF;
  Result.Data := nil;
  if (AIndex >= 0) and (AIndex <= High(AExtensions)) then
    Result := AExtensions[AIndex];
end;

{One full TLS 1.2 handshake driven by TTLS12Client with an explicit
  security-extension offer over a recorded pair of memory transports, so every
  assertion below is made against the bytes the peers exchanged rather than
  against their own state.

  The offer is read back from the ClientHello the client wrote
  (ParseTLS12ClientHello, the client-side reader): it must carry server_name
  exactly when a host is named, extended_master_secret and renegotiation_info
  exactly when they were asked for, and the TLS_EMPTY_RENEGOTIATION_INFO_SCSV
  signalling suite exactly when that signal was chosen instead of the
  extension (RFC 6066, 3.1; RFC 7627, 5.2; RFC 5746, 3.4/3.6). A first
  handshake offers an empty renegotiated_connection vector and an EMS
  extension with no data.

  The reply is read back through ParseTLS12ServerHello and each flag is
  asserted against the echo bytes the RFCs prescribe: an empty server_name
  extension, a ServerNameList of length 0 (RFC 6066, 3), an
  extended_master_secret with no extension_data (RFC 7627, 5.2), and a
  renegotiation_info whose renegotiated_connection is the empty vector, one
  byte 0x00 (RFC 5746, 3.4). Each appears exactly once, in the order the client
  offered them, and nothing else is in the ServerHello. RI answers both the
  extension and the SCSV signal; EMS is echoed only when it was offered and
  server_name only when a host was named.

  The handshake then completes and application data travels in both
  directions, which is the part that proves the derivation: the master secret
  comes either from client_random||server_random (RFC 5246, 6.3) or from the
  hash of the whole handshake transcript (RFC 7627, 5.2), the two produce
  different keys, and a Finished that verifies on both sides can only mean
  both peers followed the derivation the ServerHello extension announced.}
procedure TTLS12ServerTests.RunSecurityExtensionsHandshakeRoundTrip(
  ASuite: TTLSCipherSuite; ACredentials: TServerCredentialKind;
  const AServerName: string; AOfferExtendedMasterSecret,
  AOfferRenegotiationInfo, AOfferRenegotiationInfoSCSV: Boolean;
  AExpectServerNameAcknowledged, AExpectExtendedMasterSecret,
  AExpectRenegotiationInfo: Boolean);
var
  Client: TTLS12Client;
  Server: TTLS12Server;
  ClientSide, ServerSide: TMemoryTLSTransport;
  ClientRecorder, Recorder: TRecordingTLSTransport;
  Options: TTLSClientHelloOptions;
  Offer: TTLSClientHello;
  Hello: TTLSServerHello;
  ClientMessages, Messages: TTLSHandshakeMessages;
  Request, Reply, Received, Response: TBytes;
  Ext: TTLSExtension;
  EchoIndex: Integer;
  N: LongInt;
begin
  Client := nil;
  Server := nil;
  ClientSide := nil;
  ServerSide := nil;
  ClientRecorder := nil;
  Recorder := nil;
  try
    Client := TTLS12Client.Create;
    case ACredentials of
      ckRSA: Server := ServerWithRSACertificate;
      ckECDSA384: Server := ServerWithP384ECDSACertificate;
    else
      Server := ServerWithECDSACertificate;
    end;

    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := AServerName;
    Options.CipherSuites := SingleSuiteList(ASuite);
    Options.ExtendedMasterSecret := AOfferExtendedMasterSecret;
    Options.RenegotiationInfo := AOfferRenegotiationInfo;
    Options.RenegotiationInfoData := nil;
    Options.EmptyRenegotiationInfoSCSV := AOfferRenegotiationInfoSCSV;
    Client.Options := Options;

    NewMemoryTransportPair(ClientSide, ServerSide);
    ClientRecorder := TRecordingTLSTransport.Create(ClientSide);
    Recorder := TRecordingTLSTransport.Create(ServerSide);
    RunHandshakeOverTransports(Client, Server, ClientSide, ClientRecorder,
      Recorder);

    AssertTrue('client completed the handshake', Client.HandshakeDone);
    AssertTrue('server completed the handshake', Server.HandshakeDone);
    AssertEquals('the client negotiated the suite it offered', Integer(ASuite),
      Integer(Client.CipherSuite));
    AssertEquals('the server negotiated the same suite', Integer(ASuite),
      Integer(Server.CipherSuite));
    {The secure-renegotiation signal travels as a signalling suite and is
      never a negotiated one (RFC 5746, 3.6).}
    AssertFalse('the SCSV signalling value is never negotiated',
      Client.CipherSuite = TLSCipherEmptyRenegotiationInfoSCSV);

    { --- the offer as the client wrote it --- }
    ClientMessages := PlaintextHandshakeMessages(ClientRecorder.Written);
    AssertEquals('the client sent two plaintext handshake messages', 2,
      Integer(Length(ClientMessages)));
    if Length(ClientMessages) > 0 then
    begin
      AssertTrue('first client message is ClientHello',
        ClientMessages[0].MsgType = htClientHello);
      Offer := ParseTLS12ClientHello(ClientMessages[0].Body);
      AssertEquals('the ClientHello carries the SNI host the test asked for',
        AServerName, Offer.ServerName);
      AssertEquals('server_name is offered exactly when a host is named',
        AServerName <> '',
        FindTLSExtension(Offer.Extensions, TLSExtServerName, Ext));
      AssertEquals('extended_master_secret is offered as asked',
        AOfferExtendedMasterSecret,
        FindTLSExtension(Offer.Extensions, TLSExtExtendedMasterSecret, Ext));
      AssertEquals('renegotiation_info is offered as asked',
        AOfferRenegotiationInfo,
        FindTLSExtension(Offer.Extensions, TLSExtRenegotiationInfo, Ext));
      AssertEquals('the RI SCSV signal is offered as asked',
        AOfferRenegotiationInfoSCSV, Offer.EmptyRenegotiationInfoSCSV);
      {The suite list is the suite under test plus the SCSV signal when the
        test asked for one; the server must still pick the real suite.}
      AssertEquals('the offer is the suite under test plus the RI signal',
        1 + Integer(AOfferRenegotiationInfoSCSV),
        Integer(Length(Offer.CipherSuites)));
      {A first handshake has nothing to renegotiate and an EMS extension
        carries no data (RFC 5746, 3.4; RFC 7627, 5.2).}
      if FindTLSExtension(Offer.Extensions, TLSExtRenegotiationInfo, Ext) then
        AssertTrue('the offered RI carries an empty renegotiated_connection',
          BytesEqual(B1(0), Ext.Data));
      if FindTLSExtension(Offer.Extensions, TLSExtExtendedMasterSecret, Ext) then
        AssertEquals('the offered EMS extension carries no data', 0,
          Integer(Length(Ext.Data)));
    end;

    { --- the echoes as the server sent them --- }
    Messages := PlaintextHandshakeMessages(Recorder.Written);
    AssertEquals('four plaintext handshake messages', 4,
      Integer(Length(Messages)));
    if Length(Messages) > 0 then
    begin
      AssertTrue('first server message is ServerHello',
        Messages[0].MsgType = htServerHello);
      Hello := ParseTLS12ServerHello(Messages[0].Body);
      AssertEquals('ServerHello negotiates TLS 1.2', Integer(TLS12Version),
        Integer(Hello.Version));
      AssertEquals('a full handshake carries an empty session_id', 0,
        Integer(Length(Hello.SessionID)));
      AssertEquals('the negotiated compression method is null', 0,
        Integer(Hello.CompressionMethod));
      AssertEquals('SNI is acknowledged as expected',
        AExpectServerNameAcknowledged, Hello.ServerNameAcknowledged);
      AssertEquals('extended_master_secret is echoed as expected',
        AExpectExtendedMasterSecret, Hello.ExtendedMasterSecret);
      AssertEquals('renegotiation_info is echoed as expected',
        AExpectRenegotiationInfo, Hello.RenegotiationInfo);
      {The echo follows the offer: RI comes from the extension or from the SCSV
        signal, EMS and server_name only from their own extensions
        (RFC 5746, 3.4/3.6; RFC 7627, 5.2; RFC 6066, 3).}
      AssertEquals('RI is echoed whenever the client signalled it',
        AOfferRenegotiationInfo or AOfferRenegotiationInfoSCSV,
        Hello.RenegotiationInfo);
      AssertEquals('EMS is echoed only when it was offered',
        AOfferExtendedMasterSecret, Hello.ExtendedMasterSecret);
      AssertEquals('SNI is acknowledged only when a host was named',
        AServerName <> '', Hello.ServerNameAcknowledged);

      AssertEquals('ServerHello carries exactly the negotiated extensions',
        Integer(AExpectServerNameAcknowledged)
          + Integer(AExpectExtendedMasterSecret)
          + Integer(AExpectRenegotiationInfo),
        Integer(Length(Hello.Extensions)));
      AssertEquals('server_name is echoed once',
        Integer(AExpectServerNameAcknowledged),
        CountExtensions(Hello.Extensions, TLSExtServerName));
      AssertEquals('extended_master_secret is echoed once',
        Integer(AExpectExtendedMasterSecret),
        CountExtensions(Hello.Extensions, TLSExtExtendedMasterSecret));
      AssertEquals('renegotiation_info is echoed once',
        Integer(AExpectRenegotiationInfo),
        CountExtensions(Hello.Extensions, TLSExtRenegotiationInfo));

      {The echoes are the empty extensions the RFCs prescribe, in the order the
        client offered them (RFC 6066, 3; RFC 7627, 5.2; RFC 5746, 3.4).}
      EchoIndex := 0;
      if AExpectServerNameAcknowledged then
      begin
        Ext := ExtensionAtIndex(Hello.Extensions, EchoIndex);
        AssertEquals('server_name is echoed first',
          Integer(TLSExtServerName), Integer(Ext.ExtType));
        {RFC 6066, 3: the ack is an empty server_name extension — either zero
         extension_data, which this library emits, or the empty ServerNameList
         a peer may send, a 2-byte server_name_list length of 0. Either way it
         must name no host.}
        AssertTrue('the server_name echo names no host',
          (Length(Ext.Data) = 0) or
          BytesEqual(Cat(B1(0), B1(0)), Ext.Data));
        Inc(EchoIndex);
      end;
      if AExpectExtendedMasterSecret then
      begin
        Ext := ExtensionAtIndex(Hello.Extensions, EchoIndex);
        AssertEquals('extended_master_secret follows server_name',
          Integer(TLSExtExtendedMasterSecret), Integer(Ext.ExtType));
        AssertEquals('the EMS echo carries no extension_data', 0,
          Integer(Length(Ext.Data)));
        Inc(EchoIndex);
      end;
      if AExpectRenegotiationInfo then
      begin
        Ext := ExtensionAtIndex(Hello.Extensions, EchoIndex);
        AssertEquals('renegotiation_info follows the other echoes',
          Integer(TLSExtRenegotiationInfo), Integer(Ext.ExtType));
        AssertTrue('the RI echo is an empty renegotiated_connection',
          BytesEqual(B1(0), Ext.Data));
        AssertEquals('the parsed renegotiated_connection is empty', 0,
          Integer(Length(Hello.RenegotiationInfoData)));
      end;
    end;

    {Application data in both directions, over the keys the announced
      derivation produced.}
    Request := StrBytes('GET /ext HTTP/1.0'#13#10#13#10);
    Client.Send(Request);
    SetLength(Received, Length(Request));
    N := Server.Recv(Received[0], Length(Request));
    AssertEquals('server received the request', Length(Request), N);
    AssertTrue('the request survives the negotiated keys',
      BytesEqual(Request, Received));

    Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'extensions');
    Server.Send(Reply);
    SetLength(Response, Length(Reply));
    N := Client.Recv(Response[0], Length(Reply));
    AssertEquals('client received the reply', Length(Reply), N);
    AssertTrue('the reply survives the negotiated keys',
      BytesEqual(Reply, Response));

    {Normal closure: the server's close_notify ends the client's stream
      (RFC 5246, 6.2.3/7.2.1).}
    Server.Shutdown;
    N := Client.Recv(Response[0], 1);
    AssertEquals('server close_notify ends the client stream', 0, N);
    Client.Close;
  finally
    {The client and the server keep an interface to their transport, and each
      recorder keeps one to the endpoint it wraps: everything the handshake
      referenced goes before the endpoints it wrapped.}
    Client.Free;
    Server.Free;
    ClientRecorder.Free;
    Recorder.Free;
    ClientSide.Free;
    ServerSide.Free;
  end;
end;

{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (IANA 0xC02B) with the client's full
  security-extension offer: SNI, extended_master_secret and renegotiation_info.
  The ServerHello must acknowledge the name, echo extension 23 — without that
  echo an RFC 7627 client has to abort the handshake (5.3) — and echo an empty
  renegotiated_connection. The handshake completing is the proof that the
  session-hash master-secret derivation ran on both sides.}
procedure TTLS12ServerTests.TestHandshakeNegotiatesSNIEMSAndRI;
begin
  RunSecurityExtensionsHandshakeRoundTrip(
    TLSCipherECDHE_ECDSA_AES128GCM_SHA256, ckECDSA256, 'localhost',
    True, True, False, True, True, True);
end;

{TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 (IANA 0x009F) with extended_master_secret
  offered but no renegotiation signal of any kind: the ServerHello echoes EMS
  and SNI and carries no renegotiation_info, so a client that never signalled
  secure renegotiation never receives an echo it did not ask for (RFC 5746,
  3.4). The DHE premaster secret goes through the same session-hash derivation
  as an ECDHE one does (RFC 7627, 5.2 applies to the exchange, not to the key
  exchange algorithm).}
procedure TTLS12ServerTests.TestHandshakeNegotiatesEMSOnDHEWithoutRenegotiation;
begin
  RunSecurityExtensionsHandshakeRoundTrip(
    TLSCipherDHE_RSA_AES256GCM_SHA384, ckRSA, 'localhost',
    True, False, False, True, True, False);
end;

{TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (IANA 0xC02F) where secure
  renegotiation is signalled only by TLS_EMPTY_RENEGOTIATION_INFO_SCSV and EMS
  is not offered: the server answers the SCSV signal with an empty
  renegotiation_info extension (RFC 5746, 3.6) while the signalling suite
  itself is never negotiated, and the classic RFC 5246, 6.3 master secret is
  used.}
procedure TTLS12ServerTests.TestHandshakeEchoesRenegotiationInfoFromSCSVOnly;
begin
  RunSecurityExtensionsHandshakeRoundTrip(
    TLSCipherECDHE_RSA_AES128GCM_SHA256, ckRSA, 'localhost',
    False, False, True, True, False, True);
end;

{TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (IANA 0xCCA8) with no security
  extension offered at all: the ServerHello carries no extensions, RI is not
  echoed, and the session still completes on the RFC 5246, 6.3 master secret —
  the absence of the extensions must not break the handshake, and a server must
  not invent echoes.}
procedure TTLS12ServerTests.TestHandshakeWithoutSNIEMSAndRenegotiation;
begin
  RunSecurityExtensionsHandshakeRoundTrip(
    TLSCipherECDHE_RSA_CHACHA20POLY1305_SHA256, ckRSA, '',
    False, False, False, False, False, False);
end;

{RFC 6066, 3: a server that understands server_name answers with the empty
  extension. Stage S2 has no virtual-host routing, so a host the certificate
  does not name is acknowledged exactly like one it does — the ack proves the
  ServerNameList was parsed, not that the name was matched.}
procedure TTLS12ServerTests.TestHandshakeAcknowledgesSNIForAnyHostName;
begin
  RunSecurityExtensionsHandshakeRoundTrip(
    TLSCipherECDHE_ECDSA_AES256GCM_SHA384, ckECDSA256, 'example.test',
    True, True, False, True, True, True);
end;

{ ==================================================================== }
{ Heap neutrality of a complete server session (task 22, `make leaktest`) }
{ ==================================================================== }

{$ifdef TLS_HEAPTRACE}
const
  { The leak bound. Everything a session takes - the ephemeral (EC)DHE pair,
    the transcript, the master secret and the write keys, the record buffers,
    the certificate chain and the transports - is freed before the cycle
    returns, so a pass that frees everything measures a delta of exactly
    zero. A single retained object is far above this bound: a 1024-bit RSA
    key alone holds about 1.7 KB and a P-256 key wrapper about 5.6 KB. }
  LEAK_BOUND = 2048;

{ Bytes currently held by the heap, read straight from the RTL heap status.
  Deliberately not heaptrc's DumpHeap: DumpHeap walks every block heaptrc has
  ever handed out, freed ones included, and dereferences their headers. Once
  the memory manager returns a freed page to the OS - a handshake allocates
  multi-kilobyte record and big-integer buffers - those headers are gone and
  the walk faults under FPC 3.2.2. The heap status is a counter, safe to read
  at any time. The same helper tests/test_privkey.pas uses. }
function HeapUsedBytes: PtrUInt;
var
  status: TFPCHeapStatus;
begin
  status := GetFPCHeapStatus;
  Result := status.CurrHeapUsed;
end;
{$endif TLS_HEAPTRACE}

{ One full session between an already configured AServer and AClient: the
  handshake over paired memory transports, application data in both
  directions and a protected close_notify. Nothing is asserted here - an
  assertion's message string would be retained by the test framework and read
  as heap growth in the next round - so a protocol failure raises instead.
  The transport pair is handed back instead of freed: both endpoints keep an
  interface to their end of it, so the caller frees it after the endpoints
  (freeing it here would leave a dangling interface behind). }
procedure RunServerSession(AClient: TTLS12Client; AServer: TTLS12Server;
  out AClientSide, AServerSide: TMemoryTLSTransport);
var
  ClientSide, ServerSide: TMemoryTLSTransport;
  Request, Reply, Got: TBytes;
  N, Off: LongInt;
begin
  AClientSide := nil;
  AServerSide := nil;
  Request := StrBytes('GET /leak HTTP/1.0'#13#10#13#10);
  Reply := StrBytes('HTTP/1.0 200 OK'#13#10#13#10'ok');

  RunInMemoryHandshake(AClient, AServer, ClientSide, ServerSide);
  if not AServer.HandshakeDone then
    raise ETLS12Error.Create('the server did not complete the handshake');

  {Application data client -> server.}
  AClient.Send(Request);
  SetLength(Got, Length(Request));
  Off := 0;
  while Off < Length(Request) do
  begin
    N := AServer.Recv(Got[Off], Length(Request) - Off);
    if N <= 0 then
      raise ETLS12Error.Create('the server stalled while receiving');
    Inc(Off, N);
  end;
  if not BytesEqual(Got, Request) then
    raise ETLS12Error.Create('the server received mangled application data');

  {Application data server -> client.}
  AServer.Send(Reply);
  SetLength(Got, Length(Reply));
  Off := 0;
  while Off < Length(Reply) do
  begin
    N := AClient.Recv(Got[Off], Length(Reply) - Off);
    if N <= 0 then
      raise ETLS12Error.Create('the client stalled while receiving');
    Inc(Off, N);
  end;
  if not BytesEqual(Got, Reply) then
    raise ETLS12Error.Create('the client received mangled application data');

  {Shutdown writes the protected close_notify and drops the server's
    transport reference; the client saw the end of the stream, so the session
    is over. The transports themselves are freed by the caller, after the
    endpoints that still hold their interface.}
  AServer.Shutdown;
  N := AClient.Recv(Got[0], 1);
  if N <> 0 then
    raise ETLS12Error.Create('the server close_notify did not end the stream');
  AClient.Close;

  AClientSide := ClientSide;
  AServerSide := ServerSide;
end;

{ One pass over the server paths, freeing everything it takes before it
  returns: an ECDHE_RSA session (including the RSA key and its self-signed
  certificate), an ECDHE_ECDSA session (including the P-256 key), and a
  refused handshake, whose fatal alert and abandoned state must be released
  as well. This is the unit of work the heap-neutrality check measures. }
procedure ServerHandshakeCycle;
var
  Server: TTLS12Server;
  Client: TTLS12Client;
  Key: TRSAKey;
  ECKey: TECPrivateKey;
  Chain: TTLSCertificateEntries;
  Options: TTLSClientHelloOptions;
  Scripted: TScriptedTLSTransport;
  ClientSide, ServerSide: TMemoryTLSTransport;
  Refused: Boolean;
begin
  Key := TRSAKey.Create;
  Server := nil;
  Client := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    {A 1024-bit key keeps the cycle fast; the same size the handshake tests
      use, and enough for an RSA PKCS#1 v1.5 SHA-256 ServerKeyExchange
      signature.}
    Key.Generate(1024);
    SetLength(Chain, 1);
    Chain[0].Data := BuildSelfSignedCertificate(Key,
      MakeCertSpec('localhost', 'localhost', False));
    Server := TTLS12Server.Create;
    Server.SetRSACredentials(Chain, Key);
    Key := nil;   {the server owns the key now}

    Client := TTLS12Client.Create;
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    {Both suites are offered; each server picks the one its certificate can
      authenticate.}
    Options.CipherSuites := SuiteList([TLSCipherECDHE_RSA_AES128GCM_SHA256,
      TLSCipherECDHE_ECDSA_AES128GCM_SHA256]);
    Client.Options := Options;

    RunServerSession(Client, Server, ClientSide, ServerSide);
  finally
    {The endpoints hold an interface to their transport, so they go first and
      the pair is freed after them (RunServerSession handed it back).}
    Server.Free;
    Client.Free;
    ClientSide.Free;
    ServerSide.Free;
    Key.Free;
  end;

  { --- The same handshake authenticated by an ECDSA certificate --- }
  ECKey := NewP256Key;
  Server := nil;
  Client := nil;
  ClientSide := nil;
  ServerSide := nil;
  try
    SetLength(Chain, 1);
    Chain[0].Data := BuildSelfSignedCertificate(ECKey,
      MakeCertSpec('localhost', 'localhost', False));
    Server := TTLS12Server.Create;
    Server.SetECDSACredentials(Chain, ECKey);
    ECKey := nil;   {the server owns the key now}

    Client := TTLS12Client.Create;
    Options := DefaultTLS12ClientHelloOptions;
    Options.ServerName := 'localhost';
    Options.CipherSuites := SuiteList([TLSCipherECDHE_RSA_AES128GCM_SHA256,
      TLSCipherECDHE_ECDSA_AES128GCM_SHA256]);
    Client.Options := Options;

    RunServerSession(Client, Server, ClientSide, ServerSide);
  finally
    Server.Free;
    Client.Free;
    ClientSide.Free;
    ServerSide.Free;
    ECKey.Free;
  end;

  { --- A refused handshake: the alert and the abandoned state --- }
  ECKey := NewP256Key;
  Server := nil;
  Scripted := nil;
  try
    SetLength(Chain, 1);
    {The refusal happens before the certificate contents matter: only a
      non-empty chain is needed.}
    Chain[0].Data := SeqBytes(16, $30);
    Server := TTLS12Server.Create;
    Server.SetECDSACredentials(Chain, ECKey);
    ECKey := nil;

    {A record header that promises a complete ClientHello (RFC 5246, 6.2.1)
      while the peer stops inside the fragment.}
    Scripted := TScriptedTLSTransport.Create;
    Scripted.Preload(Copy(EncodeTLSRecord(ctHandshake,
      BuildTLS12ClientHello(DefaultTLS12ClientHelloOptions)), 0, 12));
    Refused := False;
    try
      Server.Accept(Scripted);
    except
      on E: ETLS12Error do
        Refused := True;   {the expected refusal}
    end;
    if not Refused then
      raise ETLS12Error.Create('a truncated ClientHello was accepted');
  finally
    {The server keeps the interface of the transport it last worked with, so
      it goes first.}
    Server.Free;
    Scripted.Free;
    ECKey.Free;
  end;
end;

{ Heap neutrality of the server paths: every key, certificate, ephemeral key
  pair, session key, transcript, record buffer and transport a session builds
  must be released by the time the cycle returns. Under `make leaktest`
  (-gh -dTLS_HEAPTRACE) the heap in use is measured around each pass, so a
  retained object shows up as kilobytes of live memory above the bound; a
  pass that frees everything measures no growth at all. Without heap tracing
  there is nothing to measure, but the cycle still runs so the paths stay
  exercised. }
procedure TTLS12ServerTests.TestHandshakeNoLeak;
{$ifdef TLS_HEAPTRACE}
var
  before, after: PtrUInt;
  i: Integer;
{$endif}
begin
  {Warm-up pass first: one-time allocations (big-integer pools, curve
    constants, the RNG state) must happen before the baseline is taken.}
  ServerHandshakeCycle;

{$ifdef TLS_HEAPTRACE}
  for i := 1 to 2 do
  begin
    before := HeapUsedBytes;
    ServerHandshakeCycle;
    after := HeapUsedBytes;
    AssertTrue('no heap growth from a full server handshake cycle',
      Int64(after) - Int64(before) < LEAK_BOUND);
  end;
{$else}
  {Not built with heap tracing: nothing to measure here, the check runs under
    `make leaktest`.}
{$endif}
end;

initialization
  RegisterTest(TTLS12ServerTests);

end.
