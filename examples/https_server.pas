{ SPDX-License-Identifier: Apache-2.0 }
program https_server;
{ Minimal OpenSSL-free HTTPS server (layer 4, task 24 —
  docs/tasks/24-server-socket.md).

  Answers a fixed GET over TLS 1.2 and TLS 1.3 using the pure-Pascal TLS
  stack, mirroring examples/https_client.pas:
    TTLSTCPServerListener + TTLSServerSession (tls.tlsserversocket)
      -> tls.tls13server, with tls.tls12server as the TLS 1.2 fallback.
  No FPC `openssl`/`opensslsockets` unit and no libssl/libcrypto is used.

  Usage:
    https_server <certfile> <keyfile> [port] [path]
    https_server tests/fixtures/srv_rsa_selfsigned.pem \
      tests/fixtures/srv_rsa_pkcs8.key 8443 /

  Certificate file: a PEM chain (leaf first, then intermediates) or a single
  DER certificate. Key file: PEM ("RSA PRIVATE KEY" PKCS#1, "PRIVATE KEY"
  PKCS#8, "EC PRIVATE KEY" SEC1) or the matching bare DER, read by
  tls.privkey; an encrypted key is refused, never decrypted.

  Options:
    --bind <addr>     bind address, default 0.0.0.0
    --host <name>     expected SNI host name (routing hint; '' serves any host)
    --alpn <id>       advertise an ALPN protocol id (repeatable; advertised
                      only, never enforced)
    --tls13-only      refuse a ClientHello that does not offer TLS 1.3
    --once            serve one connection and exit
    --timeout <ms>    readiness bound for one connection, default 10000

  A handshake failure is reported and the connection is closed; the listener
  keeps serving. Threading is deliberately single-threaded — concurrency is a
  host concern (docs/plan-server.md, stage S4). Key material is read through
  tls.privkey and handed to the sessions as objects; this program never writes
  a key back out and never logs it. }

{$mode objfpc}{$H+}

uses
  SysUtils, Classes, ssockets,
  tls.asn1, tls.x509, tls.rsa, tls.ec, tls.privkey, tls.tls12,
  tls.tlsserversocket;

const
  PEMCertHeader = '-----BEGIN CERTIFICATE-----';
  PEMCertFooter = '-----END CERTIFICATE-----';
  PEMKeyMarker = '-----BEGIN';

  { Files the server is configured from are small; anything bigger is a
    mistake (or an attack on the demo), so it is refused rather than read. }
  ServerFileMaxBytes = 1024 * 1024;

  { A GET request of the fixed demo endpoint fits in one record; more is
    refused rather than buffered. }
  RequestMaxBytes = 16384;

var
  CertFile: string = '';
  KeyFile: string = '';
  Port: Word = 8443;
  Path: string = '/';
  BindHost: string = '0.0.0.0';
  SNIHost: string = '';
  ALPN: TTLSProtocolIDs = nil;
  TLS13Only: Boolean = False;
  ServeOnce: Boolean = False;
  TimeoutMs: LongInt = TLSServerSocketDefaultTimeoutMs;
  Config: TTTLSServerConfig;

procedure Usage;
begin
  WriteLn(ErrOutput,
    'usage: https_server <certfile> <keyfile> [port] [path]'
    + ' [--bind <addr>] [--host <name>] [--alpn <id>] [--tls13-only]'
    + ' [--once] [--timeout <ms>]');
  Halt(2);
end;

procedure ParseArgs;
var
  I: Integer;
  Arg, Value: string;
  Positional: Integer;

  { Reads the value that follows an option flag; a flag without a value is a
    usage error, not a silently defaulted configuration field. }
  function NeedValue: string;
  begin
    if I >= ParamCount then
      Usage;
    Inc(I);
    Result := ParamStr(I);
    if Result = '' then
      Usage;
  end;

begin
  Positional := 0;
  I := 1;
  while I <= ParamCount do
  begin
    Arg := ParamStr(I);
    if Arg = '--bind' then
      BindHost := NeedValue
    else if Arg = '--host' then
      SNIHost := NeedValue
    else if Arg = '--alpn' then
    begin
      Value := NeedValue;
      SetLength(ALPN, Length(ALPN) + 1);
      ALPN[High(ALPN)] := Value;
    end
    else if Arg = '--tls13-only' then
      TLS13Only := True
    else if Arg = '--once' then
      ServeOnce := True
    else if Arg = '--timeout' then
      TimeoutMs := StrToIntDef(NeedValue, TLSServerSocketDefaultTimeoutMs)
    else
    begin
      Inc(Positional);
      case Positional of
        1: CertFile := Arg;
        2: KeyFile := Arg;
        3: Port := StrToIntDef(Arg, 8443);
        4: Path := Arg;
      else
        Usage;
      end;
    end;
    Inc(I);
  end;
  if (CertFile = '') or (KeyFile = '') then
    Usage;
end;

{ --- Configuration files --------------------------------------------------- }

function BytesToText(const ABytes: TBytes): RawByteString;
begin
  SetString(Result, PAnsiChar(@ABytes[0]), Length(ABytes));
end;

function TextToBytes(const AText: RawByteString): TBytes;
begin
  Result := nil;
  SetLength(Result, Length(AText));
  if Length(AText) > 0 then
    Move(AText[1], Result[0], Length(AText));
end;

{ Reads a whole file into memory, refusing an oversized one. }
function ReadFileBytes(const APath: string): TBytes;
var
  FS: TFileStream;
  Size: Int64;
begin
  Result := nil;
  if not FileExists(APath) then
    raise ETLSServerSocketError.Create('file not found: ' + APath);
  FS := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    Size := FS.Size;
    if Size > ServerFileMaxBytes then
      raise ETLSServerSocketError.CreateFmt(
        'file %s is %d bytes, above the %d byte limit',
        [APath, Size, ServerFileMaxBytes]);
    SetLength(Result, LongInt(Size));
    if Size > 0 then
      FS.Read(Result[0], LongInt(Size));
  finally
    FS.Free;
  end;
end;

{ Value of one base64 character (RFC 4648, 4), -1 when it is not in the
  alphabet. }
function Base64CharValue(AChar: Char): Integer;
begin
  if (AChar >= 'A') and (AChar <= 'Z') then
    Exit(Integer(Ord(AChar) - Ord('A')))
  else if (AChar >= 'a') and (AChar <= 'z') then
    Exit(Integer(Ord(AChar) - Ord('a') + 26))
  else if (AChar >= '0') and (AChar <= '9') then
    Exit(Integer(Ord(AChar) - Ord('0') + 52))
  else if AChar = '+' then
    Exit(62)
  else if AChar = '/' then
    Exit(63);
  Result := -1;
end;

{ Decodes base64 text into bytes: whitespace is ignored, padding ('=') ends
  the data, and any other character is refused rather than skipped, so a
  corrupted block never yields DER that a later parser misreads as a
  certificate. }
function Base64Decode(const AText: RawByteString): TBytes;
var
  Clean: RawByteString;
  V: array[0..3] of Integer;
  I, J, K, Bits: LongInt;
  Ch: Char;
begin
  Result := nil;
  Clean := '';
  for I := 1 to Length(AText) do
  begin
    Ch := AText[I];
    if (Ch = #13) or (Ch = #10) or (Ch = ' ') or (Ch = #9) then
      Continue;
    if Ch = '=' then
      Break;
    if Base64CharValue(Ch) < 0 then
      raise ETLSServerSocketError.CreateFmt(
        'PEM certificate: invalid base64 character "%s"', [Ch]);
    Clean := Clean + Ch;
  end;
  if Length(Clean) = 0 then
    raise ETLSServerSocketError.Create('PEM certificate: empty base64 block');
  if Length(Clean) mod 4 = 1 then
    raise ETLSServerSocketError.Create(
      'PEM certificate: truncated base64 block (one trailing character)');

  { Unpadded blocks (len mod 4 = 2 or 3) carry the last 1 or 2 bytes, so the
    buffer must cover the ceil(len/4) quartets, not only whole ones. }
  SetLength(Result, ((Length(Clean) + 3) div 4) * 3);
  I := 1;
  J := 0;
  while I <= Length(Clean) do
  begin
    V[0] := 0; V[1] := 0; V[2] := 0; V[3] := 0;
    K := 0;
    while (K < 4) and (I <= Length(Clean)) do
    begin
      V[K] := Base64CharValue(Clean[I]);
      Inc(I);
      Inc(K);
    end;
    Bits := (V[0] shl 18) or (V[1] shl 12) or (V[2] shl 6) or V[3];
    if K >= 2 then
      begin Result[J] := (Bits shr 16) and $FF; Inc(J); end;
    if K >= 3 then
      begin Result[J] := (Bits shr 8) and $FF; Inc(J); end;
    if K >= 4 then
      begin Result[J] := Bits and $FF; Inc(J); end;
  end;
  SetLength(Result, J);
end;

{ Parses ADER as an X.509 certificate and appends it to AEntries. tls.x509 is
  the validator: a malformed certificate is refused here, before a handshake
  could ever send it. }
procedure AppendCertificate(const ADER: TBytes; var AEntries:
  TTLSCertificateEntries; AIndex: Integer; const APath: string);
var
  Cert: TX509Cert;
begin
  if Length(ADER) = 0 then
    raise ETLSServerSocketError.CreateFmt(
      'certificate %d in %s is empty', [AIndex, APath]);
  try
    Cert := ParseCertificate(ADER);
  except
    on E: EASN1Error do
      raise ETLSServerSocketError.CreateFmt(
        'certificate %d in %s is malformed: %s', [AIndex, APath, E.Message]);
  end;
  Cert.Free;
  SetLength(AEntries, Length(AEntries) + 1);
  AEntries[High(AEntries)].Data := ADER;
end;

{ Reads the certificate chain from a PEM file (several
  -----BEGIN CERTIFICATE----- blocks, leaf first) or from a file holding one
  bare DER certificate. }
function LoadCertificateChain(const APath: string): TTLSCertificateEntries;
var
  Raw: TBytes;
  Text: RawByteString;
  Line, Block: RawByteString;
  InBlock: Boolean;
  Count: Integer;
  I, Start, J: LongInt;
begin
  Result := nil;
  Raw := ReadFileBytes(APath);
  Text := BytesToText(Raw);
  if Pos(PEMCertHeader, Text) = 0 then
  begin
    { No PEM marker: the file is a single DER certificate. }
    AppendCertificate(Raw, Result, 1, APath);
    Exit;
  end;

  InBlock := False;
  Block := '';
  Count := 0;
  I := 1;
  while I <= Length(Text) do
  begin
    Start := I;
    J := I;
    while (J <= Length(Text)) and (Text[J] <> #10) do
      Inc(J);
    Line := Copy(Text, Start, J - Start);
    { A CRLF file leaves the #13 at the end of the line; PEM markers are
      compared exactly, so it must go. }
    if (Length(Line) > 0) and (Line[Length(Line)] = #13) then
      SetLength(Line, Length(Line) - 1);
    I := J + 1;

    if Line = PEMCertHeader then
    begin
      if InBlock then
        raise ETLSServerSocketError.Create(
          'certificate file ' + APath + ': PEM block opened twice');
      InBlock := True;
      Block := '';
    end
    else if Line = PEMCertFooter then
    begin
      if not InBlock then
        raise ETLSServerSocketError.Create(
          'certificate file ' + APath + ': PEM footer without a header');
      Inc(Count);
      AppendCertificate(Base64Decode(Block), Result, Count, APath);
      InBlock := False;
    end
    else if InBlock then
      Block := Block + Line;
  end;
  if InBlock then
    raise ETLSServerSocketError.Create(
      'certificate file ' + APath + ': unterminated PEM block');
  if Count = 0 then
    raise ETLSServerSocketError.Create(
      'certificate file ' + APath + ': no certificate found');
end;

{ Routes one key blob to the parser of its format and stores the resulting key
  in AConfig. PKCS#8 unwraps to PKCS#1 or SEC1, so the recursion is one level
  deep at most. An encrypted key is refused, never decrypted. }
procedure ApplyKeyBlob(const ABlob: TKeyBlob; var AConfig: TTTLSServerConfig;
  const APath: string);
var
  Inner: TKeyBlob;
  Curve: TECCurve;
  Pair: TECKeypair;
begin
  case ABlob.Format of
    pfPKCS1:
      AConfig.RSAKey := ParsePKCS1PrivateKey(ABlob.DER);
    pfSEC1:
      begin
        Pair := ParseSEC1ECPrivateKey(ABlob.DER, Curve);
        { TECPrivateKey takes ownership of the curve and the key pair. }
        AConfig.ECKey := TECPrivateKey.Create(Curve, Pair);
      end;
    pfPKCS8:
      begin
        Inner := ParsePKCS8PrivateKey(ABlob.DER);
        ApplyKeyBlob(Inner, AConfig, APath);
      end;
  else
    raise ETLSServerSocketError.CreateFmt(
      'key file %s: %s is not supported (encrypted keys are never decrypted)',
      [APath, PrivateKeyFormatName(ABlob.Format)]);
  end;
end;

{ Reads the private key from a PEM or bare DER file through tls.privkey. When
  a file holds several key blocks tls.privkey picks the first one. }
procedure LoadServerKey(const APath: string; var AConfig: TTTLSServerConfig);
var
  Raw: TBytes;
  Blob: TKeyBlob;
begin
  Raw := ReadFileBytes(APath);
  if Pos(PEMKeyMarker, BytesToText(Raw)) > 0 then
    Blob := SplitPEMKey(BytesToText(Raw))
  else
    Blob := DetectDERKey(Raw);
  ApplyKeyBlob(Blob, AConfig, APath);
end;

{ --- Serving --------------------------------------------------------------- }

function VersionName(AVersion: TTLSServerNegotiatedVersion): string;
begin
  case AVersion of
    snvTLS13: Result := 'TLS 1.3';
    snvTLS12: Result := 'TLS 1.2';
  else
    Result := 'no handshake';
  end;
end;

{ The fixed answer of this demo endpoint: GET and HEAD get 200 (HEAD sends
  headers only), any other method gets 405. The body names the negotiated
  protocol so `openssl s_client -tls1_2` and `-tls1_3` show the difference. }
function BuildResponse(const ARequest: RawByteString;
  ASession: TTLSServerSession): RawByteString;
var
  Method, Target: RawByteString;
  Space: LongInt;
  Body, Headers: RawByteString;
begin
  Method := '';
  Target := '';
  Space := Pos(' ', ARequest);
  if Space > 0 then
  begin
    Method := Copy(ARequest, 1, Space - 1);
    Target := Copy(ARequest, Space + 1, Length(ARequest));
  end;

  if (Method = 'GET') or (Method = 'HEAD') then
    Headers := 'HTTP/1.0 200 OK'#13#10
  else
    Headers := 'HTTP/1.0 405 Method Not Allowed'#13#10
      + 'Allow: GET, HEAD'#13#10;

  Body := 'tls https_server demo'#13#10
    + 'method: ' + Method + #13#10
    + 'target: ' + Target + #13#10
    + 'path: ' + Path + #13#10
    + 'protocol: ' + VersionName(ASession.NegotiatedVersion) + #13#10
    + 'cipher: ' + TLSCipherSuiteName(ASession.CipherSuite) + #13#10
    + 'fallback: ' + BoolToStr(ASession.FallbackUsed, True) + #13#10;

  Result := Headers
    + 'Content-Type: text/plain; charset=utf-8'#13#10
    + 'Content-Length: ' + IntToStr(Length(Body)) + #13#10
    + 'Connection: close'#13#10
    + #13#10;
  if Method <> 'HEAD' then
    Result := Result + Body;
end;

{ One accepted connection: handshake, fixed GET answer, close_notify. The
  session owns the stream from the moment Accept is called and closes it on
  every failure path, so nothing is left half-open here. A failed handshake
  keeps the alert the layer-3 server wrote as the peer's only signal. }
procedure ServeConnection(AListener: TTLSTCPServerListener);
var
  Stream: TSocketStream;
  Session: TTLSServerSession;
  Buf: array[0..4095] of Byte;
  Chunk: TBytes;
  Request: RawByteString;
  N: LongInt;
begin
  Stream := AListener.AcceptConnection;
  if Stream = nil then
  begin
    WriteLn(ErrOutput, 'connection refused before the handshake');
    Exit;
  end;

  Session := nil;
  try
    Session := TTLSServerSession.Create(Config, TimeoutMs);
    Session.SupportsTLS12 := not TLS13Only;
    Session.Accept(Stream);   { takes ownership of Stream }
    WriteLn(ErrOutput, 'TLS established (',
      VersionName(Session.NegotiatedVersion), ', ',
      TLSCipherSuiteName(Session.CipherSuite), ')');

    { Read until the request headers end or the peer stops talking: Recv
      returns 0 on close_notify, EOF or an expired readiness wait. }
    Request := '';
    repeat
      N := Session.Recv(Buf[0], SizeOf(Buf));
      if N <= 0 then
        Break;
      SetLength(Chunk, N);
      Move(Buf[0], Chunk[0], N);
      Request := Request + BytesToText(Chunk);
      if (Length(Request) >= RequestMaxBytes)
        or (Pos(#13#10#13#10, Request) > 0) then
        Break;
    until False;

    Session.Send(TextToBytes(BuildResponse(Request, Session)));
    Session.Shutdown;
    WriteLn(ErrOutput, 'answered and closed');
  except
    on E: Exception do
    begin
      WriteLn(ErrOutput, 'connection failed: ', E.Message);
      if Session <> nil then
        Session.Close;   { idempotent; a failed Accept already released it }
      if ServeOnce then
        raise;
    end;
  end;
  if Session <> nil then
    Session.Free
  else
    Stream.Free;   { the session was never built, so the stream stays ours }
end;

procedure Run;
var
  Listener: TTLSTCPServerListener;
begin
  Config.Certificates := LoadCertificateChain(CertFile);
  LoadServerKey(KeyFile, Config);
  Config.Host := SNIHost;
  Config.ALPN := ALPN;
  ServerConfigValidate(Config);

  Listener := TTLSTCPServerListener.Create(BindHost, Port);
  try
    Listener.Open;
    WriteLn(ErrOutput, 'listening on ', BindHost, ':', Port, ' with ',
      CertFile, ' and ', KeyFile, ' (key algorithm ',
      ServerConfigKeyAlgorithm(Config), ', TLS 1.2 fallback=',
      BoolToStr(not TLS13Only, True), ')');
    repeat
      ServeConnection(Listener);
    until ServeOnce;
  finally
    Listener.Close;
    Listener.Free;
    { The configuration borrows the key objects; this program owns them. }
    if Config.RSAKey <> nil then
      Config.RSAKey.Free;
    if Config.ECKey <> nil then
      Config.ECKey.Free;
    ServerConfigClear(Config);
    ALPN := nil;
  end;
end;

begin
  ParseArgs;
  try
    Run;
  except
    on E: Exception do
    begin
      WriteLn(ErrOutput, 'error: ', E.Message);
      Halt(1);
    end;
  end;
end.
