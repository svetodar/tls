{ SPDX-License-Identifier: Apache-2.0 }
program https_server;
{ Minimal OpenSSL-free HTTPS server (layer 4, tasks 24 and 27 —
  docs/tasks/24-server-socket.md, docs/tasks/27-http-server.md).

  Answers real HTTP/1.1 requests over TLS 1.2 and TLS 1.3 using the
  pure-Pascal TLS stack, mirroring examples/https_client.pas:
    THTTPServer + an IHTTPHandler (tls.httpserver)
      -> TLS handshake and HTTP/1.1 framing handled by tls.httpserver,
         tls.httpcore and tls.tlsserversocket.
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
    --tls13-only      refused: the HTTP layer always allows the TLS 1.2
                      fallback (THTTPServerConfig has no fallback switch)
    --once            serve one request, then shut down
    --timeout <ms>    readiness bound for one connection, default 10000

  The server is thread-per-connection (THTTPServer): the accept loop never
  blocks on a slow client, a handshake failure only ends that connection
  (the layer-3 alert has already gone out) and the listener keeps serving,
  and a silent peer is reaped by --timeout. The handler below answers
  GET/HEAD with a short status body and echoes a POST body back; anything
  else gets 405. The path positional argument is echoed in the status body;
  routing itself is a host concern (docs/plan-server.md, stage S7). Key
  material is read through tls.privkey and handed to the server as objects;
  this program never writes a key back out and never logs it. }

{$mode objfpc}{$H+}

uses
  SysUtils, Classes,
  tls.asn1, tls.x509, tls.ec, tls.tls12, tls.privkey,
  tls.tlsserversocket, tls.httpcore, tls.httpserver;

const
  PEMCertHeader = '-----BEGIN CERTIFICATE-----';
  PEMCertFooter = '-----END CERTIFICATE-----';
  PEMKeyMarker = '-----BEGIN';

  { Files the server is configured from are small; anything bigger is a
    mistake (or an attack on the demo), so it is refused rather than read. }
  ServerFileMaxBytes = 1024 * 1024;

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
  { Set by the handler when it has seen the first request; polled by the
    main thread in --once mode. A plain flag is enough: the main thread only
    reads it to decide when to call THTTPServer.Stop, which joins the worker
    threads itself. }
  FirstRequestDone: Boolean = False;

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
  { THTTPServerConfig has no TLS-version switch: every session of the HTTP
    layer falls back to TLS 1.2 when the peer offers it. Refuse the flag
    loudly rather than advertise a restriction that is not enforced. }
  if TLS13Only then
    raise EHTTPServerError.Create(
      '--tls13-only is not supported by the HTTP server layer: the TLS 1.2 '
      + 'fallback is always allowed');
end;

{ --- Configuration files --------------------------------------------------- }

function BytesToText(const ABytes: TBytes): RawByteString;
begin
  SetString(Result, PAnsiChar(@ABytes[0]), Length(ABytes));
end;

function TextToBytes(const AText: string): TBytes;
var
  Len: Integer;
begin
  Result := nil;
  Len := Length(AText);
  if Len > 0 then
  begin
    SetLength(Result, Len);
    Move(AText[1], Result[0], Len);
  end;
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

{ --- The demo handler ------------------------------------------------------ }

{ The demo answer of this endpoint: GET gets 200 with a short status body,
  HEAD gets the same headers without a body, POST echoes the request body
  back, and any other method gets 405. The status body names the method, the
  target and the configured path; tls.httpcore has already enforced every
  protocol limit, so the handler only fills in a response. }
procedure DemoHandler(const ARequest: THTTPServerRequest;
  out AResponse: THTTPServerResponse);
var
  Body: string;
begin
  FirstRequestDone := True;
  WriteLn(ErrOutput, 'request: ', ARequest.Method, ' ', ARequest.Target);
  AResponse := Default(THTTPServerResponse);

  if (ARequest.Method = 'GET') or (ARequest.Method = 'HEAD') then
  begin
    AResponse.StatusCode := 200;
    AResponse.ReasonPhrase := 'OK';
    AResponse.Headers.SetOne('Content-Type', 'text/plain; charset=utf-8');
    if ARequest.Method = 'GET' then
    begin
      Body := 'tls https_server demo (task 27)' + #13#10
        + 'method: ' + ARequest.Method + #13#10
        + 'target: ' + ARequest.Target + #13#10
        + 'path: ' + Path + #13#10
        + 'version: ' + ARequest.Version + #13#10;
      AResponse.Body := TextToBytes(Body);
    end;
  end
  else if ARequest.Method = 'POST' then
  begin
    AResponse.StatusCode := 200;
    AResponse.ReasonPhrase := 'OK';
    AResponse.Headers.SetOne('Content-Type', 'application/octet-stream');
    AResponse.Body := ARequest.Body;   { echo the request body back }
  end
  else
  begin
    AResponse.StatusCode := 405;
    AResponse.ReasonPhrase := 'Method Not Allowed';
    AResponse.Headers.SetOne('Allow', 'GET, HEAD, POST');
  end;
end;

{ --- Serving --------------------------------------------------------------- }

procedure Run;
var
  HttpConfig: THTTPServerConfig;
  Server: THTTPServer;
begin
  HTTPServerConfigClear(HttpConfig);
  HttpConfig.TLS.Certificates := LoadCertificateChain(CertFile);
  LoadServerKey(KeyFile, HttpConfig.TLS);
  HttpConfig.TLS.Host := SNIHost;
  HttpConfig.TLS.ALPN := ALPN;
  HttpConfig.BindHost := BindHost;
  HttpConfig.Port := Port;
  HttpConfig.TimeoutMs := TimeoutMs;
  { Validates both halves (TLS through ServerConfigValidate, HTTP here)
    before any socket is opened. }
  HTTPServerConfigValidate(HttpConfig);

  Server := THTTPServer.Create(HttpConfig, HTTPHandler(@DemoHandler));
  try
    Server.Start;
    WriteLn(ErrOutput, 'listening on ', BindHost, ':', Port, ' with ',
      CertFile, ' and ', KeyFile, ' (key algorithm ',
      ServerConfigKeyAlgorithm(HttpConfig.TLS),
      ', TLS 1.2 fallback=True)');
    if ServeOnce then
    begin
      { One request, then shutdown: the handler sets the flag when it sees
        the request; Stop joins every worker, bounded by the connection
        TimeoutMs, so nothing outlives the process. }
      while Server.Listening and not FirstRequestDone do
        Sleep(20);
      Server.Stop;
    end
    else
      { Serve until the process ends (Ctrl+C behaves as before: the default
        handler terminates the program). }
      repeat
        Sleep(500);
      until False;
  finally
    Server.Stop;   { idempotent; safe on a server that never started }
    Server.Free;
    { The configuration borrows the key objects; this program owns them. }
    if HttpConfig.TLS.RSAKey <> nil then
      HttpConfig.TLS.RSAKey.Free;
    if HttpConfig.TLS.ECKey <> nil then
      HttpConfig.TLS.ECKey.Free;
    HTTPServerConfigClear(HttpConfig);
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
