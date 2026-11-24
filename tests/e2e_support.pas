{ SPDX-License-Identifier: Apache-2.0 }
unit e2e_support;
{ Shared helpers for the end-to-end tests (tests/test_tls12_e2e.pas,
  tests/test_tls13_e2e.pas and tests/test_tlssocket.pas).

  The e2e tests need a server certificate *and its private key*, plus a CA the
  client is told to trust. The private keys under tests/fixtures are
  git-ignored on purpose (`make fixtures` regenerates them), so a checkout
  cannot rely on them: either they are absent (the test silently skips) or they
  belong to another generation than the committed certificates (openssl then
  refuses to start s_server with "key values mismatch" and the test turns into
  an unexplained failure). TE2EPki removes that dependency: it generates a
  throwaway CA and a localhost leaf certificate with the openssl CLI into a
  private temporary directory, and deletes it again on destruction. The
  certificates the *library* tests parse and verify stay the committed
  fixtures; only the e2e tests, which need live key material, switch to the
  generated PKI.

  Also here: a self-signed X.509 certificate built with the DER builder of
  tls.asn1 and signed with a key imported through tls.privkey
  (BuildSelfSignedCertificate, task 21). It needs no openssl at all, so a
  server certificate can be produced from a key the library already holds —
  the same certificate the interop tests serve and the fixtures generator
  writes. It is a test helper, not library API.

  Also here: a bounded TCP connect. A hand-rolled retry loop over a blocking
  connect() can wait for the full SYN retransmission timeout on every attempt
  (tens of seconds on Windows), which is how a dead s_server used to hang the
  whole run instead of failing.

  Everything else here requires the openssl CLI; callers skip the test when
  OpenSSLAvailable returns False. A present but *failing* openssl raises, so a
  broken setup is never silently reported as a pass. }

{$mode objfpc}{$H+}

interface

uses
  SysUtils, Classes, Process, ssockets, Sockets,
  tls.ec, tls.rsa, tls.privkey;

type
  TE2EKeyKind = (ekRSA, ekEC);

  { A self-signed CA and a leaf certificate for AServerNames, signed by it.
    Owns a private temporary directory with the generated PEM files. }
  TE2EPki = class
  private
    FDir: string;
    FCaCertPath: string;
    FCaKeyPath: string;
    FCertPath: string;
    FKeyPath: string;
    procedure RunOpenSSL(AArgs: TStrings; const AWhat: string);
    procedure Generate(AKind: TE2EKeyKind; const ACommonName,
      AServerNames: string);
  public
    { AKind selects the key type of both the CA and the leaf; AServerNames is
      a comma separated list of DNS names for subjectAltName, the first one is
      also the subject CN. Raises when openssl cannot produce the files. }
    constructor Create(AKind: TE2EKeyKind; const ACommonName,
      AServerNames: string);
    destructor Destroy; override;
    property CaCertPath: string read FCaCertPath;
    property CertPath: string read FCertPath;
    property KeyPath: string read FKeyPath;
  end;

  { Specification of a self-signed certificate for BuildSelfSignedCertificate.
    The certificate is v3 and self-signed — the issuer name equals the subject
    name — so its signature verifies with the public key it publishes itself.
    A CA:TRUE one is a root tls.certstore.VerifyChain accepts and a client can
    be told to trust; a CA:FALSE one is a TLS server certificate whose own key
    verifies its signature. '}
  TCertSpec = record
    { Subject and issuer commonName; non-empty and printable (RFC 5280 §4.1). '}
    SubjectCN: string;
    { Comma separated DNS names for subjectAltName; '' leaves the extension
      out. A TLS client matches these before the CN. '}
    ServerNames: string;
    { Validity window in UTC. UTCTime cannot express a year outside 1950..2049
      (RFC 5280 §4.1.2.4.2), so both ends must stay inside that range. '}
    NotBefore, NotAfter: TDateTime;
    { True: basicConstraints CA:TRUE with keyCertSign+cRLSign and no EKU — a
      certificate a client can use as a trust anchor. False: CA:FALSE with
      digitalSignature (plus keyEncipherment for an RSA key, which TLS 1.2 RSA
      key exchange needs) and EKU serverAuth — a TLS server certificate. '}
    IsCA: Boolean;
    { Big-endian serial number; empty gives a fresh random positive one. '}
    Serial: TBytes;
  end;

{ A spec with the usual validity window: one day ago to one year ahead, both
  in UTC. The day of slack on notBefore keeps the certificate valid for a
  client whose clock is in another timezone — the library reads certificate
  times as UTC and compares them with a local clock. }
function MakeCertSpec(const ASubjectCN, AServerNames: string;
  AIsCA: Boolean): TCertSpec;

{ Builds a self-signed X.509 v3 certificate for AKey: RSA is signed with
  sha256WithRSAEncryption (PKCS#1 v1.5), EC with ecdsa-with-SHA256/SHA-384 as
  the curve selects. The DER tree is assembled with the builders of tls.asn1
  and the TBSCertificate is signed over exactly its own DER bytes, so the
  result parses with tls.x509.ParseCertificate and its signature verifies with
  tls.certstore.VerifySignature against the certificate's own public key. The
  returned bytes are the DER of the whole Certificate; the caller owns them.
  Errors — Exception: a nil key, a key without a public part, an empty or
  non-printable CN, a reversed or out-of-range validity window. }
function BuildSelfSignedCertificate(const AKey: TRSAKey;
  const ASpec: TCertSpec): TBytes; overload;
function BuildSelfSignedCertificate(const AKey: TECPrivateKey;
  const ASpec: TCertSpec): TBytes; overload;

{ PEM certificate block for certificate DER: 64-character lines, CRLF endings,
  the shape openssl s_server reads and tls.certstore.LoadPEM parses. }
function CertificatePEM(const ADER: TBytes): RawByteString;

{ True when the openssl CLI can be executed at all. }
function OpenSSLAvailable: Boolean;

{ Runs AExe with AArgs, merges stderr into AOutput and returns the exit code.
  Raises EProcess when the program cannot be started. }
function RunCapture(const AExe: string; const AArgs: array of string;
  out AOutput: string): Integer;

{ Free TCP port: bind(0) on a temporary socket and read the assigned port
  via getsockname. }
function FindFreeLocalPort: Word;

{ Connects to 127.0.0.1:APort, retrying until ATimeoutMs expires; nil when the
  port never accepted. Every single attempt uses a bounded connect, so the
  call returns within roughly ATimeoutMs + the per-attempt bound. ATimeoutMs is
  generous enough for a slow machine to load and bind the server, and finite,
  so a server that died (bad key, port in use) fails instead of hanging.
  ALastError reports the last failure reason ('' when the connect succeeded). }
function ConnectLocal(APort: Word; ATimeoutMs: Integer;
  out ALastError: string): TInetSocket; overload;
function ConnectLocal(APort: Word; ATimeoutMs: Integer = 15000): TInetSocket; overload;

{ Starts `openssl s_server -accept <free port> -cert ACertPath -key AKeyPath
  AExtraArgs... -naccept 1 -quiet`. Returns nil when openssl is unavailable
  (the caller skips); raises when openssl is there but cannot start. }
function StartOpenSSLServer(const ACertPath, AKeyPath: string;
  const AExtraArgs: array of string; out APort: Word;
  const AWorkDir: string = ''): TProcess;

{ Human readable state of a started server, for the failure message of a test
  whose connect did not get through ("still running", "exited with code N"). }
function ServerStateText(const AProcess: TProcess): string;

{ Starts a server for ACertPath/AKeyPath and connects to it. A freshly started
  s_server is not always reachable on the first try (the port can be taken
  between the free-port probe and the bind, or the local firewall needs a
  moment for a new listener), so the pair is retried with a fresh port.
  Returns the connected socket, or nil when openssl is unavailable (AProcess is
  nil then) or every attempt failed (AProcess is the last process, which the
  caller must terminate and free; AReasons says what went wrong). }
function StartServerAndConnect(const ACertPath, AKeyPath: string;
  const AExtraArgs: array of string; out AProcess: TProcess; out APort: Word;
  out AReasons: string; const AWorkDir: string = ''): TInetSocket;

implementation

uses
  DateUtils,
  tls.rand, tls.bn, tls.asn1, tls.sha2;

const
  { Upper bound for one connect() attempt. Must be a whole number of seconds:
    FPC 3.2.2 turns the value into `tv_sec := Timeout div 1000` and zeroes
    tv_usec (fcl-net/ssockets.pp, CheckSocketConnectTimeout), so anything below
    1000 ms degenerates into a zero timeout and the connect fails at once. }
  ConnectAttemptTimeoutMs = 2000;
  { Buffer size for reading the output of one openssl invocation. }
  ReadChunkSize = 4096;

function RunCapture(const AExe: string; const AArgs: array of string;
  out AOutput: string): Integer;
var
  P: TProcess;
  i, N: LongInt;
  Buf: array[0..ReadChunkSize - 1] of Byte;

  procedure Drain;
  var
    M: LongInt;
  begin
    while P.Output.NumBytesAvailable > 0 do
    begin
      M := P.Output.Read(Buf, SizeOf(Buf));
      if M <= 0 then
        Break;
      SetLength(AOutput, Length(AOutput) + M);
      Move(Buf[0], AOutput[Length(AOutput) - M + 1], M);
    end;
  end;

begin
  AOutput := '';
  P := TProcess.Create(nil);
  try
    P.Executable := AExe;
    for i := 0 to High(AArgs) do
      P.Parameters.Add(AArgs[i]);
    P.Options := [poUsePipes, poStderrToOutPut];
    P.Execute;
    repeat
      Drain;
      if P.Running then
        Sleep(5);
    until not P.Running;
    Drain;
    Result := P.ExitStatus;
  finally
    P.Free;
  end;
end;

function OpenSSLAvailable: Boolean;
var
  Text: string;
begin
  Result := False;
  try
    RunCapture('openssl', ['version'], Text);
    Result := True;
  except
    on E: Exception do
      Result := False;
  end;
end;

function FindFreeLocalPort: Word;
var
  S: LongInt;
  Addr: TInetSockAddr;
  Len: LongInt;
begin
  S := fpSocket(AF_INET, SOCK_STREAM, 0);
  if S < 0 then
    raise Exception.Create('e2e: fpSocket() failed');
  try
    FillChar(Addr, SizeOf(Addr), 0);
    Addr.sin_family := AF_INET;
    Addr.sin_port := 0;
    Addr.sin_addr.s_addr := htonl(INADDR_ANY);
    if fpBind(S, @Addr, SizeOf(Addr)) <> 0 then
      raise Exception.Create('e2e: fpBind() failed');
    Len := SizeOf(Addr);
    if fpGetSockName(S, @Addr, @Len) <> 0 then
      raise Exception.Create('e2e: fpGetSockName() failed');
    Result := ntohs(Addr.sin_port);
  finally
    CloseSocket(S);
  end;
end;

function ConnectLocal(APort: Word; ATimeoutMs: Integer;
  out ALastError: string): TInetSocket;
var
  Deadline: QWord;
begin
  Result := nil;
  ALastError := '';
  Deadline := GetTickCount64 + QWord(ATimeoutMs);
  repeat
    try
      { The third parameter is the connect timeout: without it a connect to a
        port that nothing listens on can block for the whole SYN retransmit
        timeout. }
      Result := TInetSocket.Create('127.0.0.1', APort, ConnectAttemptTimeoutMs);
      Result.IOTimeout := 15000;
      ALastError := '';
      Exit;
    except
      on E: Exception do
      begin
        Result := nil;
        ALastError := E.ClassName + ': ' + E.Message;
        Sleep(25);
      end;
    end;
  until GetTickCount64 >= Deadline;
end;

function ConnectLocal(APort: Word; ATimeoutMs: Integer): TInetSocket;
var
  Ignored: string;
begin
  Result := ConnectLocal(APort, ATimeoutMs, Ignored);
end;

function ServerStateText(const AProcess: TProcess): string;
begin
  if AProcess = nil then
  begin
    Result := 'no server process';
    Exit;
  end;
  if AProcess.Running then
    Result := 'openssl s_server is still running'
  else
    Result := Format('openssl s_server exited with code %d',
      [AProcess.ExitStatus]);
end;

function StartOpenSSLServer(const ACertPath, AKeyPath: string;
  const AExtraArgs: array of string; out APort: Word;
  const AWorkDir: string): TProcess;
var
  P: TProcess;
  i: Integer;
begin
  Result := nil;
  APort := 0;
  if not OpenSSLAvailable then
    Exit;   { openssl unavailable — the caller skips }

  APort := FindFreeLocalPort;
  P := TProcess.Create(nil);
  try
    P.Executable := 'openssl';
    P.Parameters.Add('s_server');
    P.Parameters.Add('-accept');
    P.Parameters.Add(IntToStr(APort));
    P.Parameters.Add('-cert');
    P.Parameters.Add(ACertPath);
    P.Parameters.Add('-key');
    P.Parameters.Add(AKeyPath);
    for i := 0 to High(AExtraArgs) do
      P.Parameters.Add(AExtraArgs[i]);
    P.Parameters.Add('-naccept');
    P.Parameters.Add('1');
    P.Parameters.Add('-quiet');
    if AWorkDir <> '' then
      P.CurrentDirectory := AWorkDir;
    { No pipes: s_server with -quiet writes nothing on success, and leaving
      its stderr alone means a startup error still shows up in the test log
      instead of filling a pipe nobody reads. }
    P.Execute;
    Result := P;
  except
    P.Free;
    raise;
  end;
end;

function StartServerAndConnect(const ACertPath, AKeyPath: string;
  const AExtraArgs: array of string; out AProcess: TProcess; out APort: Word;
  out AReasons: string; const AWorkDir: string): TInetSocket;
const
  MaxAttempts = 3;
  PerAttemptTimeoutMs = 5000;
var
  Attempt: Integer;
  Failure: string;
  Sock: TInetSocket;
  P: TProcess;
begin
  Result := nil;
  AProcess := nil;
  APort := 0;
  AReasons := '';

  for Attempt := 1 to MaxAttempts do
  begin
    P := StartOpenSSLServer(ACertPath, AKeyPath, AExtraArgs, APort, AWorkDir);
    if P = nil then
      Exit;   { openssl unavailable — the caller skips }

    Sock := ConnectLocal(APort, PerAttemptTimeoutMs, Failure);
    if Sock <> nil then
    begin
      AProcess := P;
      Result := Sock;
      Exit;
    end;

    if AReasons <> '' then
      AReasons := AReasons + '; ';
    AReasons := AReasons + Format('attempt %d on port %d: %s [%s]',
      [Attempt, APort, Failure, ServerStateText(P)]);

    P.Terminate(0);
    P.Free;
  end;

  { Every attempt failed: hand the last process back so the caller can report
    its state and free it. }
  AProcess := StartOpenSSLServer(ACertPath, AKeyPath, AExtraArgs, APort,
    AWorkDir);
end;

{ --- TE2EPki ------------------------------------------------------------- }

procedure TE2EPki.RunOpenSSL(AArgs: TStrings; const AWhat: string);
var
  i: Integer;
  Args: array of string;
  Text: string;
  Code: Integer;
begin
  SetLength(Args, AArgs.Count);
  for i := 0 to AArgs.Count - 1 do
    Args[i] := AArgs[i];
  Code := RunCapture('openssl', Args, Text);
  if Code <> 0 then
    raise Exception.CreateFmt('e2e: openssl %s failed (exit code %d): %s',
      [AWhat, Code, Trim(Text)]);
end;

procedure TE2EPki.Generate(AKind: TE2EKeyKind; const ACommonName,
  AServerNames: string);
var
  Cmd: TStringList;
  Ext: TStringList;
  Conf: TStringList;
  ConfPath, CsrPath, ExtPath: string;
  CaName, SanList, Name, Rest: string;
  P: Integer;
begin
  ConfPath := IncludeTrailingPathDelimiter(FDir) + 'ca.cnf';
  CsrPath := IncludeTrailingPathDelimiter(FDir) + 'leaf.csr';
  ExtPath := IncludeTrailingPathDelimiter(FDir) + 'leaf.ext';
  if AKind = ekRSA then
    CaName := 'tls e2e test RSA CA'
  else
    CaName := 'tls e2e test EC CA';

  { CA certificate and key. The subject must differ from the leaf subject:
    with two certificates of the same name the chain builder cannot tell the
    root from the leaf (it rejects the leaf as "not a CA"). The extensions go
    into a private config so that openssl's default req extensions are not
    added on top of them, which would duplicate basicConstraints. }
  Conf := TStringList.Create;
  try
    Conf.Add('[ req ]');
    Conf.Add('prompt = no');
    Conf.Add('distinguished_name = dn');
    Conf.Add('x509_extensions = v3_ca');
    Conf.Add('');
    Conf.Add('[ dn ]');
    Conf.Add('CN = ' + CaName);
    Conf.Add('');
    Conf.Add('[ v3_ca ]');
    Conf.Add('basicConstraints = critical,CA:TRUE');
    Conf.Add('keyUsage = critical,keyCertSign,cRLSign');
    Conf.Add('subjectKeyIdentifier = hash');
    Conf.SaveToFile(ConfPath);
  finally
    Conf.Free;
  end;

  Cmd := TStringList.Create;
  try
    Cmd.Add('req');
    Cmd.Add('-x509');
    Cmd.Add('-nodes');
    Cmd.Add('-sha256');
    Cmd.Add('-days');
    Cmd.Add('3650');
    Cmd.Add('-config');
    Cmd.Add(ConfPath);
    if AKind = ekRSA then
    begin
      Cmd.Add('-newkey');
      Cmd.Add('rsa:2048');
    end
    else
    begin
      Cmd.Add('-newkey');
      Cmd.Add('ec');
      Cmd.Add('-pkeyopt');
      Cmd.Add('ec_paramgen_curve:prime256v1');
    end;
    Cmd.Add('-keyout');
    Cmd.Add(FCaKeyPath);
    Cmd.Add('-out');
    Cmd.Add(FCaCertPath);
    RunOpenSSL(Cmd, 'CA certificate');

    { Leaf private key (s_server takes it as a PEM file). }
    Cmd.Clear;
    if AKind = ekRSA then
    begin
      Cmd.Add('genrsa');
      Cmd.Add('-out');
      Cmd.Add(FKeyPath);
      Cmd.Add('2048');
    end
    else
    begin
      Cmd.Add('ecparam');
      Cmd.Add('-name');
      Cmd.Add('prime256v1');
      Cmd.Add('-genkey');
      Cmd.Add('-noout');
      Cmd.Add('-out');
      Cmd.Add(FKeyPath);
    end;
    RunOpenSSL(Cmd, 'leaf key');

    { Certificate signing request. }
    Cmd.Clear;
    Cmd.Add('req');
    Cmd.Add('-new');
    Cmd.Add('-key');
    Cmd.Add(FKeyPath);
    Cmd.Add('-subj');
    Cmd.Add('/CN=' + ACommonName);
    Cmd.Add('-out');
    Cmd.Add(CsrPath);
    RunOpenSSL(Cmd, 'leaf request');

    { subjectAltName entries: "a,b" -> "DNS:a,DNS:b". }
    SanList := '';
    Rest := AServerNames;
    repeat
      P := Pos(',', Rest);
      if P > 0 then
      begin
        Name := Trim(Copy(Rest, 1, P - 1));
        Rest := Copy(Rest, P + 1, MaxInt);
      end
      else
      begin
        Name := Trim(Rest);
        Rest := '';
      end;
      if Name = '' then
        Continue;
      if SanList <> '' then
        SanList := SanList + ',';
      SanList := SanList + 'DNS:' + Name;
    until Rest = '';

    Ext := TStringList.Create;
    try
      Ext.Add('basicConstraints=critical,CA:FALSE');
      if AKind = ekRSA then
        Ext.Add('keyUsage=critical,digitalSignature,keyEncipherment')
      else
        Ext.Add('keyUsage=critical,digitalSignature');
      Ext.Add('extendedKeyUsage=serverAuth');
      Ext.Add('subjectAltName=' + SanList);
      Ext.Add('subjectKeyIdentifier=hash');
      Ext.Add('authorityKeyIdentifier=keyid,issuer');
      Ext.SaveToFile(ExtPath);
    finally
      Ext.Free;
    end;

    { Sign the leaf with the generated CA. }
    Cmd.Clear;
    Cmd.Add('x509');
    Cmd.Add('-req');
    Cmd.Add('-in');
    Cmd.Add(CsrPath);
    Cmd.Add('-CA');
    Cmd.Add(FCaCertPath);
    Cmd.Add('-CAkey');
    Cmd.Add(FCaKeyPath);
    Cmd.Add('-CAcreateserial');
    Cmd.Add('-days');
    Cmd.Add('365');
    Cmd.Add('-sha256');
    Cmd.Add('-extfile');
    Cmd.Add(ExtPath);
    Cmd.Add('-out');
    Cmd.Add(FCertPath);
    RunOpenSSL(Cmd, 'leaf certificate');
  finally
    Cmd.Free;
    if FileExists(CsrPath) then
      DeleteFile(CsrPath);
    if FileExists(ExtPath) then
      DeleteFile(ExtPath);
  end;
end;

constructor TE2EPki.Create(AKind: TE2EKeyKind; const ACommonName,
  AServerNames: string);
var
  Seed: TBytes;
  i: Integer;
  Hex: string;
begin
  inherited Create;
  RandomBytes(Seed, 12);
  Hex := '';
  for i := 0 to High(Seed) do
    Hex := Hex + IntToHex(Seed[i], 2);
  FDir := IncludeTrailingPathDelimiter(GetTempDir) + 'tls-e2e-' + Hex;
  if not ForceDirectories(FDir) then
    raise Exception.CreateFmt('e2e: cannot create %s', [FDir]);
  FCaCertPath := IncludeTrailingPathDelimiter(FDir) + 'ca.crt';
  FCaKeyPath := IncludeTrailingPathDelimiter(FDir) + 'ca.key';
  FCertPath := IncludeTrailingPathDelimiter(FDir) + 'leaf.crt';
  FKeyPath := IncludeTrailingPathDelimiter(FDir) + 'leaf.key';
  try
    Generate(AKind, ACommonName, AServerNames);
  except
    Free;
    raise;
  end;
end;

destructor TE2EPki.Destroy;
var
  SR: TSearchRec;
  DirName: string;
begin
  if FDir <> '' then
  begin
    DirName := IncludeTrailingPathDelimiter(FDir);
    if FindFirst(DirName + '*', faAnyFile, SR) = 0 then
    begin
      repeat
        if (SR.Name <> '.') and (SR.Name <> '..') then
          DeleteFile(DirName + SR.Name);
      until FindNext(SR) <> 0;
      FindClose(SR);
    end;
    RemoveDir(FDir);
  end;
  inherited Destroy;
end;

{ --- Self-signed certificate generation ------------------------------------ }

const
  { OIDs the generator writes into the certificate. }
  CertOIDCommonName = '2.5.4.3';
  CertOIDRSAEncryption = '1.2.840.113549.1.1.1';    { rsaEncryption }
  CertOIDECPublicKey = '1.2.840.10045.2.1';         { id-ecPublicKey }
  CertOIDSHA256WithRSA = '1.2.840.113549.1.1.11';   { sha256WithRSAEncryption }
  CertOIDECDSASHA256 = '1.2.840.10045.4.3.2';       { ecdsa-with-SHA256 }
  CertOIDECDSASHA384 = '1.2.840.10045.4.3.3';       { ecdsa-with-SHA384 }
  CertOIDP256 = '1.2.840.10045.3.1.7';              { prime256v1 }
  CertOIDP384 = '1.3.132.0.34';                     { secp384r1 }
  { The digest OID inside a PKCS#1 v1.5 DigestInfo: the plain SHA-256 hash OID,
    which is what openssl writes in a certificate signature. The
    *WithRSAEncryption OID belongs to the AlgorithmIdentifier only. }
  CertOIDSHA256Digest = '2.16.840.1.101.3.4.2.1';
  CertOIDBasicConstraints = '2.5.29.19';
  CertOIDKeyUsage = '2.5.29.15';
  CertOIDExtendedKeyUsage = '2.5.29.37';
  CertOIDSubjectAltName = '2.5.29.17';
  CertOIDSubjectKeyIdentifier = '2.5.29.14';
  CertOIDAuthorityKeyIdentifier = '2.5.29.35';
  CertOIDServerAuth = '1.3.6.1.5.5.7.3.1';

  { Serial length of a generated certificate, and the length of a key
    identifier. RFC 5280 §4.2.1.2 leaves the hash of the identifier free, so
    SHA-256 truncated to the 20 bytes a SHA-1 identifier has is used: the
    library has no SHA-1 and compares identifiers by value only. }
  CertSerialBytes = 16;
  CertKeyIdBytes = 20;

  { KeyUsage bit positions, numbered from the most significant bit of the
    first octet as RFC 5280 §4.2.1.3 numbers them: digitalSignature 0,
    keyEncipherment 2, keyCertSign 5, cRLSign 6. }
  KU_DIGITAL_SIGNATURE = 0;
  KU_KEY_ENCRYPTION = 2;
  KU_KEY_CERT_SIGN = 5;
  KU_CRL_SIGN = 6;

  PEMCertHeader = '-----BEGIN CERTIFICATE-----';
  PEMCertFooter = '-----END CERTIFICATE-----';
  PEMCertLineChars = 64;

type
  { Named dynamic string array: a builder needs to pass the name list through
     a variable, and an anonymous `array of string` cannot be a variable type. }
  TCertNames = array of string;

{ Current time as UTC: DateTimeToUnix turns the local clock into epoch seconds
  and UnixToDateTime reads them back as a UTC TDateTime, which is what
  ASN1_BuildUTCTime expects. FPC 3.2.2 has no GetUTCDateTime. }
function NowUTC: TDateTime;
begin
  Result := UnixToDateTime(DateTimeToUnix(Now, False));
end;

{ RFC 4648 §4 base64 with padding. The library only decodes base64 (the
  decoders of tls.certstore and tls.privkey are private to their units), so the
  generator carries its own encoder. }
function Base64EncodeBytes(const AData: TBytes): string;
const
  Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
var
  i, n: LongInt;
  b0, b1, b2: Byte;
begin
  Result := '';
  n := Length(AData);
  i := 0;
  while i + 2 < n do
  begin
    b0 := AData[i];
    b1 := AData[i + 1];
    b2 := AData[i + 2];
    Result := Result + Alphabet[(b0 shr 2) + 1] +
      Alphabet[(((b0 and $03) shl 4) or (b1 shr 4)) + 1] +
      Alphabet[(((b1 and $0F) shl 2) or (b2 shr 6)) + 1] +
      Alphabet[(b2 and $3F) + 1];
    Inc(i, 3);
  end;
  case n - i of
    1:
      begin
        b0 := AData[i];
        Result := Result + Alphabet[(b0 shr 2) + 1] +
          Alphabet[((b0 and $03) shl 4) + 1] + '==';
      end;
    2:
      begin
        b0 := AData[i];
        b1 := AData[i + 1];
        Result := Result + Alphabet[(b0 shr 2) + 1] +
          Alphabet[(((b0 and $03) shl 4) or (b1 shr 4)) + 1] +
          Alphabet[((b1 and $0F) shl 2) + 1] + '=';
      end;
  end;
end;

{ Text → bytes, exactly as stored (ASCII names and DNS names only). }
function BytesOfText(const S: RawByteString): TBytes;
begin
  Result := nil;
  SetLength(Result, Length(S));
  if Length(Result) > 0 then
    Move(S[1], Result[0], Length(S));
end;

{ Append AChild and take ownership of it. AddChild refuses a child it cannot
  take; that child then still belongs to the caller, so it is freed here rather
  than left behind on the way out of a builder. }
procedure AppendNode(AParent, AChild: TASN1Node);
begin
  try
    AParent.AddChild(AChild);
  except
    AChild.Free;
    raise;
  end;
end;

{ "a, b,c" → ['a','b','c'], empty entries dropped. PosEx is not always
  available, so the split walks the string with Copy. }
function SplitNames(const AList: string): TCertNames;
var
  rest, name: string;
  p: LongInt;
begin
  Result := nil;
  rest := Trim(AList);
  while rest <> '' do
  begin
    p := Pos(',', rest);
    if p > 0 then
    begin
      name := Trim(Copy(rest, 1, p - 1));
      rest := Trim(Copy(rest, p + 1, MaxInt));
    end
    else
    begin
      name := rest;
      rest := '';
    end;
    if name <> '' then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[Length(Result) - 1] := name;
    end;
  end;
end;

{ AlgorithmIdentifier: a SEQUENCE of an algorithm OID and optional parameters.
  AWithNULL writes the NULL parameters RSA carries (RFC 5958 §3, PKCS#1);
  AParamOID writes a curve OID for an EC key; ECDSA has no parameters at all. }
function BuildAlgorithmIdentifier(const AOID: string;
  const AParamOID: string; AWithNULL: Boolean): TASN1Node;
var
  n: TASN1Node;
begin
  n := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
  try
    AppendNode(n, ASN1_BuildOID(AOID));
    if AWithNULL then
      AppendNode(n, ASN1_BuildNULL);
    if AParamOID <> '' then
      AppendNode(n, ASN1_BuildOID(AParamOID));
  except
    n.Free;   { frees every child already appended }
    raise;
  end;
  Result := n;
end;

{ Name ::= RDNSequence: SEQUENCE OF SET OF AttributeTypeAndValue. One RDN with
  one commonName is all a throwaway certificate needs; a PrintableString is
  what openssl writes for these names. }
function BuildName(const ACN: string): TASN1Node;
var
  oidNode, valNode, atav, rdn: TASN1Node;
begin
  if ACN = '' then
    raise Exception.Create('e2e: certificate name needs a non-empty CN');
  valNode := ASN1_BuildPrintableString(ACN);   { refuses a non-printable CN }
  oidNode := ASN1_BuildOID(CertOIDCommonName);
  atav := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
  try
    AppendNode(atav, oidNode);
    oidNode := nil;   { appended: atav owns it now }
    AppendNode(atav, valNode);
    valNode := nil;
  except
    if oidNode <> nil then oidNode.Free;
    if valNode <> nil then valNode.Free;
    atav.Free;
    raise;
  end;
  rdn := ASN1_BuildSet([atav]);   { takes atav }
  Result := ASN1_BuildSequence([rdn]);   { takes rdn }
end;

{ Key identifier: SHA-256 of the public key DER, truncated to 20 bytes. The
  public key DER is the content of the BIT STRING without the unused-bits byte,
  exactly what RFC 5280 §4.2.1.2 says to hash. }
function BuildKeyIdentifier(const APublicKeyDER: TBytes): TBytes;
var
  h: TBytes;
begin
  Result := nil;
  h := SHA256(APublicKeyDER);
  if Length(h) < CertKeyIdBytes then
    raise Exception.CreateFmt('e2e: hash is %d bytes, too short for a key id',
      [Length(h)]);
  SetLength(Result, CertKeyIdBytes);
  Move(h[0], Result[0], CertKeyIdBytes);
end;

{ A primitive context node [n] IMPLICIT: the value bytes are the content
  itself, as X.509 writes dNSName and keyIdentifier. }
function BuildImplicitTag(AN: LongInt; const AValue: TBytes): TASN1Node;
var
  n: TASN1Node;
begin
  n := TASN1Node.Create(tcContextSpecific, AN, False);
  n.Data := AValue;
  Result := n;
end;

{ Extension: a SEQUENCE of extnID OID, critical BOOLEAN DEFAULT FALSE and an
  extnValue OCTET STRING holding the DER of the value. The default FALSE is
  omitted, as DER requires and as openssl writes it. AValueNode is encoded and
  freed here; the caller hands over ownership. }
procedure AppendExtension(AParent: TASN1Node; const AOID: string;
  ACritical: Boolean; AValueNode: TASN1Node);
var
  der: TBytes;
  ext: TASN1Node;
begin
  try
    der := EncodeDER(AValueNode);
    ext := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
    try
      AppendNode(ext, ASN1_BuildOID(AOID));
      if ACritical then
        AppendNode(ext, ASN1_BuildBoolean(True));
      AppendNode(ext, ASN1_BuildOctetString(der));
    except
      ext.Free;
      raise;
    end;
    AppendNode(AParent, ext);
  finally
    AValueNode.Free;
  end;
end;

{ KeyUsage ::= BIT STRING, minimally encoded: the highest set bit decides the
  number of octets and the trailing unused bits, because DER forbids unused
  bits after the last set bit and RFC 5280 §4.2.1.3 asks for the minimum. }
function BuildKeyUsage(AIsCA: Boolean; AKeyEncipherment: Boolean): TASN1Node;
var
  bits: array of LongInt;
  count, hi, i, nbits, nbytes: LongInt;
  content: TBytes;
begin
  if AIsCA then
  begin
    SetLength(bits, 2);
    bits[0] := KU_KEY_CERT_SIGN;
    bits[1] := KU_CRL_SIGN;
  end
  else
  begin
    count := 1;
    if AKeyEncipherment then
      Inc(count);
    SetLength(bits, count);
    bits[0] := KU_DIGITAL_SIGNATURE;
    if AKeyEncipherment then
      bits[1] := KU_KEY_ENCRYPTION;
  end;

  hi := 0;
  for i := 0 to High(bits) do
    if bits[i] > hi then
      hi := bits[i];
  nbits := hi + 1;
  nbytes := (nbits + 7) div 8;
  SetLength(content, nbytes);
  for i := 0 to High(bits) do
    content[bits[i] div 8] :=
      content[bits[i] div 8] or (Byte($80) shr (bits[i] mod 8));
  Result := ASN1_BuildBitString(content, nbytes * 8 - nbits);
end;

{ SubjectAltName ::= SEQUENCE OF GeneralName; dNSName is [2] IMPLICIT
  IA5String, so a primitive context node carrying the name bytes. }
function BuildSubjectAltName(const ADNSNames: TCertNames): TASN1Node;
var
  seq, gn: TASN1Node;
  i: LongInt;
begin
  seq := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
  try
    for i := 0 to High(ADNSNames) do
    begin
      gn := TASN1Node.Create(tcContextSpecific, 2, False);
      gn.Data := BytesOfText(RawByteString(ADNSNames[i]));
      AppendNode(seq, gn);
    end;
  except
    seq.Free;
    raise;
  end;
  Result := seq;
end;

{ Extensions [3] EXPLICIT SEQUENCE OF Extension: SKI, SAN, AKI,
  basicConstraints, keyUsage and — for a server certificate — EKU serverAuth.
  A self-signed certificate is its own issuer, so the authority key identifier
  is its own subject key identifier. }
function BuildExtensions(AIsCA: Boolean; AKeyEncipherment: Boolean;
  const ADNSNames: TCertNames; const AKid: TBytes): TASN1Node;
var
  seq, inner: TASN1Node;
begin
  seq := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
  try
    AppendExtension(seq, CertOIDSubjectKeyIdentifier, False,
      ASN1_BuildOctetString(AKid));

    if Length(ADNSNames) > 0 then
      AppendExtension(seq, CertOIDSubjectAltName, False,
        BuildSubjectAltName(ADNSNames));

    { AuthorityKeyIdentifier: a SEQUENCE with an optional [0] keyIdentifier. }
    inner := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
    try
      AppendNode(inner, BuildImplicitTag(0, AKid));
    except
      inner.Free;
      raise;
    end;
    AppendExtension(seq, CertOIDAuthorityKeyIdentifier, False, inner);

    { BasicConstraints: a SEQUENCE of cA BOOLEAN DEFAULT FALSE and an optional
      pathLenConstraint INTEGER. DER omits the default FALSE, so a leaf carries
      an empty SEQUENCE and pathLen is always absent. }
    inner := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
    try
      if AIsCA then
        AppendNode(inner, ASN1_BuildBoolean(True));
    except
      inner.Free;
      raise;
    end;
    AppendExtension(seq, CertOIDBasicConstraints, True, inner);

    AppendExtension(seq, CertOIDKeyUsage, True,
      BuildKeyUsage(AIsCA, AKeyEncipherment));

    if not AIsCA then
      AppendExtension(seq, CertOIDExtendedKeyUsage, False,
        ASN1_BuildSequence([ASN1_BuildOID(CertOIDServerAuth)]));
  except
    seq.Free;
    raise;
  end;
  Result := ASN1_BuildContextTag(3, seq);   { takes seq }
end;

{ serialNumber INTEGER: positive and minimal. ASerial (big-endian) is used when
  given; otherwise a fresh random value from tls.rand, never zero. }
function BuildSerialNode(const ASerial: TBytes): TASN1Node;
var
  bn, candidate: TBN;
  raw: TBytes;
  n: TASN1Node;
begin
  if Length(ASerial) > 0 then
    bn := TBN.FromBytes(ASerial, True)
  else
  begin
    bn := nil;
    repeat
      raw := RandomBytes(CertSerialBytes);
      candidate := TBN.FromBytes(raw, True);
      if not candidate.IsZero then
      begin
        bn := candidate;
        Break;
      end;
      candidate.Free;
    until False;
  end;
  try
    n := ASN1_BuildInteger(bn);
  finally
    bn.Free;
  end;
  Result := n;
end;

{ TBSCertificate: a SEQUENCE of version [0] EXPLICIT, serialNumber, signature
  AlgorithmIdentifier, issuer Name, validity, subject Name,
  subjectPublicKeyInfo and extensions [3] EXPLICIT (RFC 5280 §4.1). The version
  value is 2 — RFC 5280 numbers versions from 0, so v3 is 2. The fields are
  appended in that order because tls.x509 identifies them positionally.
  ASPKI is taken by the sequence. }
function BuildTBSCertificate(const AAlgOID: string; const AParamOID: string;
  AWithNULL: Boolean; const ASpec: TCertSpec; ASPKI: TASN1Node;
  const AKid: TBytes; const ADNSNames: TCertNames;
  AKeyEncipherment: Boolean): TASN1Node;
var
  tbs, validity: TASN1Node;
begin
  { The checks run inside the try: ASPKI is handed over to this function, so
    every path that raises must release it rather than leave it to a caller
    that has already given it away. }
  tbs := nil;
  try
    if ASpec.SubjectCN = '' then
      raise Exception.Create('e2e: certificate needs a subject CN');
    if ASpec.NotAfter < ASpec.NotBefore then
      raise Exception.Create('e2e: certificate validity window is reversed');
    tbs := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
    { version [0] EXPLICIT INTEGER 2 = v3, which the extensions require. }
    AppendNode(tbs, ASN1_BuildContextTag(0, ASN1_BuildIntegerOf(2)));
    AppendNode(tbs, BuildSerialNode(ASpec.Serial));
    AppendNode(tbs, BuildAlgorithmIdentifier(AAlgOID, AParamOID, AWithNULL));
    AppendNode(tbs, BuildName(ASpec.SubjectCN));   { issuer == subject }
    { Validity is built incrementally: a UTCTime that cannot be encoded — a
      year outside 1950..2049 — must not leave the notBefore already built
      behind. }
    validity := TASN1Node.Create(tcUniversal, Ord(atSequence), True);
    try
      AppendNode(validity, ASN1_BuildUTCTime(ASpec.NotBefore));
      AppendNode(validity, ASN1_BuildUTCTime(ASpec.NotAfter));
    except
      validity.Free;   { frees the notBefore already appended }
      raise;
    end;
    AppendNode(tbs, validity);
    AppendNode(tbs, BuildName(ASpec.SubjectCN));
    AppendNode(tbs, ASPKI);
    ASPKI := nil;   { appended: tbs owns it now }
    AppendNode(tbs, BuildExtensions(ASpec.IsCA, AKeyEncipherment, ADNSNames,
      AKid));
  except
    if ASPKI <> nil then
      ASPKI.Free;   { never appended: this function still owns it }
    if tbs <> nil then
      tbs.Free;   { frees every field appended so far, ASPKI included }
    raise;
  end;
  Result := tbs;
end;

{ Big-endian signature bytes of exactly ALength octets: TBN.ToBytes drops
  leading zero bytes, while a certificate signature is the full modulus length. }
function PadToLength(const AData: TBytes; ALength: LongInt): TBytes;
begin
  Result := nil;
  if Length(AData) > ALength then
    raise Exception.CreateFmt('e2e: signature is %d bytes, expected %d',
      [Length(AData), ALength]);
  SetLength(Result, ALength);
  if Length(AData) > 0 then
    Move(AData[0], Result[ALength - Length(AData)], Length(AData));
end;

function BuildSelfSignedCertificate(const AKey: TRSAKey;
  const ASpec: TCertSpec): TBytes;
var
  pubNode, spki, tbs, alg, sigNode, cert: TASN1Node;
  pubDer, tbsDer, sigBytes, kid: TBytes;
  hash: TBytes;
  sigBN: TBN;
begin
  Result := nil;
  if AKey = nil then
    raise Exception.Create('e2e: a self-signed certificate needs a private key');
  if (AKey.N = nil) or (AKey.E = nil) then
    raise Exception.Create('e2e: the RSA key has no public part');

  { SubjectPublicKeyInfo: a SEQUENCE of an AlgorithmIdentifier (rsaEncryption
    with NULL parameters) and a BIT STRING holding the RSAPublicKey. The
    RSAPublicKey DER is also what the key identifier hashes. }
  pubNode := ASN1_BuildSequence([ASN1_BuildInteger(AKey.N),
    ASN1_BuildInteger(AKey.E)]);
  try
    pubDer := EncodeDER(pubNode);
  finally
    pubNode.Free;
  end;
  kid := BuildKeyIdentifier(pubDer);
  alg := BuildAlgorithmIdentifier(CertOIDRSAEncryption, '', True);
  spki := ASN1_BuildSequence([alg, ASN1_BuildBitString(pubDer)]);

  tbs := BuildTBSCertificate(CertOIDSHA256WithRSA, '', True, ASpec, spki, kid,
    SplitNames(ASpec.ServerNames), True);
  try
    { The signature covers the DER of the TBSCertificate itself, so the outer
      AlgorithmIdentifier and the signature BIT STRING stay outside it. }
    tbsDer := EncodeDER(tbs);
    hash := SHA256(tbsDer);
    sigBN := AKey.SignPKCS1v15(hash, CertOIDSHA256Digest);
    try
      sigBytes := PadToLength(sigBN.ToBytes(True),
        (AKey.N.BitLength + 7) div 8);
    finally
      sigBN.Free;
    end;

    alg := BuildAlgorithmIdentifier(CertOIDSHA256WithRSA, '', True);
    sigNode := ASN1_BuildBitString(sigBytes);
    cert := ASN1_BuildSequence([tbs, alg, sigNode]);
    tbs := nil;   { cert owns the TBSCertificate now }
    try
      Result := EncodeDER(cert);
    finally
      cert.Free;
    end;
  finally
    if tbs <> nil then
      tbs.Free;
  end;
end;

function BuildSelfSignedCertificate(const AKey: TECPrivateKey;
  const ASpec: TCertSpec): TBytes;
var
  sigAlg, curveOID: string;
  spki, tbs, alg, sigNode, cert: TASN1Node;
  point, tbsDer, sigDer, kid: TBytes;
  sig: TECDsaSig;
begin
  Result := nil;
  if AKey = nil then
    raise Exception.Create('e2e: a self-signed certificate needs a private key');
  if AKey.PublicKey = nil then
    raise Exception.Create('e2e: the EC key has no public point');

  { The signature algorithm and the curve OID follow the curve; ECDSA carries
    no algorithm parameters (RFC 5915 §4). }
  if AKey.CurveName = 'P-384' then
  begin
    sigAlg := CertOIDECDSASHA384;
    curveOID := CertOIDP384;
  end
  else
  begin
    sigAlg := CertOIDECDSASHA256;
    curveOID := CertOIDP256;
  end;

  point := AKey.PublicPointBytes;   { uncompressed 0x04||X||Y }
  kid := BuildKeyIdentifier(point);
  alg := BuildAlgorithmIdentifier(CertOIDECPublicKey, curveOID, False);
  spki := ASN1_BuildSequence([alg, ASN1_BuildBitString(point)]);

  tbs := BuildTBSCertificate(sigAlg, '', False, ASpec, spki, kid,
    SplitNames(ASpec.ServerNames), False);
  try
    tbsDer := EncodeDER(tbs);
    sig := AKey.Sign(tbsDer);   { ECDSA, hash selected by the curve }
    try
      { An X.509 ECDSA signature is the DER SEQUENCE (r, s). }
      sigNode := ASN1_BuildSequence([ASN1_BuildInteger(sig.R),
        ASN1_BuildInteger(sig.S)]);
      try
        sigDer := EncodeDER(sigNode);
      finally
        sigNode.Free;
      end;
    finally
      sig.Free;
    end;

    alg := BuildAlgorithmIdentifier(sigAlg, '', False);
    sigNode := ASN1_BuildBitString(sigDer);
    cert := ASN1_BuildSequence([tbs, alg, sigNode]);
    tbs := nil;
    try
      Result := EncodeDER(cert);
    finally
      cert.Free;
    end;
  finally
    if tbs <> nil then
      tbs.Free;
  end;
end;

function MakeCertSpec(const ASubjectCN, AServerNames: string;
  AIsCA: Boolean): TCertSpec;
begin
  Result.SubjectCN := ASubjectCN;
  Result.ServerNames := AServerNames;
  Result.NotBefore := NowUTC - 1;
  Result.NotAfter := NowUTC + 365;
  Result.IsCA := AIsCA;
  Result.Serial := nil;
end;

function CertificatePEM(const ADER: TBytes): RawByteString;
var
  b64, text: string;
  i: LongInt;
begin
  b64 := Base64EncodeBytes(ADER);
  text := PEMCertHeader + #13#10;
  i := 1;
  while i <= Length(b64) do
  begin
    text := text + Copy(b64, i, PEMCertLineChars) + #13#10;
    Inc(i, PEMCertLineChars);
  end;
  Result := RawByteString(text + PEMCertFooter + #13#10);
end;

end.
