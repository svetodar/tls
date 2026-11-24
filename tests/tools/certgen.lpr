{ SPDX-License-Identifier: Apache-2.0 }
program certgen;

{ Self-signed certificate generator for the fixtures (task 21,
  docs/tasks/21-server-key-import.md).

  Standalone tool: it is not part of the test run and is never linked into the
  library. It imports a private key through tls.privkey (PEM PKCS#1 / PKCS#8 /
  SEC1 or bare DER), builds a self-signed X.509 v3 certificate with the DER
  builders of tls.asn1 — BuildSelfSignedCertificate from tests/e2e_support.pas,
  the same helper the e2e tests use — and writes it as PEM.

  The certificate is signed by the very key it publishes, so it needs no CA and
  no openssl: tests/fixtures/gen_certs.sh calls this tool for the live key
  material it generates, and then checks the result against an independent
  reference (`openssl x509 -pubkey` against the key, `openssl verify` for a CA,
  `openssl dgst -verify` over the TBSCertificate bytes and the signature this
  tool also hands out with --tbs-out/--sig-out).

  The tool parses the certificate it produced back with tls.x509 and verifies
  its signature with tls.certstore.VerifySignature against the certificate's own
  public key, so a broken certificate is reported instead of being handed to the
  tests.

  Options:
    --key PATH      private key to certify, PEM or DER (required)
    --out PATH      PEM certificate to write (required)
    --cn NAME       subject and issuer commonName (default "localhost")
    --names LIST    comma separated DNS names for subjectAltName; default is the
                    CN, an empty list leaves the extension out
    --ca            a CA certificate (CA:TRUE, keyCertSign+cRLSign, no EKU)
                    instead of a TLS server certificate (CA:FALSE,
                    digitalSignature [+keyEncipherment for RSA], EKU serverAuth)
    --days N        validity in days from today (default 365)
    --tbs-out PATH  also write the DER of the TBSCertificate (the signed bytes)
    --sig-out PATH  also write the signature bytes (PKCS#1 v1.5 for RSA, DER
                    SEQUENCE(r,s) for ECDSA)
    --help

  The certificate is written as PEM only: its serial number is random, so a
  regenerated certificate is never byte-identical and must not be committed.

  Exit code: 0 on success, 1 on a bad argument, a malformed key, a certificate
  that does not verify against its own key, or a write error. }

{$mode objfpc}{$H+}

uses
  Classes, SysUtils, DateUtils,
  tls.asn1,      { EASN1Error }
  tls.bn,        { TBN.ToHex, TBN.BitLength }
  tls.certstore, { VerifySignature over the certificate's own public key }
  tls.ec,        { TECCurve, TECKeypair }
  tls.privkey,   { key import: PEM dispatch, DER dispatch, the three parsers }
  tls.rsa,       { TRSAKey }
  tls.x509,      { ParseCertificate, extension views, algorithm names }
  e2e_support;   { TCertSpec, MakeCertSpec, BuildSelfSignedCertificate, CertificatePEM }

const
  { Defaults of the certificate: a localhost server certificate valid for one
    year, matching what the openssl-generated leaf fixtures say. }
  DEFAULT_CN = 'localhost';
  DEFAULT_DAYS = 365;

  { commonName OID, used to read the subject back out of the certificate. }
  OID_COMMON_NAME = '2.5.4.3';

  { The marker every PEM file starts with; its presence decides PEM vs DER. }
  PEM_MARKER = '-----BEGIN';

type
  { Typed error for every failure: bad argument, unreadable or malformed key,
    a refused certificate, a write error. The program exits 1 on it. }
  ECertGenError = class(Exception);

  { The imported key: exactly one of the two fields is set. }
  TImportedKey = record
    RSA: TRSAKey;
    EC: TECPrivateKey;
  end;

procedure Fail(const AMessage: string);
begin
  raise ECertGenError.Create('certgen: ' + AMessage);
end;

{ --- File access ------------------------------------------------------------- }

function ReadFileBytes(const APath: string): TBytes;
var
  Stream: TFileStream;
  Size: Int64;
begin
  Result := nil;
  if not FileExists(APath) then
    Fail(Format('no such file: %s', [APath]));
  Stream := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    Size := Stream.Size;
    SetLength(Result, Size);
    if Size > 0 then
      Stream.Read(Result[0], Size);
  finally
    Stream.Free;
  end;
end;

procedure WriteFileBytes(const APath: string; const AData: TBytes);
var
  Stream: TFileStream;
begin
  if Length(AData) = 0 then
    Fail(Format('nothing to write to %s', [APath]));
  Stream := TFileStream.Create(APath, fmCreate);
  try
    Stream.Write(AData[0], Length(AData));
  finally
    Stream.Free;
  end;
end;

procedure WriteFileText(const APath: string; const AText: RawByteString);
var
  Data: TBytes;
begin
  Data := nil;
  SetLength(Data, Length(AText));
  if Length(Data) > 0 then
    Move(AText[1], Data[0], Length(Data));
  WriteFileBytes(APath, Data);
end;

{ --- Key import -------------------------------------------------------------- }

function BytesToText(const AData: TBytes): RawByteString;
begin
  Result := '';
  SetLength(Result, Length(AData));
  if Length(Result) > 0 then
    Move(AData[0], Result[1], Length(AData));
end;

{ True when the file carries a PEM marker, so it is PEM rather than bare DER.
  A byte-wise scan: PosEx is not available on every target (see AGENTS.md). }
function HasPEMMarker(const AData: TBytes): Boolean;
var
  i, j, n, m: LongInt;
  hit: Boolean;
begin
  Result := False;
  n := Length(AData);
  m := Length(PEM_MARKER);
  if n < m then
    Exit;
  for i := 0 to n - m do
  begin
    if AData[i] <> Ord('-') then
      Continue;
    hit := True;
    for j := 1 to m - 1 do
      if AData[i + j] <> Ord(PEM_MARKER[j + 1]) then
        hit := False;
    if hit then
      Exit(True);
  end;
end;

{ Imports one private key from APath: the PEM path when the file carries a
  -----BEGIN marker, the bare-DER path otherwise. An encrypted key is rejected
  by tls.privkey, never decrypted. Returns exactly one key object; the caller
  owns it. Errors — EKeyImportError (through tls.privkey), ECertGenError for a
  missing file. }
function ImportKeyFile(const APath: string): TImportedKey;
var
  Raw: TBytes;
  Blob, Inner: TKeyBlob;
  Curve: TECCurve;
  Pair: TECKeypair;
begin
  Result.RSA := nil;
  Result.EC := nil;
  Raw := ReadFileBytes(APath);
  if HasPEMMarker(Raw) then
    Blob := SplitPEMKey(BytesToText(Raw))
  else
    Blob := DetectDERKey(Raw);

  case Blob.Format of
    pfPKCS1:
      Result.RSA := ParsePKCS1PrivateKey(Blob.DER);

    pfPKCS8:
      begin
        { The envelope says which key is inside; ParsePKCS8PrivateKey reports
          the format of the inner block, so RSA and EC are routed to their own
          parsers instead of being guessed from the PEM header. }
        Inner := ParsePKCS8PrivateKey(Blob.DER);
        if Inner.Format = pfPKCS1 then
          Result.RSA := ParsePKCS1PrivateKey(Inner.DER)
        else
          begin
            Curve := nil;
            Pair := ParseSEC1ECPrivateKey(Inner.DER, Curve);
            Result.EC := TECPrivateKey.Create(Curve, Pair);
          end;
      end;

    pfSEC1:
      begin
        Curve := nil;
        Pair := ParseSEC1ECPrivateKey(Blob.DER, Curve);
        Result.EC := TECPrivateKey.Create(Curve, Pair);
      end;

    pfEncrypted:
      Fail(Format('%s is an encrypted private key; certgen never decrypts it',
        [APath]));
  end;
end;

{ --- Reporting --------------------------------------------------------------- }

{ UTC now as a TDateTime: FPC 3.2.2 has no GetUTCDateTime, so the local clock
  goes through epoch seconds (the same conversion e2e_support uses). }
function NowUTC: TDateTime;
begin
  Result := UnixToDateTime(DateTimeToUnix(Now, False));
end;

function UTCText(const AValue: TDateTime): string;
begin
  Result := FormatDateTime('yyyy-mm-dd"T"hh:nn:ss"Z"', AValue);
end;

function SANText(const ACert: TX509Cert): string;
var
  List: TSANList;
  i: LongInt;
begin
  Result := '';
  List := ACert.GetSubjectAltNames;
  if List = nil then
    Exit;
  try
    for i := 0 to List.Count - 1 do
    begin
      if Result <> '' then
        Result := Result + ',';
      Result := Result + List.At(i).Value;
    end;
  finally
    List.Free;
  end;
end;

{ One line describing the certificate, printed after it is written: what the
  fixtures script reports and what a failing openssl check then points at. }
function CertificateSummary(const ACert: TX509Cert;
  const AKey: TImportedKey): string;
var
  bc: TBasicConstraints;
  keyDesc, caText, san: string;
begin
  if AKey.RSA <> nil then
    keyDesc := Format('RSA %d-bit', [AKey.RSA.N.BitLength])
  else
    keyDesc := AKey.EC.CurveName;
  bc := ACert.GetBasicConstraints;
  if bc.IsCA then
    caText := 'TRUE'
  else
    caText := 'FALSE';
  san := SANText(ACert);
  Result := Format('%s, %s, CN=%s, CA=%s, serial=%s, valid %s..%s',
    [keyDesc, SignatureAlgorithmName(ACert.SignatureAlgorithm),
     ACert.Subject.GetByOID(OID_COMMON_NAME), caText,
     ACert.SerialNumber.ToHex, UTCText(ACert.NotBefore),
     UTCText(ACert.NotAfter)]);
  if san <> '' then
    Result := Result + ', SAN=' + san;
end;

{ --- Main -------------------------------------------------------------------- }

procedure Usage;
begin
  WriteLn('usage: certgen --key PATH --out PATH [--cn NAME] [--names LIST]');
  WriteLn('               [--ca] [--days N] [--tbs-out PATH] [--sig-out PATH]');
  WriteLn('see the header comment of tests/tools/certgen.lpr for the options.');
end;

function Main: Integer;
var
  i, ArgCount, Days: Integer;
  KeyPath, OutPath, CN, Names, TBSPath, SigPath: string;
  { NamesGiven tells an explicitly empty --names (no subjectAltName at all)
    from an absent one (the CN becomes the only name). }
  IsCA, NamesGiven: Boolean;
  Key: TImportedKey;
  Spec: TCertSpec;
  Cert: TBytes;
  Pem: RawByteString;
  Parsed: TX509Cert;
begin
  Result := 1;
  KeyPath := '';
  OutPath := '';
  CN := DEFAULT_CN;
  Names := '';
  NamesGiven := False;
  IsCA := False;
  Days := DEFAULT_DAYS;
  TBSPath := '';
  SigPath := '';

  { Everything after the defaults can fail — a bad option, a malformed key, a
    refused certificate — and every failure must free the imported key and
    leave the exit code 1, so the whole body sits inside one try. }
  Key.RSA := nil;
  Key.EC := nil;
  try
    { Options: every one but --ca takes a value, so --ca consumes one argument
      and the rest consume two. An unknown option or a missing value stops the
      run rather than silently producing a certificate nobody asked for. }
    ArgCount := ParamCount;
    i := 1;
    while i <= ArgCount do
    begin
      if ParamStr(i) = '--help' then
      begin
        Usage;
        Exit(0);
      end;
      if ParamStr(i) = '--ca' then
      begin
        IsCA := True;
        Inc(i);
        Continue;
      end;
      if i = ArgCount then
        Fail(Format('%s needs a value', [ParamStr(i)]));
      if ParamStr(i) = '--key' then
        KeyPath := ParamStr(i + 1)
      else if ParamStr(i) = '--out' then
        OutPath := ParamStr(i + 1)
      else if ParamStr(i) = '--cn' then
        CN := ParamStr(i + 1)
      else if ParamStr(i) = '--names' then
      begin
        Names := ParamStr(i + 1);
        NamesGiven := True;
      end
      else if ParamStr(i) = '--tbs-out' then
        TBSPath := ParamStr(i + 1)
      else if ParamStr(i) = '--sig-out' then
        SigPath := ParamStr(i + 1)
      else if ParamStr(i) = '--days' then
      begin
        Days := StrToIntDef(ParamStr(i + 1), -1);
        if (Days < 1) or (Days > 3650) then
          Fail(Format('--days %s: expected 1..3650', [ParamStr(i + 1)]));
      end
      else
        Fail(Format('unknown option: %s', [ParamStr(i)]));
      Inc(i, 2);
    end;

    if KeyPath = '' then
      Fail('--key is required');
    if OutPath = '' then
      Fail('--out is required');
    if not NamesGiven then
      Names := CN;   { an absent --names certifies the CN itself }

    Key := ImportKeyFile(KeyPath);

    Spec := MakeCertSpec(CN, Names, IsCA);
    { notBefore keeps the day of slack MakeCertSpec gives it; notAfter follows
      --days. Both ends stay inside the UTCTime range (1950..2049). }
    Spec.NotAfter := NowUTC + Days;

    if Key.RSA <> nil then
      Cert := BuildSelfSignedCertificate(Key.RSA, Spec)
    else
      Cert := BuildSelfSignedCertificate(Key.EC, Spec);

    { Round-trip through the library's own parser: the certificate must parse
      and its signature must verify with the public key it publishes. }
    Parsed := ParseCertificate(Cert);
    try
      if not VerifySignature(Parsed, Parsed) then
        Fail('the certificate does not verify against its own public key');
      if Parsed.Subject.GetByOID(OID_COMMON_NAME) <> CN then
        Fail('the parsed subject CN differs from the requested one');
      if Parsed.GetBasicConstraints.IsCA <> IsCA then
        Fail('the parsed basicConstraints differ from the requested CA flag');
      Pem := CertificatePEM(Cert);
      WriteFileText(OutPath, Pem);
      if TBSPath <> '' then
        WriteFileBytes(TBSPath, Parsed.TBSCertificate);
      if SigPath <> '' then
        WriteFileBytes(SigPath, Parsed.Signature);
      WriteLn(Format('certgen: wrote %s: %s',
        [OutPath, CertificateSummary(Parsed, Key)]));
    finally
      Parsed.Free;
    end;
    Result := 0;
  except
    { EKeyImportError derives from EASN1Error, so the second branch covers
      every refusal tls.privkey reports; the message goes to stderr and the
      exit code stays 1, which is what gen_certs.sh checks. }
    on E: ECertGenError do
      WriteLn(StdErr, E.Message);
    on E: EASN1Error do
      WriteLn(StdErr, 'certgen: ', E.Message);
    on E: Exception do
      WriteLn(StdErr, 'certgen: ', E.ClassName, ': ', E.Message);
  end;

  if Key.RSA <> nil then
    Key.RSA.Free;
  if Key.EC <> nil then
    Key.EC.Free;
end;

begin
  Halt(Main);
end.
