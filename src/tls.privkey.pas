{ SPDX-License-Identifier: Apache-2.0 }
unit tls.privkey;

{' Private-key import for the server (task 21, docs/tasks/21-server-key-import.md,
  stage S1 of docs/plan-server.md). Layer 2: uses tls.asn1/tls.x509 (DER, OIDs),
  tls.rsa and tls.ec (layer 1) and tls.bn/tls.sha2 (layer 0).

  Reads PEM and DER private keys and returns usable key objects, so the server
  can sign handshake messages and decrypt ClientKeyExchange. Accepted PEM
  headers: "RSA PRIVATE KEY" (PKCS#1, RFC 8016 A1.2.1), "PRIVATE KEY" (PKCS#8,
  RFC 5958) and "EC PRIVATE KEY" (SEC1, RFC 5915); an
  "ENCRYPTED PRIVATE KEY" block is rejected, never decrypted. Every malformed
  input raises the typed EKeyImportError (from tls.asn1) — no partially filled
  key is ever returned, and the returned object owns its secret material.

  Key material enters the library only here: it is never serialized to disk,
  logged or embedded in the executable. '}

{$mode objfpc}{$H+}

interface

uses
  SysUtils,
  tls.bn,
  tls.asn1,
  tls.ec,
  tls.rsa;

type
  {' The private-key format of one decoded block: PKCS#1 RSAPrivateKey
    (RFC 8016 A1.2.1), PKCS#8 PrivateKeyInfo (RFC 5958) or SEC1 ECPrivateKey
    (RFC 5915). pfEncrypted marks an "ENCRYPTED PRIVATE KEY" /
    EncryptedPrivateKeyInfo block — the reader never returns it, it rejects
    such input instead of decrypting it. '}
  TPrivateKeyFormat = (pfPKCS1, pfPKCS8, pfSEC1, pfEncrypted);

  {' DER bytes of one key block together with the format they must be parsed
    as. The format parsers (the following steps of task 21) take this blob and
    turn it into a key object; the dispatch here only decides which parser is
    the right one and never reads key fields. '}
  TKeyBlob = record
    {' Format, decided by the PEM header or by the shape of the DER. '}
    Format: TPrivateKeyFormat;
    {' The DER to hand to the matching parser. '}
    DER: TBytes;
  end;
  {' EC private key: the curve the key lives on and the key pair on it, owned by
    one object. The EC parsers (ParseSEC1ECPrivateKey, ParsePKCS8ECPrivateKey)
    hand out the curve and the pair separately and the caller owns both; this
    wrapper takes ownership of them and frees both, so the server holds a single
    object per imported EC key.
    The invariant it guarantees is a usable key: a scalar in [1, n-1] and a
    public point on the curve. The equality point = scalar*G is checked by the
    parsers, so the wrapper does not redo that multiplication.
    Sign/Verify are ECDSA (FIPS 186-4) with the hash the curve selects — SHA-256
    on P-256, SHA-384 on P-384 — so handshake messages can be signed through
    this object; PublicPointBytes is the uncompressed SEC1 point that goes into
    the Certificate message. '}
  TECPrivateKey = class
  private
    FCurve: TECCurve;
    FKeyPair: TECKeypair;
    { Views of the owned halves; a property cannot read through an object
      reference, so the getters do it. }
    function GetPrivateKey: TBN;
    function GetPublicKey: TECPoint;
    function GetCurveName: string;
  public
    {' Takes ownership of ACurve and AKeyPair: the caller must not free them
      afterwards. Every check runs before anything is taken, so a rejected call
      leaves both objects owned by the caller and frees nothing here.
      Errors — EKeyImportError: a nil curve or key pair, a nil scalar or point,
      a scalar of zero or at or above the curve order, a public point at
      infinity or off the curve. '}
    constructor Create(const ACurve: TECCurve; const AKeyPair: TECKeypair);
    destructor Destroy; override;
    {' ECDSA signature of AMessage with this key; the caller owns the result. '}
    function Sign(const AMessage: TBytes): TECDsaSig;
    {' ECDSA verification of ASig over AMessage with this key's own public
      point — used to check an imported key against a signature produced by an
      independent reference. '}
    function Verify(const AMessage: TBytes; const ASig: TECDsaSig): Boolean;
    {' The public point in the uncompressed SEC1 encoding (0x04||X||Y), the form
      a Certificate message carries. '}
    function PublicPointBytes: TBytes;
    { Views of the owned halves; the object owns both, so they are read-only. }
    property Curve: TECCurve read FCurve;
    property KeyPair: TECKeypair read FKeyPair;
    { The private scalar and the public point of the owned key pair. }
    property PrivateKey: TBN read GetPrivateKey;
    property PublicKey: TECPoint read GetPublicKey;
    {' Name of the curve: "P-256" or "P-384", for messages and diagnostics. '}
    property CurveName: string read GetCurveName;
  end;

{' Name of a key format, for error messages. '}
function PrivateKeyFormatName(AFormat: TPrivateKeyFormat): string;

{' PEM header dispatch: find the first private-key block in the text and
  report its format and its DER. Accepted headers: "RSA PRIVATE KEY" (PKCS#1),
  "PRIVATE KEY" (PKCS#8) and "EC PRIVATE KEY" (SEC1); "ENCRYPTED PRIVATE KEY"
  is rejected, never decrypted. A block is matched by its exact header, so
  "PRIVATE KEY" is never mistaken for "RSA PRIVATE KEY" or for
  "ENCRYPTED PRIVATE KEY". When the text holds several key blocks the one that
  appears first wins; anything outside the markers (blank lines, comments,
  certificate blocks, blocks of another header) is ignored.
  Errors — EKeyImportError: no private key block, an unterminated block,
  malformed base64, an encrypted block. '}
function SplitPEMKey(const APEM: RawByteString): TKeyBlob;

{' DER dispatch for a bare (not PEM, not base64) private key: the format is
  decided by the shape of the structure. All three formats start with a version
  INTEGER — 0 for PKCS#1 and PKCS#8, 1 for SEC1 — so the second element tells
  them apart: INTEGER (the modulus n) means PKCS#1, OCTET STRING (the EC
  scalar) means SEC1, and an
  AlgorithmIdentifier SEQUENCE means PKCS#8, whose algorithm OID says RSA
  (id-rsaEncryption) or EC (id-ecPublicKey); a PBES1/PBES2 OID means an
  EncryptedPrivateKeyInfo and is rejected, as is any other OID. The
  version-less EncryptedPrivateKeyInfo shape (AlgorithmIdentifier followed by
  an OCTET STRING, as openssl writes it) is rejected too. The version value is
  validated by the parser the blob is routed to; the dispatch only requires an
  INTEGER.
  Errors — EKeyImportError (EASN1Error, its base, is never leaked here). '}
function DetectDERKey(const ADER: TBytes): TKeyBlob;
{' PKCS#1 RSAPrivateKey parser (RFC 8016 A1.2.1): DER bytes of a SEQUENCE of
  version, modulus n, publicExponent e, privateExponent d, prime1 p, prime2 q,
  exponent1 dp, exponent2 dq and coefficient c → a TRSAKey
  carrying the private exponent, ready to sign handshake messages or decrypt
  ClientKeyExchange. Full validation: the version must be 0; every key field
  must be a positively, minimally encoded INTEGER (negative, zero and padded
  encodings are rejected); p*q = n; d < n; e > 1; p, q > 1; and the CRT
  parameters must match the key exactly — dp = d mod (p-1), dq = d mod (q-1),
  c = q^-1 mod p. A key that fails any check is rejected loudly, never
  returned half-built. The returned key owns clones of its components; the
  caller keeps nothing else.
  Errors — EKeyImportError: truncated or malformed DER, wrong shape (not a
  SEQUENCE, wrong element count, wrong tags), wrong version, negative/zero/
  non-minimal INTEGER, p*q <> n, d >= n, mismatched dp/dq/c. '}
function ParsePKCS1PrivateKey(const ADER: TBytes): TRSAKey;

{' PKCS#8 PrivateKeyInfo envelope parser (RFC 5958): validates the envelope and
  returns the key the algorithm identifier names as the DER blob of the format
  that key is stored in — id-rsaEncryption (OID 1.2.840.113549.1.1.1) yields
  pfPKCS1 holding a PKCS#1 RSAPrivateKey, id-ecPublicKey (OID 1.2.840.10045.2.1)
  yields pfSEC1 holding a SEC1 ECPrivateKey. What is checked here: version must
  be 0 (EncryptedPrivateKeyInfo has no version field, so a structure that does
  not start with a zero INTEGER is not a PrivateKeyInfo); privateKeyAlgorithm
  must be a SEQUENCE whose first element is a known algorithm OID; its optional
  parameters must be NULL for RSA (RFC 5958 §3, PKCS#1) or a named curve of a
  curve the library supports for EC (RFC 5915 §8 — P-256 and P-384; absent is
  allowed because the curve may be carried inside the SEC1 structure);
  privateKey must be a non-empty OCTET STRING holding a complete DER SEQUENCE
  of that format; the optional attributes [0] are rejected as unsupported; a
  PBES1/PBES2 algorithm OID is an encrypted key and is rejected, never
  decrypted. The EC path stops at the envelope on purpose: the private scalar
  and the public point are read by the SEC1 parser, which takes the blob this
  function returns.
  Errors — EKeyImportError: malformed or truncated DER, wrong version, unknown
  or encrypted algorithm OID, wrong algorithm parameters, empty or malformed
  inner key, unsupported attributes. '}
function ParsePKCS8PrivateKey(const ADER: TBytes): TKeyBlob;

{' PKCS#8 RSA private key → TRSAKey: the PKCS#8 envelope above plus the PKCS#1
  parser of the RSAPrivateKey inside the OCTET STRING, so the PKCS#1 checks
  (p*q = n, d < n, matching dp/dq/c) apply to PKCS#8 input as well. A PKCS#8
  key whose algorithm is id-ecPublicKey is rejected here, not read as RSA. '}
function ParsePKCS8RSAPrivateKey(const ADER: TBytes): TRSAKey;
{' SEC1 ECPrivateKey parser (RFC 5915): DER bytes of a SEQUENCE of version 1,
  the private scalar OCTET STRING and the optional public key and curve
  parameters → a TECKeypair on the curve the key belongs to, with ACurve set to
  a freshly built parameter object for that curve. The curve is the one the
  parameters name when the structure carries a named-curve OID, otherwise the
  one whose field size matches the scalar — 32 bytes is P-256, 48 bytes is
  P-384 — and it is confirmed by the public point lying on it. What is checked:
  the version must be 1 (ecPrivkeyVer1); the scalar must be a non-empty OCTET
  STRING of exactly the field size of the curve, holding a value in [1, n-1]
  (zero and a scalar at or above the curve order are rejected); a public key,
  when present, must be a BIT STRING with no unused bits carrying the
  uncompressed point 0x04||X||Y that lies on the curve and equals scalar*G;
  when it is absent it is derived from the scalar, so the returned pair always
  carries a usable public point. The optional public key and parameters are
  classified by what they hold rather than by their context tag number, because
  RFC 5915 puts the public key in [0] and the parameters in [1] while openssl
  writes them the other way round; a wrapper is read either as an explicit
  element (constructed, holding a BIT STRING or an OID) or as an implicit value
  (primitive, holding the content itself). Explicit EC parameters and the
  optional attributes [2] are rejected as unsupported.
  Ownership: the caller owns both the returned key pair and ACurve and frees
  them. On any failure nothing is returned and nothing built here is left
  behind — no partially filled key.
  Errors — EKeyImportError: malformed or truncated DER, wrong shape or version,
  empty or wrong-size scalar, scalar out of range, unsupported curve, malformed
  or mismatched public point, unsupported parameters or attributes. '}
function ParseSEC1ECPrivateKey(const ADER: TBytes;
  out ACurve: TECCurve): TECKeypair;

{' EC private key in a PKCS#8 envelope: the envelope parser above (algorithm
  id-ecPublicKey, its optional curve OID must name a supported curve) plus the
  SEC1 parser of the ECPrivateKey inside the OCTET STRING, so the scalar, curve
  and point checks apply to PKCS#8 input as well. A PKCS#8 key whose algorithm
  is id-rsaEncryption is rejected here, not read as EC. '}
function ParsePKCS8ECPrivateKey(const ADER: TBytes;
  out ACurve: TECCurve): TECKeypair;

implementation

{--- PEM splitting and base64 ---}

{ The PEM splitter and the base64 decoder are deliberately local to this unit,
  following the tools/rootsgen precedent: the tool keeps its own copy of the
  certstore helpers so that it stays free of the store unit, and this unit does
  the same so that key import does not pull tls.certstore (and, through it,
  chain verification) into a server build. The decoding rules below are the
  strict ones rootsgen applies: whitespace is formatting, not data, padding is
  legal only as the last one or two characters of the text, and anything
  outside the base64 alphabet is an error. Malformed input is raised as
  EKeyImportError, the typed error this unit documents. }

const
  { PEM header names accepted by the reader (task 21). The full markers are
    built from them by PEMBeginMarker/PEMEndMarker, so a block is matched by
    its exact header rather than by a loose "-----BEGIN" prefix: the header
    text sits between the dashes and must not be mistaken for key data. }
  PEM_HDR_RSA = 'RSA PRIVATE KEY';             { PKCS#1, RFC 8016 A1.2.1 }
  PEM_HDR_PKCS8 = 'PRIVATE KEY';               { PKCS#8, RFC 5958 }
  PEM_HDR_EC = 'EC PRIVATE KEY';               { SEC1, RFC 5915 }
  PEM_HDR_ENCRYPTED = 'ENCRYPTED PRIVATE KEY'; { rejected, never decrypted }

type
  { Base64 texts of the PEM blocks of one header, in file order. }
  TPEMTexts = array of RawByteString;

{ Base64 digit value, -1 for anything outside the alphabet. }
function Base64Value(AChar: Char): LongInt;
begin
  case AChar of
    'A'..'Z': Result := Ord(AChar) - Ord('A');
    'a'..'z': Result := Ord(AChar) - Ord('a') + 26;
    '0'..'9': Result := Ord(AChar) - Ord('0') + 52;
    '+': Result := 62;
    '/': Result := 63;
  else
    Result := -1;
  end;
end;

{ Strict base64 decoder for the text of one PEM block: whitespace is dropped,
  the padding must be a single '=' or '==' at the very end, and every other
  character must belong to the alphabet. Raises EKeyImportError. }
function Base64Decode(const AText: RawByteString): TBytes;
var
  S: RawByteString;
  I, J, OutLen, Padding, K, N: LongInt;
  V: array[0..3] of LongInt;
  C: Char;
  Triple: LongInt;
begin
  Result := nil;
  S := '';
  { Line breaks in PEM are formatting, not data. }
  SetLength(S, Length(AText));
  J := 0;
  for I := 1 to Length(AText) do
    if not (AText[I] in [' ', #9, #10, #13]) then
    begin
      Inc(J);
      S[J] := AText[I];
    end;
  SetLength(S, J);

  if S = '' then
    raise EKeyImportError.Create('PEM: empty key block');
  if Length(S) mod 4 <> 0 then
    raise EKeyImportError.CreateFmt(
      'base64: text length %d is not a multiple of 4', [Length(S)]);

  SetLength(Result, (Length(S) div 4) * 3);
  OutLen := 0;
  I := 1;
  while I <= Length(S) do
  begin
    V[0] := 0;
    V[1] := 0;
    V[2] := 0;
    V[3] := 0;
    Padding := 0;
    for K := 0 to 3 do
    begin
      C := S[I + K];
      if C = '=' then
      begin
        { Padding is only legal at the end of the text, never in the first
          two positions of a quartet. }
        if (I + 3 <> Length(S)) or (K < 2) then
          raise EKeyImportError.Create('base64: misplaced padding');
        Inc(Padding);
        Continue;
      end;
      if Padding > 0 then
        raise EKeyImportError.Create('base64: data after padding');
      N := Base64Value(C);
      if N < 0 then
        raise EKeyImportError.CreateFmt('base64: invalid character #%d',
          [Ord(C)]);
      V[K] := N;
    end;

    Triple := (V[0] shl 18) or (V[1] shl 12) or (V[2] shl 6) or V[3];
    Result[OutLen] := Byte(Triple shr 16);
    Inc(OutLen);
    if Padding < 2 then
    begin
      Result[OutLen] := Byte(Triple shr 8);
      Inc(OutLen);
    end;
    if Padding < 1 then
    begin
      Result[OutLen] := Byte(Triple);
      Inc(OutLen);
    end;
    Inc(I, 4);
  end;
  SetLength(Result, OutLen);
end;

{ Position of ANeedle in AHaystack at or after AFrom (1-based), 0 when absent.
  A local search: PosEx is not always available (AGENTS.md), and both sides are
  raw bytes, so the comparison is done on bytes with no encoding conversion. }
function FindFrom(const AHaystack: RawByteString; const ANeedle: RawByteString;
  AFrom: LongInt): LongInt;
var
  I, HLen, NLen: LongInt;
  H, N: PByte;
begin
  Result := 0;
  HLen := Length(AHaystack);
  NLen := Length(ANeedle);
  if (NLen = 0) or (AFrom < 1) or (AFrom + NLen - 1 > HLen) then
    Exit;
  H := PByte(AHaystack);
  N := PByte(ANeedle);
  { A needle of length NLen fits at positions 1..HLen-NLen+1, so the last
    legal start position must be tested too — a PEM file that ends right after
    its -----END----- line would otherwise look unterminated. }
  for I := AFrom to HLen - NLen + 1 do
    if CompareMem(H + I - 1, N, NLen) then
    begin
      Result := I;
      Exit;
    end;
end;

{ The -----BEGIN <AHeader>----- and -----END <AHeader>----- markers of one
  header name, exactly as openssl writes them. }
function PEMBeginMarker(const AHeader: string): RawByteString;
begin
  Result := '-----BEGIN ' + AHeader + '-----';
end;

function PEMEndMarker(const AHeader: string): RawByteString;
begin
  Result := '-----END ' + AHeader + '-----';
end;

{ Split a PEM snapshot into the base64 texts of the blocks with header
  AHeader, in file order. Text outside those markers (comments, blank lines,
  blocks with another header) is ignored. An unterminated block is an error,
  because the rest of the file cannot be trusted to be block-aligned
  afterwards. }
function ExtractPEMBlocks(const APEM: RawByteString;
  const AHeader: string): TPEMTexts;
var
  BeginMarker, EndMarker: RawByteString;
  P, Q: LongInt;
  Count: LongInt;
begin
  Result := nil;
  Count := 0;
  BeginMarker := PEMBeginMarker(AHeader);
  EndMarker := PEMEndMarker(AHeader);
  P := 1;
  while True do
  begin
    P := FindFrom(APEM, BeginMarker, P);
    if P = 0 then
      Break;
    Inc(P, Length(BeginMarker));
    Q := FindFrom(APEM, EndMarker, P);
    if Q = 0 then
      raise EKeyImportError.CreateFmt(
        'PEM: %s block opened at byte %d is not terminated',
        [AHeader, P]);
    Inc(Count);
    SetLength(Result, Count);
    Result[Count - 1] := Copy(APEM, P, Q - P);
    P := Q + Length(EndMarker);
  end;
end;

{--- Format dispatch ---}

{ The PEM headers the reader knows, paired with the format each one means.
  PEMBeginMarker/PEMEndMarker bound the header text by dashes on both sides, so
  "PRIVATE KEY" cannot match inside "RSA PRIVATE KEY" or
  "ENCRYPTED PRIVATE KEY": the dispatch picks a format by the exact header, not
  by a loose "-----BEGIN" prefix. }
const
  PEM_KEY_HEADERS: array[0..3] of string =
    (PEM_HDR_RSA, PEM_HDR_PKCS8, PEM_HDR_EC, PEM_HDR_ENCRYPTED);
  PEM_KEY_FORMATS: array[0..3] of TPrivateKeyFormat =
    (pfPKCS1, pfPKCS8, pfSEC1, pfEncrypted);

  { Algorithm OIDs of PKCS#8 (RFC 5958): the two the server can use. }
  OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1'; { id-rsaEncryption }
  OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';     { id-ecPublicKey }
  { PBES1 and PBES2 live under 1.2.840.113549.1.5.x — the prefix identifies an
    EncryptedPrivateKeyInfo, which is rejected rather than decrypted. }
  OID_PBE_PREFIX = '1.2.840.113549.1.5.';

function PrivateKeyFormatName(AFormat: TPrivateKeyFormat): string;
begin
  case AFormat of
    pfPKCS1: Result := 'PKCS#1 RSAPrivateKey';
    pfPKCS8: Result := 'PKCS#8 PrivateKeyInfo';
    pfSEC1: Result := 'SEC1 ECPrivateKey';
    pfEncrypted: Result := 'encrypted private key';
  else
    Result := 'unknown key format';
  end;
end;

{ A universal-tagged element of the given tag number (nil never matches).
  Constructedness is checked by the callers that need it. }
function IsUniversalTag(const ANode: TASN1Node; ATag: TASN1Tag): Boolean;
begin
  Result := (ANode <> nil) and (ANode.TagClass = tcUniversal) and
    (ANode.TagNumber = Ord(ATag));
end;

{ Index in PEM_KEY_HEADERS whose marker appears earliest in the text, -1 when
  the text carries no private key block. Only the position is needed: the block
  body itself is extracted by ExtractPEMBlocks. }
function FirstKeyHeaderIndex(const APEM: RawByteString): LongInt;
var
  I, P, Best: LongInt;
begin
  Result := -1;
  Best := 0;
  for I := 0 to High(PEM_KEY_HEADERS) do
  begin
    P := FindFrom(APEM, PEMBeginMarker(PEM_KEY_HEADERS[I]), 1);
    if (P > 0) and ((Best = 0) or (P < Best)) then
    begin
      Best := P;
      Result := I;
    end;
  end;
end;

function SplitPEMKey(const APEM: RawByteString): TKeyBlob;
var
  Index: LongInt;
  Texts: TPEMTexts;
begin
  Result.Format := pfEncrypted;
  Result.DER := nil;

  Index := FirstKeyHeaderIndex(APEM);
  if Index < 0 then
    raise EKeyImportError.Create(
      'PEM: no private key block found (expected RSA PRIVATE KEY, ' +
      'PRIVATE KEY or EC PRIVATE KEY)');

  Result.Format := PEM_KEY_FORMATS[Index];
  if Result.Format = pfEncrypted then
    raise EKeyImportError.Create(
      'PEM: ENCRYPTED PRIVATE KEY is not supported — encrypted keys are ' +
      'never decrypted');

  { ExtractPEMBlocks raises on an unterminated block and returns the bodies in
    file order; the first block of this header is the key. The blob is filled
    only after the base64 has decoded, so a malformed block leaves the caller
    with nothing rather than with a half-read key. }
  Texts := ExtractPEMBlocks(APEM, PEM_KEY_HEADERS[Index]);
  Result.DER := Base64Decode(Texts[0]);
end;

function DetectDERKey(const ADER: TBytes): TKeyBlob;
var
  Root, Second, OidNode, VersionNode: TASN1Node;
  Oid: string;
begin
  Result.Format := pfEncrypted;
  Result.DER := nil;

  Root := nil;
  try
    { ParseDER reports a plain EASN1Error; key import is documented to raise
      the typed EKeyImportError, so the failure is re-raised as one. }
    try
      Root := ParseDER(ADER);
    except
      on E: EASN1Error do
        raise EKeyImportError.CreateFmt(
          'DER: malformed private key: %s', [E.Message]);
    end;

    if (Root.TagClass <> tcUniversal) or (Root.TagNumber <> Ord(atSequence)) or
       not Root.IsConstructor then
      raise EKeyImportError.Create('DER: private key is not a SEQUENCE');
    if Root.ChildCount < 2 then
      raise EKeyImportError.Create(
        'DER: private key SEQUENCE has fewer than 2 elements');

    { RFC 5652 EncryptedPrivateKeyInfo carries no version field: a SEQUENCE of
      an AlgorithmIdentifier and an OCTET STRING. openssl writes exactly that
      shape, so it is recognised here and rejected — an encrypted key is never
      decrypted. A PrivateKeyInfo cannot match this shape, because its first
      element is an INTEGER. }
    VersionNode := Root.ChildAt(0);
    Second := Root.ChildAt(1);
    if IsUniversalTag(VersionNode, atSequence) and VersionNode.IsConstructor and
       IsUniversalTag(Second, atOctetString) then
      raise EKeyImportError.Create(
        'DER: encrypted private key (EncryptedPrivateKeyInfo) is not supported ' +
        '— encrypted keys are never decrypted');

    { All three formats start with a version INTEGER — 0 for PKCS#1 and
      PKCS#8, 1 for SEC1 — so its value is checked by the parser the blob is
      routed to. Here only the tag has to be right, which already rejects a
      certificate: its first element is a context [0] tag, not a version. }
    if not IsUniversalTag(VersionNode, atInteger) then
      raise EKeyImportError.Create('DER: private key version is not an INTEGER');
    if VersionNode.DataLength = 0 then
      raise EKeyImportError.Create('DER: private key version INTEGER is empty');

    { The second element decides the format. }
    if IsUniversalTag(Second, atSequence) and Second.IsConstructor then
    begin
      { PKCS#8 PrivateKeyInfo: version | AlgorithmIdentifier | OCTET STRING. }
      if Root.ChildCount < 3 then
        raise EKeyImportError.Create(
          'PKCS#8: PrivateKeyInfo has fewer than 3 elements');
      if not IsUniversalTag(Root.ChildAt(2), atOctetString) then
        raise EKeyImportError.Create(
          'PKCS#8: the private key is not an OCTET STRING');

      OidNode := Second.FirstChild;
      if not IsUniversalTag(OidNode, atObjectIdentifier) then
        raise EKeyImportError.Create(
          'PKCS#8: AlgorithmIdentifier has no OBJECT IDENTIFIER');
      try
        Oid := ReadOID(OidNode);
      except
        on E: EASN1Error do
          raise EKeyImportError.CreateFmt(
            'PKCS#8: malformed algorithm OID: %s', [E.Message]);
      end;

      if (Oid = OID_RSA_ENCRYPTION) or (Oid = OID_EC_PUBLIC_KEY) then
        Result.Format := pfPKCS8
      else if Copy(Oid, 1, Length(OID_PBE_PREFIX)) = OID_PBE_PREFIX then
        raise EKeyImportError.CreateFmt(
          'PKCS#8: encrypted private key (algorithm %s) is not supported — ' +
          'encrypted keys are never decrypted', [Oid])
      else
        raise EKeyImportError.CreateFmt(
          'PKCS#8: unsupported algorithm OID %s (expected %s or %s)',
          [Oid, OID_RSA_ENCRYPTION, OID_EC_PUBLIC_KEY]);
    end
    else if IsUniversalTag(Second, atInteger) then
      { PKCS#1 RSAPrivateKey: version | n | e | d | p | q | ... }
      Result.Format := pfPKCS1
    else if IsUniversalTag(Second, atOctetString) then
      { SEC1 ECPrivateKey: version | OCTET STRING scalar | [0] pub | [1] params }
      Result.Format := pfSEC1
    else
      raise EKeyImportError.CreateFmt(
        'DER: unexpected second element %s of the private key SEQUENCE',
        [TagName(Second.Tag)]);

    { The node tree is only the shape; the bytes stay owned by the caller and
      are handed to the parser, which re-reads them and frees its own tree. }
    Result.DER := ADER;
  finally
    Root.Free;
  end;
end;

{--- PKCS#1 RSAPrivateKey (RFC 8016 A1.2.1) ---}

{ DER INTEGER → positive TBN for key fields. Key components are unsigned, so
  a negative encoding (high bit of the first content byte set) is rejected
  rather than read as a modulus — ReadInteger would silently take the absolute
  value. DER also requires the shortest two's-complement form, so a leading
  0x00 that is not needed to keep the value positive (next byte < 0x80) is a
  malformed encoding and is rejected too. Zero is rejected: every RSAPrivateKey
  field except the version is nonzero. Field names come from RFC 8016 so an
  error says which element of the SEQUENCE was wrong. }
function ReadPositiveInteger(const ANode: TASN1Node;
  const AField: string): TBN;
var
  D: TBytes;
begin
  if not IsUniversalTag(ANode, atInteger) or ANode.IsConstructor then
    raise EKeyImportError.CreateFmt('PKCS#1: %s is not an INTEGER', [AField]);
  D := ANode.Data;
  if Length(D) = 0 then
    raise EKeyImportError.CreateFmt('PKCS#1: %s INTEGER is empty', [AField]);
  if (D[0] and $80) <> 0 then
    raise EKeyImportError.CreateFmt('PKCS#1: %s is negative', [AField]);
  if (Length(D) > 1) and (D[0] = 0) and ((D[1] and $80) = 0) then
    raise EKeyImportError.CreateFmt(
      'PKCS#1: %s INTEGER is not minimally encoded', [AField]);
  Result := TBN.FromBytes(D, True);
  { The object is released before the raise: a rejected field must not leave a
    TBN behind, and the caller never receives a value it would have to free. }
  if Result.IsZero then
  begin
    Result.Free;
    Result := nil;
    raise EKeyImportError.CreateFmt('PKCS#1: %s is zero', [AField]);
  end;
end;

{ RSAPrivateKey version (RFC 8016: Version ::= INTEGER, the only defined
  value is 0). The minimal DER encoding of 0 is the single byte 0x00, so any
  other content — 1, a padded zero, a negative number — is rejected. }
function CheckRSAVersion(const ANode: TASN1Node): Boolean;
var
  D: TBytes;
begin
  if not IsUniversalTag(ANode, atInteger) or ANode.IsConstructor then
    raise EKeyImportError.Create('PKCS#1: version is not an INTEGER');
  D := ANode.Data;
  Result := (Length(D) = 1) and (D[0] = 0);
  if not Result then
    raise EKeyImportError.Create(
      'PKCS#1: version is not 0 (multi-prime keys are not supported)');
end;

{ Builds a TRSAKey from an already-parsed RSAPrivateKey SEQUENCE node. Shared
  by ParsePKCS1PrivateKey and, later in this unit, by the PKCS#8 RSA path,
  whose OCTET STRING carries exactly this structure. Every check raises
  EKeyImportError before any key object exists, so a rejected input leaves no
  partial key. Every TBN built here is released in the finally block below:
  the field reads sit inside that block and every variable starts as nil, so
  a malformed element in the middle of the SEQUENCE does not leave the
  components read before it behind. TRSAKey.FromPrivate clones the five
  components it keeps, so the key never shares a TBN with this function. }
function ParseRSAPrivateKeyNode(const ARoot: TASN1Node): TRSAKey;
var
  N, E, D, P, Q, DP, DQ, C, One, Pm1, Qm1, Check: TBN;
begin
  Result := nil;
  { Nil-initialised so the finally block frees exactly the objects that were
  built, on every path — including a raise in the middle of the field reads. }
  N := nil;
  E := nil;
  D := nil;
  P := nil;
  Q := nil;
  DP := nil;
  DQ := nil;
  C := nil;
  One := nil;
  Pm1 := nil;
  Qm1 := nil;
  Check := nil;

  if ARoot.ChildCount <> 9 then
    raise EKeyImportError.CreateFmt(
      'PKCS#1: RSAPrivateKey has %d elements, expected 9', [ARoot.ChildCount]);
  CheckRSAVersion(ARoot.ChildAt(0));
  try
    N := ReadPositiveInteger(ARoot.ChildAt(1), 'modulus');
    E := ReadPositiveInteger(ARoot.ChildAt(2), 'publicExponent');
    D := ReadPositiveInteger(ARoot.ChildAt(3), 'privateExponent');
    P := ReadPositiveInteger(ARoot.ChildAt(4), 'prime1');
    Q := ReadPositiveInteger(ARoot.ChildAt(5), 'prime2');
    DP := ReadPositiveInteger(ARoot.ChildAt(6), 'exponent1');
    DQ := ReadPositiveInteger(ARoot.ChildAt(7), 'exponent2');
    C := ReadPositiveInteger(ARoot.ChildAt(8), 'coefficient');

    One := TBN.FromQWord(1);
    if E.Compare(One) <= 0 then
      raise EKeyImportError.Create('PKCS#1: publicExponent must be > 1');
    if P.Compare(One) <= 0 then
      raise EKeyImportError.Create('PKCS#1: prime1 must be > 1');
    if Q.Compare(One) <= 0 then
      raise EKeyImportError.Create('PKCS#1: prime2 must be > 1');
    if D.Compare(N) >= 0 then
      raise EKeyImportError.Create(
        'PKCS#1: privateExponent is not below the modulus');

    { The private part must belong to this modulus: p*q = n. }
    Check := P.Mul(Q);
    try
      if not Check.Equal(N) then
        raise EKeyImportError.Create(
          'PKCS#1: prime1 * prime2 does not equal the modulus');
    finally
      Check.Free;
      Check := nil;
    end;

    { The CRT parameters must match d, p, q exactly (RFC 8016 A1.2.1):
      exponent1 = d mod (p-1), exponent2 = d mod (q-1), coefficient =
      q^-1 mod p. A mismatched triple is a corrupt key, not a usable one,
      so it is rejected instead of being recomputed. p, q > 1 checked above
      keeps p-1 and q-1 nonzero; ModInverse returns nil when q is not
      invertible mod p (which also covers p = q). }
    Pm1 := P.Sub(One);
    Qm1 := Q.Sub(One);
    Check := D.Modulo(Pm1);
    try
      if not Check.Equal(DP) then
        raise EKeyImportError.Create(
          'PKCS#1: exponent1 does not equal d mod (p-1)');
    finally
      Check.Free;
      Check := nil;
    end;
    Check := D.Modulo(Qm1);
    try
      if not Check.Equal(DQ) then
        raise EKeyImportError.Create(
          'PKCS#1: exponent2 does not equal d mod (q-1)');
    finally
      Check.Free;
      Check := nil;
    end;
    Check := Q.ModInverse(P);
    try
      if (Check = nil) or not Check.Equal(C) then
        raise EKeyImportError.Create(
          'PKCS#1: coefficient does not equal q^-1 mod p');
    finally
      Check.Free;
      Check := nil;
    end;

    { All checks passed; FromPrivate clones the components and re-checks
      p*q = n and d < n, so the key owns its own copy of the secret. }
    Result := TRSAKey.FromPrivate(N, E, D, P, Q);
  finally
    N.Free;
    E.Free;
    D.Free;
    P.Free;
    Q.Free;
    DP.Free;
    DQ.Free;
    C.Free;
    One.Free;
    Pm1.Free;
    Qm1.Free;
    Check.Free;
  end;
end;

function ParsePKCS1PrivateKey(const ADER: TBytes): TRSAKey;
var
  Root: TASN1Node;
begin
  Result := nil;
  Root := nil;
  try
    { ParseDER reports a plain EASN1Error; key import is documented to raise
      the typed EKeyImportError, so the failure is re-raised as one. }
    try
      Root := ParseDER(ADER);
    except
      on E: EASN1Error do
        raise EKeyImportError.CreateFmt(
          'DER: malformed PKCS#1 key: %s', [E.Message]);
    end;
    if (Root.TagClass <> tcUniversal) or (Root.TagNumber <> Ord(atSequence)) or
       not Root.IsConstructor then
      raise EKeyImportError.Create('PKCS#1: RSAPrivateKey is not a SEQUENCE');
    Result := ParseRSAPrivateKeyNode(Root);
  finally
    Root.Free;
  end;
end;

{--- PKCS#8 PrivateKeyInfo (RFC 5958) ---}

{ Named-curve OIDs the library supports (RFC 5915 §8): prime256v1 (P-256) and
  secp384r1 (P-384). The PKCS#8 algorithm parameters and the SEC1 [1]
  parameters both name the curve with one of these. }
const
  OID_CURVE_P256 = '1.2.840.10045.3.1.7';
  OID_CURVE_P384 = '1.3.132.0.34';

{ Tag of a node as text, context tags included: an error must name the element
  that was wrong even when it is not a universal tag (TagName only knows the
  universal ones). }
function DescribeTag(const ANode: TASN1Node): string;
begin
  if ANode = nil then
    Result := 'missing element'
  else if ANode.TagClass = tcUniversal then
    Result := TagName(ANode.Tag)
  else if ANode.TagClass = tcContextSpecific then
    Result := 'context [' + IntToStr(ANode.TagNumber) + ']'
  else
    Result := 'tag class ' + IntToStr(Ord(ANode.TagClass)) + ' number ' +
      IntToStr(ANode.TagNumber);
  if ANode.IsConstructor then
    Result := Result + ' (constructed)';
end;

{ PKCS#8 version: RFC 5958 fixes PrivateKeyInfo at 0, and DER encodes 0 as the
  single byte 0x00. EncryptedPrivateKeyInfo has no version field at all, so a
  structure whose first element is not a zero INTEGER is not a PrivateKeyInfo —
  the encrypted shape is rejected here rather than decrypted. }
function CheckPKCS8Version(const ANode: TASN1Node): Boolean;
var
  D: TBytes;
begin
  if not IsUniversalTag(ANode, atInteger) or ANode.IsConstructor then
    raise EKeyImportError.CreateFmt(
      'PKCS#8: version is not an INTEGER (%s)', [DescribeTag(ANode)]);
  D := ANode.Data;
  Result := (Length(D) = 1) and (D[0] = 0);
  if not Result then
    raise EKeyImportError.Create(
      'PKCS#8: version is not 0 (EncryptedPrivateKeyInfo has no version field)');
end;

{ The algorithm of a PKCS#8 AlgorithmIdentifier SEQUENCE: its OID and the
  format the OID names. id-rsaEncryption means the inner key is a PKCS#1
  RSAPrivateKey, id-ecPublicKey a SEC1 ECPrivateKey. The optional parameters
  element must fit the algorithm: NULL (or absent) for rsaEncryption, a named
  curve of a supported curve (or absent — the curve may be inside the SEC1
  structure) for id-ecPublicKey. A PBES1/PBES2 OID is an encrypted key and is
  rejected, never decrypted; any other OID is an unsupported algorithm. }
function ReadPKCS8Algorithm(const AAlg: TASN1Node): TPrivateKeyFormat;
var
  OidNode, Params: TASN1Node;
  Oid, Curve: string;
begin
  Result := pfEncrypted;
  if not IsUniversalTag(AAlg, atSequence) or not AAlg.IsConstructor then
    raise EKeyImportError.CreateFmt(
      'PKCS#8: privateKeyAlgorithm is not a SEQUENCE (%s)', [DescribeTag(AAlg)]);
  if AAlg.ChildCount < 1 then
    raise EKeyImportError.Create('PKCS#8: AlgorithmIdentifier is empty');
  if AAlg.ChildCount > 2 then
    raise EKeyImportError.CreateFmt(
      'PKCS#8: AlgorithmIdentifier has %d elements, expected at most 2',
      [AAlg.ChildCount]);

  OidNode := AAlg.FirstChild;
  if not IsUniversalTag(OidNode, atObjectIdentifier) then
    raise EKeyImportError.CreateFmt(
      'PKCS#8: algorithm is not an OBJECT IDENTIFIER (%s)',
      [DescribeTag(OidNode)]);
  try
    Oid := ReadOID(OidNode);
  except
    on E: EASN1Error do
      raise EKeyImportError.CreateFmt(
        'PKCS#8: malformed algorithm OID: %s', [E.Message]);
  end;

  Params := nil;
  if AAlg.ChildCount > 1 then
    Params := AAlg.ChildAt(1);

  if Oid = OID_RSA_ENCRYPTION then
  begin
    { PKCS#1 requires NULL parameters (RFC 5958 §3); omitting them is
      tolerated because some encoders leave the element out. Anything else is
      another algorithm wearing the rsaEncryption OID. }
    if (Params <> nil) and
       not (IsUniversalTag(Params, atNull) and not Params.IsConstructor) then
      raise EKeyImportError.CreateFmt(
        'PKCS#8: rsaEncryption parameters must be NULL, got %s',
        [DescribeTag(Params)]);
    Result := pfPKCS1;
  end
  else if Oid = OID_EC_PUBLIC_KEY then
  begin
    if Params <> nil then
    begin
      if IsUniversalTag(Params, atObjectIdentifier) and not Params.IsConstructor then
      begin
        try
          Curve := ReadOID(Params);
        except
          on E: EASN1Error do
            raise EKeyImportError.CreateFmt(
              'PKCS#8: malformed curve OID: %s', [E.Message]);
        end;
        if (Curve <> OID_CURVE_P256) and (Curve <> OID_CURVE_P384) then
          raise EKeyImportError.CreateFmt(
            'PKCS#8: curve %s is not supported (expected P-256 %s or P-384 %s)',
            [Curve, OID_CURVE_P256, OID_CURVE_P384]);
      end
      else if IsUniversalTag(Params, atSequence) and Params.IsConstructor then
        raise EKeyImportError.Create(
          'PKCS#8: explicit EC parameters are not supported — expected a named ' +
          'curve OID')
      else
        raise EKeyImportError.CreateFmt(
          'PKCS#8: id-ecPublicKey parameters are not a curve OID (%s)',
          [DescribeTag(Params)]);
    end;
    Result := pfSEC1;
  end
  else if Copy(Oid, 1, Length(OID_PBE_PREFIX)) = OID_PBE_PREFIX then
    raise EKeyImportError.CreateFmt(
      'PKCS#8: encrypted private key (algorithm %s) is not supported — ' +
      'encrypted keys are never decrypted', [Oid])
  else
    raise EKeyImportError.CreateFmt(
      'PKCS#8: unsupported algorithm OID %s (expected %s or %s)',
      [Oid, OID_RSA_ENCRYPTION, OID_EC_PUBLIC_KEY]);
end;

function ParsePKCS8PrivateKey(const ADER: TBytes): TKeyBlob;
var
  Root, KeyNode, Inner, VersionNode, Second: TASN1Node;
  Data: TBytes;
begin
  Result.Format := pfEncrypted;
  Result.DER := nil;
  Root := nil;
  Inner := nil;
  try
    { ParseDER reports a plain EASN1Error; key import raises the typed
      EKeyImportError, so the failure is re-raised as one. }
    try
      Root := ParseDER(ADER);
    except
      on E: EASN1Error do
        raise EKeyImportError.CreateFmt(
          'DER: malformed PKCS#8 key: %s', [E.Message]);
    end;

    if (Root.TagClass <> tcUniversal) or (Root.TagNumber <> Ord(atSequence)) or
       not Root.IsConstructor then
      raise EKeyImportError.CreateFmt(
        'PKCS#8: PrivateKeyInfo is not a SEQUENCE (%s)', [DescribeTag(Root)]);
    if Root.ChildCount < 2 then
      raise EKeyImportError.CreateFmt(
        'PKCS#8: PrivateKeyInfo has %d elements, expected at least 3',
        [Root.ChildCount]);

    { RFC 5652 EncryptedPrivateKeyInfo carries no version field: a SEQUENCE of
      an AlgorithmIdentifier and an OCTET STRING, exactly the shape openssl
      writes for an encrypted key. It is recognised here and rejected — an
      encrypted key is never decrypted. A PrivateKeyInfo cannot match this
      shape, because its first element is an INTEGER. }
    VersionNode := Root.ChildAt(0);
    Second := Root.ChildAt(1);
    if IsUniversalTag(VersionNode, atSequence) and VersionNode.IsConstructor and
       IsUniversalTag(Second, atOctetString) then
      raise EKeyImportError.Create(
        'DER: encrypted private key (EncryptedPrivateKeyInfo) is not supported ' +
        '— encrypted keys are never decrypted');

    CheckPKCS8Version(VersionNode);
    if Root.ChildCount < 3 then
      raise EKeyImportError.CreateFmt(
        'PKCS#8: PrivateKeyInfo has %d elements, expected at least 3',
        [Root.ChildCount]);
    Result.Format := ReadPKCS8Algorithm(Second);

    KeyNode := Root.ChildAt(2);
    if not IsUniversalTag(KeyNode, atOctetString) or KeyNode.IsConstructor then
      raise EKeyImportError.CreateFmt(
        'PKCS#8: privateKey is not an OCTET STRING (%s)', [DescribeTag(KeyNode)]);
    Data := KeyNode.Data;
    if Length(Data) = 0 then
      raise EKeyImportError.Create('PKCS#8: privateKey OCTET STRING is empty');

    { RFC 5958 allows an optional attributes [0] after privateKey. The library
      has no use for them, so a key that carries them is rejected rather than
      silently read past them. }
    if Root.ChildCount > 3 then
      raise EKeyImportError.CreateFmt(
        'PKCS#8: attributes %s are not supported',
        [DescribeTag(Root.ChildAt(3))]);

    { The OCTET STRING must hold a complete DER structure of the format the
      algorithm names — nothing else, no trailing bytes. Its fields are checked
      by the parser this blob is handed to (the PKCS#1 parser for RSA, the SEC1
      parser for EC), so the envelope only requires a SEQUENCE. }
    try
      Inner := ParseDER(Data);
    except
      on E: EASN1Error do
        raise EKeyImportError.CreateFmt(
          'PKCS#8: inner %s key is malformed: %s',
          [PrivateKeyFormatName(Result.Format), E.Message]);
    end;
    if (Inner.TagClass <> tcUniversal) or (Inner.TagNumber <> Ord(atSequence)) or
       not Inner.IsConstructor then
      raise EKeyImportError.CreateFmt(
        'PKCS#8: inner %s key is not a SEQUENCE (%s)',
        [PrivateKeyFormatName(Result.Format), DescribeTag(Inner)]);

    { The blob is a copy of the content bytes: the node tree is freed below and
      the caller must not depend on it. }
    SetLength(Result.DER, Length(Data));
    Move(Data[0], Result.DER[0], Length(Data));
  finally
    Root.Free;
    Inner.Free;
  end;
end;

function ParsePKCS8RSAPrivateKey(const ADER: TBytes): TRSAKey;
var
  Blob: TKeyBlob;
  Inner: TASN1Node;
begin
  Result := nil;
  { The envelope names the algorithm; an EC key must not be read as RSA. }
  Blob := ParsePKCS8PrivateKey(ADER);
  if Blob.Format <> pfPKCS1 then
    raise EKeyImportError.CreateFmt(
      'PKCS#8: %s is not an RSA private key', [PrivateKeyFormatName(Blob.Format)]);

  Inner := nil;
  try
    try
      Inner := ParseDER(Blob.DER);
    except
      on E: EASN1Error do
        raise EKeyImportError.CreateFmt(
          'PKCS#8: malformed inner RSAPrivateKey: %s', [E.Message]);
    end;
    { The envelope already checked the outer SEQUENCE; ParseRSAPrivateKeyNode
      validates every field of the PKCS#1 structure inside. }
    Result := ParseRSAPrivateKeyNode(Inner);
  finally
    Inner.Free;
  end;
end;

{--- SEC1 ECPrivateKey (RFC 5915) ---}

{ Field size in bytes of a curve: ceil(bitlength(p)/8), so 32 for P-256 and 48
  for P-384. The private scalar and the uncompressed point are both sized by it. }
function CurveFieldSize(const ACurve: TECCurve): LongInt;
begin
  Result := (ACurve.P.BitLength + 7) div 8;
end;

{ Short name of a supported curve, for error messages. Named CurveShortName
  rather than CurveName so that it is not shadowed by the TECPrivateKey
  property of the same name inside that class's methods. }
function CurveShortName(const ACurve: TECCurve): string;
begin
  if CurveFieldSize(ACurve) = 32 then
    Result := 'P-256'
  else
    Result := 'P-384';
end;

{ A fresh parameter object for a named curve OID, nil when the OID names a curve
  the library does not support. CurveP256/CurveP384 build a new object on every
  call, so whoever calls this owns what comes back and frees it. }
function CurveForOID(const AOid: string): TECCurve;
begin
  if AOid = OID_CURVE_P256 then
    Result := CurveP256
  else if AOid = OID_CURVE_P384 then
    Result := CurveP384
  else
    Result := nil;
end;

{ The curve whose field size is ALen bytes. RFC 5915 stores the scalar as a
  fixed-size big-endian octet string, so 32 bytes is P-256 and 48 bytes is
  P-384; nil for any other length. }
function CurveForScalarLength(ALen: LongInt): TECCurve;
begin
  case ALen of
    32: Result := CurveP256;
    48: Result := CurveP384;
  else
    Result := nil;
  end;
end;

{ SEC1 version: RFC 5915 fixes ECPrivateKey at ecPrivkeyVer1 = 1, whose minimal
  DER encoding is the single byte 0x01. Anything else — 0, 2, a padded one — is
  a version this library cannot read. }
function CheckSEC1Version(const ANode: TASN1Node): Boolean;
var
  D: TBytes;
begin
  if not IsUniversalTag(ANode, atInteger) or ANode.IsConstructor then
    raise EKeyImportError.CreateFmt(
      'SEC1: version is not an INTEGER (%s)', [DescribeTag(ANode)]);
  D := ANode.Data;
  Result := (Length(D) = 1) and (D[0] = 1);
  if not Result then
    raise EKeyImportError.Create('SEC1: version is not 1 (ecPrivkeyVer1)');
end;

{ The element a context wrapper carries: the wrapper itself when it is primitive
  (an implicit encoding), its single child when it is constructed (an explicit
  encoding, as openssl writes it). A constructed wrapper holding more than one
  element is malformed. }
function UnwrapContext(const ANode: TASN1Node): TASN1Node;
begin
  if not ANode.IsConstructor then
    Result := ANode
  else if ANode.ChildCount <> 1 then
    raise EKeyImportError.CreateFmt(
      'SEC1: context [%d] holds %d elements, expected 1',
      [ANode.TagNumber, ANode.ChildCount])
  else
    Result := ANode.FirstChild;
end;

{ Content of the BIT STRING holding the public point: the leading unused-bits
  count must be 0 — a point is a whole number of bytes — and the rest is the
  point itself. The bytes are copied out, so the caller never depends on the
  node tree. }
function ReadPointBits(const ANode: TASN1Node): TBytes;
var
  D: TBytes;
begin
  Result := nil;
  D := ANode.Data;
  if Length(D) = 0 then
    raise EKeyImportError.Create('SEC1: public key BIT STRING is empty');
  if D[0] <> 0 then
    raise EKeyImportError.CreateFmt(
      'SEC1: public key BIT STRING has %d unused bits', [D[0]]);
  SetLength(Result, Length(D) - 1);
  if Length(Result) > 0 then
    Move(D[1], Result[0], Length(Result));
end;

{ Builds a key pair from an already-parsed ECPrivateKey SEQUENCE node. Shared by
  ParseSEC1ECPrivateKey and the PKCS#8 EC path, whose OCTET STRING carries
  exactly this structure. Every check raises EKeyImportError before anything is
  handed out, and every object built on a failing path is freed here, so a
  rejected key leaves nothing behind. }
function ParseSEC1ECPrivateKeyNode(const ARoot: TASN1Node;
  out ACurve: TECCurve): TECKeypair;
var
  El, Inner, OidNode: TASN1Node;
  Derived: TECPoint;
  Curve: TECCurve;
  D: TBN;
  Pub: TECPoint;
  Scalar, Point, Content: TBytes;
  CurveOid: string;
  I, FS: LongInt;
  HavePoint, HaveCurve: Boolean;
begin
  Result := nil;
  ACurve := nil;
  Curve := nil;
  D := nil;
  Pub := nil;
  Derived := nil;
  Scalar := nil;
  Point := nil;
  CurveOid := '';
  HavePoint := False;
  HaveCurve := False;

  if not IsUniversalTag(ARoot, atSequence) or not ARoot.IsConstructor then
    raise EKeyImportError.CreateFmt(
      'SEC1: ECPrivateKey is not a SEQUENCE (%s)', [DescribeTag(ARoot)]);
  if ARoot.ChildCount < 2 then
    raise EKeyImportError.CreateFmt(
      'SEC1: ECPrivateKey has %d elements, expected at least 2',
      [ARoot.ChildCount]);

  CheckSEC1Version(ARoot.ChildAt(0));

  El := ARoot.ChildAt(1);
  if not IsUniversalTag(El, atOctetString) or El.IsConstructor then
    raise EKeyImportError.CreateFmt(
      'SEC1: privateKey is not an OCTET STRING (%s)', [DescribeTag(El)]);
  Scalar := El.Data;
  if Length(Scalar) = 0 then
    raise EKeyImportError.Create('SEC1: privateKey OCTET STRING is empty');

  { The optional elements after the scalar. RFC 5915 puts the public key in [0]
    and the curve parameters in [1]; openssl writes them the other way round, so
    each element is classified by what it holds rather than by its tag number.
    The attributes [2] have no use here and are rejected rather than skipped. }
  for I := 2 to ARoot.ChildCount - 1 do
  begin
    El := ARoot.ChildAt(I);
    if El.TagClass <> tcContextSpecific then
      raise EKeyImportError.CreateFmt(
        'SEC1: unexpected element %s after the private key',
        [DescribeTag(El)]);
    if El.TagNumber = 2 then
      raise EKeyImportError.Create(
        'SEC1: attributes [2] are not supported');
    if (El.TagNumber <> 0) and (El.TagNumber <> 1) then
      raise EKeyImportError.CreateFmt(
        'SEC1: context [%d] is not supported', [El.TagNumber]);

    Inner := UnwrapContext(El);
    if IsUniversalTag(Inner, atBitString) and not Inner.IsConstructor then
    begin
      if HavePoint then
        raise EKeyImportError.Create(
          'SEC1: two public keys in one ECPrivateKey');
      Point := ReadPointBits(Inner);
      HavePoint := True;
    end
    else if IsUniversalTag(Inner, atObjectIdentifier) and
      not Inner.IsConstructor then
    begin
      if HaveCurve then
        raise EKeyImportError.Create(
          'SEC1: two curve parameters in one ECPrivateKey');
      try
        CurveOid := ReadOID(Inner);
      except
        on E: EASN1Error do
          raise EKeyImportError.CreateFmt(
            'SEC1: malformed curve OID: %s', [E.Message]);
      end;
      HaveCurve := True;
    end
    else if IsUniversalTag(Inner, atSequence) and Inner.IsConstructor then
      raise EKeyImportError.Create(
        'SEC1: explicit EC parameters are not supported — expected a named ' +
        'curve OID')
    else if (Inner = El) and not Inner.IsConstructor then
    begin
      { A primitive context wrapper carries the value itself, with no universal
        tag of its own: RFC 5915 declares publicKey and parameters as [0]/[1]
        without EXPLICIT, so a strictly conforming encoder writes the BIT STRING
        and the OID content straight into the wrapper (openssl wraps them in a
        constructed element instead). The two are told apart by their first
        content byte — a BIT STRING starts with its unused-bit count (0..7), a
        curve OID starts with the first two arcs, which is >= 40 for every curve
        this library knows. A wrong guess fails the length checks below and is
        rejected, never read as a key. }
      Content := Inner.Data;
      if (Length(Content) > 0) and (Content[0] <= 7) then
      begin
        if HavePoint then
          raise EKeyImportError.Create(
            'SEC1: two public keys in one ECPrivateKey');
        Point := ReadPointBits(Inner);
        HavePoint := True;
      end
      else
      begin
        if HaveCurve then
          raise EKeyImportError.Create(
            'SEC1: two curve parameters in one ECPrivateKey');
        { ReadOID only accepts a universal-tagged node, so the OID content is
          read through a temporary node that owns nothing. }
        OidNode := TASN1Node.Create(tcUniversal, Ord(atObjectIdentifier), False);
        OidNode.Data := Content;
        try
          try
            CurveOid := ReadOID(OidNode);
          except
            on E: EASN1Error do
              raise EKeyImportError.CreateFmt(
                'SEC1: malformed curve OID: %s', [E.Message]);
          end;
        finally
          OidNode.Free;
        end;
        HaveCurve := True;
      end;
    end
    else
      raise EKeyImportError.CreateFmt(
        'SEC1: unsupported content %s in context [%d]',
        [DescribeTag(Inner), El.TagNumber]);
  end;

  try
    { The curve: the one the parameters name when they are present, otherwise
      the one whose field size matches the scalar (32 bytes → P-256, 48 → P-384),
      confirmed below by the public point lying on it. }
    if HaveCurve then
    begin
      Curve := CurveForOID(CurveOid);
      if Curve = nil then
        raise EKeyImportError.CreateFmt(
          'SEC1: curve %s is not supported (expected P-256 %s or P-384 %s)',
          [CurveOid, OID_CURVE_P256, OID_CURVE_P384]);
    end
    else
    begin
      Curve := CurveForScalarLength(Length(Scalar));
      if Curve = nil then
        raise EKeyImportError.CreateFmt(
          'SEC1: private scalar is %d bytes, expected 32 (P-256) or 48 (P-384)',
          [Length(Scalar)]);
    end;

    { A scalar whose length does not match the named curve is a corrupt key, not
      a key of some other curve: the parameters say which curve it belongs to. }
    FS := CurveFieldSize(Curve);
    if Length(Scalar) <> FS then
      raise EKeyImportError.CreateFmt(
        'SEC1: private scalar is %d bytes, expected %d for %s',
        [Length(Scalar), FS, CurveShortName(Curve)]);

    { The scalar must be a usable private value: 1 <= d < n. Zero would make the
      public point the point at infinity, and a value at or above the order is
      not a scalar of the group. }
    D := TBN.FromBytes(Scalar, True);
    if D.IsZero then
      raise EKeyImportError.Create('SEC1: private scalar is zero');
    if D.Compare(Curve.N) >= 0 then
      raise EKeyImportError.Create(
        'SEC1: private scalar is not below the curve order');

    if HavePoint then
    begin
      if Length(Point) <> 1 + 2 * FS then
        raise EKeyImportError.CreateFmt(
          'SEC1: public point is %d bytes, expected %d for an uncompressed ' +
          '%s point', [Length(Point), 1 + 2 * FS, CurveShortName(Curve)]);
      if Point[0] <> $04 then
        raise EKeyImportError.Create(
          'SEC1: public key is not an uncompressed point (expected 0x04)');
      try
        Pub := DecodePoint(Curve, Point);
      except
        on E: EBNError do
          raise EKeyImportError.CreateFmt(
            'SEC1: malformed public key: %s', [E.Message]);
      end;
      if Pub.Infinity then
        raise EKeyImportError.Create(
          'SEC1: public key is the point at infinity');
      if not IsOnCurve(Curve, Pub) then
        raise EKeyImportError.Create(
          'SEC1: public key is not on the curve');
      { The stored point must be the one this scalar produces: an inconsistent
        pair would sign with a key whose public half no peer could verify. }
      Derived := ScalarMul(Curve, D, Curve.G);
      try
        if Derived.Infinity or (not Derived.X.Equal(Pub.X)) or
           (not Derived.Y.Equal(Pub.Y)) then
          raise EKeyImportError.Create(
            'SEC1: public key does not match the private scalar');
      finally
        Derived.Free;
        Derived := nil;
      end;
    end
    else
      { RFC 5915 leaves publicKey optional. Deriving it keeps the returned pair
        usable: the server needs the public point for the Certificate message. }
      Pub := ScalarMul(Curve, D, Curve.G);

    { Everything checked. The key pair takes ownership of the scalar and the
      point, the caller takes ownership of the curve. }
    Result := TECKeypair.Create;
    Result.PrivateKey := D;
    Result.PublicKey := Pub;
    D := nil;
    Pub := nil;
    ACurve := Curve;
    Curve := nil;
  finally
    if Curve <> nil then Curve.Free;
    if D <> nil then D.Free;
    if Pub <> nil then Pub.Free;
  end;
end;

function ParseSEC1ECPrivateKey(const ADER: TBytes;
  out ACurve: TECCurve): TECKeypair;
var
  Root: TASN1Node;
begin
  Result := nil;
  ACurve := nil;
  Root := nil;
  try
    { ParseDER reports a plain EASN1Error; key import is documented to raise the
      typed EKeyImportError, so the failure is re-raised as one. }
    try
      Root := ParseDER(ADER);
    except
      on E: EASN1Error do
        raise EKeyImportError.CreateFmt(
          'DER: malformed SEC1 key: %s', [E.Message]);
    end;
    Result := ParseSEC1ECPrivateKeyNode(Root, ACurve);
  finally
    Root.Free;
  end;
end;

function ParsePKCS8ECPrivateKey(const ADER: TBytes;
  out ACurve: TECCurve): TECKeypair;
var
  Blob: TKeyBlob;
begin
  Result := nil;
  ACurve := nil;
  { The envelope names the algorithm; an RSA key must not be read as EC. The
    envelope already checked that the inner blob is a SEQUENCE, which the SEC1
    parser re-reads and validates field by field. }
  Blob := ParsePKCS8PrivateKey(ADER);
  if Blob.Format <> pfSEC1 then
    raise EKeyImportError.CreateFmt(
      'PKCS#8: %s is not an EC private key',
      [PrivateKeyFormatName(Blob.Format)]);
  Result := ParseSEC1ECPrivateKey(Blob.DER, ACurve);
end;

{--- EC private key wrapper ---}

constructor TECPrivateKey.Create(const ACurve: TECCurve;
  const AKeyPair: TECKeypair);
begin
  { Every check runs before the fields are set, so a rejected call owns nothing:
    the caller keeps the curve and the pair it was handed and this object frees
    only what it actually took. }
  if ACurve = nil then
    raise EKeyImportError.Create('EC key: curve is nil');
  if AKeyPair = nil then
    raise EKeyImportError.Create('EC key: key pair is nil');
  if AKeyPair.PrivateKey = nil then
    raise EKeyImportError.Create('EC key: private scalar is nil');
  if AKeyPair.PublicKey = nil then
    raise EKeyImportError.Create('EC key: public point is nil');
  { The same scalar range the parsers enforce: zero would put the public point at
    infinity, and a value at or above the order is not a scalar of the group. }
  if AKeyPair.PrivateKey.IsZero then
    raise EKeyImportError.Create('EC key: private scalar is zero');
  if AKeyPair.PrivateKey.Compare(ACurve.N) >= 0 then
    raise EKeyImportError.Create(
      'EC key: private scalar is not below the curve order');
  if AKeyPair.PublicKey.Infinity then
    raise EKeyImportError.Create(
      'EC key: public point is the point at infinity');
  if not IsOnCurve(ACurve, AKeyPair.PublicKey) then
    raise EKeyImportError.CreateFmt(
      'EC key: public point is not on %s', [CurveShortName(ACurve)]);
  FCurve := ACurve;
  FKeyPair := AKeyPair;
end;

destructor TECPrivateKey.Destroy;
begin
  { Both halves are owned here, so both are released. }
  FKeyPair.Free;
  FCurve.Free;
  inherited Destroy;
end;

function TECPrivateKey.Sign(const AMessage: TBytes): TECDsaSig;
begin
  Result := ECDSASign(FCurve, FKeyPair.PrivateKey, AMessage);
end;

function TECPrivateKey.Verify(const AMessage: TBytes;
  const ASig: TECDsaSig): Boolean;
begin
  Result := ECDSAVerify(FCurve, FKeyPair.PublicKey, AMessage, ASig);
end;

function TECPrivateKey.PublicPointBytes: TBytes;
begin
  Result := EncodePoint(FCurve, FKeyPair.PublicKey);
end;

function TECPrivateKey.GetPrivateKey: TBN;
begin
  Result := FKeyPair.PrivateKey;
end;

function TECPrivateKey.GetPublicKey: TECPoint;
begin
  Result := FKeyPair.PublicKey;
end;

function TECPrivateKey.GetCurveName: string;
begin
  Result := CurveShortName(FCurve);
end;

end.
