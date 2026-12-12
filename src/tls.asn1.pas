{ SPDX-License-Identifier: Apache-2.0 }
unit tls.asn1;

{' DER (Distinguished Encoding Rules) ASN.1 parser — layer 2 (certificates).
  TASN1Node — DER tree node: tag (class + number), length, content
  (primitive — bytes, constructed — list of child nodes).
  ParseDER — recursive parsing: tag (universal and context [n],
  including multi-byte tag numbers), short/long length, content.
  EXPLICIT/IMPLICIT semantics of context tags differ by caller
  (X.509 layer): the parser returns tag class and number as-is.
  EncodeDER — serializer; TASN1Node.AddChild and the ASN1_Build* helpers build
  a node tree for test-side DER generation (docs/tasks/21-server-key-import.md).
  No external dependencies (docs/tasks/09-asn1.md). '}

{$mode objfpc}{$H+}

interface

uses
  SysUtils,
  DateUtils,
  tls.bn;

type
  EASN1Error = class(Exception);

  {' Typed error for private-key import (tls.privkey, task 21): malformed or
    truncated PEM/DER, wrong PEM header, unknown algorithm OID, wrong length,
    an EC scalar outside the curve range, an unsupported or encrypted
    algorithm. Derived from EASN1Error so a caller may catch either; a parser
    never returns a partially filled key. '}
  EKeyImportError = class(EASN1Error);

  {' Tag class (first 2 bits of the tag byte). '}
  TASN1TagClass = (tcUniversal, tcApplication, tcContextSpecific, tcPrivate);

  {' Universal tag number (PDU). Ord(T) = tag number (atUnknown = 0). '}
  TASN1Tag = (
    atUnknown = 0,
    atBoolean = 1,
    atInteger = 2,
    atBitString = 3,
    atOctetString = 4,
    atNull = 5,
    atObjectIdentifier = 6,
    atExternal = 8,
    atReal = 9,
    atEnumerated = 10,
    atSequence = 16,
    atSet = 17,
    atUtf8String = 18,
    atPrintableString = 19,
    atIA5String = 22,
    atUTCTime = 23,
    atGeneralizedTime = 24
  );

  {' DER node. For primitives — Data, for constructed — Children. '}
  TASN1Node = class
  private
    FTag: TASN1Tag;
    FTagClass: TASN1TagClass;
    FTagNumber: LongInt;
    FIsConstructor: Boolean;
    FData: TBytes;
    FChildren: array of TASN1Node;
    FParent: TASN1Node;
    function GetLength: LongInt;
    function GetChildCount: LongInt;
    function GetHasChildren: Boolean;
    procedure SetData(const AData: TBytes);
  public
    constructor Create(ATagClass: TASN1TagClass; ATagNumber: LongInt;
      AIsConstructor: Boolean = False);
    destructor Destroy; override;

    {' Tag '}
    property Tag: TASN1Tag read FTag;
    property TagClass: TASN1TagClass read FTagClass;
    property TagNumber: LongInt read FTagNumber;
    property IsConstructor: Boolean read FIsConstructor;
    {' Context tag number ([n]); meaningful when TagClass = tcContextSpecific. '}
    property ContextTag: LongInt read FTagNumber;

    {' Content '}
    property Data: TBytes read FData write SetData;
    {' Content length in bytes. '}
    property DataLength: LongInt read GetLength;
    property HasChildren: Boolean read GetHasChildren;
    property ChildCount: LongInt read GetChildCount;
    function ChildAt(i: LongInt): TASN1Node;
    function FirstChild: TASN1Node;
    property Parent: TASN1Node read FParent;

    {' Builder: append a child and take ownership of it; the node becomes
      constructed. ANode must be a root (Parent = nil), must not be Self, and
      the node must not already hold primitive Data — otherwise EASN1Error.
      Freeing this node frees its children. '}
    procedure AddChild(ANode: TASN1Node);

    {' Search '}
    {' Direct children: by class + tag number. '}
    function FindByTag(ATagClass: TASN1TagClass; ATagNumber: LongInt): TASN1Node;
    {' Direct children: by universal tag. '}
    function FindByUniversal(ATag: TASN1Tag): TASN1Node;
    {' Recursive search (first found in DFS traversal). '}
    function FindByTagDeep(ATagClass: TASN1TagClass; ATagNumber: LongInt): TASN1Node;

    {' Debug string. '}
    function ToDebugString: string;
  end;

  {' Parse a complete DER structure from the start of Buf.
    If bytes remain after the structure — EASN1Error. '}
  function ParseDER(const Buf: TBytes): TASN1Node;
  {' Parse a structure from Off (0-based), no longer than Len bytes.
    EndOff — offset of the first byte after the structure. '}
  function ParseDERAt(const Buf: TBytes; Off, Len: LongInt;
    out EndOff: LongInt): TASN1Node;

  {' Tag number → universal tag (atUnknown if no name). '}
  function UniversalTagOf(N: LongInt): TASN1Tag;
  {' Tag → name (for debugging). '}
  function TagName(ATag: TASN1Tag): string;

  {' DER serializer (for tests/generation): encodes a node to DER. '}
  function EncodeDER(const Node: TASN1Node): TBytes;

  {' DER node builders — assemble a tree and serialize it with EncodeDER.
    Used by the test certificate generator (docs/tasks/21-server-key-import.md);
    the library itself never builds DER. Every builder returns a node the caller
    owns and consumes the child nodes passed to it. '}

  {' SEQUENCE / SET OF of the given children, in the given order. DER SET
    requires canonical ordering — the caller supplies it. '}
  function ASN1_BuildSequence(ANodes: array of TASN1Node): TASN1Node;
  function ASN1_BuildSet(ANodes: array of TASN1Node): TASN1Node;

  {' INTEGER from a non-negative TBN, minimally encoded (X.690 §8.4). '}
  function ASN1_BuildInteger(const AValue: TBN): TASN1Node;
  {' INTEGER from a small non-negative number. '}
  function ASN1_BuildIntegerOf(AValue: LongInt): TASN1Node;

  function ASN1_BuildBoolean(AValue: Boolean): TASN1Node;
  function ASN1_BuildNULL: TASN1Node;

  {' OBJECT IDENTIFIER from the canonical dotted string "1.2.840.113549..." —
    the inverse of ReadOID (X.690 §12.5). '}
  function ASN1_BuildOID(const AOID: string): TASN1Node;

  {' BIT STRING: unused-bits byte (0..7) followed by the bits. '}
  function ASN1_BuildBitString(const ABytes: TBytes;
    AUnusedBits: LongInt = 0): TASN1Node;
  {' OCTET STRING. '}
  function ASN1_BuildOctetString(const ABytes: TBytes): TASN1Node;
  {' PrintableString (RFC 5280 printable subset) / UTF8String. '}
  function ASN1_BuildPrintableString(const S: string): TASN1Node;
  function ASN1_BuildUTF8String(const S: string): TASN1Node;

  {' UTCTime "YYMMDDHHMMSSZ" in UTC; the year must be 1950..2049 (RFC 5280). '}
  function ASN1_BuildUTCTime(const ATime: TDateTime): TASN1Node;

  {' EXPLICIT context tag [n]: a constructed context-specific [n] wrapping
    ANode (ownership of ANode is taken). '}
  function ASN1_BuildContextTag(AN: LongInt; ANode: TASN1Node): TASN1Node;

  {' Helper: INTEGER → TBN (value modulus; DER INTEGER is two's
    complement, leading sign zero byte is accounted for). '}
  function ReadInteger(const Node: TASN1Node): TBN;
  {' Helper: OBJECT IDENTIFIER → canonical string "1.2.840.113549...". '}
  function ReadOID(const Node: TASN1Node): string;
  { Helper: UTCTime/GeneralizedTime → TDateTime (UTC). }
  function ReadTime(const Node: TASN1Node): TDateTime;

implementation

const
  { Garbage protection: maximum content length of a single structure. }
  ASN1_MAX_LEN = 100 * 1024 * 1024;

{--- TASN1Node ---}

constructor TASN1Node.Create(ATagClass: TASN1TagClass; ATagNumber: LongInt;
  AIsConstructor: Boolean);
begin
  inherited Create;
  FTagClass := ATagClass;
  FTagNumber := ATagNumber;
  FIsConstructor := AIsConstructor;
  if ATagClass = tcUniversal then
    FTag := UniversalTagOf(ATagNumber)
  else
    FTag := atUnknown;
end;

destructor TASN1Node.Destroy;
var
  i: LongInt;
begin
  for i := 0 to GetChildCount - 1 do
    FChildren[i].Free;
  FChildren := nil;
  inherited Destroy;
end;

function TASN1Node.GetLength: LongInt;
begin
  Result := Length(FData);
end;

function TASN1Node.GetChildCount: LongInt;
begin
  Result := Length(FChildren);
end;

function TASN1Node.GetHasChildren: Boolean;
begin
  Result := FChildren <> nil;
end;

procedure TASN1Node.SetData(const AData: TBytes);
begin
  FData := AData;
end;

function TASN1Node.ChildAt(i: LongInt): TASN1Node;
begin
  if (i < 0) or (i >= GetChildCount) then
    raise EASN1Error.CreateFmt('TASN1Node.ChildAt: index %d out of range', [i]);
  Result := FChildren[i];
end;

function TASN1Node.FirstChild: TASN1Node;
begin
  Result := nil;
  if GetChildCount > 0 then
    Result := FChildren[0];
end;

{ Builder: append a child and take ownership of it. The node becomes
  constructed, so EncodeDER serializes its children instead of Data. A child
  must be a root (Parent = nil) and must not be the node itself — a node that
  is already owned would be freed twice, and a self-child would loop. }
procedure TASN1Node.AddChild(ANode: TASN1Node);
begin
  if ANode = nil then
    raise EASN1Error.Create('TASN1Node.AddChild: nil child');
  if ANode = Self then
    raise EASN1Error.Create('TASN1Node.AddChild: a node cannot be its own child');
  if ANode.FParent <> nil then
    raise EASN1Error.Create('TASN1Node.AddChild: child is already owned by another node');
  if GetLength > 0 then
    raise EASN1Error.Create('TASN1Node.AddChild: node already holds primitive content');
  SetLength(FChildren, GetChildCount + 1);
  FChildren[GetChildCount - 1] := ANode;
  ANode.FParent := Self;
  FIsConstructor := True;
end;

function TASN1Node.FindByTag(ATagClass: TASN1TagClass; ATagNumber: LongInt): TASN1Node;
var
  i: LongInt;
  c: TASN1Node;
begin
  Result := nil;
  for i := 0 to GetChildCount - 1 do
  begin
    c := FChildren[i];
    if (c.TagClass = ATagClass) and (c.TagNumber = ATagNumber) then
    begin
      Result := c;
      Break;
    end;
  end;
end;

function TASN1Node.FindByUniversal(ATag: TASN1Tag): TASN1Node;
begin
  Result := FindByTag(tcUniversal, Ord(ATag));
end;

function TASN1Node.FindByTagDeep(ATagClass: TASN1TagClass; ATagNumber: LongInt): TASN1Node;
var
  i: LongInt;
  c: TASN1Node;
begin
  Result := nil;
  if (TagClass = ATagClass) and (TagNumber = ATagNumber) then
    Exit(Self);
  for i := 0 to GetChildCount - 1 do
  begin
    c := FChildren[i].FindByTagDeep(ATagClass, ATagNumber);
    if c <> nil then
    begin
      Result := c;
      Break;
    end;
  end;
end;

function TASN1Node.ToDebugString: string;
var
  i: LongInt;
  s: string;
  c: TASN1Node;
begin
  s := TagName(Tag);
  if TagClass <> tcUniversal then
    s := s + ' [' + IntToStr(TagNumber) + ']';
  if IsConstructor then
  begin
    s := s + ' (' + IntToStr(GetChildCount) + ') {';
    for i := 0 to GetChildCount - 1 do
    begin
      c := FChildren[i];
      if i > 0 then
        s := s + ' ';
      s := s + c.ToDebugString;
    end;
    s := s + '}';
  end
  else
    s := s + ' len=' + IntToStr(GetLength);
  Result := s;
end;

{--- Tags ---}

function UniversalTagOf(N: LongInt): TASN1Tag;
begin
  case N of
    1: Result := atBoolean;
    2: Result := atInteger;
    3: Result := atBitString;
    4: Result := atOctetString;
    5: Result := atNull;
    6: Result := atObjectIdentifier;
    8: Result := atExternal;
    9: Result := atReal;
    10: Result := atEnumerated;
    16: Result := atSequence;
    17: Result := atSet;
    18: Result := atUtf8String;
    19: Result := atPrintableString;
    22: Result := atIA5String;
    23: Result := atUTCTime;
    24: Result := atGeneralizedTime;
  else
    Result := atUnknown;
  end;
end;

function TagName(ATag: TASN1Tag): string;
begin
  case ATag of
    atBoolean: Result := 'BOOLEAN';
    atInteger: Result := 'INTEGER';
    atBitString: Result := 'BIT STRING';
    atOctetString: Result := 'OCTET STRING';
    atNull: Result := 'NULL';
    atObjectIdentifier: Result := 'OID';
    atExternal: Result := 'EXTERNAL';
    atReal: Result := 'REAL';
    atEnumerated: Result := 'ENUMERATED';
    atSequence: Result := 'SEQUENCE';
    atSet: Result := 'SET';
    atUtf8String: Result := 'UTF8String';
    atPrintableString: Result := 'PrintableString';
    atIA5String: Result := 'IA5String';
    atUTCTime: Result := 'UTCTime';
    atGeneralizedTime: Result := 'GeneralizedTime';
  else
    Result := 'UNKNOWN';
  end;
end;

{--- Parser ---}

function ParseDERAt(const Buf: TBytes; Off, Len: LongInt;
  out EndOff: LongInt): TASN1Node;
var
  p, endPos, contentEnd, tagByte, cls, pdu, n, i, lenBytes: LongInt;
  node, child: TASN1Node;
begin
  if (Off < 0) or (Len < 0) or (Off + Len > Length(Buf)) then
    raise EASN1Error.Create('ParseDERAt: range outside buffer');
  p := Off;
  endPos := Off + Len;

  { --- Tag --- }
  if p >= endPos then
    raise EASN1Error.Create('ParseDERAt: no tag');
  tagByte := Buf[p];
  Inc(p);
  cls := (tagByte shr 6) and 3;
  pdu := tagByte and $1F;
  if pdu = 31 then
  begin
    { Multi-byte tag number: base-128, high bit = continuation }
    n := 0;
    i := 0;
    repeat
      if p >= endPos then
        raise EASN1Error.Create('ParseDERAt: truncated multi-byte tag');
      if i >= 5 then
        raise EASN1Error.Create('ParseDERAt: tag number too long');
      n := (n shl 7) or (Buf[p] and $7F);
      Inc(p);
      Inc(i);
    until (Buf[p - 1] and $80) = 0;
    pdu := n;
  end;

  { --- Length --- }
  if p >= endPos then
    raise EASN1Error.Create('ParseDERAt: no length');
  n := Buf[p];
  Inc(p);
  if n = $80 then
    raise EASN1Error.Create('ParseDERAt: indefinite length is not DER');
  if n >= $80 then
  begin
    lenBytes := n and $7F;
    if lenBytes > 8 then
      raise EASN1Error.Create('ParseDERAt: length too long');
    if p + lenBytes > endPos then
      raise EASN1Error.Create('ParseDERAt: truncated long length');
    n := 0;
    for i := 0 to lenBytes - 1 do
    begin
      n := (n shl 8) or Buf[p];
      Inc(p);
    end;
  end;
  if n > ASN1_MAX_LEN then
    raise EASN1Error.Create('ParseDERAt: length too large');
  if p + n > endPos then
    raise EASN1Error.Create('ParseDERAt: content goes beyond buffer');
  contentEnd := p + n;

  { --- Node --- }
  node := TASN1Node.Create(TASN1TagClass(cls), pdu, (tagByte and $20) <> 0);
  try
    if node.IsConstructor then
    begin
      { Recursively parse children until content is exhausted }
      while p < contentEnd do
      begin
        child := ParseDERAt(Buf, p, endPos - p, p);
        child.FParent := node;
        SetLength(node.FChildren, node.GetChildCount + 1);
        node.FChildren[node.GetChildCount - 1] := child;
      end;
      if p <> contentEnd then
        raise EASN1Error.Create('ParseDERAt: constructor content not exhausted');
    end
    else
    begin
      SetLength(node.FData, n);
      if n > 0 then
        Move(Buf[p], node.FData[0], n);
      p := contentEnd;
    end;
  except
    node.Free;
    raise;
  end;
  Result := node;
  EndOff := p;
end;

function ParseDER(const Buf: TBytes): TASN1Node;
var
  endOff: LongInt;
begin
  Result := ParseDERAt(Buf, 0, Length(Buf), endOff);
  if endOff <> Length(Buf) then
  begin
    { Trailing bytes: the parsed tree is not returned to the caller, so it
      must be released here — otherwise every rejected input leaks it. }
    Result.Free;
    Result := nil;
    raise EASN1Error.Create('ParseDER: bytes after structure');
  end;
end;

{--- Serializer ---}

{ Tag number → DER bytes (1 byte if <= 31, otherwise base-128). }
function ASN1_EncodeTagNumber(n: LongInt): TBytes;
var
  groups: array[0..8] of Byte;
  cnt, i: LongInt;
begin
  Result := nil;
  if n <= 31 then
  begin
    SetLength(Result, 1);
    Result[0] := Byte(n);
    Exit;
  end;
  cnt := 0;
  while n > 0 do
  begin
    groups[cnt] := Byte(n and $7F);
    n := n shr 7;
    Inc(cnt);
  end;
  { First byte: 11111, then base-128 groups (high bit — continuation) }
  SetLength(Result, cnt + 1);
  Result[0] := $1F;
  for i := 0 to cnt - 1 do
  begin
    Result[i + 1] := groups[cnt - 1 - i];
    if i < cnt - 1 then
      Result[i + 1] := Result[i + 1] or $80;
  end;
end;

{ Concatenation of byte arrays (operator + for TBytes in this FPC build
  is not overloaded). }
function ASN1_BytesConcat(A, B: TBytes): TBytes;
begin
  Result := nil;
  SetLength(Result, Length(A) + Length(B));
  if Length(A) > 0 then
    Move(A[0], Result[0], Length(A));
  if Length(B) > 0 then
    Move(B[0], Result[Length(A)], Length(B));
end;

function EncodeDER(const Node: TASN1Node): TBytes;
var
  tb, lb, content: TBytes;
  i, n, m: LongInt;
  c: TASN1Node;
begin
  {' Tag '}
  tb := ASN1_EncodeTagNumber(Node.TagNumber);
  tb[0] := tb[0] or Byte(Ord(Node.TagClass) shl 6);
  if Node.IsConstructor then
    tb[0] := tb[0] or $20;

  {' Content '}
  if Node.IsConstructor then
  begin
    content := nil;
    for i := 0 to Node.GetChildCount - 1 do
    begin
      c := Node.FChildren[i];
      content := ASN1_BytesConcat(content, EncodeDER(c));
    end;
  end
  else
    content := Node.Data;

  lb := nil;
  { Length (minimal representation) }
  n := Length(content);
  if n < $80 then
  begin
    SetLength(lb, 1);
    lb[0] := Byte(n);
  end
  else
  begin
    { 0x80|N + N length bytes (big-endian) }
    m := 0;
    while n > 0 do
    begin
      Inc(m);
      n := n shr 8;
    end;
    n := Length(content);
    SetLength(lb, m + 1);
    lb[0] := Byte($80 + m);
    for i := 0 to m - 1 do
      lb[i + 1] := Byte((n shr ((m - 1 - i) * 8)) and $FF);
  end;

  Result := ASN1_BytesConcat(ASN1_BytesConcat(tb, lb), content);
end;

{--- Builder ---}

{ DER node builders: assemble a tree in memory and serialize it with
  EncodeDER. Used by the test certificate generator
  (docs/tasks/21-server-key-import.md) — the library itself never builds DER.
  Ownership: every builder returns a node the caller must free and consumes
  (takes ownership of) the child nodes passed to it. }

{ string → bytes (ASCII/UTF-8 bytes as-is). }
function ASN1_StringToBytes(const S: string): TBytes;
begin
  Result := nil;
  SetLength(Result, Length(S));
  if Length(S) > 0 then
    Move(PChar(S)^, Result[0], Length(S));
end;

{ Universal primitive node with the given content. }
function ASN1_BuildPrimitive(ATag: TASN1Tag; const AData: TBytes): TASN1Node;
begin
  Result := TASN1Node.Create(tcUniversal, Ord(ATag), False);
  Result.Data := AData;
end;

{ Constructed universal node holding ANodes as children, in the given order. }
function ASN1_BuildConstructed(ATagNumber: LongInt;
  ANodes: array of TASN1Node): TASN1Node;
var
  i: LongInt;
  n: TASN1Node;
begin
  n := TASN1Node.Create(tcUniversal, ATagNumber, True);
  try
    for i := 0 to High(ANodes) do
      n.AddChild(ANodes[i]);
  except
    { Children already appended are freed with the node; the ones after the
      failed AddChild stay owned by the caller, which must release them. }
    n.Free;
    raise;
  end;
  Result := n;
end;

function ASN1_BuildSequence(ANodes: array of TASN1Node): TASN1Node;
begin
  Result := ASN1_BuildConstructed(Ord(atSequence), ANodes);
end;

function ASN1_BuildSet(ANodes: array of TASN1Node): TASN1Node;
begin
  Result := ASN1_BuildConstructed(Ord(atSet), ANodes);
end;

{ INTEGER from a non-negative TBN, minimally encoded (X.690 §8.4): the leading
  bit is the sign, so a positive value whose top bit is set gets a leading zero
  byte; zero is the single byte 0x00. }
function ASN1_BuildInteger(const AValue: TBN): TASN1Node;
var
  d, content: TBytes;
begin
  if AValue = nil then
    raise EASN1Error.Create('ASN1_BuildInteger: nil value');
  content := nil;
  if AValue.IsZero then
  begin
    SetLength(content, 1);
    content[0] := 0;
  end
  else
  begin
    d := AValue.ToBytes(True);
    if (d[0] and $80) <> 0 then
    begin
      SetLength(content, Length(d) + 1);
      content[0] := 0;
      Move(d[0], content[1], Length(d));
    end
    else
    begin
      SetLength(content, Length(d));
      Move(d[0], content[0], Length(d));
    end;
  end;
  Result := ASN1_BuildPrimitive(atInteger, content);
end;

function ASN1_BuildIntegerOf(AValue: LongInt): TASN1Node;
var
  v: TBN;
begin
  if AValue < 0 then
    raise EASN1Error.CreateFmt('ASN1_BuildIntegerOf: negative value %d', [AValue]);
  v := TBN.FromQWord(QWord(AValue));
  try
    Result := ASN1_BuildInteger(v);
  finally
    v.Free;
  end;
end;

function ASN1_BuildBoolean(AValue: Boolean): TASN1Node;
var
  d: TBytes;
begin
  d := nil;
  SetLength(d, 1);
  if AValue then d[0] := $FF else d[0] := $00;
  Result := ASN1_BuildPrimitive(atBoolean, d);
end;

function ASN1_BuildNULL: TASN1Node;
begin
  Result := ASN1_BuildPrimitive(atNull, nil);
end;

{ One base-128 group, most significant group first, high bit set on every
  group but the last (X.690 §12.5). v = 0 → the single byte 0x00. }
function ASN1_EncodeBase128(v: Int64): TBytes;
var
  groups: array[0..9] of Byte;
  cnt, i: LongInt;
begin
  Result := nil;
  cnt := 0;
  while v > 0 do
  begin
    groups[cnt] := Byte(v and $7F);
    v := v shr 7;
    Inc(cnt);
  end;
  if cnt = 0 then
  begin
    groups[0] := 0;
    cnt := 1;
  end;
  SetLength(Result, cnt);
  for i := 0 to cnt - 1 do
  begin
    Result[i] := groups[cnt - 1 - i];
    if i < cnt - 1 then
      Result[i] := Result[i] or $80;
  end;
end;

{ OBJECT IDENTIFIER from the canonical dotted string "1.2.840.113549...", the
  inverse of ReadOID: the first group is arc1*40+arc2 for arc1 = 0,1 and
  80+arc2 for arc1 = 2 (X.690 §12.5), the rest are plain base-128 groups. }
function ASN1_BuildOID(const AOID: string): TASN1Node;
var
  parts: array of Int64;
  cnt, i, digits: LongInt;
  acc, first: Int64;
  content, g: TBytes;
begin
  cnt := 0;
  parts := nil;
  i := 1;
  while i <= Length(AOID) do
  begin
    acc := 0;
    digits := 0;
    while (i <= Length(AOID)) and (AOID[i] <> '.') do
    begin
      if (AOID[i] < '0') or (AOID[i] > '9') then
        raise EASN1Error.CreateFmt('ASN1_BuildOID: non-digit at position %d in "%s"',
          [i, AOID]);
      if acc > (High(Int64) div 10) then
        raise EASN1Error.CreateFmt('ASN1_BuildOID: component too large in "%s"', [AOID]);
      acc := acc * 10 + (Ord(AOID[i]) - Ord('0'));
      Inc(i);
      Inc(digits);
    end;
    if digits = 0 then
      raise EASN1Error.CreateFmt('ASN1_BuildOID: empty component at position %d in "%s"',
        [i, AOID]);
    SetLength(parts, cnt + 1);
    parts[cnt] := acc;
    Inc(cnt);
    if i <= Length(AOID) then
    begin
      Inc(i); { skip the separator }
      if i > Length(AOID) then
        raise EASN1Error.CreateFmt('ASN1_BuildOID: trailing separator in "%s"', [AOID]);
    end;
  end;
  if cnt < 2 then
    raise EASN1Error.CreateFmt('ASN1_BuildOID: "%s" needs at least two components', [AOID]);
  if parts[0] > 2 then
    raise EASN1Error.CreateFmt('ASN1_BuildOID: arc %d is not 0, 1 or 2', [parts[0]]);
  if (parts[0] <> 2) and (parts[1] > 39) then
    raise EASN1Error.CreateFmt('ASN1_BuildOID: component %d of arc %d must be < 40',
      [parts[1], parts[0]]);
  if parts[0] = 2 then
    first := 80 + parts[1]
  else
    first := parts[0] * 40 + parts[1];
  content := ASN1_EncodeBase128(first);
  for i := 2 to cnt - 1 do
  begin
    g := ASN1_EncodeBase128(parts[i]);
    content := ASN1_BytesConcat(content, g);
  end;
  Result := ASN1_BuildPrimitive(atObjectIdentifier, content);
end;

{ BIT STRING: content = unused-bits byte (0..7) followed by the bits. }
function ASN1_BuildBitString(const ABytes: TBytes; AUnusedBits: LongInt): TASN1Node;
var
  content: TBytes;
begin
  content := nil;
  if (AUnusedBits < 0) or (AUnusedBits > 7) then
    raise EASN1Error.CreateFmt('ASN1_BuildBitString: unused bits %d outside 0..7',
      [AUnusedBits]);
  if (AUnusedBits > 0) and (Length(ABytes) = 0) then
    raise EASN1Error.Create('ASN1_BuildBitString: unused bits without a content byte');
  SetLength(content, Length(ABytes) + 1);
  content[0] := Byte(AUnusedBits);
  if Length(ABytes) > 0 then
    Move(ABytes[0], content[1], Length(ABytes));
  Result := ASN1_BuildPrimitive(atBitString, content);
end;

function ASN1_BuildOctetString(const ABytes: TBytes): TASN1Node;
begin
  Result := ASN1_BuildPrimitive(atOctetString, ABytes);
end;

{ PrintableString — the RFC 5280 printable subset (letters, digits, space and
  "'()+,-./=?"). Anything else is rejected: a certificate must not smuggle
  control bytes through a PrintableString. }
function ASN1_BuildPrintableString(const S: string): TASN1Node;
var
  i: LongInt;
  c: Char;
begin
  for i := 1 to Length(S) do
  begin
    c := S[i];
    if ((c >= 'A') and (c <= 'Z')) or ((c >= 'a') and (c <= 'z')) or
       ((c >= '0') and (c <= '9')) or (c = ' ') or
      (Pos(c, '''()+,-./=?') > 0) then
      Continue;
    raise EASN1Error.CreateFmt('ASN1_BuildPrintableString: character "%s" is not printable',
      [c]);
  end;
  Result := ASN1_BuildPrimitive(atPrintableString, ASN1_StringToBytes(S));
end;

{ UTF8String — the string bytes as-is; control characters are rejected. }
function ASN1_BuildUTF8String(const S: string): TASN1Node;
var
  i: LongInt;
begin
  for i := 1 to Length(S) do
    if (Ord(S[i]) < $20) or (Ord(S[i]) = $7F) then
      raise EASN1Error.CreateFmt('ASN1_BuildUTF8String: control character at position %d', [i]);
  Result := ASN1_BuildPrimitive(atUtf8String, ASN1_StringToBytes(S));
end;

{ UTCTime "YYMMDDHHMMSSZ" in UTC; the year must fall in 1950..2049, the range
  RFC 5280 reserves for UTCTime (ReadTime decodes YY 00..49 as 20YY and 50..99
  as 19YY, so a wider year would round-trip to a different date).
  TDateTime is a float number of days and DecodeTime truncates it, so 16:50:00
  stored as 0.11574074074074073 would decode to 16:49:59 — the seconds of the
  day are rounded instead, and a value that is not a whole second is refused. }
function ASN1_BuildUTCTime(const ATime: TDateTime): TASN1Node;
var
  day: Int64;
  y, mo, d: Word;
  h, mi, secs: LongInt;
  total: Double;
  text: string;
begin
  day := Trunc(ATime);
  total := (ATime - day) * 86400;
  secs := Round(total);
  if Abs(total - secs) > 0.0005 then
    raise EASN1Error.Create('ASN1_BuildUTCTime: sub-second precision is not representable');
  if secs < 0 then
    raise EASN1Error.Create('ASN1_BuildUTCTime: negative time of day');
  if secs = 86400 then
  begin
    Inc(day);
    secs := 0;
  end;
  DecodeDate(day, y, mo, d);
  if (y < 1950) or (y > 2049) then
    raise EASN1Error.CreateFmt('ASN1_BuildUTCTime: year %d outside 1950..2049', [y]);
  h := secs div 3600;
  mi := (secs div 60) mod 60;
  secs := secs mod 60;
  text := Format('%.2d%.2d%.2d%.2d%.2d%.2dZ', [y mod 100, mo, d, h, mi, secs]);
  Result := ASN1_BuildPrimitive(atUTCTime, ASN1_StringToBytes(text));
end;

{ EXPLICIT context tag [n]: a constructed context-specific [n] wrapping ANode. }
function ASN1_BuildContextTag(AN: LongInt; ANode: TASN1Node): TASN1Node;
begin
  if AN < 0 then
    raise EASN1Error.CreateFmt('ASN1_BuildContextTag: negative context tag %d', [AN]);
  Result := TASN1Node.Create(tcContextSpecific, AN, True);
  try
    Result.AddChild(ANode);
  except
    Result.Free;
    raise;
  end;
end;

{--- Helpers ---}

{ TBytes → string (ASCII). }
function ASN1_BytesToString(const B: TBytes): string;
begin
  Result := '';
  SetLength(Result, Length(B));
  if Length(B) > 0 then
    Move(B[0], PChar(Result)^, Length(B));
end;

{ INTEGER → TBN. DER INTEGER — two's complement code; result — modulus
  of the value (leading zero sign byte is taken into account). }
function ReadInteger(const Node: TASN1Node): TBN;
var
  d: TBytes;
  i: LongInt;
begin
  if (Node = nil) or (Node.TagClass <> tcUniversal) or
     (Node.TagNumber <> Ord(atInteger)) or Node.IsConstructor then
    raise EASN1Error.Create('ReadInteger: node is not INTEGER');
  d := Node.Data;
  if Length(d) = 0 then
    raise EASN1Error.Create('ReadInteger: empty INTEGER content');
  if (d[0] and $80) <> 0 then
  begin
    { Negative: two's complement — bit inversion and +1 }
    for i := 0 to High(d) do
      d[i] := not d[i];
    i := High(d);
    while i >= 0 do
    begin
      Inc(d[i]);
      if d[i] <> 0 then
        Break;
      Dec(i);
    end;
  end;
  { Strip leading zeros }
  i := 0;
  while (i < Length(d) - 1) and (d[i] = 0) do
    Inc(i);
  if i > 0 then
  begin
    Move(d[i], d[0], Length(d) - i);
    SetLength(d, Length(d) - i);
  end;
  Result := TBN.FromBytes(d, True);
end;
{ Read base-128 group from position i (i is var, advanced past the group). }
function ASN1_ReadBase128(const d: TBytes; var i: LongInt): Int64;
var
  acc: Int64;
begin
  acc := 0;
  repeat
    if i >= Length(d) then
      raise EASN1Error.Create('ReadOID: truncated base-128 group');
    if acc >= $100000000 then
      raise EASN1Error.Create('ReadOID: OID component too large');
    acc := (acc shl 7) or (d[i] and $7F);
    Inc(i);
  until (d[i - 1] and $80) = 0;
  Result := acc;
end;

{ OBJECT IDENTIFIER → canonical string "1.2.840.113549...".
  First base-128 group: < 80 → arc1 = g div 40, arc2 = g mod 40;
  >= 80 → arc1 = 2, arc2 = g - 80 (X.690 §12.5, as in OpenSSL). }
function ReadOID(const Node: TASN1Node): string;
var
  d: TBytes;
  i: LongInt;
  first: Int64;
  s: string;
begin
  if (Node = nil) or (Node.TagClass <> tcUniversal) or
     (Node.TagNumber <> Ord(atObjectIdentifier)) or Node.IsConstructor then
    raise EASN1Error.Create('ReadOID: node is not OBJECT IDENTIFIER');
  d := Node.Data;
  if Length(d) = 0 then
    raise EASN1Error.Create('ReadOID: empty OID content');
  i := 0;
  first := ASN1_ReadBase128(d, i);
  if first < 80 then
    s := IntToStr(first div 40) + '.' + IntToStr(first mod 40)
  else
    s := '2.' + IntToStr(first - 80);
  while i < Length(d) do
    s := s + '.' + IntToStr(ASN1_ReadBase128(d, i));
  Result := s;
end;

{ Digits s[i..i+n-1] → number; non-digit character — error. }
function ASN1_ParseDigits(const s: string; i, n: LongInt): LongInt;
var
  j: LongInt;
begin
  Result := 0;
  for j := i to i + n - 1 do
  begin
    if (j > Length(s)) or (s[j] < '0') or (s[j] > '9') then
      raise EASN1Error.CreateFmt('ASN1: non-digit character at position %d', [j]);
    Result := Result * 10 + (Ord(s[j]) - Ord('0'));
  end;
end;

{ Gregorian date → TDateTime (UTC). TDateTime epoch — 30.12.1899. }
function ASN1_CivilToTDateTime(Y, M, D, H, Mi, S: LongInt; Frac: Double): TDateTime;
begin
  Result := EncodeDate(Y, M, D) + (H * 3600 + Mi * 60 + S + Frac) / 86400;
end;

{ UTCTime/GeneralizedTime → TDateTime (UTC).
  UTCTime: YYMMDDHHMMSSZ (YY: 00-49 → 20YY, 50-99 → 19YY, RFC 5280).
  GeneralizedTime: YYYYMMDDHHMMSS[.frac][Z|±HHMM]. }
function ReadTime(const Node: TASN1Node): TDateTime;
var
  str: string;
  i, j, L: LongInt;
  Y, M, D, H, Mi, S: LongInt;
  frac, div10: Double;
  fracNum, fracCnt: LongInt;
  zh, zm: LongInt;
  c: Char;
begin
  if (Node = nil) or (Node.TagClass <> tcUniversal) or Node.IsConstructor then
    raise EASN1Error.Create('ReadTime: node is not UTCTime/GeneralizedTime');
  if (Node.TagNumber <> Ord(atUTCTime)) and (Node.TagNumber <> Ord(atGeneralizedTime)) then
    raise EASN1Error.Create('ReadTime: node is not UTCTime/GeneralizedTime');
  str := ASN1_BytesToString(Node.Data);
  L := Length(str);

  if Node.TagNumber = Ord(atUTCTime) then
  begin
    if (L <> 13) or (str[13] <> 'Z') then
      raise EASN1Error.CreateFmt('ReadTime: UTCTime: invalid format "%s"', [str]);
    Y := ASN1_ParseDigits(str, 1, 2);
    M := ASN1_ParseDigits(str, 3, 2);
    D := ASN1_ParseDigits(str, 5, 2);
    H := ASN1_ParseDigits(str, 7, 2);
    Mi := ASN1_ParseDigits(str, 9, 2);
    S := ASN1_ParseDigits(str, 11, 2);
    if Y <= 49 then
      Inc(Y, 2000)
    else
      Inc(Y, 1900);
    frac := 0;
    zh := 0;
    zm := 0;
  end
  else
  begin
    if L < 14 then
      raise EASN1Error.CreateFmt('ReadTime: GeneralizedTime: string too short "%s"', [str]);
    Y := ASN1_ParseDigits(str, 1, 4);
    M := ASN1_ParseDigits(str, 5, 2);
    D := ASN1_ParseDigits(str, 7, 2);
    H := ASN1_ParseDigits(str, 9, 2);
    Mi := ASN1_ParseDigits(str, 11, 2);
    S := ASN1_ParseDigits(str, 13, 2);
    frac := 0;
    i := 15;
    if (i <= L) and (str[i] = '.') then
    begin
      Inc(i);
      fracNum := 0;
      fracCnt := 0;
      while (i <= L) and (str[i] >= '0') and (str[i] <= '9') do
      begin
        fracNum := fracNum * 10 + (Ord(str[i]) - Ord('0'));
        Inc(fracCnt);
        Inc(i);
      end;
      if fracCnt = 0 then
        raise EASN1Error.Create('ReadTime: GeneralizedTime: empty fractional part');
      div10 := 1;
      for j := 1 to fracCnt do
        div10 := div10 * 10;
      frac := fracNum / div10;
    end;
    zh := 0;
    zm := 0;
    if i <= L then
    begin
      c := str[i];
      if c = 'Z' then
      begin
        if i <> L then
          raise EASN1Error.Create('ReadTime: GeneralizedTime: bytes after Z');
      end
      else if (c = '+') or (c = '-') then
      begin
        if (L - i + 1) <> 5 then
          raise EASN1Error.Create('ReadTime: GeneralizedTime: invalid zone format');
        zh := ASN1_ParseDigits(str, i + 1, 2);
        zm := ASN1_ParseDigits(str, i + 3, 2);
        if c = '-' then
        begin
          zh := -zh;
          zm := -zm;
        end;
      end
      else
        raise EASN1Error.CreateFmt('ReadTime: GeneralizedTime: unknown zone character "%s"', [c]);
    end;
  end;

  if (M < 1) or (M > 12) or (D < 1) or (D > 31) or (H > 23) or (Mi > 59) or (S > 60) then
    raise EASN1Error.CreateFmt('ReadTime: invalid date/time %04d-%02d-%02d %02d:%02d:%02d',
      [Y, M, D, H, Mi, S]);

  Result := ASN1_CivilToTDateTime(Y, M, D, H, Mi, S, frac);
  if (zh <> 0) or (zm <> 0) then
    Result := Result - (zh * 3600 + zm * 60) / 86400;
end;
end.
