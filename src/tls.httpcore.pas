{ SPDX-License-Identifier: Apache-2.0 }
unit tls.httpcore;

{$mode objfpc}{$H+}
{$modeswitch advancedrecords}

{Transport-independent HTTP/1.1 core (layer 4, task 27 —
  docs/tasks/27-http-server.md), stage S7 of docs/plan-server.md.

  This unit contains the HTTP protocol logic only: request/response records,
  request-line and header parsing, body reading by Content-Length, response
  serialization and the keep-alive decision. It never touches a socket or a
  file: I/O goes through the abstract IHTTPByteTransport interface (modelled
  on ITLSTransport in tls.tls12), so the parser is testable over paired
  memory streams. The companion unit tls.httpserver wires this core to a
  TTLSServerSession on top of tls.tlsserversocket.

  Deliberate simplifications (documented per the task spec):

    - Only Content-Length bodies are supported. Any Transfer-Encoding
      other than the no-op "identity" (including "chunked") is rejected
      with ecUnsupportedTransferEncoding, never silently ignored.
    - CONNECT is rejected by the core itself (ecUnsupportedMethod); unknown
      methods pass through to the handler, which answers 405.
    - HTTP/1.0 parses fine, but keep-alive requires an explicit
      "Connection: keep-alive" header; HTTP/1.1 defaults to keep-alive.
    - An Upgrade header and a multipart/ Content-Type are rejected by
      ParseRequest itself (ecUpgradeUnsupported / ecMultipartBody), before
      any body byte is read.
    - Pipelined requests are rejected too (ecPipelining), but the core
      cannot peek at a transport (IHTTPByteTransport has no BytesAvailable
      and a peeking read would block a keep-alive connection): ParseRequest
      consumes exactly one request, and the server-side transport adapter
      (tls.httpserver) calls CheckNotPipelined with the number of bytes
      already sitting in its read-ahead buffer.
    - Header names are matched case-insensitively (RFC 7230); obs-fold
      (LWSP continuation lines) is rejected as ecMalformedHeader.
    - No gzip/deflate, no cookie parsing, no URL decoding: Target is kept
      verbatim.

  Every limit below is enforced explicitly: exceeding a limit raises
  EHTTPError, never a silent truncation. On any parse error the output
  record is left cleared — no partial data. }

interface

uses
  Classes, SysUtils;

const
  { Explicit message limits, in the style of TLSRecordMaxPayload. }
  HTTPMaxHeaderCount     = 100;            { maximum header lines per message }
  HTTPMaxLineBytes       = 8192;           { max raw request-line bytes }
  HTTPMaxHeaderNameBytes = 256;            { max header name bytes }
  HTTPMaxHeaderValueBytes = 8192;          { max header value bytes }
  HTTPMaxURIBytes        = 8192;           { max request target/URI bytes }
  HTTPMaxHeaderBlockBytes = 64 * 1024;     { request line .. CRLFCRLF bytes }
  HTTPMaxBodyBytes       = 16 * 1024 * 1024; { 16 MiB default body cap }

type

  {Error kinds carried by EHTTPError.}
  THTTPErrorKind = (
    ecMalformedRequestLine,          { bad METHOD/target/version split }
    ecUnsupportedMethod,             { CONNECT (and any future refusal) }
    ecUnsupportedVersion,            { anything other than HTTP/1.0, HTTP/1.1 }
    ecMalformedHeader,               { no colon / bad name / obs-fold / no CRLF }
    ecTooManyHeaders,                { more than HTTPMaxHeaderCount }
    ecHeaderTooLarge,                { name/value length or block over cap }
    ecTargetTooLong,                 { request target over HTTPMaxURIBytes }
    ecBodyTooLarge,                  { Content-Length over HTTPMaxBodyBytes }
    ecInvalidContentLength,          { non-numeric / negative / duplicate mismatch }
    ecUnsupportedTransferEncoding,   { Transfer-Encoding other than "identity", incl. chunked }
    ecUpgradeUnsupported,            { Upgrade header present }
    ecMultipartBody,                 { Content-Type starts with multipart/ }
    ecPipelining,                    { pipelined request detected (CheckNotPipelined) }
    ecUnexpectedEOF,                 { stream ended mid-request }
    ecInvalidStatus,                 { response StatusCode outside 100..599 }
    ecWriteFailed                    { transport Write refused (<=0) }
  );

  {Typed error: parsers raise it, never return partial data.}
  EHTTPError = class(Exception)
  public
    ErrorCode: THTTPErrorKind;
    constructor Create(AKind: THTTPErrorKind; const AMsg: string);
  end;

  {Parsed request line: METHOD SP target SP HTTP/1.x}
  THTTPRequestLine = record
    Method:  string;   { token, as received; case-sensitive }
    Target:  string;   { origin-form or absolute-form; '' rejected }
    Version: string;   { 'HTTP/1.0' | 'HTTP/1.1' verbatim }
  end;

  {One header line.}
  THTTPHeaderEntry = record
    Name:  string;
    Value: string;
  end;

  {Ordered header list with managed storage: assignment deep-copies
    (copy-on-assign semantics, like TTLSCertificateEntries in
    tls.tlsserversocket). Lookup by name is case-insensitive (RFC 7230).}
  THTTPHeaders = record
  private
    FItems: array of THTTPHeaderEntry;
  public
    function GetCount: Integer;
    function GetName(AIndex: Integer): string;
    function GetValue(AIndex: Integer): string;
    function Find(const AName: string): Integer;  { index or -1 }
    function Get(const AName: string): string;    { '' when absent }
    function Has(const AName: string): Boolean;
    procedure Add(const AName, AValue: string);
    procedure SetOne(const AName, AValue: string); { replace first, else Add }
    procedure Clear;
    property Count: Integer read GetCount;
  end;

  {One fully parsed server-side request. Managed fields finalize
    automatically; assignment is a deep copy.}
  THTTPServerRequest = record
    Method:  string;
    Target:  string;
    Version: string;            { 'HTTP/1.1' or 'HTTP/1.0' }
    Headers: THTTPHeaders;
    Body:    TBytes;            { exactly Content-Length bytes }
    function ContentLength: Integer;    { parsed at parse time; -1 when absent }
    function WantsKeepAlive: Boolean;   { = DecideKeepAlive(self) }
  end;

  {Server-side response. KeepAlive is a hint filled by DecideKeepAlive or
    left at the default.}
  THTTPServerResponse = record
    StatusCode:    Integer;     { 100..599 }
    ReasonPhrase:  string;
    Headers:       THTTPHeaders;
    Body:          TBytes;
    KeepAlive:     Boolean;
    function StatusLine: string; { 'HTTP/1.1 <code> <reason>' }
  end;

  {Abstract byte transport, semantics per tls.tls12.ITLSTransport:
      Read  > 0 — that many bytes read;
      Read  = 0 — normal stream closure (EOF);
      Read  < 0 — error/timeout.
      Write > 0 — that many bytes written (may be short, caller repeats);
      Write < 0 — error.
    No BytesAvailable here: the TLS session the httpserver adapts has none,
    and the core buffers internally. The implementation operates within a
    single connection and a single thread.}
  IHTTPByteTransport = interface
    ['{9E4A7C21-5D83-4B6F-A0C9-2E7B1D64F8A3}']
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
  end;

  {IHTTPByteTransport adapter over a regular TStream (used in tests;
    ownership of the stream remains with the caller, exactly like
    TTLSStreamTransport in tls.tls12).}
  THTTPStreamTransport = class(TInterfacedObject, IHTTPByteTransport)
  private
    FStream: TStream;
  public
    constructor Create(AStream: TStream);
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
  end;

{Pure parsing: request line 'METHOD SP target SP HTTP/1.x' and the
 header block ('Name: Value' lines separated by CRLF, the terminating
 CRLFCRLF not included; obs-fold rejected). Enforce the HTTPMax* limits;
 raise EHTTPError (ecMalformedRequestLine / ecUnsupportedMethod /
 ecUnsupportedVersion / ecMalformedHeader / ecTooManyHeaders /
 ecHeaderTooLarge / ecTargetTooLong / ecInvalidContentLength /
 ecBodyTooLarge). Duplicate headers are kept in order; header-name lookup
 is case-insensitive, so Content-Length / Connection are found in any
 case.}
procedure ParseRequestLine(const ALine: string; out ARequestLine: THTTPRequestLine);
procedure ParseHeaderBlock(const ABlock: string; out AHeaders: THTTPHeaders);

{Read one whole request from the transport: request line, header bytes up to
 CRLFCRLF (bounded by HTTPMaxHeaderBlockBytes) and the body by Content-Length
 (bounded by HTTPMaxBodyBytes). Rejects any Transfer-Encoding other than the
 no-op "identity", an Upgrade header and a multipart/ Content-Type before
 reading the body. Consumes exactly one request; it cannot see a read-ahead
 buffer, so pipelining is CheckNotPipelined's job. On error the record is
 left cleared.}
procedure ParseRequest(ATransport: IHTTPByteTransport; out ARequest: THTTPServerRequest);
{Process the next request of a keep-alive connection: parse exactly one
 request like ParseRequest, but a clean EOF (Read = 0) before the first
 byte — the normal close of an idle keep-alive connection — returns False
 with the request cleared instead of raising. True means a request was
 parsed; the caller serves it, writes the response (WriteResponse) and
 consults ARequest.WantsKeepAlive (= DecideKeepAlive) to decide whether
 to continue the connection. EOF after the first byte (a truncated
 request), a Read < 0 (transport error or timeout) and every malformed
 request still raise EHTTPError.}
function ProcessRequest(ATransport: IHTTPByteTransport;
                        out ARequest: THTTPServerRequest): Boolean;

{Pipelining guard: raises ecPipelining when the server-side transport
 reports that bytes of a further request already sit in its read-ahead
 buffer. The core has no BytesAvailable, so the adapter (tls.httpserver)
 calls this after a keep-alive response was written; any pending byte
 means the client pipelined a second request, refused on purpose.}
procedure CheckNotPipelined(APendingBytes: Integer);

{Serialize and send a response: status line + headers + guaranteed framing
 (Content-Length for a body, or Connection: close for a bodyless response
 without Content-Length) + terminating empty line + Body; Write is repeated
 until fully sent; Write <= 0 -> ecWriteFailed.}
procedure WriteResponse(ATransport: IHTTPByteTransport;
                        const AResponse: THTTPServerResponse);

{Canonical serialization for round-trip testing: parse(serialize(req)) == req.}
function SerializeResponse(const AResponse: THTTPServerResponse): TBytes;
function SerializeRequest(const ARequest: THTTPServerRequest): TBytes;

{Keep-alive rule: False for 'Connection: close' (any case), for HTTP/1.0
 without 'Connection: keep-alive', or when Transfer-Encoding is present;
 True otherwise (HTTP/1.1 defaults to keep-alive). Pure function.}
function DecideKeepAlive(const ARequest: THTTPServerRequest): Boolean;

implementation

{EHTTPError}

constructor EHTTPError.Create(AKind: THTTPErrorKind; const AMsg: string);
begin
  inherited Create(AMsg);
  ErrorCode := AKind;
end;

{THTTPHeaders — fully implemented (simple list helpers).}

function THTTPHeaders.GetCount: Integer;
begin
  Result := Length(FItems);
end;

function THTTPHeaders.GetName(AIndex: Integer): string;
begin
  if (AIndex < 0) or (AIndex >= Length(FItems)) then
    raise EHTTPError.Create(ecMalformedHeader,
      'header index out of range: ' + IntToStr(AIndex));
  Result := FItems[AIndex].Name;
end;

function THTTPHeaders.GetValue(AIndex: Integer): string;
begin
  if (AIndex < 0) or (AIndex >= Length(FItems)) then
    raise EHTTPError.Create(ecMalformedHeader,
      'header index out of range: ' + IntToStr(AIndex));
  Result := FItems[AIndex].Value;
end;

function SameHeaderName(const ALeft, ARight: string): Boolean;
var
  I: Integer;
begin
  {Case-insensitive comparison without StrLCmp dependency (ASCII only,
    RFC 7230 tokens are ASCII).}
  Result := (Length(ALeft) = Length(ARight));
  if Result then
    for I := 1 to Length(ALeft) do
      if upcase(ALeft[I]) <> upcase(ARight[I]) then
      begin
        Result := False;
        Break;
      end;
end;

function THTTPHeaders.Find(const AName: string): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to Length(FItems) - 1 do
    if SameHeaderName(FItems[I].Name, AName) then
      Exit(I);
end;

function THTTPHeaders.Get(const AName: string): string;
var
  I: Integer;
begin
  I := Find(AName);
  if I < 0 then
    Result := ''
  else
    Result := FItems[I].Value;
end;

function THTTPHeaders.Has(const AName: string): Boolean;
begin
  Result := Find(AName) >= 0;
end;

procedure THTTPHeaders.Add(const AName, AValue: string);
var
  N: Integer;
begin
  if Length(AName) > HTTPMaxHeaderNameBytes then
    raise EHTTPError.Create(ecHeaderTooLarge,
      'header name exceeds ' + IntToStr(HTTPMaxHeaderNameBytes) + ' bytes');
  if Length(AValue) > HTTPMaxHeaderValueBytes then
    raise EHTTPError.Create(ecHeaderTooLarge,
      'header value exceeds ' + IntToStr(HTTPMaxHeaderValueBytes) + ' bytes');
  N := Length(FItems);
  SetLength(FItems, N + 1);
  FItems[N].Name := AName;
  FItems[N].Value := AValue;
end;

procedure THTTPHeaders.SetOne(const AName, AValue: string);
var
  I: Integer;
begin
  I := Find(AName);
  if I >= 0 then
    FItems[I].Value := AValue
  else
    Add(AName, AValue);
end;

procedure THTTPHeaders.Clear;
begin
  FItems := nil;
end;

{THTTPServerRequest / THTTPServerResponse}

function THTTPServerRequest.ContentLength: Integer;
begin
  Result := -1;
  if Headers.Has('Content-Length') then
    Result := StrToIntDef(Headers.Get('Content-Length'), -1);
end;

function THTTPServerRequest.WantsKeepAlive: Boolean;
begin
  Result := DecideKeepAlive(Self);
end;

function THTTPServerResponse.StatusLine: string;
begin
  Result := 'HTTP/1.1 ' + IntToStr(StatusCode) + ' ' + ReasonPhrase;
end;

{THTTPStreamTransport}

constructor THTTPStreamTransport.Create(AStream: TStream);
begin
  inherited Create;
  FStream := AStream;
end;

function THTTPStreamTransport.Read(var ABuffer; ACount: LongInt): LongInt;
var
  N: Integer;
begin
  N := FStream.Read(ABuffer, ACount);
  if N >= 0 then
    Result := N
  else
    Result := -1;
end;

function THTTPStreamTransport.Write(const ABuffer; ACount: LongInt): LongInt;
begin
  Result := FStream.Write(ABuffer, ACount);
  if Result < 0 then
    Result := -1;
end;

{Parsing and serialization procedures.}

{RFC 7230 token character (METHOD tokens only; targets/versions are checked
 by their own rules).}
function IsHTTPTokenChar(C: Char): Boolean;
begin
  Result := C in ['A'..'Z', 'a'..'z', '0'..'9',
    '!', '#', '$', '%', '&', '''', '*', '+', '-', '.', '^', '_', '`', '|', '~'];
end;

procedure ParseRequestLine(const ALine: string; out ARequestLine: THTTPRequestLine);
var
  I, Spaces, SP1, SP2: Integer;
  Method, Target, Version: string;
begin
  {No partial data: the record is cleared first and filled only on success.
    Default() rather than FillChar: THTTPRequestLine carries managed string
    fields, and FillChar would drop a previous record's references without
    freeing them (heaptrc leak on reuse / error paths).}
  ARequestLine := Default(THTTPRequestLine);
  if Length(ALine) = 0 then
    raise EHTTPError.Create(ecMalformedRequestLine,
      'empty request line');
  {The raw-length cap is checked after the target-length check below so that
    an oversized target reports the specific ecTargetTooLong; at the stream
    level ReadRequestLineBytes enforces the cap on the raw bytes.}
  {Exactly three SP-separated tokens: METHOD SP target SP HTTP/1.x.}
  Spaces := 0; SP1 := 0; SP2 := 0;
  for I := 1 to Length(ALine) do
    if ALine[I] = ' ' then
    begin
      Inc(Spaces);
      if Spaces = 1 then
        SP1 := I
      else if Spaces = 2 then
        SP2 := I;
    end;
  if Spaces <> 2 then
    raise EHTTPError.Create(ecMalformedRequestLine,
      'request line must be METHOD SP target SP HTTP/1.x (found ' +
      IntToStr(Spaces + 1) + ' tokens)');
  Method := Copy(ALine, 1, SP1 - 1);
  Target := Copy(ALine, SP1 + 1, SP2 - SP1 - 1);
  Version := Copy(ALine, SP2 + 1, Length(ALine) - SP2);

  if Method = '' then
    raise EHTTPError.Create(ecMalformedRequestLine,
      'empty method in request line');
  for I := 1 to Length(Method) do
    if not IsHTTPTokenChar(Method[I]) then
      raise EHTTPError.Create(ecMalformedRequestLine,
        'method contains invalid token character');
  if Target = '' then
    raise EHTTPError.Create(ecMalformedRequestLine,
      'empty request target');
  if Length(Target) > HTTPMaxURIBytes then
    raise EHTTPError.Create(ecTargetTooLong,
      'request target exceeds ' + IntToStr(HTTPMaxURIBytes) + ' bytes');
  if Length(ALine) > HTTPMaxLineBytes then
    raise EHTTPError.Create(ecMalformedRequestLine,
      'request line exceeds ' + IntToStr(HTTPMaxLineBytes) + ' bytes');

  {Version: any 'HTTP/<digit>.<digit>' shape is parsed; anything else is
    malformed, and every shaped version other than 1.0/1.1 is refused as
    unsupported (HTTP/2.0 and HTTP/0.9 on the wire get a clear typed
    error, never a silent misbehaviour).}
  if (Length(Version) <> 8) or (Copy(Version, 1, 5) <> 'HTTP/') or
     not (Version[6] in ['0'..'9']) or (Version[7] <> '.') or
     not (Version[8] in ['0'..'9']) then
    raise EHTTPError.Create(ecMalformedRequestLine,
      'malformed HTTP version in request line');
  if (Version <> 'HTTP/1.0') and (Version <> 'HTTP/1.1') then
    raise EHTTPError.Create(ecUnsupportedVersion,
      'unsupported HTTP version: ' + Version);

  {CONNECT is refused by the core itself (per the task spec); unknown
   methods pass through to the handler.}
  if Method = 'CONNECT' then
    raise EHTTPError.Create(ecUnsupportedMethod,
      'CONNECT method is not supported');

  ARequestLine.Method := Method;
  ARequestLine.Target := Target;
  ARequestLine.Version := Version;
end;

{Read the raw request-line bytes from the transport one byte at a time
 (the core cannot rely on BytesAvailable) up to the CRLF terminator, with
 the buffer bounded by HTTPMaxLineBytes. The CRLF is stripped and not
 returned. When AHaveFirst is True the first line byte AFirst was already
 read by the caller (ProcessRequest's idle-close probe) and starts the
 line. EOF before CRLF -> ecUnexpectedEOF; a bare CR -> malformed.}
procedure ReadRequestLineBytesFrom(ATransport: IHTTPByteTransport;
                                   AFirst: Char; AHaveFirst: Boolean;
                                   out ALine: string);
var
  Buf: string;
  N: Integer;
  C: Char;
  Got: LongInt;
  AtLineStart: Boolean;
begin
  ALine := '';
  Buf := '';
  SetLength(Buf, HTTPMaxLineBytes);
  N := 0;
  AtLineStart := AHaveFirst;
  while True do
  begin
    if AtLineStart then
    begin
      C := AFirst;
      AtLineStart := False;
    end
    else
    begin
      Got := ATransport.Read(C, 1);
      if Got = 0 then
        raise EHTTPError.Create(ecUnexpectedEOF,
          'stream ended before end of request line (no CRLF)');
      if Got < 0 then
        raise EHTTPError.Create(ecUnexpectedEOF,
          'transport Read failed while reading the request line');
    end;
    if C = #13 then
    begin
      Got := ATransport.Read(C, 1);
      if (Got <= 0) or (C <> #10) then
        raise EHTTPError.Create(ecMalformedRequestLine,
          'request line not terminated by CRLF');
      Break;
    end;
    Inc(N);
    if N > HTTPMaxLineBytes then
      raise EHTTPError.Create(ecMalformedRequestLine,
        'request line exceeds ' + IntToStr(HTTPMaxLineBytes) + ' bytes');
    Buf[N] := C;
  end;
  SetLength(ALine, N);
  if N > 0 then
    Move(Buf[1], ALine[1], N);
end;

{Trim leading/trailing OWS (SP/HTAB) around a header value (RFC 7230);
 the value is stored without the surrounding whitespace.}
function HTTPTrimOWS(const S: string): string;
var
  A, B: Integer;
begin
  A := 1;
  B := Length(S);
  while (A <= B) and (S[A] in [' ', #9]) do
    Inc(A);
  while (B >= A) and (S[B] in [' ', #9]) do
    Dec(B);
  if B >= A then
    Result := Copy(S, A, B - A + 1)
  else
    Result := '';
end;

{Split one 'Name: Value' header line. Enforces the documented RFC 7230
 rules: no obs-fold (a line starting with SP/HTAB is rejected, the caller
 never lets one through), exactly one ':', a non-empty ttoken name and no
 whitespace before the colon. Raises ecMalformedHeader / ecHeaderTooLarge;
 the out parameters are cleared on every error path.}
procedure SplitHeaderLine(const ALine: string; out AName, AValue: string);
var
  K, ColonPos: Integer;
begin
  AName := '';
  AValue := '';
  if (Length(ALine) > 0) and (ALine[1] in [' ', #9]) then
    raise EHTTPError.Create(ecMalformedHeader,
      'obs-fold continuation lines are not supported');
  if Length(ALine) > HTTPMaxLineBytes then
    raise EHTTPError.Create(ecHeaderTooLarge,
      'header line exceeds ' + IntToStr(HTTPMaxLineBytes) + ' bytes');
  ColonPos := Pos(':', ALine);
  if ColonPos = 0 then
    raise EHTTPError.Create(ecMalformedHeader,
      'header line without ":" separator');
  AName := Copy(ALine, 1, ColonPos - 1);
  if AName = '' then
    raise EHTTPError.Create(ecMalformedHeader,
      'empty header name');
  if AName[Length(AName)] in [' ', #9] then
    raise EHTTPError.Create(ecMalformedHeader,
      'whitespace before ":" in header line');
  for K := 1 to Length(AName) do
    if not IsHTTPTokenChar(AName[K]) then
      raise EHTTPError.Create(ecMalformedHeader,
        'header name contains invalid token character');
  if Length(AName) > HTTPMaxHeaderNameBytes then
    raise EHTTPError.Create(ecHeaderTooLarge,
      'header name exceeds ' + IntToStr(HTTPMaxHeaderNameBytes) + ' bytes');
  AValue := HTTPTrimOWS(Copy(ALine, ColonPos + 1,
    Length(ALine) - ColonPos));
end;

{Validate one Content-Length field value: a non-empty run of digits whose
 value fits the body cap. Returns the value as Int64 (never negative).
 Raises ecInvalidContentLength on an empty or non-digit value and
 ecBodyTooLarge above HTTPMaxBodyBytes.}
function ParseContentLengthValue(const AValue: string): Int64;
var
  K: Integer;
  V: Int64;
begin
  if AValue = '' then
    raise EHTTPError.Create(ecInvalidContentLength,
      'empty Content-Length value');
  V := 0;
  for K := 1 to Length(AValue) do
  begin
    if not (AValue[K] in ['0'..'9']) then
      raise EHTTPError.Create(ecInvalidContentLength,
        'non-digit character in Content-Length value');
    V := V * 10 + (Ord(AValue[K]) - Ord('0'));
    if V > Int64(HTTPMaxBodyBytes) then
      raise EHTTPError.Create(ecBodyTooLarge,
        'Content-Length exceeds ' + IntToStr(HTTPMaxBodyBytes) + ' bytes');
  end;
  Result := V;
end;

{Parse a complete header block — the bytes between the request line and the
 terminating CRLFCRLF, that CRLFCRLF itself not included — into the ordered
 header list. Lines are CRLF-terminated; a bare LF line ending, a final line
 without terminator and an empty line (end of the block) are tolerated per
 the RFC 7230 receive recommendations, a bare CR is malformed.

 'Name: Value' is split with the OWS around the value trimmed; names are
 stored verbatim and looked up case-insensitively by THTTPHeaders, so
 Content-Length / Connection are found in any case. Duplicate headers are
 kept in order (the handler sees every occurrence); every Content-Length
 occurrence must be a digit string and duplicates must agree, otherwise
 ecInvalidContentLength. HTTPMaxHeaderCount, HTTPMaxLineBytes,
 HTTPMaxHeaderNameBytes / HTTPMaxHeaderValueBytes and
 HTTPMaxHeaderBlockBytes are enforced; exceeding any of them raises
 EHTTPError. On any error AHeaders is left cleared — no partial data.}
procedure ParseHeaderBlock(const ABlock: string; out AHeaders: THTTPHeaders);
var
  I, LineStart, Count, CLSeen: Integer;
  CLValue, CLNum: Int64;
  Line: string;
  HasTerm: Boolean;
  Name, Value: string;
begin
  {Default() rather than FillChar: THTTPHeaders owns a dynamic array, and
    FillChar would drop a previous list's reference without freeing it.}
  AHeaders := Default(THTTPHeaders);
  if Length(ABlock) > HTTPMaxHeaderBlockBytes then
    raise EHTTPError.Create(ecHeaderTooLarge,
      'header block exceeds ' + IntToStr(HTTPMaxHeaderBlockBytes) + ' bytes');
  Count := 0;
  CLSeen := 0;
  CLValue := 0;
  I := 1;
  LineStart := 1;
  try
    while True do
    begin
      {Find the end of the current line: CRLF, a bare LF, the end of the
       block, or a bare CR (malformed).}
      while (I <= Length(ABlock)) and (ABlock[I] <> #13) and (ABlock[I] <> #10) do
        Inc(I);
      if I > Length(ABlock) then
      begin
        Line := Copy(ABlock, LineStart, Length(ABlock) - LineStart + 1);
        HasTerm := False;
      end
      else if ABlock[I] = #10 then
      begin
        Line := Copy(ABlock, LineStart, I - LineStart);
        Inc(I);
        HasTerm := True;
      end
      else if (I < Length(ABlock)) and (ABlock[I + 1] = #10) then
      begin
        Line := Copy(ABlock, LineStart, I - LineStart);
        Inc(I, 2);
        HasTerm := True;
      end
      else
        raise EHTTPError.Create(ecMalformedHeader,
          'bare CR in header block (header lines must end with CRLF)');

      if Line = '' then
        Break;  {empty line: end of the header block}

      if Count >= HTTPMaxHeaderCount then
        raise EHTTPError.Create(ecTooManyHeaders,
          'more than ' + IntToStr(HTTPMaxHeaderCount) + ' header lines');

      SplitHeaderLine(Line, Name, Value);
      AHeaders.Add(Name, Value);  {Add re-checks the name/value byte caps}
      Inc(Count);

      if SameHeaderName(Name, 'Content-Length') then
      begin
        CLNum := ParseContentLengthValue(Value);
        if CLSeen = 0 then
        begin
          CLSeen := 1;
          CLValue := CLNum;
        end
        else if CLNum <> CLValue then
          raise EHTTPError.Create(ecInvalidContentLength,
            'duplicate Content-Length headers with different values');
      end;

      LineStart := I;
      if not HasTerm then
        Break;
    end;
  except
    {No partial data: any error leaves the header list cleared.}
    AHeaders.Clear;
    raise;
  end;
end;

{Read the raw header-block bytes from the transport one byte at a time (the
 core cannot rely on BytesAvailable) up to the terminating empty line
 (CRLFCRLF: the CRLF that closed the last header line followed by the CRLF
 of the empty line — two consecutive CRLFs with no content in between),
 with the buffer bounded by HTTPMaxHeaderBlockBytes. The whole 4-byte
 terminator is stripped, so the returned block holds exactly the header
 lines (still carrying their own line terminators, which ParseHeaderBlock
 accepts). CRLFs counts consecutive CRLFs; any content byte resets it.
 EOF before the empty line -> ecUnexpectedEOF; oversized block ->
 ecHeaderTooLarge. ParseHeaderBlock is not called here: the caller
 (ParseRequest) parses after its own checks.}
procedure ReadHeaderBlockBytes(ATransport: IHTTPByteTransport;
                               out ABlock: string);
var
  Buf: string;
  N: Integer;
  C, Prev: Char;
  Got: LongInt;
  CRLFs: Integer;
begin
  ABlock := '';
  Buf := '';
  C := #0;
  SetLength(Buf, HTTPMaxHeaderBlockBytes + 4);
  N := 0;
  Prev := #0;
  {The CRLF that terminated the request line is already consumed by the
    line reader, so a headerless request ('GET / HTTP/1.1' CRLF CRLF —
    the empty header section RFC 7230, 2.2 requires servers to accept)
    leaves only one CRLF here. Counting that consumed CRLF up front makes
    the two-consecutive-CRLFs terminator work for the empty block too.}
  CRLFs := 1;
  while True do
  begin
    Got := ATransport.Read(C, 1);
    if Got = 0 then
      raise EHTTPError.Create(ecUnexpectedEOF,
        'stream ended before end of header block (no CRLFCRLF)');
    if Got < 0 then
      raise EHTTPError.Create(ecUnexpectedEOF,
        'transport Read failed while reading the header block');
    Inc(N);
    if N > HTTPMaxHeaderBlockBytes then
      raise EHTTPError.Create(ecHeaderTooLarge,
        'header block exceeds ' + IntToStr(HTTPMaxHeaderBlockBytes) + ' bytes');
    Buf[N] := C;
    if (Prev = #13) and (C = #10) then
    begin
      Inc(CRLFs);
      if CRLFs = 2 then
        Break;  {two consecutive CRLFs: the empty line ends the block}
    end
    else if (C <> #13) and (C <> #10) then
      CRLFs := 0;  {content byte: the CRLF run is broken}
    Prev := C;
  end;
  {strip the 4-byte CRLFCRLF terminator from the block}
  Dec(N, 4);
  SetLength(ABlock, N);
  if N > 0 then
    Move(Buf[1], ABlock[1], N);
end;

{Read exactly ALen body bytes from the transport, tolerating short reads:
 Read is repeated until all ALen bytes are gathered. The cap is checked
 before the first byte is read (ALen > HTTPMaxBodyBytes -> ecBodyTooLarge)
 and the gathered count can never exceed ALen, so it can never exceed the
 cap during the loop either. EOF before the body is complete ->
 ecUnexpectedEOF; transport Read < 0 -> ecUnexpectedEOF. ALen <= 0 means
 an absent or zero Content-Length: an empty (nil) body, no reads at all.}
procedure ReadBodyBytes(ATransport: IHTTPByteTransport; ALen: Int64;
                        out ABody: TBytes);
const
  ReadChunk = 64 * 1024;  { bounded stack-free working chunk per Read call }
var
  Remaining, Chunk, Got: Int64;
  N: Integer;
begin
  ABody := nil;
  if ALen <= 0 then
    Exit;  { absent Content-Length -> empty body }
  if ALen > HTTPMaxBodyBytes then
    raise EHTTPError.Create(ecBodyTooLarge,
      'Content-Length ' + Format('%d', [ALen]) + ' exceeds ' +
      IntToStr(HTTPMaxBodyBytes) + ' bytes');
  SetLength(ABody, ALen);
  Remaining := ALen;
  N := 0;
  while Remaining > 0 do
  begin
    Chunk := ReadChunk;
    if Remaining < Chunk then
      Chunk := Remaining;
    Got := ATransport.Read(ABody[N], Chunk);
    if Got = 0 then
      raise EHTTPError.Create(ecUnexpectedEOF,
        'stream ended mid-body (' + Format('%d', [ALen - Remaining]) +
        ' of ' + Format('%d', [ALen]) + ' bytes read)');
    if Got < 0 then
      raise EHTTPError.Create(ecUnexpectedEOF,
        'transport Read failed while reading the body');
    Inc(N, Got);
    Dec(Remaining, Got);
  end;
end;

{Policy checks that run inside ParseRequest before a single body byte is
 read. Every feature on the wire that this layer does not support raises a
 typed EHTTPError instead of being silently ignored or partially handled
 (task 27 spec — "rejection with a typed error ... unsupported on
 purpose"):

   - Transfer-Encoding: only the no-op "identity" transfer-coding is
     accepted; every other value (including "chunked", "gzip", comma
     lists and the empty value) is refused with
     ecUnsupportedTransferEncoding. Identity is accepted because RFC 7230
     defines it as "no transfer-coding applied", so the body is read by
     Content-Length exactly as without the header; anything else would
     need a chunked/gzip decoder that is out of scope.
   - Upgrade: a request carrying an Upgrade header (WebSocket, HTTP/2
     cleartext upgrade, ...) needs protocol negotiation this layer does
     not do, so it is refused with ecUpgradeUnsupported regardless of
     the value — even a harmless-looking protocol name cannot be served.
   - multipart/ Content-Type: boundary handling and nested parts are out
     of scope, so such a request is refused with ecMultipartBody before
     its body is consumed (case-insensitive prefix, covering every
     subtype such as multipart/form-data).

 Duplicate headers are all inspected: one acceptable occurrence must not
 mask an unacceptable duplicate (RFC 7230 forbids combining some headers
 with commas anyway).}
procedure CheckRequestPolicy(const AHeaders: THTTPHeaders);
var
  I, N: Integer;
  Name, Value: string;
begin
  N := AHeaders.Count;
  for I := 0 to N - 1 do
  begin
    Name := AHeaders.GetName(I);
    Value := AHeaders.GetValue(I);  {values arrive OWS-trimmed}
    if SameHeaderName(Name, 'Transfer-Encoding') then
    begin
      if upcase(Value) <> 'IDENTITY' then
        raise EHTTPError.Create(ecUnsupportedTransferEncoding,
          'Transfer-Encoding other than "identity" is not supported ' +
          '(Content-Length bodies only)');
    end
    else if SameHeaderName(Name, 'Upgrade') then
    begin
      raise EHTTPError.Create(ecUpgradeUnsupported,
        'Upgrade header is not supported (no protocol upgrade in this layer)');
    end
    else if SameHeaderName(Name, 'Content-Type') and
            (Length(Value) >= 10) and
            (Copy(upcase(Value), 1, 10) = 'MULTIPART/') then
    begin
      raise EHTTPError.Create(ecMultipartBody,
        'multipart/ request bodies are not supported');
    end;
  end;
end;

{Pipelining guard. The core itself cannot detect pipelining inside
 ParseRequest: IHTTPByteTransport has no BytesAvailable (the TLS session
 it adapts has none) and a peeking read would block a keep-alive
 connection. ParseRequest therefore consumes exactly one request, and
 the server-side transport adapter (tls.httpserver), which owns the
 read-ahead buffer, calls this after the response was written: any byte
 still buffered means the client pipelined a further request, which is
 refused with a typed error instead of being silently mis-framed.}
procedure CheckNotPipelined(APendingBytes: Integer);
begin
  if APendingBytes > 0 then
    raise EHTTPError.Create(ecPipelining,
      'pipelined request rejected: ' + IntToStr(APendingBytes) +
      ' byte(s) of a further request are already buffered');
end;

{ParseRequest core: read one whole request — request line, header block up
 to CRLFCRLF and the body by Content-Length. When AHaveFirst is True the
 first byte AFirst was already read by the caller (ProcessRequest's
 idle-close probe) and starts the request line. Any Transfer-Encoding
 other than the no-op "identity", an Upgrade header and a multipart/
 Content-Type are rejected before the body is read; an absent
 Content-Length yields an empty body. On any error the record is left
 cleared — no partial data.}
procedure ParseRequestCore(ATransport: IHTTPByteTransport;
                           AFirst: Char; AHaveFirst: Boolean;
                           out ARequest: THTTPServerRequest);
var
  Line, Block: string;
  RequestLine: THTTPRequestLine;
  CLValue: Int64;
begin
  {Default() rather than FillChar: the record carries managed strings, the
    header list and the body array; FillChar dropped those references
    without freeing them (heaptrc leak when a keep-alive connection parses
    a second request or when any error path cleared the record).}
  ARequest := Default(THTTPServerRequest);
  try
    ReadRequestLineBytesFrom(ATransport, AFirst, AHaveFirst, Line);
    ParseRequestLine(Line, RequestLine);
    ARequest.Method := RequestLine.Method;
    ARequest.Target := RequestLine.Target;
    ARequest.Version := RequestLine.Version;
    ReadHeaderBlockBytes(ATransport, Block);
    ParseHeaderBlock(Block, ARequest.Headers);
    {Policy checks happen before any body byte is read.}
    CheckRequestPolicy(ARequest.Headers);
    if ARequest.Headers.Has('Content-Length') then
    begin
      {ParseHeaderBlock already validated every Content-Length occurrence
       (digits only, duplicates agree, cap enforced); Get returns the first,
       which all duplicates agreed on.}
      CLValue := ParseContentLengthValue(
        ARequest.Headers.Get('Content-Length'));
      ReadBodyBytes(ATransport, CLValue, ARequest.Body);
    end;
  except
    {No partial data: a failure anywhere leaves the record cleared — and
      the partial allocation properly freed (Default, not FillChar).}
    ARequest := Default(THTTPServerRequest);
    raise;
  end;
end;

{Read one whole request from the transport and parse it (see the core
 above). From this entry point any EOF — even at the very first byte — is
 ecUnexpectedEOF; a clean close of an idle keep-alive connection is
 reported by ProcessRequest instead.}
procedure ParseRequest(ATransport: IHTTPByteTransport;
                       out ARequest: THTTPServerRequest);
begin
  ParseRequestCore(ATransport, #0, False, ARequest);
end;

const
  HttpCRLF = #13#10;

{Tiny helper: does a comma-separated header list (the RFC 7230 Connection
 header is a list) contain the given token, case-insensitively with OWS and
 list separators tolerated around each token — 'close' / 'keep-alive'.}
function HasConnectionToken(const AValue, AToken: string): Boolean;
var
  Up, T: string;
  I, Start: Integer;
begin
  Up := upcase(AValue);
  T := upcase(AToken);
  Result := False;
  I := 1;
  while I <= Length(Up) do
  begin
    {skip list separators and OWS}
    while (I <= Length(Up)) and (Up[I] in [',', ' ', #9]) do
      Inc(I);
    Start := I;
    while (I <= Length(Up)) and not (Up[I] in [',', ' ', #9]) do
      Inc(I);
    if (I > Start) and (Copy(Up, Start, I - Start) = T) then
      Exit(True);
  end;
end;

{Serialize the response head as text: status line, every header line and
 the framing guarantee, each terminated by CRLF, then the terminating
 empty CRLF. Every serialized response carries deterministic framing
 (task 27): when the caller did not set Content-Length, a non-empty body
 gets 'Content-Length: <len>' and a bodyless response gets
 'Connection: close' unless the caller already set a close token —
 bodyless answers therefore close the connection by default, the
 documented simplification of this minimal layer. The handler owns the
 semantic headers (its own Content-Length must match Body); a status code
 outside 100..599 raises ecInvalidStatus before any byte is produced.}
function BuildResponseHead(const AResponse: THTTPServerResponse): string;
var
  I: Integer;
  HasClose: Boolean;
begin
  if (AResponse.StatusCode < 100) or (AResponse.StatusCode > 599) then
    raise EHTTPError.Create(ecInvalidStatus,
      'response status code out of range: ' + IntToStr(AResponse.StatusCode));
  Result := AResponse.StatusLine + HttpCRLF;
  for I := 0 to AResponse.Headers.Count - 1 do
    Result := Result + AResponse.Headers.GetName(I) + ': ' +
      AResponse.Headers.GetValue(I) + HttpCRLF;
  if not AResponse.Headers.Has('Content-Length') then
    if Length(AResponse.Body) > 0 then
      Result := Result + 'Content-Length: ' +
        IntToStr(Length(AResponse.Body)) + HttpCRLF
    else
    begin
      HasClose := False;
      for I := 0 to AResponse.Headers.Count - 1 do
        if SameHeaderName(AResponse.Headers.GetName(I), 'Connection') and
           HasConnectionToken(AResponse.Headers.GetValue(I), 'close') then
          HasClose := True;
      if not HasClose then
        Result := Result + 'Connection: close' + HttpCRLF;
    end;
  Result := Result + HttpCRLF;
end;

{Serialize a whole response: head from BuildResponseHead, then the body
 verbatim right after the terminating empty line.}
function SerializeResponse(const AResponse: THTTPServerResponse): TBytes;
var
  Head: string;
begin
  Result := nil;
  Head := BuildResponseHead(AResponse);
  SetLength(Result, Length(Head) + Length(AResponse.Body));
  if Length(Head) > 0 then
    Move(Head[1], Result[0], Length(Head));
  if Length(AResponse.Body) > 0 then
    Move(AResponse.Body[0], Result[Length(Head)],
         Length(AResponse.Body));
end;

{Serialize and send a response: Write is repeated until every byte is
 out (a short Write is not an error); Write <= 0 raises ecWriteFailed.
 The framing rule of SerializeResponse applies.}
procedure WriteResponse(ATransport: IHTTPByteTransport;
                        const AResponse: THTTPServerResponse);
var
  Data: TBytes;
  Sent: Integer;
  Got: LongInt;
begin
  Data := SerializeResponse(AResponse);
  Sent := 0;
  while Sent < Length(Data) do
  begin
    Got := ATransport.Write(Data[Sent], Length(Data) - Sent);
    if Got <= 0 then
      raise EHTTPError.Create(ecWriteFailed,
        'transport Write failed (' + IntToStr(Got) + ') after ' +
        IntToStr(Sent) + ' of ' + IntToStr(Length(Data)) +
        ' response bytes');
    Inc(Sent, Got);
  end;
end;

{Canonical request serialization for the round-trip test: request line,
 header lines and the terminating empty line, each CRLF-terminated, then
 the body verbatim. Fields are emitted as stored, so
 parse(serialize(req)) == req holds for well-formed requests (a body
 without a matching Content-Length cannot survive a re-parse — the
 documented round-trip precondition).}
function SerializeRequest(const ARequest: THTTPServerRequest): TBytes;
var
  Head: string;
  I: Integer;
begin
  if ARequest.Method = '' then
    raise EHTTPError.Create(ecMalformedRequestLine,
      'cannot serialize a request without a method');
  Result := nil;
  Head := ARequest.Method + ' ' + ARequest.Target + ' ' +
    ARequest.Version + HttpCRLF;
  for I := 0 to ARequest.Headers.Count - 1 do
    Head := Head + ARequest.Headers.GetName(I) + ': ' +
      ARequest.Headers.GetValue(I) + HttpCRLF;
  Head := Head + HttpCRLF;
  SetLength(Result, Length(Head) + Length(ARequest.Body));
  if Length(Head) > 0 then
    Move(Head[1], Result[0], Length(Head));
  if Length(ARequest.Body) > 0 then
    Move(ARequest.Body[0], Result[Length(Head)],
         Length(ARequest.Body));
end;

{Keep-alive rule (task 27), a pure function of the parsed request:
   - any Transfer-Encoding header — even the accepted no-op "identity":
     the connection framing would then depend on transfer state this
     layer does not model, so always close;
   - a 'close' token in any Connection header -> close;
   - HTTP/1.0 -> close unless the client explicitly sent a
     'keep-alive' token (1.0 connections close after the response by
     default, RFC 7230 1.0 semantics);
   - HTTP/1.1 -> keep-alive unless a close token was seen above.
 The caller serves the request, writes the response, then closes the
 connection when this returns False.}
function DecideKeepAlive(const ARequest: THTTPServerRequest): Boolean;
var
  I: Integer;
  Name, Value: string;
  ConnectionClose, ConnectionKeepAlive: Boolean;
begin
  Result := False;
  ConnectionClose := False;
  ConnectionKeepAlive := False;
  for I := 0 to ARequest.Headers.Count - 1 do
  begin
    Name := ARequest.Headers.GetName(I);
    Value := ARequest.Headers.GetValue(I);
    if SameHeaderName(Name, 'Transfer-Encoding') then
      Exit(False);
    if SameHeaderName(Name, 'Connection') then
    begin
      if HasConnectionToken(Value, 'close') then
        ConnectionClose := True;
      if HasConnectionToken(Value, 'keep-alive') then
        ConnectionKeepAlive := True;
    end;
  end;
  if ConnectionClose then
    Exit(False);
  if ARequest.Version = 'HTTP/1.0' then
    Exit(ConnectionKeepAlive)
  else
    Result := True;  {HTTP/1.1 defaults to keep-alive}
end;

{Process the next request of a keep-alive connection: parse exactly one
 request like ParseRequest and report whether the connection may
 continue.

   Result = True  — a request was parsed; the caller handles it, writes
                    the response (WriteResponse) and consults
                    ARequest.WantsKeepAlive (= DecideKeepAlive) to decide
                    whether to serve another request;
   Result = False — the peer closed an idle keep-alive connection: Read
                    returned 0 (normal stream closure / EOF) before the
                    first byte of a request. That is the normal end of a
                    connection, not an error, and ARequest is left
                    cleared.

 EOF after the first byte (a truncated request line, header block or
 body), a Read < 0 (transport error or timeout) and every malformed
 request still raise EHTTPError: a half-request is a protocol error,
 unlike a clean idle close.}
function ProcessRequest(ATransport: IHTTPByteTransport;
                        out ARequest: THTTPServerRequest): Boolean;
var
  C: Char;
  Got: LongInt;
begin
  Result := False;
  C := #0;
  {Default() rather than FillChar: the caller's record may still hold the
    previous keep-alive request; FillChar dropped its managed references
    without freeing them (a per-request heap leak on kept-alive
    connections).}
  ARequest := Default(THTTPServerRequest);
  Got := ATransport.Read(C, 1);
  if Got = 0 then
    Exit;  {clean EOF on an idle keep-alive connection}
  if Got < 0 then
    raise EHTTPError.Create(ecUnexpectedEOF,
      'transport Read failed while waiting for the next request');
  ParseRequestCore(ATransport, C, True, ARequest);
  Result := True;
end;

end.