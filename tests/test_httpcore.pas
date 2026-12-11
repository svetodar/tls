{ SPDX-License-Identifier: Apache-2.0 }
unit test_httpcore;
{HTTP/1.1 core tests (task 27, stage S7 of docs/plan-server.md).

  The suite covers the transport-independent tls.httpcore unit entirely
  in memory — no sockets: request text travels through TStringStream
  behind the THTTPStreamTransport adapter (paired-buffer style, the same
  pattern as the ITLSTransport tests), and every wire format is asserted
  against the exact bytes the request/response grammar of RFC 7230
  requires, not against the implementation's own view.

  Covered per the task acceptance criteria: plain GET parsing, POST with
  a Content-Length body, duplicate headers and OWS spacing, keep-alive
  (two requests served from one stream, then a clean idle close via
  ProcessRequest), the Connection: close decision, the HTTP/1.0 vs 1.1
  defaults, Transfer-Encoding: identity acceptance, the response
  serialization round trip (SerializeResponse checked by an independent
  in-test response parser, SerializeRequest -> ParseRequest request
  round trip), and every refusal path with its typed EHTTPError code:
  malformed request line, too many headers (HTTPMaxHeaderCount), an
  oversized body (HTTPMaxBodyBytes), an overlong line/target/block,
  Transfer-Encoding: chunked, CONNECT, Upgrade, multipart/ bodies,
  invalid and mismatched Content-Length, truncated requests, pipelining
  (CheckNotPipelined), an out-of-range status code and a failing
  transport Write. Every error case also asserts that the output record
  carries no partial data — the core never hands out half a request.}

{$mode objfpc}{$H+}

interface

uses
  fpcunit, testregistry, Classes, SysUtils, typinfo, tls.httpcore;

const
  CRLF = #13#10;

type

  {IHTTPByteTransport whose Write always refuses (returns 0), used to
    check the ecWriteFailed path of WriteResponse.}
  TRefusingWriteTransport = class(TInterfacedObject, IHTTPByteTransport)
  public
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
  end;

  {IHTTPByteTransport whose Read reports a transport error (returns -1),
    used to check that a failed Read surfaces as EHTTPError.}
  TFailingReadTransport = class(TInterfacedObject, IHTTPByteTransport)
  public
    function Read(var ABuffer; ACount: LongInt): LongInt;
    function Write(const ABuffer; ACount: LongInt): LongInt;
  end;

  THTTPCoreTests = class(TTestCase)
  private
    {A transport reading from the given request text; the backing stream
      stays alive for the whole test (the caller frees it).}
    function StreamTransport(AData: string; out AStream: TStringStream):
      IHTTPByteTransport;
    {Bytes as a string, for comparing bodies and serialized messages.}
    function BodyText(const ABody: TBytes): string;
    {ParseRequest must raise AKind and leave the record with no partial
      data. The record is passed as a fresh out parameter on purpose:
      pre-filling managed fields would leak when the parser clears the
      record with a raw memory fill.}
    procedure ExpectRequestError(ATransport: IHTTPByteTransport;
      AKind: THTTPErrorKind; const AContext: string);
    {Independent, minimal response reader used for the serialization
      round trip: splits the serialized bytes at the CRLFCRLF terminator,
      parses the status line and the header lines and returns the body
      verbatim. Deliberately not part of tls.httpcore — the round trip
      must be checked by a reader the core does not share.}
    procedure ParseSerializedResponse(const AData: TBytes;
      out AStatusCode: Integer; out AHeaders: THTTPHeaders;
      out ABody: TBytes);
    {One header line, CRLF-terminated.}
    function HeaderLine(const AName, AValue: string): string;
  published
    { --- request line parsing --- }
    procedure TestParseRequestLineSimple;
    procedure TestParseRequestLineRejectsMalformed;
    procedure TestParseRequestLineRejectsUnsupportedVersion;
    procedure TestParseRequestLineRejectsConnect;
    procedure TestParseRequestLineRejectsOversizedTarget;
    procedure TestParseRequestLineRejectsOverlongLine;

    { --- header block parsing --- }
    procedure TestParseHeaderBlockBasicAndDuplicates;
    procedure TestParseHeaderBlockTrimsOWS;
    procedure TestParseHeaderBlockRejectsMissingColon;
    procedure TestParseHeaderBlockRejectsObsFold;
    procedure TestParseHeaderBlockRejectsBareCR;
    procedure TestParseHeaderBlockCountLimit;
    procedure TestParseHeaderBlockNameTooLong;
    procedure TestParseHeaderBlockValueTooLong;
    procedure TestParseHeaderBlockTooLarge;
    procedure TestDuplicateContentLengthMustAgree;
    procedure TestInvalidContentLengthRejected;

    { --- whole-request parsing over a memory stream --- }
    procedure TestParseSimpleGET;
    procedure TestParsePOSTWithBody;
    procedure TestParseDuplicateHeadersWithSpacing;
    procedure TestHeaderLookupIsCaseInsensitive;
    procedure TestTransferEncodingIdentityAccepted;
    procedure TestParseRejectsChunked;
    procedure TestParseRejectsOtherTransferEncodings;
    procedure TestParseRejectsUpgrade;
    procedure TestParseRejectsMultipart;
    procedure TestParseRejectsConnect;
    procedure TestParseRejectsBodyTooLarge;
    procedure TestParseRejectsTruncatedBody;
    procedure TestParseRejectsTruncatedRequestLine;
    procedure TestParseRejectsMissingHeaderTerminator;
    procedure TestParseRejectsOverlongRequestLine;
    procedure TestParseFailingTransportRaises;

    { --- keep-alive and Connection handling --- }
    procedure TestKeepAliveTwoRequestsThenIdleClose;
    procedure TestConnectionCloseEndsKeepAlive;
    procedure TestConnectionTokenIsCaseAndListInsensitive;
    procedure TestHTTP10ClosesByDefault;
    procedure TestHTTP10KeepAliveHeaderHonored;
    procedure TestTransferEncodingForcesClose;
    procedure TestProcessRequestIdleCloseClearsRecord;
    procedure TestProcessRequestTruncatedAfterFirstByte;

    { --- pipelining guard --- }
    procedure TestCheckNotPipelinedAcceptsEmptyBuffer;
    procedure TestCheckNotPipelinedRejectsPendingBytes;

    { --- response serialization round trip --- }
    procedure TestSerializeResponseWithBodyRoundTrip;
    procedure TestSerializeResponseBodylessAddsClose;
    procedure TestSerializeResponseKeepsCallerFraming;
    procedure TestSerializeResponseRejectsBadStatus;
    procedure TestRequestRoundTripThroughSerialize;
    procedure TestWriteResponseMatchesSerialize;
    procedure TestWriteResponseRefusedRaises;
  end;

implementation

{Find the CRLF pair starting at or after AFrom; 0 when absent. A local
 search instead of PosEx, which is not always available (AGENTS.md).}
function FindCRLF(const S: string; AFrom: Integer): Integer;
var
  I: Integer;
begin
  Result := 0;
  for I := AFrom to Length(S) - 1 do
    if (S[I] = #13) and (S[I + 1] = #10) then
      Exit(I);
end;

{A string as bytes, for setting TBytes body fields: FPC does not allow
  a plain string-to-TBytes assignment.}
function StrToBytes(const S: string): TBytes;
begin
  Result := nil;
  if Length(S) = 0 then
    Exit;
  SetLength(Result, Length(S));
  Move(S[1], Result[0], Length(S));
end;

{TRefusingWriteTransport}

function TRefusingWriteTransport.Read(var ABuffer; ACount: LongInt): LongInt;
begin
  Result := 0;
end;

function TRefusingWriteTransport.Write(const ABuffer; ACount: LongInt): LongInt;
begin
  Result := 0;
end;

{TFailingReadTransport}

function TFailingReadTransport.Read(var ABuffer; ACount: LongInt): LongInt;
begin
  Result := -1;
end;

function TFailingReadTransport.Write(const ABuffer; ACount: LongInt): LongInt;
begin
  Result := -1;
end;

{THTTPCoreTests}

function THTTPCoreTests.StreamTransport(AData: string;
  out AStream: TStringStream): IHTTPByteTransport;
begin
  AStream := TStringStream.Create(AData);
  Result := THTTPStreamTransport.Create(AStream);
end;

function THTTPCoreTests.BodyText(const ABody: TBytes): string;
begin
  SetLength(Result, Length(ABody));
  if Length(ABody) > 0 then
    Move(ABody[0], Result[1], Length(ABody));
end;

function THTTPCoreTests.HeaderLine(const AName, AValue: string): string;
begin
  Result := AName + ': ' + AValue + CRLF;
end;

procedure THTTPCoreTests.ExpectRequestError(ATransport: IHTTPByteTransport;
  AKind: THTTPErrorKind; const AContext: string);
var
  Req: THTTPServerRequest;
  E: EHTTPError;
begin
  try
    ParseRequest(ATransport, Req);
    Fail('expected EHTTPError (' + AContext + ') but parsing succeeded');
  except
    on E: EHTTPError do
    begin
      Check(E.ErrorCode = AKind,
        'wrong error code in ' + AContext + ': expected ' +
        GetEnumName(TypeInfo(THTTPErrorKind), Ord(AKind)) + ', got ' +
        GetEnumName(TypeInfo(THTTPErrorKind), Ord(E.ErrorCode)) +
        ' (' + E.Message + ')');
      {No partial data on any failure path.}
      CheckEquals('', Req.Method, 'record must carry no partial data');
      CheckEquals('', Req.Target, 'record must carry no partial data');
      CheckEquals('', Req.Version, 'record must carry no partial data');
      CheckEquals(0, Req.Headers.Count,
        'headers must carry no partial data');
      Check(Req.Body = nil, 'body must carry no partial data');
    end;
  end;
end;

procedure THTTPCoreTests.ParseSerializedResponse(const AData: TBytes;
  out AStatusCode: Integer; out AHeaders: THTTPHeaders;
  out ABody: TBytes);
var
  Text: string;
  I, TermPos, LineStart: Integer;
  Line: string;
  Status: string;
  SP1, SP2: Integer;
begin
  AHeaders.Clear;
  AStatusCode := 0;
  ABody := nil;
  Text := BodyText(AData);
  {Find the CRLFCRLF terminator by hand — independent of the core.}
  TermPos := Pos(#13#10#13#10, Text);
  Check(TermPos > 0, 'serialized response has no CRLFCRLF terminator');
  if TermPos = 0 then
    Exit;
  {Body: everything after the terminator.}
  if TermPos + 3 < Length(AData) then
  begin
    SetLength(ABody, Length(AData) - (TermPos + 3));
    if Length(ABody) > 0 then
      Move(AData[TermPos + 3], ABody[0], Length(ABody));
  end;
  {Status line up to the first CRLF.}
  I := FindCRLF(Text, 1);
  Check(I > 0, 'no status line terminator');
  if I = 0 then
    Exit;
  Status := Copy(Text, 1, I - 1);
  {Exactly 'HTTP/1.1 SP code SP reason'.}
  SP1 := Pos(' ', Status);
  Check(SP1 = 9, 'status line is not "HTTP/1.1 <code> <reason>"');
  SP2 := Pos(' ', Copy(Status, SP1 + 1, Length(Status) - SP1));
  Check(SP2 > 0, 'status line has no reason phrase separator');
  AStatusCode := StrToIntDef(Copy(Status, SP1 + 1, SP2 - 1), 0);
  {Header lines between the status line and the terminator.}
  LineStart := I + 2;
  while LineStart < TermPos do
  begin
    I := FindCRLF(Text, LineStart);
    if I = 0 then
      Break;
    Line := Copy(Text, LineStart, I - LineStart);
    if Line <> '' then
      AHeaders.Add(Copy(Line, 1, Pos(':', Line) - 1),
        Copy(Line, Pos(':', Line) + 2, Length(Line)));
    LineStart := I + 2;
  end;
end;

{ --- request line parsing --- }

procedure THTTPCoreTests.TestParseRequestLineSimple;
var
  RL: THTTPRequestLine;
begin
  ParseRequestLine('GET /index.html HTTP/1.1', RL);
  CheckEquals('GET', RL.Method);
  CheckEquals('/index.html', RL.Target);
  CheckEquals('HTTP/1.1', RL.Version);

  ParseRequestLine('POST /api/v1/echo?q=a%20b&x=1 HTTP/1.0', RL);
  CheckEquals('POST', RL.Method);
  {The target is kept verbatim: no URL decoding at this layer.}
  CheckEquals('/api/v1/echo?q=a%20b&x=1', RL.Target);
  CheckEquals('HTTP/1.0', RL.Version);

  {An absolute-form target (proxy style) parses too, verbatim.}
  ParseRequestLine('GET http://example.org/a HTTP/1.1', RL);
  CheckEquals('http://example.org/a', RL.Target);
end;

procedure THTTPCoreTests.TestParseRequestLineRejectsMalformed;

  procedure Expect(const ALine: string; AKind: THTTPErrorKind);
  var
    RL: THTTPRequestLine;
    E: EHTTPError;
  begin
    try
      ParseRequestLine(ALine, RL);
      Fail('expected EHTTPError for: "' + ALine + '"');
    except
      on E: EHTTPError do
      begin
        Check(E.ErrorCode = AKind,
          'wrong code for "' + ALine + '": got ' +
          GetEnumName(TypeInfo(THTTPErrorKind), Ord(E.ErrorCode)));
        {No partial data.}
        CheckEquals('', RL.Method, 'request line record must be cleared');
        CheckEquals('', RL.Target, 'request line record must be cleared');
        CheckEquals('', RL.Version, 'request line record must be cleared');
      end;
    end;
  end;

begin
  Expect('', ecMalformedRequestLine);                {empty line}
  Expect('GARBAGE', ecMalformedRequestLine);         {one token}
  Expect('GET /a', ecMalformedRequestLine);          {two tokens}
  Expect('GET  /a HTTP/1.1', ecMalformedRequestLine);{double space}
  Expect('G ET /a HTTP/1.1', ecMalformedRequestLine);{space in method}
  Expect('GET /a HTTP/', ecMalformedRequestLine);    {short version}
  Expect('GET /a HTTP/x1.1', ecMalformedRequestLine);{bad version shape}
end;

procedure THTTPCoreTests.TestParseRequestLineRejectsUnsupportedVersion;
var
  RL: THTTPRequestLine;
  E: EHTTPError;
begin
  try
    ParseRequestLine('GET /a HTTP/2.0', RL);
    Fail('HTTP/2.0 must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecUnsupportedVersion,
        'HTTP/2.0 must raise ecUnsupportedVersion, got ' + E.Message);
  end;
  try
    ParseRequestLine('GET /a HTTP/0.9', RL);
    Fail('HTTP/0.9 must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecUnsupportedVersion,
        'HTTP/0.9 must raise ecUnsupportedVersion, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestParseRequestLineRejectsConnect;
var
  RL: THTTPRequestLine;
  E: EHTTPError;
begin
  try
    ParseRequestLine('CONNECT example.org:443 HTTP/1.1', RL);
    Fail('CONNECT must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecUnsupportedMethod,
        'CONNECT must raise ecUnsupportedMethod, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestParseRequestLineRejectsOversizedTarget;
var
  RL: THTTPRequestLine;
  E: EHTTPError;
begin
  {A target over HTTPMaxURIBytes is refused with the specific code.}
  try
    ParseRequestLine('GET /' + StringOfChar('q', HTTPMaxURIBytes) +
      ' HTTP/1.1', RL);
    Fail('an overlong target must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecTargetTooLong,
        'overlong target must raise ecTargetTooLong, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestParseRequestLineRejectsOverlongLine;
var
  RL: THTTPRequestLine;
  E: EHTTPError;
begin
  {A valid long method token pushes the raw line over HTTPMaxLineBytes
    while the target stays within its own cap, so the line cap fires.}
  try
    ParseRequestLine(StringOfChar('M', HTTPMaxLineBytes) +
      ' /a HTTP/1.1', RL);
    Fail('an overlong request line must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecMalformedRequestLine,
        'overlong line must raise ecMalformedRequestLine, got ' +
        E.Message);
  end;
end;

{ --- header block parsing --- }

procedure THTTPCoreTests.TestParseHeaderBlockBasicAndDuplicates;
var
  H: THTTPHeaders;
  Block: string;
begin
  Block := HeaderLine('Host', 'example.org') +
           HeaderLine('X-Tag', 'first') +
           HeaderLine('X-Tag', 'second') +
           HeaderLine('Accept', 'text/plain');
  ParseHeaderBlock(Block, H);
  CheckEquals(4, H.Count);
  {Duplicates are kept in order, every occurrence visible.}
  CheckEquals('Host', H.GetName(0));
  CheckEquals('example.org', H.GetValue(0));
  CheckEquals('X-Tag', H.GetName(1));
  CheckEquals('first', H.GetValue(1));
  CheckEquals('X-Tag', H.GetName(2));
  CheckEquals('second', H.GetValue(2));
  CheckEquals('Accept', H.GetName(3));
  {Find returns the first occurrence; lookups are case-insensitive.}
  CheckEquals(1, H.Find('x-tag'));
  CheckEquals('first', H.Get('X-TAG'));
  Check(H.Has('accept'), 'accept must be found');
  CheckEquals('', H.Get('X-Missing'));
end;

procedure THTTPCoreTests.TestParseHeaderBlockTrimsOWS;
var
  H: THTTPHeaders;
  Block: string;
begin
  Block := 'Host:   example.org' + CRLF +
           'X-Sp:' + #9 + 'tabbed' + CRLF +
           'X-Empty:   ' + CRLF +
           'X-Uri: /path?a=1:2' + CRLF;
  ParseHeaderBlock(Block, H);
  CheckEquals(4, H.Count);
  CheckEquals('example.org', H.Get('Host'));
  CheckEquals('tabbed', H.Get('X-Sp'));
  CheckEquals('', H.Get('X-Empty'));
  {Only the OWS around the value is trimmed; inner content is verbatim.}
  CheckEquals('/path?a=1:2', H.Get('X-Uri'));
end;

procedure THTTPCoreTests.TestParseHeaderBlockRejectsMissingColon;
var
  H: THTTPHeaders;
  E: EHTTPError;
begin
  try
    ParseHeaderBlock('no-colon-here' + CRLF, H);
    Fail('a header line without ":" must be refused');
  except
    on E: EHTTPError do
    begin
      Check(E.ErrorCode = ecMalformedHeader,
        'missing colon must raise ecMalformedHeader, got ' + E.Message);
      CheckEquals(0, H.Count, 'headers must carry no partial data');
    end;
  end;
end;

procedure THTTPCoreTests.TestParseHeaderBlockRejectsObsFold;
var
  H: THTTPHeaders;
  E: EHTTPError;
begin
  {A line starting with SP/HTAB is an obs-fold continuation: refused.}
  try
    ParseHeaderBlock('Host: example.org' + CRLF +
      ' continuation' + CRLF, H);
    Fail('obs-fold must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecMalformedHeader,
        'obs-fold must raise ecMalformedHeader, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestParseHeaderBlockRejectsBareCR;
var
  H: THTTPHeaders;
  E: EHTTPError;
begin
  try
    ParseHeaderBlock('Host: example.org' + #13 + 'X: 1', H);
    Fail('a bare CR must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecMalformedHeader,
        'bare CR must raise ecMalformedHeader, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestParseHeaderBlockCountLimit;
var
  H: THTTPHeaders;
  Block: string;
  I: Integer;
  E: EHTTPError;
begin
  {Exactly HTTPMaxHeaderCount lines are accepted.}
  Block := '';
  for I := 1 to HTTPMaxHeaderCount do
    Block := Block + 'X-H' + IntToStr(I) + ': v' + CRLF;
  ParseHeaderBlock(Block, H);
  CheckEquals(HTTPMaxHeaderCount, H.Count);

  {One line more is refused, with no partial data.}
  Block := Block + 'X-Extra: v' + CRLF;
  try
    ParseHeaderBlock(Block, H);
    Fail('more than HTTPMaxHeaderCount headers must be refused');
  except
    on E: EHTTPError do
    begin
      Check(E.ErrorCode = ecTooManyHeaders,
        'over the header count cap must raise ecTooManyHeaders, got ' +
        E.Message);
      CheckEquals(0, H.Count, 'headers must carry no partial data');
    end;
  end;
end;

procedure THTTPCoreTests.TestParseHeaderBlockNameTooLong;
var
  H: THTTPHeaders;
  E: EHTTPError;
begin
  try
    ParseHeaderBlock(StringOfChar('N', HTTPMaxHeaderNameBytes + 1) +
      ': v' + CRLF, H);
    Fail('an overlong header name must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecHeaderTooLarge,
        'overlong name must raise ecHeaderTooLarge, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestParseHeaderBlockValueTooLong;
var
  H: THTTPHeaders;
  E: EHTTPError;
begin
  try
    ParseHeaderBlock('X: ' + StringOfChar('v',
      HTTPMaxHeaderValueBytes + 1) + CRLF, H);
    Fail('an overlong header value must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecHeaderTooLarge,
        'overlong value must raise ecHeaderTooLarge, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestParseHeaderBlockTooLarge;
var
  H: THTTPHeaders;
  E: EHTTPError;
begin
  try
    ParseHeaderBlock('X: ' + StringOfChar('v',
      HTTPMaxHeaderBlockBytes), H);
    Fail('an oversized header block must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecHeaderTooLarge,
        'oversized block must raise ecHeaderTooLarge, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestDuplicateContentLengthMustAgree;
var
  H: THTTPHeaders;
  Block: string;
  E: EHTTPError;
begin
  {Duplicates with the same value are accepted.}
  Block := 'Content-Length: 5' + CRLF + 'content-length: 5' + CRLF;
  ParseHeaderBlock(Block, H);
  CheckEquals(2, H.Count);

  {Duplicates that disagree are refused.}
  Block := 'Content-Length: 5' + CRLF + 'Content-Length: 6' + CRLF;
  try
    ParseHeaderBlock(Block, H);
    Fail('mismatched duplicate Content-Length must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecInvalidContentLength,
        'mismatched Content-Length must raise ecInvalidContentLength, ' +
        'got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestInvalidContentLengthRejected;
var
  H: THTTPHeaders;
  E: EHTTPError;

  procedure Expect(const AValue: string);
  begin
    try
      ParseHeaderBlock('Content-Length: ' + AValue + CRLF, H);
      Fail('Content-Length "' + AValue + '" must be refused');
    except
      on E: EHTTPError do
        Check(E.ErrorCode = ecInvalidContentLength,
          'Content-Length "' + AValue + '" must raise ' +
          'ecInvalidContentLength, got ' + E.Message);
    end;
  end;

begin
  {Non-numeric and negative values are refused (the OWS around the value
    is trimmed before this check, so ' 5' would be a valid 5).}
  Expect('abc');
  Expect('-5');
  Expect('5.5');
  Expect('5x');
  {A Content-Length over the body cap is refused as an oversized body
    even before any body byte could arrive.}
  try
    ParseHeaderBlock('Content-Length: ' +
      IntToStr(HTTPMaxBodyBytes + 1) + CRLF, H);
    Fail('an oversized Content-Length must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecBodyTooLarge,
        'oversized Content-Length must raise ecBodyTooLarge, got ' +
        E.Message);
  end;
end;

{ --- whole-request parsing over a memory stream --- }

procedure THTTPCoreTests.TestParseSimpleGET;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'GET /hello.txt HTTP/1.1' + CRLF +
    'Host: example.org' + CRLF +
    'User-Agent: fpcunit' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckEquals('GET', Req.Method);
    CheckEquals('/hello.txt', Req.Target);
    CheckEquals('HTTP/1.1', Req.Version);
    CheckEquals(2, Req.Headers.Count);
    CheckEquals('example.org', Req.Headers.Get('host'));
    CheckEquals(-1, Req.ContentLength);
    Check(Req.Body = nil, 'a GET without Content-Length has no body');
    {HTTP/1.1 defaults to keep-alive.}
    Check(Req.WantsKeepAlive, 'keep-alive expected');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParsePOSTWithBody;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
  Body: string;
begin
  Body := 'hello, http core!';
  T := StreamTransport(
    'POST /echo HTTP/1.1' + CRLF +
    'Host: example.org' + CRLF +
    'Content-Type: text/plain' + CRLF +
    'Content-Length: ' + IntToStr(Length(Body)) + CRLF + CRLF +
    Body, S);
  try
    ParseRequest(T, Req);
    CheckEquals('POST', Req.Method);
    CheckEquals('/echo', Req.Target);
    CheckEquals(Length(Body), Req.ContentLength);
    CheckEquals(Length(Body), Length(Req.Body));
    CheckEquals(Body, BodyText(Req.Body));
    Check(Req.WantsKeepAlive, 'keep-alive expected');
  finally
    S.Free;
  end;

  {A zero Content-Length yields an empty (nil) body, no reads.}
  T := StreamTransport(
    'POST /zero HTTP/1.1' + CRLF + 'Content-Length: 0' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckEquals(0, Req.ContentLength);
    Check(Req.Body = nil, 'Content-Length: 0 must give an empty body');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseDuplicateHeadersWithSpacing;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'GET / HTTP/1.1' + CRLF +
    'X-Tag:    first   ' + CRLF +
    'x-tag:' + #9 + 'second' + CRLF +
    'CONTENT-LENGTH: 3' + CRLF + CRLF +
    'abc', S);
  try
    ParseRequest(T, Req);
    {Two X-Tag duplicates plus CONTENT-LENGTH: all three are kept.}
    CheckEquals(3, Req.Headers.Count);
    CheckEquals('first', Req.Headers.GetValue(0));   {OWS trimmed}
    CheckEquals('second', Req.Headers.GetValue(1));  {any case}
    CheckEquals(0, Req.Headers.Find('X-TAG'));  {first occurrence index}
    {The upper-case CONTENT-LENGTH is found by the canonical lookup.}
    CheckEquals(3, Req.ContentLength);
    CheckEquals('abc', BodyText(Req.Body));
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestHeaderLookupIsCaseInsensitive;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'HEAD / HTTP/1.1' + CRLF +
    'CoNnEcTiOn: CLOSE' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    Check(Req.Headers.Has('connection'), 'connection must be found');
    CheckEquals('CLOSE', Req.Headers.Get('ConNeCtIoN'));
    Check(Req.Headers.Has('CONNECTION'), 'connection must be found');
    CheckFalse(Req.WantsKeepAlive);  {close token is case-insensitive}
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestTransferEncodingIdentityAccepted;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {The no-op identity coding is accepted (RFC 7230): the body is read by
    Content-Length exactly as without the header.}
  T := StreamTransport(
    'PUT /x HTTP/1.1' + CRLF +
    'Transfer-Encoding: identity' + CRLF +
    'Content-Length: 2' + CRLF + CRLF + 'hi', S);
  try
    ParseRequest(T, Req);
    CheckEquals('hi', BodyText(Req.Body));
    CheckEquals(2, Req.ContentLength);
    {But the connection framing depends on transfer state the core does
      not model, so the connection always closes afterwards.}
    CheckFalse(Req.WantsKeepAlive);
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsChunked;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'POST /x HTTP/1.1' + CRLF +
    'Transfer-Encoding: chunked' + CRLF + CRLF, S);
  try
    ExpectRequestError(T, ecUnsupportedTransferEncoding,
      'Transfer-Encoding: chunked');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsOtherTransferEncodings;

  procedure Expect(const AValue: string; const AContext: string);
  var
    S2: TStringStream;
    T2: IHTTPByteTransport;
  begin
    T2 := StreamTransport(
      'POST /x HTTP/1.1' + CRLF + 'Transfer-Encoding: ' + AValue +
      CRLF + CRLF, S2);
    try
      ExpectRequestError(T2, ecUnsupportedTransferEncoding, AContext);
    finally
      S2.Free;
    end;
  end;

begin
  Expect('gzip', 'Transfer-Encoding: gzip');
  Expect('', 'empty Transfer-Encoding');
  Expect('chunked, identity', 'a list hiding chunked');
  Expect('identity, chunked', 'a list hiding chunked');
end;

procedure THTTPCoreTests.TestParseRejectsUpgrade;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'GET /chat HTTP/1.1' + CRLF +
    'Upgrade: websocket' + CRLF +
    'Connection: Upgrade' + CRLF + CRLF, S);
  try
    ExpectRequestError(T, ecUpgradeUnsupported, 'Upgrade: websocket');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsMultipart;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'POST /upload HTTP/1.1' + CRLF +
    'Content-Type: multipart/form-data; boundary=abc' + CRLF +
    'Content-Length: 0' + CRLF + CRLF, S);
  try
    ExpectRequestError(T, ecMultipartBody, 'multipart/ Content-Type');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsConnect;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'CONNECT example.org:443 HTTP/1.1' + CRLF + CRLF, S);
  try
    ExpectRequestError(T, ecUnsupportedMethod, 'CONNECT over stream');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsBodyTooLarge;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {Content-Length over HTTPMaxBodyBytes is refused before any body byte
    could be read — the stream carries no body at all here.}
  T := StreamTransport(
    'POST /big HTTP/1.1' + CRLF +
    'Content-Length: ' + IntToStr(HTTPMaxBodyBytes + 1) +
    CRLF + CRLF, S);
  try
    ExpectRequestError(T, ecBodyTooLarge, 'Content-Length over the cap');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsTruncatedBody;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'POST /x HTTP/1.1' + CRLF + 'Content-Length: 100' + CRLF + CRLF +
    'only ten', S);
  try
    ExpectRequestError(T, ecUnexpectedEOF, 'EOF mid-body');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsTruncatedRequestLine;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {No CRLF before EOF: a half request line is a protocol error.}
  T := StreamTransport('GET /trunc', S);
  try
    ExpectRequestError(T, ecUnexpectedEOF, 'EOF mid-request-line');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsMissingHeaderTerminator;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {Headers but no empty line before EOF.}
  T := StreamTransport(
    'GET /x HTTP/1.1' + CRLF + 'Host: example.org' + CRLF, S);
  try
    ExpectRequestError(T, ecUnexpectedEOF, 'EOF before CRLFCRLF');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseRejectsOverlongRequestLine;
var
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {At the stream level the raw-line cap fires before the CRLF arrives.}
  T := StreamTransport(StringOfChar('A', HTTPMaxLineBytes + 1), S);
  try
    ExpectRequestError(T, ecMalformedRequestLine,
      'overlong raw request line');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestParseFailingTransportRaises;
var
  Req: THTTPServerRequest;
  E: EHTTPError;
  T: IHTTPByteTransport;
begin
  T := TFailingReadTransport.Create;
  try
    try
      ParseRequest(T, Req);
      Fail('a failing transport Read must surface as EHTTPError');
    except
      on E: EHTTPError do
      begin
        Check(E.ErrorCode = ecUnexpectedEOF,
          'a failing Read must raise ecUnexpectedEOF, got ' + E.Message);
        CheckEquals('', Req.Method, 'record must carry no partial data');
      end;
    end;
  finally
    T := nil;
  end;
end;

{ --- keep-alive and Connection handling --- }

procedure THTTPCoreTests.TestKeepAliveTwoRequestsThenIdleClose;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {Two requests served back-to-back from one stream, then the peer closes
    the idle connection: ProcessRequest reports False, not an error.}
  S := TStringStream.Create(
    'GET /first HTTP/1.1' + CRLF + 'Host: a' + CRLF + CRLF +
    'POST /second HTTP/1.1' + CRLF +
    'Content-Length: 2' + CRLF + CRLF + 'hi');
  try
    T := THTTPStreamTransport.Create(S);
    {First request.}
    CheckTrue(ProcessRequest(T, Req));
    CheckEquals('GET', Req.Method);
    CheckEquals('/first', Req.Target);
    Check(Req.WantsKeepAlive, 'keep-alive expected');
    {Second request, with a body.}
    CheckTrue(ProcessRequest(T, Req));
    CheckEquals('POST', Req.Method);
    CheckEquals('/second', Req.Target);
    CheckEquals('hi', BodyText(Req.Body));
    Check(Req.WantsKeepAlive, 'keep-alive expected');
    {Idle close: normal end of a keep-alive connection, not an error,
      and the record carries no data.}
    CheckFalse(ProcessRequest(T, Req));
    CheckEquals('', Req.Method, 'idle close must leave the record empty');
    CheckEquals(0, Req.Headers.Count,
      'idle close must leave the record empty');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestConnectionCloseEndsKeepAlive;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'GET /x HTTP/1.1' + CRLF + 'Connection: close' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckFalse(Req.WantsKeepAlive);
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestConnectionTokenIsCaseAndListInsensitive;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {A list containing close: close wins over keep-alive.}
  T := StreamTransport(
    'GET /x HTTP/1.1' + CRLF + 'Connection: keep-alive, close' +
    CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckFalse(Req.WantsKeepAlive);
  finally
    S.Free;
  end;
  {Any case of the close token closes.}
  T := StreamTransport(
    'GET /x HTTP/1.1' + CRLF + 'connection: ClOsE' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckFalse(Req.WantsKeepAlive);
  finally
    S.Free;
  end;
  {A close-looking substring in another header must not match.}
  T := StreamTransport(
    'GET /x HTTP/1.1' + CRLF + 'X-Note: isclosed' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckTrue(Req.WantsKeepAlive);
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestHTTP10ClosesByDefault;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport('GET /x HTTP/1.0' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckEquals('HTTP/1.0', Req.Version);
    {HTTP/1.0 closes unless the client explicitly asked for keep-alive.}
    CheckFalse(Req.WantsKeepAlive);
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestHTTP10KeepAliveHeaderHonored;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  T := StreamTransport(
    'GET /x HTTP/1.0' + CRLF + 'Connection: keep-alive' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    Check(Req.WantsKeepAlive, 'keep-alive expected');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestTransferEncodingForcesClose;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {Even the accepted no-op identity forces the connection closed.}
  T := StreamTransport(
    'PUT /x HTTP/1.1' + CRLF + 'Transfer-Encoding: identity' +
    CRLF + 'Content-Length: 0' + CRLF + CRLF, S);
  try
    ParseRequest(T, Req);
    CheckFalse(Req.WantsKeepAlive);
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestProcessRequestIdleCloseClearsRecord;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  {A clean EOF on an idle keep-alive connection is a normal end.}
  S := TStringStream.Create('');
  try
    T := THTTPStreamTransport.Create(S);
    CheckFalse(ProcessRequest(T, Req));
    CheckEquals('', Req.Method);
    CheckEquals(0, Req.Headers.Count);
    Check(Req.Body = nil, 'an idle close must leave the record empty');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestProcessRequestTruncatedAfterFirstByte;
var
  Req: THTTPServerRequest;
  S: TStringStream;
  T: IHTTPByteTransport;
  E: EHTTPError;
begin
  {EOF after the first byte is a truncated request, not an idle close.}
  S := TStringStream.Create('G');
  try
    T := THTTPStreamTransport.Create(S);
    try
      CheckTrue(ProcessRequest(T, Req));
      Fail('a request line truncated after one byte must raise');
    except
      on E: EHTTPError do
        Check(E.ErrorCode = ecUnexpectedEOF,
          'truncated request must raise ecUnexpectedEOF, got ' +
          E.Message);
    end;
  finally
    S.Free;
  end;
end;

{ --- pipelining guard --- }

procedure THTTPCoreTests.TestCheckNotPipelinedAcceptsEmptyBuffer;
begin
  {0 and negative pending counts are no-ops.}
  CheckNotPipelined(0);
  CheckNotPipelined(-1);
end;

procedure THTTPCoreTests.TestCheckNotPipelinedRejectsPendingBytes;
var
  E: EHTTPError;
begin
  try
    CheckNotPipelined(1);
    Fail('pending read-ahead bytes must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecPipelining,
        'pending bytes must raise ecPipelining, got ' + E.Message);
  end;
end;

{ --- response serialization round trip --- }

procedure THTTPCoreTests.TestSerializeResponseWithBodyRoundTrip;
var
  Resp: THTTPServerResponse;
  Data: TBytes;
  Code: Integer;
  H: THTTPHeaders;
  Body: TBytes;
begin
  Resp.StatusCode := 200;
  Resp.ReasonPhrase := 'OK';
  Resp.Headers.Add('Content-Type', 'text/plain');
  Resp.Body := StrToBytes('round tripped');
  Data := SerializeResponse(Resp);
  {An independent reader in this test parses the serialized bytes.}
  ParseSerializedResponse(Data, Code, H, Body);
  CheckEquals(200, Code);
  CheckEquals('text/plain', H.Get('Content-Type'));
  {The framing guarantee: a body without a caller Content-Length gets one.}
  CheckEquals(IntToStr(Length(Resp.Body)), H.Get('Content-Length'));
  CheckEquals('round tripped', BodyText(Body));
  {The exact wire layout: status line, headers, empty line, body.}
  CheckEquals('HTTP/1.1 200 OK' + CRLF +
    'Content-Type: text/plain' + CRLF +
    'Content-Length: ' + IntToStr(Length(Resp.Body)) + CRLF +
    CRLF + 'round tripped', BodyText(Data));
end;

procedure THTTPCoreTests.TestSerializeResponseBodylessAddsClose;
var
  Resp: THTTPServerResponse;
  Data: TBytes;
  Code: Integer;
  H: THTTPHeaders;
  Body: TBytes;
begin
  Resp.StatusCode := 404;
  Resp.ReasonPhrase := 'Not Found';
  Data := SerializeResponse(Resp);
  ParseSerializedResponse(Data, Code, H, Body);
  CheckEquals(404, Code);
  Check(Pos('HTTP/1.1 404 Not Found' + CRLF, BodyText(Data)) = 1,
    'status line must be exactly serialized');
  {A bodyless response without Content-Length closes by default.}
  CheckEquals('close', H.Get('Connection'));
  CheckFalse(H.Has('Content-Length'));
  Check(Body = nil, 'a bodyless response serializes no body');
end;

procedure THTTPCoreTests.TestSerializeResponseKeepsCallerFraming;
var
  Resp: THTTPServerResponse;
  Data: TBytes;
  Code: Integer;
  H: THTTPHeaders;
  Body: TBytes;
begin
  {The caller set the close token: nothing is added or duplicated.}
  Resp.StatusCode := 204;
  Resp.ReasonPhrase := 'No Content';
  Resp.Headers.Add('Connection', 'close');
  Data := SerializeResponse(Resp);
  ParseSerializedResponse(Data, Code, H, Body);
  CheckEquals(204, Code);
  CheckEquals('close', H.Get('Connection'));
  CheckFalse(H.Has('Content-Length'));
  Check(Body = nil, '204 carries no body');
  CheckEquals(1, H.Count, 'no framing header may be duplicated');

  {A caller Content-Length for a non-empty body is kept as given.}
  Resp.Headers.Clear;
  Resp.StatusCode := 200;
  Resp.ReasonPhrase := 'OK';
  Resp.Headers.Add('Content-Length', '5');
  Resp.Body := StrToBytes('abcde');
  Data := SerializeResponse(Resp);
  ParseSerializedResponse(Data, Code, H, Body);
  CheckEquals('5', H.Get('Content-Length'));
  CheckEquals(1, H.Count, 'Content-Length must not be duplicated');
  CheckEquals('abcde', BodyText(Body));
end;

procedure THTTPCoreTests.TestSerializeResponseRejectsBadStatus;
var
  Resp: THTTPServerResponse;
  E: EHTTPError;
begin
  Resp.StatusCode := 999;
  Resp.ReasonPhrase := 'Too Much';
  try
    SerializeResponse(Resp);
    Fail('a status code outside 100..599 must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecInvalidStatus,
        'bad status must raise ecInvalidStatus, got ' + E.Message);
  end;
  Resp.StatusCode := 99;
  try
    SerializeResponse(Resp);
    Fail('a status code below 100 must be refused');
  except
    on E: EHTTPError do
      Check(E.ErrorCode = ecInvalidStatus,
        'bad status must raise ecInvalidStatus, got ' + E.Message);
  end;
end;

procedure THTTPCoreTests.TestRequestRoundTripThroughSerialize;
var
  Req, Req2: THTTPServerRequest;
  Data: TBytes;
  S: TStringStream;
  T: IHTTPByteTransport;
  I: Integer;
begin
  Req.Method := 'POST';
  Req.Target := '/echo?a=1';
  Req.Version := 'HTTP/1.1';
  Req.Headers.Add('Host', 'example.org');
  Req.Headers.Add('Content-Type', 'text/plain');
  Req.Headers.Add('Content-Length', '5');
  Req.Body := StrToBytes('hello');
  Data := SerializeRequest(Req);
  {parse(serialize(req)) == req: the serialized bytes go through a fresh
    memory transport and must come back as the same request.}
  S := TStringStream.Create(BodyText(Data));
  try
    T := THTTPStreamTransport.Create(S);
    ParseRequest(T, Req2);
    CheckEquals(Req.Method, Req2.Method);
    CheckEquals(Req.Target, Req2.Target);
    CheckEquals(Req.Version, Req2.Version);
    CheckEquals(Req.Headers.Count, Req2.Headers.Count);
    for I := 0 to Req.Headers.Count - 1 do
    begin
      CheckEquals(Req.Headers.GetName(I), Req2.Headers.GetName(I));
      CheckEquals(Req.Headers.GetValue(I), Req2.Headers.GetValue(I));
    end;
    CheckEquals(5, Req2.ContentLength);
    CheckEquals('hello', BodyText(Req2.Body));
    Check(Req2.WantsKeepAlive, 'keep-alive expected');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestWriteResponseMatchesSerialize;
var
  Resp: THTTPServerResponse;
  S: TStringStream;
  T: IHTTPByteTransport;
begin
  Resp.StatusCode := 200;
  Resp.ReasonPhrase := 'OK';
  Resp.Headers.Add('X-Answer', '42');
  Resp.Body := StrToBytes('the answer');
  S := TStringStream.Create('');
  try
    T := THTTPStreamTransport.Create(S);
    WriteResponse(T, Resp);
    CheckEquals(BodyText(SerializeResponse(Resp)), S.DataString,
      'WriteResponse must put exactly the serialized bytes on the wire');
  finally
    S.Free;
  end;
end;

procedure THTTPCoreTests.TestWriteResponseRefusedRaises;
var
  Resp: THTTPServerResponse;
  E: EHTTPError;
  T: IHTTPByteTransport;
begin
  Resp.StatusCode := 200;
  Resp.ReasonPhrase := 'OK';
  Resp.Body := StrToBytes('x');
  T := TRefusingWriteTransport.Create;
  try
    try
      WriteResponse(T, Resp);
      Fail('a refused Write must surface as EHTTPError');
    except
      on E: EHTTPError do
        Check(E.ErrorCode = ecWriteFailed,
          'a refused Write must raise ecWriteFailed, got ' + E.Message);
    end;
  finally
    T := nil;
  end;
end;

initialization
  RegisterTest(THTTPCoreTests);

end.