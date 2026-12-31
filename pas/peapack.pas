{ Ported from POA's pas/poapack.pas (itself from PJA by way of PMPA).

  A whole file to a .pea and back, for the command: the coder (peaformat)
  with the checks around it, timed by stage (peastage).

  Pack: code it (today: store it, see peaformat) and, unless asked not to, decode the result and
  compare it with the input. A stream that does not come back is a bug in
  PEA (EPeaVerify): nothing is written.
  Unpack: read the header, refuse a declared size above the caller's cap
  before decoding anything, decode with that size as the cap, then check
  the size and the BLAKE3-128. What comes out with ukOk is the original,
  byte for byte. }
unit peapack;

{$I pea.inc}
{$ifopt R-}{$fatal peapack: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peapack: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peablake3, peacodec, peaformat, peastage, pealimits, peablocks;

type
  { The header of a .pea (peaformat): what list and info show. }
  TPeaHeader = record
    format, flags: Byte;
    origSize: QWord;
    hash: THash16;
    stored: Boolean;
    payloadSize: SizeInt;
  end;

  TPackError = (
    ukOk,
    { not a .pea, or a header this version does not take (detail in why) }
    ukFormat,
    { the coded stream is damaged (detail in why) }
    ukCodec,
    { the declared size is above the caller's cap }
    ukTooLarge,
    { decoded, but not to the declared length or hash: damaged }
    ukSizeMismatch, ukHashMismatch);

  TPackResult = record
    err: TPackError;
    why: string;
    { Pack: the original went in as it is (the coded stream would not have
      been smaller) }
    stored: Boolean;
    { Pack: what the coder saw }
    stats: TPeaStats;
    function Ok: Boolean;
    { the reason, in words }
    function Text: string;
  end;

  { the coded stream did not decode back to the input: a bug in PEA }
  EPeaVerify = class(Exception);

{ The header of c: False, and why, when it is not a .pea this version
  reads. Checks the magic, the format, the flags and that the declared size
  is one the payload can hold (MAX_EXPANSION_RATIO); not the stream. }
function PeaOpen(const c: TBytes; out h: TPeaHeader; out why: string): Boolean;

{ The original file -> .pea. verify: decode the result and compare it
  with the input before handing it out (pea a --no-verify: False; x checks
  the hash in any case). Raises EPeaVerify when it does not come back.
  fast: pea a -m1. }
function Pack(const original: TBytes; out pea: TBytes; verify: Boolean = True; fast: Boolean = False): TPackResult;

{ .pea -> the original. maxOutput: the largest original accepted. With
  ukHashMismatch and ukSizeMismatch, `original` holds what was decoded (for
  x --keep-corrupt) and `expected` the hash it should have; with any other
  error it is empty. }
function Unpack(const pea: TBytes; maxOutput: QWord; out original: TBytes; out expected: THash16): TPackResult;

implementation

function TPackResult.Ok: Boolean;
begin Result := err = ukOk; end;

function TPackResult.Text: string;
begin
  case err of
    ukOk: Result := 'ok';
    ukTooLarge: Result := 'the original is larger than --max-output';
    ukSizeMismatch: Result := 'damaged: the size differs from the declared one';
    ukHashMismatch: Result := 'damaged: the BLAKE3-128 differs from the declared one';
  else
    Result := why;
  end;
end;

function PackFail(e: TPackError; const why: string = ''): TPackResult;
begin
  Result := Default(TPackResult);
  Result.err := e;
  Result.why := why;
end;

function Rd64(const b: TBytes; p: SizeInt): QWord;
var i: Integer;
begin
  Result := 0;
  for i := 7 downto 0 do Result := (Result shl 8) or b[p + i];
end;

function PeaOpen(const c: TBytes; out h: TPeaHeader; out why: string): Boolean;
var i: Integer;
begin
  h := Default(TPeaHeader);
  why := '';
  Result := False;
  if not PeaIsPea(c) then begin why := 'not a .pea file'; Exit; end;
  h.format := c[4];
  h.flags := c[5];
  h.origSize := Rd64(c, 6);
  for i := 0 to 15 do h.hash[i] := c[14 + i];
  h.stored := (h.flags and PEA_FLAG_STORED) <> 0;
  h.payloadSize := Length(c) - PEA_HEADER;
  if h.format <> PEA_FORMAT then begin
    why := 'a .pea of format ' + IntToStr(h.format) + ', which this version does not read (it reads ' +
           IntToStr(PEA_FORMAT) + ')';
    Exit;
  end;
  if (h.flags and not PEA_FLAG_STORED) <> 0 then begin why := 'damaged header (flags)'; Exit; end;
  if not h.stored then begin
    if h.payloadSize = 0 then begin why := 'damaged: no coded stream'; Exit; end;
    if h.origSize div MAX_EXPANSION_RATIO > QWord(h.payloadSize) then begin
      why := 'damaged header: a declared size its stream cannot hold'; Exit;
    end;
  end;
  Result := True;
end;

function SameBytes(const a, b: TBytes): Boolean;
begin
  Result := (Length(a) = Length(b)) and ((Length(a) = 0) or CompareMem(@a[0], @b[0], Length(a)));
end;

{ verify: the model's streams decoded back as they are coded (on a spare
  thread when there is one: peablocks), then the whole .pea decoded with
  what they gave, every other step run on its bytes, and compared. }
function Pack(const original: TBytes; out pea: TBytes; verify, fast: Boolean): TPackResult;
const MODES: array[Boolean] of TCodecMode = (cmModel, cmFast);
var back, md: TBytes;
begin
  pea := nil;
  Result := PackFail(ukOk);
  StageEnter(stEncode);
  if verify then begin
    try
      pea := PeaEncodeChecked(original, Result.stats, md, MODES[fast]);
    except
      on e: ECmCheck do
        raise EPeaVerify.Create('the coded stream does not decode back to the input: ' + e.Message);
    end;
  end else
    pea := PeaEncode(original, Result.stats, MODES[fast]);
  Result.stored := (pea[5] and PEA_FLAG_STORED) <> 0;
  if verify then begin
    StageEnter(stVerify);
    try
      if Result.stored then back := PeaDecode(pea) else back := PeaDecode(pea, md);
    except
      on e: EPeaFormat do
        raise EPeaVerify.Create('the coded stream does not decode back to the input: ' + e.Message);
    end;
    if not SameBytes(back, original) then
      raise EPeaVerify.Create('the coded stream decodes to other bytes than the input');
  end;
  StageEnter(stNone);
end;

function Unpack(const pea: TBytes; maxOutput: QWord; out original: TBytes; out expected: THash16): TPackResult;
var h: TPeaHeader; why: string; actual: THash16;
begin
  original := nil;
  FillChar(expected, SizeOf(expected), 0);
  Result := PackFail(ukOk);
  if not PeaOpen(pea, h, why) then Exit(PackFail(ukFormat, why));
  expected := h.hash;
  if h.origSize > maxOutput then Exit(PackFail(ukTooLarge));
  StageEnter(stDecode);
  try
    original := PeaDecodeData(pea, h.origSize);
  except
    on e: EPeaFormat do begin
      StageEnter(stNone);
      original := nil;
      Exit(PackFail(ukCodec, e.Message));
    end;
  end;
  StageEnter(stNone);
  if QWord(Length(original)) <> h.origSize then begin Result.err := ukSizeMismatch; Exit; end;
  StageEnter(stHash);
  actual := Blake3_128(original);
  StageEnter(stNone);
  if not CompareMem(@actual[0], @expected[0], SizeOf(THash16)) then Result.err := ukHashMismatch;
end;

end.
