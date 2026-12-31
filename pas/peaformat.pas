{ The .pea file: header and payload.

  Format 1 (not frozen: it may change until a 0.9.x freezes it, see the
  family's doc/STABILITY.md model in PJA):

    offset  size  field
         0     4  magic 'P' 'E' 'A' $1A
         4     1  format (PEA_FORMAT)
         5     1  flags: bit 0 = stored (the payload is the original as it is)
         6     8  original size, little endian
        14    16  BLAKE3-128 of the original
        30     -  payload

  Stored (flag 1): the payload is the original. Coded (flag 0): the
  payload is peacodec's: the file cut into segments, UPX streams kept
  unpacked with their recipe, and all of it through the model. When that
  is not smaller than the file, the file is stored. }
unit peaformat;

{$I pea.inc}
{$ifopt R-}{$fatal peaformat: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peaformat: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peablake3, peacodec;

const
  PEA_FORMAT = 1;
  PEA_HEADER = 4 + 1 + 1 + 8 + 16;
  PEA_MAGIC: array[0..3] of Byte = (Ord('P'), Ord('E'), Ord('A'), $1A);
  { header flags: bit 0, the original stored as it is }
  PEA_FLAG_STORED = 1;

type
  { a damaged or foreign .pea }
  EPeaFormat = class(Exception);

  { What the coder saw. Streams: the streams the file was split into
    (0 while every file is stored whole). }
  TPeaStats = record
    { UPX's and deflate's }
    Streams: SizeInt;
    StoredBytes: QWord;
  end;

{ The .pea bytes for a file. Does not verify: the caller decodes and
  compares before writing anything. mode: peacodec's;
  a prepared .pea (cmPrepare, cmPrepareData) may be larger than the file and is stored
  only when there is nothing to prepare. }
function PeaEncode(const a: TBytes; out st: TPeaStats; mode: TCodecMode = cmModel): TBytes;

{ The same .pea, with the model's streams checked as they are coded
  (peacodec's CodecEncodeChecked); modelData is what they decode to, for
  PeaDecode's check of the rest (nil when the .pea is stored). }
function PeaEncodeChecked(const a: TBytes; out st: TPeaStats; out modelData: TBytes;
  mode: TCodecMode = cmModel): TBytes;

{ The original file. Raises EPeaFormat on a damaged or foreign input;
  checks the size and the BLAKE3 stored in the header. With modelData
  (from PeaEncodeChecked), the model's streams are not decoded again:
  every other step is. }
function PeaDecode(const c: TBytes): TBytes;
function PeaDecode(const c: TBytes; const modelData: TBytes): TBytes;

function PeaIsPea(const c: TBytes): Boolean;

{ What the payload decodes to, without checking the size or the BLAKE3 the
  header declares (the caller does: x --keep-corrupt keeps what does not
  match). Raises EPeaFormat on a header it does not know, a damaged
  payload, or an output that would pass cap bytes. Stored: the payload as
  it is. }
function PeaDecodeData(const c: TBytes; cap: QWord): TBytes;

implementation

procedure Wr64(var b: TBytes; p: SizeInt; v: QWord);
var i: Integer;
begin
  for i := 0 to 7 do begin b[p + i] := Byte(v and $FF); v := v shr 8; end;
end;

function Rd64(const b: TBytes; p: SizeInt): QWord;
var i: Integer;
begin
  Result := 0;
  for i := 7 downto 0 do Result := (Result shl 8) or b[p + i];
end;

function PeaIsPea(const c: TBytes): Boolean;
begin
  Result := (Length(c) >= PEA_HEADER) and (c[0] = PEA_MAGIC[0]) and (c[1] = PEA_MAGIC[1]) and
            (c[2] = PEA_MAGIC[2]) and (c[3] = PEA_MAGIC[3]);
end;

function Encode(const a: TBytes; out st: TPeaStats; checked: Boolean; mode: TCodecMode; out modelData: TBytes): TBytes;
var h: THash16; i: Integer; payload: TBytes; cst: TCodecStats;
begin
  st := Default(TPeaStats);
  modelData := nil;
  h := Blake3_128(a);
  if checked then payload := CodecEncodeChecked(a, cst, modelData, mode)
  else payload := CodecEncode(a, cst, mode);
  { the model does not always win (data already compressed, tiny files) }
  if (mode < cmPrepare) and (Length(payload) >= Length(a)) then payload := nil;
  if payload = nil then begin
    SetLength(Result, PEA_HEADER + Length(a));
    if Length(a) > 0 then Move(a[0], Result[PEA_HEADER], Length(a));
    st.StoredBytes := QWord(Length(a));
  end else begin
    SetLength(Result, PEA_HEADER + Length(payload));
    Move(payload[0], Result[PEA_HEADER], Length(payload));
    st.Streams := cst.Streams + cst.DeflStreams;
  end;
  FillChar(Result[0], PEA_HEADER, 0);
  for i := 0 to 3 do Result[i] := PEA_MAGIC[i];
  Result[4] := PEA_FORMAT;
  if payload = nil then Result[5] := PEA_FLAG_STORED;
  Wr64(Result, 6, QWord(Length(a)));
  for i := 0 to 15 do Result[14 + i] := h[i];
  if payload = nil then modelData := nil;
end;

function PeaEncode(const a: TBytes; out st: TPeaStats; mode: TCodecMode): TBytes;
var md: TBytes;
begin
  Result := Encode(a, st, False, mode, md);
end;

function PeaEncodeChecked(const a: TBytes; out st: TPeaStats; out modelData: TBytes; mode: TCodecMode): TBytes;
begin
  Result := Encode(a, st, True, mode, modelData);
end;

function DecodeData(const c: TBytes; cap: QWord; const known: TBytes; useKnown: Boolean): TBytes;
begin
  if not PeaIsPea(c) then raise EPeaFormat.Create('not a .pea file');
  if c[4] <> PEA_FORMAT then
    raise EPeaFormat.Create('a .pea of format ' + IntToStr(c[4]) + ', which this version does not read (it reads ' +
                            IntToStr(PEA_FORMAT) + ')');
  if (c[5] and not PEA_FLAG_STORED) <> 0 then raise EPeaFormat.Create('damaged header (flags)');
  if (c[5] and PEA_FLAG_STORED) = 0 then begin
    try
      if useKnown then Exit(CodecDecode(c, PEA_HEADER, cap, known));
      Exit(CodecDecode(c, PEA_HEADER, cap));
    except
      on e: ECodec do raise EPeaFormat.Create(e.Message);
    end;
  end;
  if QWord(Length(c) - PEA_HEADER) > cap then raise EPeaFormat.Create('damaged: longer than its declared size');
  Result := Copy(c, PEA_HEADER, Length(c) - PEA_HEADER);
end;

function PeaDecodeData(const c: TBytes; cap: QWord): TBytes;
begin
  Result := DecodeData(c, cap, nil, False);
end;

function Decode(const c: TBytes; const known: TBytes; useKnown: Boolean): TBytes;
var size: QWord; h, actual: THash16; i: Integer;
begin
  if not PeaIsPea(c) then raise EPeaFormat.Create('not a .pea file');
  size := Rd64(c, 6);
  for i := 0 to 15 do h[i] := c[14 + i];
  Result := DecodeData(c, size, known, useKnown);
  if QWord(Length(Result)) <> size then raise EPeaFormat.Create('damaged: the size differs from the declared one');
  actual := Blake3_128(Result);
  if not CompareMem(@actual[0], @h[0], SizeOf(THash16)) then
    raise EPeaFormat.Create('damaged: the BLAKE3-128 differs from the declared one');
end;

function PeaDecode(const c: TBytes): TBytes;
begin
  Result := Decode(c, nil, False);
end;

function PeaDecode(const c: TBytes; const modelData: TBytes): TBytes;
begin
  Result := Decode(c, modelData, True);
end;

end.
