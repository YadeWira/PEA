{ peacodec - the coded payload of a .pea: the file cut into segments, each
  either bytes as they are or a UPX stream kept unpacked with the recipe
  that packs it again.

  Payload (format 1, not frozen):
    varint  segment count
    per segment:
      byte  kind: 0 bytes as they are, 1 a UPX stream
      kind 0: varint length
      kind 1: byte UPX method (2..10 NRV, 14 LZMA), byte level (1..10),
              byte props (LZMA: pb * 45 + lp * 9 + lc; NRV: 0),
              byte flags (bit 0: UPX filtered it, so no E8/E9 on it),
              varint packed length, varint unpacked length
    byte    model: 1 = E8/E9 transform (over each run of segments without
            flag bit 0, positions counted from the run's start), then peacm
    varint  data length
    then the data through the model: each segment's data, in order, the
    bytes or the unpacked bytes
  The stream is rebuilt with peaupx's UpxPack (peanrv or pealzma with UPX's
  parameters for that level) and has to come out at its packed length:
  anything else is a damaged .pea.

  SPDX-License-Identifier: MIT }
unit peacodec;

{$I pea.inc}
{$ifopt R-}{$fatal peacodec: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peacodec: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peaupx, peacm;

type
  ECodec = class(Exception);

  TCodecStats = record
    Streams: SizeInt;
    PackedBytes, PlainBytes: QWord;
  end;

{ The coded payload of a: its UPX streams unpacked (if any), and all of
  it through the model. }
function CodecEncode(const a: TBytes; out st: TCodecStats): TBytes;

{ The file a coded payload gives; at most cap bytes. Raises ECodec. }
function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord): TBytes;

implementation

const
  SEG_RAW = 0;
  SEG_UPX = 1;
  FLAG_NO_E8 = 1;
  MODEL_CM = 1;

type
  TByteBuf = record
    d: TBytes;
    n: SizeInt;
    procedure Put(b: Byte);
    procedure PutVar(v: QWord);
    procedure PutBytes(const src: TBytes; first, len: SizeInt);
  end;

procedure TByteBuf.Put(b: Byte);
begin
  if n >= Length(d) then SetLength(d, 2 * Length(d) + 64);
  d[n] := b;
  Inc(n);
end;

procedure TByteBuf.PutVar(v: QWord);
begin
  while v >= $80 do begin
    Put(Byte(v and $7F) or $80);
    v := v shr 7;
  end;
  Put(Byte(v));
end;

procedure TByteBuf.PutBytes(const src: TBytes; first, len: SizeInt);
begin
  if len <= 0 then Exit;
  if n + len > Length(d) then SetLength(d, n + len + Length(d) div 2 + 64);
  Move(src[first], d[n], len);
  Inc(n, len);
end;

type
  { a run of the data that E8/E9 goes over }
  TRun = record First, Len: SizeInt; end;
  TRuns = array of TRun;

{ data[first..first+len) does (e8) or does not get E8/E9: runs that do and
  touch are one run }
procedure AddRun(var r: TRuns; first, len: SizeInt; e8: Boolean);
var n: SizeInt;
begin
  if not e8 or (len <= 0) then Exit;
  n := Length(r);
  if (n > 0) and (r[n - 1].First + r[n - 1].Len = first) then
    Inc(r[n - 1].Len, len)
  else begin
    SetLength(r, n + 1);
    r[n].First := first;
    r[n].Len := len;
  end;
end;

procedure E8E9Runs(var d: TBytes; const r: TRuns; encode: Boolean);
var i: SizeInt;
begin
  for i := 0 to High(r) do
    if encode then E8E9Encode(d, r[i].First, r[i].Len)
    else E8E9Decode(d, r[i].First, r[i].Len);
end;

function CodecEncode(const a: TBytes; out st: TCodecStats): TBytes;
var
  ss: TUpxStreams;
  b, data: TByteBuf;
  cm: TBytes;
  nodes: TRuns;
  i: SizeInt;
  pos: SizeInt;
  nseg: SizeInt;
begin
  st := Default(TCodecStats);
  Result := nil;
  ss := UpxFindStreams(a);
  b.d := nil; b.n := 0;
  data.d := nil; data.n := 0;
  { the segment table }
  nseg := 0; pos := 0;
  for i := 0 to High(ss) do begin
    if ss[i].Pos > pos then Inc(nseg);
    Inc(nseg);
    pos := ss[i].Pos + ss[i].CLen;
  end;
  if pos < Length(a) then Inc(nseg);
  b.PutVar(nseg);
  pos := 0;
  for i := 0 to High(ss) do begin
    if ss[i].Pos > pos then begin
      b.Put(SEG_RAW); b.PutVar(ss[i].Pos - pos);
    end;
    b.Put(SEG_UPX); b.Put(ss[i].Method); b.Put(ss[i].Level); b.Put(ss[i].Props);
    if ss[i].Filter <> 0 then b.Put(FLAG_NO_E8) else b.Put(0);
    b.PutVar(ss[i].CLen); b.PutVar(ss[i].ULen);
    pos := ss[i].Pos + ss[i].CLen;
  end;
  if pos < Length(a) then begin
    b.Put(SEG_RAW); b.PutVar(Length(a) - pos);
  end;
  { the data }
  pos := 0;
  nodes := nil;
  for i := 0 to High(ss) do begin
    if ss[i].Pos > pos then begin
      AddRun(nodes, data.n, ss[i].Pos - pos, True);
      data.PutBytes(a, pos, ss[i].Pos - pos);
    end;
    AddRun(nodes, data.n, ss[i].ULen, ss[i].Filter = 0);
    data.PutBytes(ss[i].Plain, 0, ss[i].ULen);
    pos := ss[i].Pos + ss[i].CLen;
    Inc(st.Streams);
    Inc(st.PackedBytes, ss[i].CLen);
    Inc(st.PlainBytes, ss[i].ULen);
  end;
  if pos < Length(a) then begin
    AddRun(nodes, data.n, Length(a) - pos, True);
    data.PutBytes(a, pos, Length(a) - pos);
  end;
  b.Put(MODEL_CM);
  b.PutVar(data.n);
  if data.n > 0 then begin
    E8E9Runs(data.d, nodes, True);
    cm := CmCompress(data.d, 0, data.n);
    b.PutBytes(cm, 0, Length(cm));
  end;
  SetLength(b.d, b.n);
  Result := b.d;
end;

type
  TSeg = record
    Kind, Method, Level, Props, Flags: Integer;
    CLen, ULen: QWord;
  end;

function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord): TBytes;
var
  p: SizeInt;
  segs: array of TSeg;
  nseg, i: SizeInt;
  nsegv: QWord;
  total: QWord;
  o: SizeInt;
  re, data: TBytes;
  dlen, dsum: QWord;
  dp: SizeInt;
  nodes: TRuns;

  function Get: Byte;
  begin
    if p >= Length(c) then raise ECodec.Create('damaged: the payload ends early');
    Result := c[p];
    Inc(p);
  end;

  function GetVar: QWord;
  var sh: Integer; b: Byte;
  begin
    Result := 0; sh := 0;
    repeat
      b := Get;
      if sh > 56 then raise ECodec.Create('damaged: a number too large');
      Result := Result or (QWord(b and $7F) shl sh);
      Inc(sh, 7);
    until (b and $80) = 0;
  end;

begin
  p := first;
  nsegv := GetVar;
  if nsegv > QWord(Length(c)) then raise ECodec.Create('damaged: too many segments');
  nseg := SizeInt(nsegv);
  segs := nil;
  SetLength(segs, nseg);
  total := 0;
  for i := 0 to nseg - 1 do begin
    segs[i].Kind := Get;
    case segs[i].Kind of
      SEG_RAW:
        begin
          segs[i].CLen := GetVar;
          segs[i].ULen := segs[i].CLen;
        end;
      SEG_UPX:
        begin
          segs[i].Method := Get;
          segs[i].Level := Get;
          segs[i].Props := Get;
          segs[i].Flags := Get;
          if segs[i].Flags > FLAG_NO_E8 then raise ECodec.Create('damaged: unknown segment flags');
          if not UpxRecipeValid(segs[i].Method, segs[i].Level, segs[i].Props) then
            raise ECodec.Create('damaged: an unknown stream recipe');
          segs[i].CLen := GetVar;
          segs[i].ULen := GetVar;
          if (segs[i].ULen = 0) or (segs[i].CLen = 0) then raise ECodec.Create('damaged: an empty stream');
        end;
    else
      raise ECodec.Create('damaged: an unknown segment kind');
    end;
    if (segs[i].CLen > cap) or (total + segs[i].CLen > cap) then
      raise ECodec.Create('damaged: longer than its declared size');
    Inc(total, segs[i].CLen);
  end;
  if Get <> MODEL_CM then raise ECodec.Create('damaged: an unknown model');
  dlen := GetVar;
  dsum := 0;
  for i := 0 to nseg - 1 do Inc(dsum, segs[i].ULen);
  if (dlen <> dsum) or (dlen > cap * 64 + 1024 * 1024) then raise ECodec.Create('damaged: the data length');
  data := CmDecompress(c, p, Length(c) - p, dlen);
  nodes := nil;
  dp := 0;
  for i := 0 to nseg - 1 do begin
    AddRun(nodes, dp, segs[i].ULen, (segs[i].Flags and FLAG_NO_E8) = 0);
    Inc(dp, segs[i].ULen);
  end;
  E8E9Runs(data, nodes, False);
  Result := nil;
  SetLength(Result, total);
  o := 0;
  dp := 0;
  re := nil;
  for i := 0 to nseg - 1 do begin
    if segs[i].Kind = SEG_RAW then begin
      if segs[i].ULen > 0 then Move(data[dp], Result[o], segs[i].ULen);
    end else begin
      if not UpxPack(segs[i].Method, segs[i].Level, segs[i].Props, @data[dp], segs[i].ULen, re) or
         (QWord(Length(re)) <> segs[i].CLen) then
        raise ECodec.Create('damaged: a stream does not pack to its size');
      Move(re[0], Result[o], Length(re));
    end;
    Inc(dp, segs[i].ULen);
    Inc(o, segs[i].CLen);
  end;
end;

end.
