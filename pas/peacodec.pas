{ peacodec - the coded payload of a .pea: the file cut into segments, each
  either bytes as they are or a UPX stream kept unpacked with the recipe
  that packs it again.

  Payload (format 1, not frozen):
    varint  segment count
    per segment:
      byte  kind: 0 bytes as they are, 1 a UPX stream, 2 bytes as they
            are and not through the model (already compressed data)
      kind 0, 2: varint length
      kind 1: byte UPX method (2..10 NRV, 14 LZMA), byte level (1..10),
              byte props (LZMA: pb * 45 + lp * 9 + lc; NRV: 0),
              byte flags (bit 0: UPX filtered it, so no E8/E9 on it),
              varint packed length, varint unpacked length
    byte    model: the E8/E9 transform (over each run of segments without
            flag bit 0, positions counted from the run's start), then
            1 = peacm, one stream;
            2 = peacm in blocks (peablocks), each its own stream
    varint  data length (kinds 0 and 1)
    then each kind 2 segment's bytes, in order
    model 2: varint block size, then per block varint its stream's length
    then the data through the model: each kind 0 or 1 segment's data, in
    order, the bytes or the unpacked bytes (model 2: each block's stream,
    in order)
  Model 2 is written when the data is longer than CM_BLOCK, in blocks of
  the same size (CmBlockSize: at most CM_BLOCK, so that they take about
  the same time); model 1 otherwise, so a small file's .pea is what 0.0.1
  wrote.
  The stream is rebuilt with peaupx's UpxPack (peanrv or pealzma with UPX's
  parameters for that level) and has to come out at its packed length:
  anything else is a damaged .pea.

  SPDX-License-Identifier: MIT }
unit peacodec;

{$I pea.inc}
{$ifopt R-}{$fatal peacodec: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peacodec: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peaupx, peacm, peablocks, peafilter;

type
  ECodec = class(Exception);

  TCodecStats = record
    Streams: SizeInt;
    PackedBytes, PlainBytes: QWord;
  end;

{ The coded payload of a: its UPX streams unpacked (if any), and all of
  it through the model. }
function CodecEncode(const a: TBytes; out st: TCodecStats): TBytes;

{ The same payload, with the model's streams checked as they are coded
  (peablocks' CmCompressChecked: decoded back and compared). modelData is
  what they decode to: CodecDecode can take it in place of decoding them
  again, so that a check of the whole payload costs no second pass of the
  model. Raises ECmCheck when a stream does not come back. }
function CodecEncodeChecked(const a: TBytes; out st: TCodecStats; out modelData: TBytes): TBytes;

{ The file a coded payload gives; at most cap bytes. Raises ECodec.
  modelData, when given, is what the model's streams decode to, already
  checked (CodecEncodeChecked): every other step runs on the payload. }
function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord): TBytes;
function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord; const modelData: TBytes): TBytes;

implementation

const
  SEG_RAW = 0;
  SEG_UPX = 1;
  SEG_STORE = 2;
  FLAG_NO_E8 = 1;
  { the bytes outside UPX's streams are looked at in blocks of this size:
    one that looks already compressed is kept out of the model }
  STORE_BLOCK = 65536;
  STORE_MIN = 4096;
  MODEL_CM = 1;
  MODEL_CM_BLOCKS = 2;
  { added to the model byte: a list of table filters (peafilter) follows
    the data length }
  MODEL_FILTERED = $80;
  { added for the model's version 2 (peacm); without it, version 1 }
  MODEL_V2 = $40;
  { added with MODEL_V2: peacm's ARM64 contexts, and no E8/E9 }
  MODEL_ARM64 = $20;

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

{ A block of n bytes that looks already compressed: its byte frequencies
  are as flat as random bytes' (sum(c^2) / n^2 within (1 + 1.5 * 256/n)
  / 256; random bytes give about (1 + 255/n) / 256) and it has almost no
  repeated 4-byte strings (at most n/8192). Looser bounds (4 * 256/n,
  n/1024) kept out blocks the model still made 9% smaller on one program
  and 0.5% on a set of 96; these lose nothing measurable. Integers only,
  so the decision is the same on every platform. }
function LooksCompressed(const a: TBytes; first, n: SizeInt): Boolean;
const HB = 16;
var
  cnt: array[0..255] of SizeInt;
  i, rep, j: SizeInt;
  sq: Int64;
  h, w: LongWord;
  tab: array of LongWord;
begin
  if n < STORE_MIN then Exit(False);
  FillChar(cnt, SizeOf(cnt), 0);
  for i := first to first + n - 1 do Inc(cnt[a[i]]);
  sq := 0;
  for i := 0 to 255 do Inc(sq, Int64(cnt[i]) * cnt[i]);
  if sq * 256 > Int64(n) * n + 3 * 128 * Int64(n) then Exit(False);
  { repeated 4-byte strings: a table of the last place each hash was seen }
  tab := nil;
  SetLength(tab, 1 shl HB);
  rep := 0;
  for i := first to first + n - 4 do begin
    w := LongWord(a[i]) or (LongWord(a[i + 1]) shl 8) or (LongWord(a[i + 2]) shl 16) or (LongWord(a[i + 3]) shl 24);
    h := LongWord((QWord(w) * $9E3779B1) and $FFFFFFFF) shr (32 - HB);
    if tab[h] <> 0 then begin
      j := SizeInt(tab[h]) - 1 + first;
      if (a[j] = a[i]) and (a[j + 1] = a[i + 1]) and (a[j + 2] = a[i + 2]) and (a[j + 3] = a[i + 3]) then begin
        Inc(rep);
        if rep > n div 8192 then Exit(False);
      end;
    end;
    tab[h] := LongWord(i - first + 1);
  end;
  Result := True;
end;

type
  TSegE = record
    Kind: Integer;
    Pos, Len: SizeInt;     { in the file }
    Stream: SizeInt;       { SEG_UPX: index in the streams }
  end;

function Encode(const a: TBytes; out st: TCodecStats; checked: Boolean; out modelData: TBytes): TBytes;
var
  ss: TUpxStreams;
  b, data: TByteBuf;
  cm: TBytes;
  blocks: TBlockStreams;
  bsz: SizeInt;
  nodes: TRuns;
  segs: array of TSegE;
  nseg, i: SizeInt;
  pos: SizeInt;
  found, filters: TFilters;
  modelByte, ver, i2: Integer;
  arm: Boolean;

  { the filters found in the original, moved to where their bytes are in
    the data: those that lie whole in one stretch of bytes for the model }
  procedure MapFilters;
  var i, k, n: SizeInt; dp: SizeInt;
  begin
    filters := nil;
    n := 0;
    found := FindFilters(a);
    dp := 0; k := 0;
    for i := 0 to nseg - 1 do begin
      if segs[i].Kind = SEG_STORE then Continue;
      if segs[i].Kind = SEG_UPX then begin Inc(dp, ss[segs[i].Stream].ULen); Continue; end;
      while (k <= High(found)) and (found[k].First < segs[i].Pos) do Inc(k);
      while (k <= High(found)) and (found[k].First + found[k].Len <= segs[i].Pos + segs[i].Len) do begin
        if n >= Length(filters) then SetLength(filters, 2 * n + 8);
        filters[n] := found[k];
        filters[n].First := dp + (found[k].First - segs[i].Pos);
        Inc(n);
        Inc(k);
      end;
      Inc(dp, segs[i].Len);
    end;
    SetLength(filters, n);
  end;

  procedure PutFilters;
  var i, last: SizeInt;
  begin
    b.PutVar(Length(filters));
    last := 0;
    for i := 0 to High(filters) do begin
      b.PutVar(filters[i].First - last);
      b.PutVar(filters[i].Len);
      b.Put(filters[i].W); b.Put(filters[i].S); b.Put(filters[i].R);
      last := filters[i].First + filters[i].Len;
    end;
  end;

  procedure AddSeg(kind: Integer; p, len, stream: SizeInt);
  begin
    if len <= 0 then Exit;
    { neighbours of the same kind outside UPX's streams are one segment }
    if (kind <> SEG_UPX) and (nseg > 0) and (segs[nseg - 1].Kind = kind) and
       (segs[nseg - 1].Pos + segs[nseg - 1].Len = p) then begin
      Inc(segs[nseg - 1].Len, len);
      Exit;
    end;
    if nseg >= Length(segs) then SetLength(segs, 2 * nseg + 16);
    segs[nseg].Kind := kind; segs[nseg].Pos := p; segs[nseg].Len := len; segs[nseg].Stream := stream;
    Inc(nseg);
  end;

  { the bytes a[p..p+len) outside the streams, block by block }
  procedure AddBytes(p, len: SizeInt);
  var q, n: SizeInt;
  begin
    q := p;
    while q < p + len do begin
      n := p + len - q;
      if n > STORE_BLOCK then n := STORE_BLOCK;
      if LooksCompressed(a, q, n) then AddSeg(SEG_STORE, q, n, -1) else AddSeg(SEG_RAW, q, n, -1);
      Inc(q, n);
    end;
  end;

begin
  st := Default(TCodecStats);
  Result := nil;
  ss := UpxFindStreams(a);
  b.d := nil; b.n := 0;
  data.d := nil; data.n := 0;
  segs := nil; nseg := 0;
  pos := 0;
  for i := 0 to High(ss) do begin
    AddBytes(pos, ss[i].Pos - pos);
    AddSeg(SEG_UPX, ss[i].Pos, ss[i].CLen, i);
    pos := ss[i].Pos + ss[i].CLen;
    Inc(st.Streams);
    Inc(st.PackedBytes, ss[i].CLen);
    Inc(st.PlainBytes, ss[i].ULen);
  end;
  AddBytes(pos, Length(a) - pos);
  { the segment table }
  b.PutVar(nseg);
  for i := 0 to nseg - 1 do
    case segs[i].Kind of
      SEG_RAW, SEG_STORE:
        begin
          b.Put(segs[i].Kind); b.PutVar(segs[i].Len);
        end;
      SEG_UPX:
        with ss[segs[i].Stream] do begin
          b.Put(SEG_UPX); b.Put(Method); b.Put(Level); b.Put(Props);
          if Filter <> 0 then b.Put(FLAG_NO_E8) else b.Put(0);
          b.PutVar(CLen); b.PutVar(ULen);
        end;
    end;
  { the data for the model, with the runs E8/E9 goes over }
  nodes := nil;
  for i := 0 to nseg - 1 do
    case segs[i].Kind of
      SEG_RAW:
        begin
          AddRun(nodes, data.n, segs[i].Len, True);
          data.PutBytes(a, segs[i].Pos, segs[i].Len);
        end;
      SEG_UPX:
        with ss[segs[i].Stream] do begin
          AddRun(nodes, data.n, ULen, Filter = 0);
          data.PutBytes(Plain, 0, ULen);
        end;
    end;
  MapFilters;
  if data.n > CmBlockTarget then modelByte := MODEL_CM_BLOCKS else modelByte := MODEL_CM;
  if filters <> nil then modelByte := modelByte or MODEL_FILTERED;
  { ARM64 code and nothing else, with its sections found: the ARM64 model }
  arm := False;
  if Arm64Only(a) then
    for i2 := 0 to High(filters) do
      if filters[i2].W = FILTER_ARM64 then arm := True;
  if arm then begin ver := CM_V2A64; modelByte := modelByte or MODEL_ARM64; end
  else ver := CM_V2;
  b.Put(modelByte or MODEL_V2);
  b.PutVar(data.n);
  if filters <> nil then PutFilters;
  { the stored bytes }
  for i := 0 to nseg - 1 do
    if segs[i].Kind = SEG_STORE then b.PutBytes(a, segs[i].Pos, segs[i].Len);
  if data.n > 0 then begin
    for i := 0 to High(filters) do FilterForward(data.d, filters[i]);
    if not arm then E8E9Runs(data.d, nodes, True);
    if data.n > CmBlockTarget then begin
      bsz := CmBlockSize(data.n);
      { whole instructions in every block, for the ARM64 contexts }
      if arm then bsz := (bsz + 3) and not SizeInt(3);
      if checked then blocks := CmCompressBlocksChecked(data.d, 0, data.n, bsz, ver)
      else blocks := CmCompressBlocks(data.d, 0, data.n, bsz, ver);
      b.PutVar(bsz);
      for i := 0 to High(blocks) do b.PutVar(Length(blocks[i]));
      for i := 0 to High(blocks) do b.PutBytes(blocks[i], 0, Length(blocks[i]));
    end else begin
      if checked then cm := CmCompressChecked(data.d, 0, data.n, ver)
      else cm := CmCompress(data.d, 0, data.n, ver);
      b.PutBytes(cm, 0, Length(cm));
    end;
  end;
  SetLength(data.d, data.n);
  modelData := data.d;
  SetLength(b.d, b.n);
  Result := b.d;
end;

function CodecEncode(const a: TBytes; out st: TCodecStats): TBytes;
var md: TBytes;
begin
  Result := Encode(a, st, False, md);
end;

function CodecEncodeChecked(const a: TBytes; out st: TCodecStats; out modelData: TBytes): TBytes;
begin
  Result := Encode(a, st, True, modelData);
end;

type
  TSeg = record
    Kind, Method, Level, Props, Flags: Integer;
    CLen, ULen: QWord;
  end;

type
  TRepackRun = class
    seg: array of TSeg;
    dpos, opos: array of SizeInt;
    bad: array of Boolean;
    n: SizeInt;
    data, outp: TBytes;
    procedure One(k: SizeInt);
  end;

procedure TRepackRun.One(k: SizeInt);
var re: TBytes;
begin
  re := nil;
  with seg[k] do
    if not UpxPack(Method, Level, Props, @data[dpos[k]], ULen, re) or (QWord(Length(re)) <> CLen) then
      bad[k] := True
    else
      Move(re[0], outp[opos[k]], Length(re));
end;

function Decode(const c: TBytes; first: SizeInt; cap: QWord; const known: TBytes; useKnown: Boolean): TBytes;
var
  rp: TRepackRun;
  p: SizeInt;
  segs: array of TSeg;
  nseg, i: SizeInt;
  nsegv: QWord;
  total: QWord;
  o: SizeInt;
  re, data: TBytes;
  dlen, dsum: QWord;
  dp, sp: SizeInt;
  nodes: TRuns;
  model: Integer;
  filtered, arm: Boolean;
  ver: Integer;
  filters: TFilters;
  fend: QWord;
  bsize, nblk, k: SizeInt;
  bv, bl: QWord;
  bpos, blen: array of SizeInt;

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
      SEG_RAW, SEG_STORE:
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
  model := Get;
  filtered := (model and MODEL_FILTERED) <> 0;
  if (model and MODEL_V2) <> 0 then ver := CM_V2 else ver := CM_V1;
  arm := (model and MODEL_ARM64) <> 0;
  if arm then begin
    if ver <> CM_V2 then raise ECodec.Create('damaged: an unknown model');
    ver := CM_V2A64;
  end;
  model := model and not (MODEL_FILTERED or MODEL_V2 or MODEL_ARM64);
  if (model <> MODEL_CM) and (model <> MODEL_CM_BLOCKS) then raise ECodec.Create('damaged: an unknown model');
  dlen := GetVar;
  dsum := 0;
  for i := 0 to nseg - 1 do
    if segs[i].Kind <> SEG_STORE then Inc(dsum, segs[i].ULen);
  if (dlen <> dsum) or (dlen > cap * 64 + 1024 * 1024) then raise ECodec.Create('damaged: the data length');
  filters := nil;
  if filtered then begin
    { in order, none past the data, none over another }
    bv := GetVar;
    if (bv = 0) or (bv > QWord(Length(c)) div 5) then raise ECodec.Create('damaged: the filter list');
    SetLength(filters, SizeInt(bv));
    fend := 0;
    for i := 0 to High(filters) do begin
      bv := GetVar;
      if bv > dlen - fend then raise ECodec.Create('damaged: a filter past the data');
      Inc(fend, bv);
      filters[i].First := SizeInt(fend);
      bv := GetVar;
      if (bv = 0) or (bv > dlen - fend) then raise ECodec.Create('damaged: a filter past the data');
      filters[i].Len := SizeInt(bv);
      Inc(fend, bv);
      filters[i].W := Get; filters[i].S := Get; filters[i].R := Get;
      if not FilterValid(filters[i].W, filters[i].S, filters[i].R) then
        raise ECodec.Create('damaged: an unknown filter');
    end;
  end;
  { the stored bytes come first }
  sp := p;
  for i := 0 to nseg - 1 do
    if segs[i].Kind = SEG_STORE then begin
      if segs[i].CLen > QWord(Length(c) - p) then raise ECodec.Create('damaged: the payload ends early');
      Inc(p, SizeInt(segs[i].CLen));
    end;
  if model = MODEL_CM then begin
    if useKnown then begin
      if QWord(Length(known)) <> dlen then raise ECodec.Create('the checked data is not the stream''s length');
      data := Copy(known);
    end else
      data := CmDecompress(c, p, Length(c) - p, dlen, ver);
  end else begin
    bv := GetVar;
    if (bv < CM_BLOCK_MIN) or (bv > CM_BLOCK_MAX) then raise ECodec.Create('damaged: the block size');
    bsize := SizeInt(bv);
    if dlen <= QWord(bsize) then raise ECodec.Create('damaged: blocks for data of one block');
    nblk := SizeInt((dlen + QWord(bsize) - 1) div QWord(bsize));
    bpos := nil; blen := nil;
    SetLength(bpos, nblk); SetLength(blen, nblk);
    for k := 0 to nblk - 1 do begin
      bl := GetVar;
      if bl > QWord(Length(c)) then raise ECodec.Create('damaged: a block longer than the payload');
      blen[k] := SizeInt(bl);
    end;
    for k := 0 to nblk - 1 do begin
      if blen[k] > Length(c) - p then raise ECodec.Create('damaged: the payload ends early');
      bpos[k] := p;
      Inc(p, blen[k]);
    end;
    if useKnown then begin
      if QWord(Length(known)) <> dlen then raise ECodec.Create('the checked data is not the stream''s length');
      data := Copy(known);
    end else
      data := CmDecompressBlocks(c, bpos, blen, bsize, SizeInt(dlen), ver);
  end;
  nodes := nil;
  dp := 0;
  for i := 0 to nseg - 1 do
    if segs[i].Kind <> SEG_STORE then begin
      AddRun(nodes, dp, segs[i].ULen, (segs[i].Flags and FLAG_NO_E8) = 0);
      Inc(dp, segs[i].ULen);
    end;
  if not arm then E8E9Runs(data, nodes, False);
  for i := 0 to High(filters) do FilterBackward(data, filters[i]);
  Result := nil;
  SetLength(Result, total);
  o := 0;
  dp := 0;
  { the stored and plain segments here; the UPX streams rebuilt on the
    threads peablocks can borrow, each into its own place }
  rp := TRepackRun.Create;
  try
    SetLength(rp.seg, nseg); SetLength(rp.dpos, nseg); SetLength(rp.opos, nseg); SetLength(rp.bad, nseg);
    rp.n := 0;
    for i := 0 to nseg - 1 do begin
      if segs[i].Kind = SEG_STORE then begin
        Move(c[sp], Result[o], segs[i].CLen);
        Inc(sp, SizeInt(segs[i].CLen));
        Inc(o, segs[i].CLen);
        Continue;
      end;
      if segs[i].Kind = SEG_RAW then begin
        if segs[i].ULen > 0 then Move(data[dp], Result[o], segs[i].ULen);
      end else begin
        rp.seg[rp.n] := segs[i]; rp.dpos[rp.n] := dp; rp.opos[rp.n] := o;
        Inc(rp.n);
      end;
      Inc(dp, segs[i].ULen);
      Inc(o, segs[i].CLen);
    end;
    rp.data := data;
    rp.outp := Result;
    ParallelFor(rp.n, @rp.One);
    for i := 0 to rp.n - 1 do
      if rp.bad[i] then raise ECodec.Create('damaged: a stream does not pack to its size');
  finally
    rp.Free;
  end;
end;

function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord): TBytes;
begin
  Result := Decode(c, first, cap, nil, False);
end;

function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord; const modelData: TBytes): TBytes;
begin
  Result := Decode(c, first, cap, modelData, True);
end;

end.
