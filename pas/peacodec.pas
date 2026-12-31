{ peacodec - the coded payload of a .pea: the file cut into segments, each
  either bytes as they are or a UPX stream kept unpacked with the recipe
  that packs it again.

  Payload (format 1, not frozen):
    varint  segment count
    per segment:
      byte  kind: 0 bytes as they are, 1 a UPX stream, 2 bytes as they
            are and not through the model (already compressed data), 3 a
            deflate stream (an installer's, a resource's)
      kind 0, 2: varint length
      kind 1: byte UPX method (2..10 NRV, 14 LZMA), byte level (1..10),
              byte props (LZMA: pb * 45 + lp * 9 + lc; NRV: 0),
              byte flags (bit 0: UPX filtered it, so no E8/E9 on it),
              varint packed length, varint unpacked length
      kind 3: byte flags (bit 0: no E8/E9 on it), varint its length,
              varint unpacked length, varint recipe length, the recipe
              (peadefl: what writes the same stream from its bytes)
      kind 4: varint gap, varint length (even): no bytes of its own, but
              a region of the file, gap bytes after the end of the one
              before, whose pairs of bytes are swapped once the rest is
              rebuilt (peaswap: Installer VISE's archive)
    byte    model: the E8/E9 transform (over each run of segments without
            flag bit 0, positions counted from the run's start), then
            1 = peacm, one stream;
            2 = peacm in blocks (peablocks), each its own stream
    varint  data length (kinds 0, 1 and 3)
    then each kind 2 segment's bytes, in order
    model 2: varint block size, then per block varint its stream's length
    then the data through the model: each kind 0, 1 or 3 segment's data, in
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

uses SysUtils, peaupx, peacm, peablocks, peafilter, peadefl, peaswap;

type
  ECodec = class(Exception);

  { how the data is written: by the model; by LZMA (pea a -m1); or as it is,
    for another compressor to take (libpea's PEA_LEVEL_PREPARE).
    cmPrepareData: the same for bytes that are no executable (an
    installer's archive): only the streams in them are touched, and there
    is no payload (nil) when there are none }
  TCodecMode = (cmModel, cmFast, cmPrepare, cmPrepareData);

  TCodecStats = record
    { UPX's }
    Streams: SizeInt;
    PackedBytes, PlainBytes: QWord;
    { deflate's: how many, their bytes, what they hold, their recipes }
    DeflStreams: SizeInt;
    DeflBytes, DeflPlain, DeflRecipes: QWord;
  end;

{ The coded payload of a: its UPX streams unpacked (if any), and all of
  it through the model, or as mode says; decoding takes any. }
function CodecEncode(const a: TBytes; out st: TCodecStats; mode: TCodecMode = cmModel): TBytes;

{ The same payload, with the model's streams checked as they are coded
  (peablocks' CmCompressChecked: decoded back and compared). modelData is
  what they decode to: CodecDecode can take it in place of decoding them
  again, so that a check of the whole payload costs no second pass of the
  model. Raises ECmCheck when a stream does not come back. }
function CodecEncodeChecked(const a: TBytes; out st: TCodecStats; out modelData: TBytes;
  mode: TCodecMode = cmModel): TBytes;

{ The file a coded payload gives; at most cap bytes. Raises ECodec.
  modelData, when given, is what the model's streams decode to, already
  checked (CodecEncodeChecked): every other step runs on the payload. }
function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord): TBytes;
function CodecDecode(const c: TBytes; first: SizeInt; cap: QWord; const modelData: TBytes): TBytes;

{ The payload is a prepared one (its data not coded); False when it is
  damaged before that is known. }
function CodecIsPrepared(const c: TBytes; first: SizeInt): Boolean;

implementation

const
  { a prepared payload's data starts at a multiple of this from the .pea's
    first byte: LZMA's literals and matches follow the position }
  DATA_ALIGN = 16;
  HEADER_SIZE = 30;    { peaformat's PEA_HEADER, before the payload }
  SEG_RAW = 0;
  SEG_UPX = 1;
  SEG_STORE = 2;
  SEG_DEFLATE = 3;
  SEG_SWAP = 4;
  FLAG_NO_E8 = 1;
  { the bytes outside UPX's streams are looked at in blocks of this size:
    one that looks already compressed is kept out of the model }
  STORE_BLOCK = 65536;
  STORE_MIN = 4096;
  { a deflate stream holds at most this many times its bytes (the format's
    bound, so that a small .pea cannot ask for much memory), and all of a
    file's together at most DEFL_TOTAL bytes }
  DEFL_EXPAND = 64;
  DEFL_TOTAL = QWord(512) shl 20;
  { a prepared payload is held whole, by the library and by who takes it:
    its streams' contents are at most PREP_TIMES the file and PREP_MORE
    more, and with the file itself at most PREP_TOTAL. The streams past
    that stay packed }
  PREP_TIMES = 8;
  PREP_MORE = QWord(4) shl 20;
  PREP_TOTAL = QWord(240) shl 20;
  { the streams analyzed one after another by one context (peadefl's hints
    go from each to the next): a batch ends at this many streams or bytes
    held. Which streams make a batch does not depend on the threads }
  DEFL_BATCH = 64;
  DEFL_BATCH_BYTES = 2 shl 20;
  MODEL_CM = 1;
  MODEL_CM_BLOCKS = 2;
  { no model: the data as it is; always with MODEL_V2 }
  MODEL_NONE = 0;
  { the first two with LZMA in the model's place; always with MODEL_V2 }
  MODEL_LZMA = 3;
  MODEL_LZMA_BLOCKS = 4;
  { added to the model byte: a list of table filters (peafilter) follows
    the data length }
  MODEL_FILTERED = $80;
  { added for the model's version 2 (peacm); without it, version 1 }
  MODEL_V2 = $40;
  { added with MODEL_V2: peacm's ARM64 contexts, and no E8/E9 }
  MODEL_ARM64 = $20;
  { added with MODEL_V2, to MODEL_CM and MODEL_CM_BLOCKS only: peacm's
    version 3 (with MODEL_ARM64: its ARM64 contexts), }
  MODEL_V3 = $10;
  { and, with that and without MODEL_ARM64, for 32-bit x86 code }
  MODEL_X86 = $08;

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

{ The runs without the regions of the x86 code filters, which do what E8/E9
  does: each piece left is a run of its own. }
function OutsideX86(const r: TRuns; const f: TFilters): TRuns;
var i, k, p, e, n: SizeInt;

  procedure Put(first, last: SizeInt);
  begin
    if last <= first then Exit;
    if n >= Length(Result) then SetLength(Result, 2 * n + 8);
    Result[n].First := first; Result[n].Len := last - first;
    Inc(n);
  end;

begin
  Result := nil;
  n := 0;
  k := 0;
  for i := 0 to High(r) do begin
    p := r[i].First; e := p + r[i].Len;
    { both in order; a region may go past the run's end into the next }
    while (k <= High(f)) and (f[k].First + f[k].Len <= p) do Inc(k);
    while (k <= High(f)) and (f[k].First < e) do begin
      if IsX86Filter(f[k]) then begin
        Put(p, f[k].First);
        p := f[k].First + f[k].Len;
      end;
      if f[k].First + f[k].Len > e then Break;
      Inc(k);
    end;
    Put(p, e);
  end;
  SetLength(Result, n);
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

{ Whether every block of d looks already compressed (a JPEG, an archive in
  the installer): unpacking it would only give the model more of what it
  cannot make smaller. }
function AllCompressed(const d: TBytes): Boolean;
var q, n: SizeInt;
begin
  q := 0;
  while q < Length(d) do begin
    n := Length(d) - q;
    if n > STORE_BLOCK then n := STORE_BLOCK;
    if not LooksCompressed(d, q, n) then Exit(False);
    Inc(q, n);
  end;
  Result := True;
end;

{ Whether d starts as an executable: its code gets E8/E9, and its tables
  their filters }
function IsExe(const d: TBytes): Boolean;
begin
  Result := (Length(d) >= 64) and
    (((d[0] = $4D) and (d[1] = $5A)) or
     ((d[0] = $7F) and (d[1] = $45) and (d[2] = $4C) and (d[3] = $46)));
end;

type
  { a deflate stream the payload holds unpacked }
  TDeflSeg = record
    Pos, Len: SizeInt;     { in the file }
    PLen: SizeInt;         { Plain's length, also once it is let go }
    Plain, Recipe: TBytes;
    Exe, Taken: Boolean;
  end;

  TDeflRun = class
    a: TBytes;
    lower, limit: array of SizeInt;   { the bytes a stream may take: from, to }
    skip: array of Boolean;       { past DEFL_TOTAL, or expands too much }
    found: TDeflFounds;
    first: array of SizeInt;      { each batch's first stream, and the end }
    segs: array of TDeflSeg;
    procedure Batch(k: SizeInt);
  end;

procedure TDeflRun.Batch(k: SizeInt);
var
  i, p, n, used: SizeInt;
  ctx: TPeaDefl;
  held, rec: TBytes;
  framing: TStreamFraming;
begin
  ctx := TPeaDefl.Create(DEFL_TOTAL);
  try
    for i := first[k] to first[k + 1] - 1 do begin
      if skip[i] then Continue;
      p := found[i].Pos;
      n := found[i].Len;
      framing := sfRaw;
      { inside a zlib stream: its header, and its Adler-32 when it is right }
      if (p - 2 >= lower[i]) and IsZlibHeader(a, p - 2) and ((i = 0) or (found[i - 1].Pos + found[i - 1].Len + 4 <= p - 2)) then begin
        framing := sfZlib;
        Dec(p, 2);
        Inc(n, 6);
        if n > limit[i] - p then n := limit[i] - p;
      end;
      if not ctx.Analyze(a, p, n, framing, held, rec, used) then Continue;
      if (used < DEFL_MIN) or (Length(held) = 0) or
         (QWord(Length(held)) > QWord(DEFL_EXPAND) * QWord(used)) then Continue;
      { corrections that eat what the model would gain }
      if Length(rec) > used div 8 then Continue;
      if AllCompressed(held) then Continue;
      with segs[i] do begin
        Pos := p; Len := used;
        Plain := held; Recipe := rec;
        PLen := Length(held);
        Exe := IsExe(held);
        Taken := True;
      end;
    end;
  finally
    ctx.Free;
  end;
end;

type
  TSegE = record
    Kind: Integer;
    Pos, Len: SizeInt;     { in the file }
    Stream: SizeInt;       { SEG_UPX, SEG_DEFLATE: index in the streams }
  end;

function Encode(const original: TBytes; out st: TCodecStats; checked: Boolean; mode: TCodecMode; out modelData: TBytes): TBytes;
var
  { the original, with its swapped regions put right }
  a: TBytes;
  swaps: TSwapRegions;
  budget: QWord;
  ss: TUpxStreams;
  dr: TDeflRun;
  ds: array of TDeflSeg;
  nds, nextDs: SizeInt;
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
  const X86_MIN = 32;
  var i, j, k, n, lo, hi: SizeInt; dp: SizeInt; inner: TFilters;
  begin
    filters := nil;
    n := 0;
    found := FindFilters(a);
    dp := 0; k := 0;
    for i := 0 to nseg - 1 do begin
      if segs[i].Kind = SEG_STORE then Continue;
      if segs[i].Kind = SEG_UPX then begin Inc(dp, ss[segs[i].Stream].ULen); Continue; end;
      if segs[i].Kind = SEG_DEFLATE then begin
        { an executable in the installer: its own tables (its ARM64 code
          aside: that filter goes with the ARM64 model) }
        if ds[segs[i].Stream].Exe then begin
          inner := FindFilters(ds[segs[i].Stream].Plain);
          for j := 0 to High(inner) do begin
            if inner[j].W = FILTER_ARM64 then Continue;
            if n >= Length(filters) then SetLength(filters, 2 * n + 8);
            filters[n] := inner[j];
            Inc(filters[n].First, dp);
            Inc(n);
          end;
        end;
        Inc(dp, ds[segs[i].Stream].PLen);
        Continue;
      end;
      { a table counts whole or not at all; of x86 code, the part that is here }
      while (k <= High(found)) and (found[k].First < segs[i].Pos + segs[i].Len) do begin
        lo := found[k].First; hi := lo + found[k].Len;
        if IsX86Filter(found[k]) then begin
          if lo < segs[i].Pos then lo := segs[i].Pos;
          if hi > segs[i].Pos + segs[i].Len then hi := segs[i].Pos + segs[i].Len;
        end;
        if (lo >= segs[i].Pos) and (hi <= segs[i].Pos + segs[i].Len) and (hi - lo >= X86_MIN) then begin
          if n >= Length(filters) then SetLength(filters, 2 * n + 8);
          filters[n] := found[k];
          filters[n].First := dp + (lo - segs[i].Pos);
          filters[n].Len := hi - lo;
          Inc(n);
        end;
        { it goes on in the next segment }
        if found[k].First + found[k].Len > segs[i].Pos + segs[i].Len then Break;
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
    if (kind <> SEG_UPX) and (kind <> SEG_DEFLATE) and (nseg > 0) and (segs[nseg - 1].Kind = kind) and
       (segs[nseg - 1].Pos + segs[nseg - 1].Len = p) then begin
      Inc(segs[nseg - 1].Len, len);
      Exit;
    end;
    if nseg >= Length(segs) then SetLength(segs, 2 * nseg + 16);
    segs[nseg].Kind := kind; segs[nseg].Pos := p; segs[nseg].Len := len; segs[nseg].Stream := stream;
    Inc(nseg);
  end;

  { the bytes a[p..p+len) outside the streams, block by block }
  procedure AddPlain(p, len: SizeInt);
  var q, n: SizeInt;
  begin
    q := p;
    while q < p + len do begin
      n := p + len - q;
      if n > STORE_BLOCK then n := STORE_BLOCK;
      if (mode = cmPrepareData) or LooksCompressed(a, q, n) then AddSeg(SEG_STORE, q, n, -1) else AddSeg(SEG_RAW, q, n, -1);
      Inc(q, n);
    end;
  end;

  { the same, with the deflate streams there }
  procedure AddBytes(p, len: SizeInt);
  var q: SizeInt;
  begin
    q := p;
    while (nextDs < nds) and (ds[nextDs].Pos < p + len) do begin
      AddPlain(q, ds[nextDs].Pos - q);
      AddSeg(SEG_DEFLATE, ds[nextDs].Pos, ds[nextDs].Len, nextDs);
      q := ds[nextDs].Pos + ds[nextDs].Len;
      Inc(nextDs);
    end;
    AddPlain(q, p + len - q);
  end;

  { the bound on what the streams hold unpacked, all together: what a
    decoder takes (its data at most 64 times the file and 1 MiB) and, in a
    prepared payload, PREP_* }
  function StreamBudget: QWord;
  var n: QWord;
  begin
    n := Length(a);
    Result := 63 * n + 1024 * 1024;
    if mode < cmPrepare then Exit;
    if n >= PREP_TOTAL then Exit(0);
    if Result > PREP_TIMES * n + PREP_MORE then Result := PREP_TIMES * n + PREP_MORE;
    if Result > PREP_TOTAL - n then Result := PREP_TOTAL - n;
  end;

  { the UPX streams past the budget left packed; budget: what remains }
  procedure LimitUpx;
  var i, n: SizeInt;
  begin
    budget := StreamBudget;
    n := 0;
    for i := 0 to High(ss) do
      if QWord(ss[i].ULen) <= budget then begin
        Dec(budget, QWord(ss[i].ULen));
        if n < i then ss[n] := ss[i];
        Inc(n);
      end;
    SetLength(ss, n);
  end;

  { the deflate streams outside UPX's that a recipe writes again, into ds }
  procedure FindDs;
  var i, k, p, cnt, lim, nb: SizeInt; held, total, most: QWord;
  begin
    ds := nil; nds := 0; nextDs := 0;
    dr := TDeflRun.Create;
    try
      cnt := 0; p := 0;
      for i := 0 to Length(ss) do begin
        if i < Length(ss) then lim := ss[i].Pos else lim := Length(a);
        k := cnt;
        if lim > p then FindDeflate(a, p, lim - p, dr.found, cnt);
        if cnt > Length(dr.limit) then begin
          SetLength(dr.limit, 2 * cnt + 16);
          SetLength(dr.lower, 2 * cnt + 16);
        end;
        while k < cnt do begin dr.lower[k] := p; dr.limit[k] := lim; Inc(k); end;
        if i < Length(ss) then p := ss[i].Pos + ss[i].CLen;
      end;
      if cnt = 0 then Exit;
      dr.a := a;
      SetLength(dr.segs, cnt);
      SetLength(dr.first, cnt + 1);
      SetLength(dr.skip, cnt);
      { the bound on what is held, before anything is }
      total := 0;
      most := DEFL_TOTAL;
      if most > budget then most := budget;
      for i := 0 to cnt - 1 do
        if (dr.found[i].Plain > QWord(DEFL_EXPAND) * QWord(dr.found[i].Len)) or
           (total + dr.found[i].Plain > most) then dr.skip[i] := True
        else Inc(total, dr.found[i].Plain);
      nb := 0; held := 0; k := 0;
      for i := 0 to cnt - 1 do begin
        if (i = 0) or (i - k >= DEFL_BATCH) or (held >= DEFL_BATCH_BYTES) then begin
          dr.first[nb] := i; Inc(nb);
          k := i; held := 0;
        end;
        if not dr.skip[i] then Inc(held, dr.found[i].Plain);
      end;
      dr.first[nb] := cnt;
      ParallelFor(nb, @dr.Batch);
      SetLength(ds, cnt);
      p := 0;
      for i := 0 to cnt - 1 do
        if dr.segs[i].Taken and (dr.segs[i].Pos >= p) then begin
          ds[nds] := dr.segs[i];
          p := ds[nds].Pos + ds[nds].Len;
          Inc(st.DeflStreams);
          Inc(st.DeflBytes, ds[nds].Len);
          Inc(st.DeflPlain, Length(ds[nds].Plain));
          Inc(st.DeflRecipes, Length(ds[nds].Recipe));
          Inc(nds);
        end;
    finally
      dr.Free;
    end;
  end;

begin
  st := Default(TCodecStats);
  Result := nil;
  a := original;
  swaps := FindSwapped(a);
  if swaps <> nil then begin
    a := Copy(original);
    for i := 0 to High(swaps) do SwapPairs(a, swaps[i].First, swaps[i].Len);
  end;
  ss := UpxFindStreams(a);
  LimitUpx;
  FindDs;
  if (mode = cmPrepareData) and (ss = nil) and (nds = 0) then Exit;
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
  b.PutVar(nseg + Length(swaps));
  pos := 0;
  for i := 0 to High(swaps) do begin
    b.Put(SEG_SWAP); b.PutVar(swaps[i].First - pos); b.PutVar(swaps[i].Len);
    pos := swaps[i].First + swaps[i].Len;
  end;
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
      SEG_DEFLATE:
        with ds[segs[i].Stream] do begin
          b.Put(SEG_DEFLATE);
          if Exe then b.Put(0) else b.Put(FLAG_NO_E8);
          b.PutVar(Len); b.PutVar(Length(Plain)); b.PutVar(Length(Recipe));
          b.PutBytes(Recipe, 0, Length(Recipe));
        end;
    end;
  { the data for the model, with the runs E8/E9 goes over; its room at once,
    and each stream's bytes let go when copied, so as not to hold them twice }
  nodes := nil;
  pos := 0;
  for i := 0 to nseg - 1 do
    case segs[i].Kind of
      SEG_RAW: Inc(pos, segs[i].Len);
      SEG_UPX: Inc(pos, SizeInt(ss[segs[i].Stream].ULen));
      SEG_DEFLATE: Inc(pos, ds[segs[i].Stream].PLen);
    end;
  SetLength(data.d, pos);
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
      SEG_DEFLATE:
        with ds[segs[i].Stream] do begin
          AddRun(nodes, data.n, Length(Plain), Exe);
          data.PutBytes(Plain, 0, Length(Plain));
          { an executable's are for MapFilters yet }
          if not Exe then Plain := nil;
        end;
    end;
  MapFilters;
  ds := nil;
  if data.n > CmBlockTarget then modelByte := MODEL_CM_BLOCKS else modelByte := MODEL_CM;
  if mode = cmFast then Inc(modelByte, MODEL_LZMA - MODEL_CM);
  if mode >= cmPrepare then modelByte := MODEL_NONE;
  if filters <> nil then modelByte := modelByte or MODEL_FILTERED;
  { ARM64 code and nothing else, with its sections found: the ARM64 model }
  arm := False;
  if Arm64Only(a) then
    for i2 := 0 to High(filters) do
      if filters[i2].W = FILTER_ARM64 then arm := True;
  ver := CM_V3;
  if arm then begin ver := CM_V3A64; modelByte := modelByte or MODEL_ARM64; end;
  if mode = cmModel then begin
    modelByte := modelByte or MODEL_V3;
    if not arm and X86Code32(a) then begin ver := CM_V3X86; modelByte := modelByte or MODEL_X86; end;
  end;
  if mode = cmFast then
    if arm then ver := CM_LZMA_A64 else ver := CM_LZMA;
  b.Put(modelByte or MODEL_V2);
  b.PutVar(data.n);
  if filters <> nil then PutFilters;
  { the stored bytes }
  for i := 0 to nseg - 1 do
    if segs[i].Kind = SEG_STORE then b.PutBytes(a, segs[i].Pos, segs[i].Len);
  for i := 0 to High(filters) do FilterForward(data.d, filters[i]);
  if not arm then E8E9Runs(data.d, OutsideX86(nodes, filters), True);
  if mode >= cmPrepare then begin
    i := (DATA_ALIGN - (HEADER_SIZE + b.n + 1) mod DATA_ALIGN) mod DATA_ALIGN;
    b.Put(i);
    while i > 0 do begin b.Put(0); Dec(i); end;
    b.PutBytes(data.d, 0, data.n);
  end else if data.n > 0 then begin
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
      else cm := CmCompressOne(data.d, 0, data.n, ver);
      b.PutBytes(cm, 0, Length(cm));
    end;
  end;
  SetLength(data.d, data.n);
  modelData := data.d;
  SetLength(b.d, b.n);
  Result := b.d;
end;

function CodecEncode(const a: TBytes; out st: TCodecStats; mode: TCodecMode): TBytes;
var md: TBytes;
begin
  Result := Encode(a, st, False, mode, md);
end;

function CodecEncodeChecked(const a: TBytes; out st: TCodecStats; out modelData: TBytes; mode: TCodecMode): TBytes;
begin
  Result := Encode(a, st, True, mode, modelData);
end;

type
  TSeg = record
    Kind, Method, Level, Props, Flags: Integer;
    CLen, ULen: QWord;
    RPos, RLen: SizeInt;     { SEG_DEFLATE: its recipe, in the payload }
  end;

type
  TRepackRun = class
    seg: array of TSeg;
    dpos, opos: array of SizeInt;
    bad: array of Boolean;
    n: SizeInt;
    c, data, outp: TBytes;
    procedure One(k: SizeInt);
  end;

procedure TRepackRun.One(k: SizeInt);
var re: TBytes; ctx: TPeaDefl;
begin
  re := nil;
  with seg[k] do
    if Kind = SEG_DEFLATE then begin
      ctx := TPeaDefl.Create(DEFL_TOTAL);
      try
        try
          if not ctx.Rebuild(Copy(data, dpos[k], SizeInt(ULen)), Copy(c, RPos, RLen), re) or
             (QWord(Length(re)) <> CLen) then
            bad[k] := True
          else
            Move(re[0], outp[opos[k]], Length(re));
        except
          on EOutOfMemory do raise;
          on Exception do bad[k] := True;
        end;
      finally
        ctx.Free;
      end;
    end else if not UpxPack(Method, Level, Props, @data[dpos[k]], ULen, re) or (QWord(Length(re)) <> CLen) then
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
  filtered, arm, v3, code32: Boolean;
  ver: Integer;
  filters: TFilters;
  fend: QWord;
  bsize, nblk, k: SizeInt;
  bv, bl: QWord;
  bpos, blen: array of SizeInt;
  dtotal: QWord;
  swaps: TSwapRegions;
  nsw: SizeInt;
  swEnd: QWord;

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
  swaps := nil; nsw := 0; swEnd := 0; dtotal := 0;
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
      SEG_DEFLATE:
        begin
          segs[i].Flags := Get;
          if segs[i].Flags > FLAG_NO_E8 then raise ECodec.Create('damaged: unknown segment flags');
          segs[i].CLen := GetVar;
          segs[i].ULen := GetVar;
          bv := GetVar;
          if (segs[i].ULen = 0) or (segs[i].CLen = 0) then raise ECodec.Create('damaged: an empty stream');
          if (segs[i].CLen > cap) or (segs[i].ULen > DEFL_EXPAND * segs[i].CLen) then
            raise ECodec.Create('damaged: a deflate stream longer than it can be');
          Inc(dtotal, segs[i].ULen);
          if dtotal > DEFL_TOTAL then raise ECodec.Create('damaged: more deflate contents than a .pea holds');
          if (bv = 0) or (bv > QWord(Length(c) - p)) then raise ECodec.Create('damaged: the payload ends early');
          segs[i].RPos := p;
          segs[i].RLen := SizeInt(bv);
          if TPeaDefl.TooNew(c[p]) then
            raise ECodec.Create('a deflate stream''s recipe of a later PEA (version ' + IntToStr(c[p]) + ')');
          Inc(p, segs[i].RLen);
        end;
      SEG_SWAP:
        begin
          bv := GetVar;
          bl := GetVar;
          if (bv > cap) or (bl = 0) or (bl > cap) or Odd(bl) or (swEnd + bv + bl > cap) then
            raise ECodec.Create('damaged: a swapped region');
          if nsw >= Length(swaps) then SetLength(swaps, 2 * nsw + 4);
          swaps[nsw].First := SizeInt(swEnd + bv);
          swaps[nsw].Len := SizeInt(bl);
          Inc(nsw);
          swEnd := swEnd + bv + bl;
        end;
    else
      raise ECodec.Create('an unknown segment kind (' + IntToStr(segs[i].Kind) + '): damaged, or of a later PEA');
    end;
    if (segs[i].CLen > cap) or (total + segs[i].CLen > cap) then
      raise ECodec.Create('damaged: longer than its declared size');
    Inc(total, segs[i].CLen);
  end;
  if swEnd > total then raise ECodec.Create('damaged: a swapped region past the end');
  model := Get;
  filtered := (model and MODEL_FILTERED) <> 0;
  if (model and MODEL_V2) <> 0 then ver := CM_V2 else ver := CM_V1;
  arm := (model and MODEL_ARM64) <> 0;
  if arm then begin
    if ver <> CM_V2 then raise ECodec.Create('damaged: an unknown model');
    ver := CM_V2A64;
  end;
  v3 := (model and MODEL_V3) <> 0;
  code32 := (model and MODEL_X86) <> 0;
  model := model and not (MODEL_FILTERED or MODEL_V2 or MODEL_ARM64 or MODEL_V3 or MODEL_X86);
  if v3 or code32 then begin
    if not v3 or (ver = CM_V1) or (code32 and arm) or ((model <> MODEL_CM) and (model <> MODEL_CM_BLOCKS)) then
      raise ECodec.Create('damaged: an unknown model');
    if arm then ver := CM_V3A64 else if code32 then ver := CM_V3X86 else ver := CM_V3;
  end;
  if (model = MODEL_LZMA) or (model = MODEL_LZMA_BLOCKS) then begin
    if ver = CM_V1 then raise ECodec.Create('damaged: an unknown model');
    if arm then ver := CM_LZMA_A64 else ver := CM_LZMA;
    Dec(model, MODEL_LZMA - MODEL_CM);
  end else if model = MODEL_NONE then begin
    if ver = CM_V1 then raise ECodec.Create('damaged: an unknown model');
  end else if (model <> MODEL_CM) and (model <> MODEL_CM_BLOCKS) then raise ECodec.Create('damaged: an unknown model');
  dlen := GetVar;
  { the bound first: the lengths' sum may pass a QWord }
  if dlen > cap * 64 + 1024 * 1024 then raise ECodec.Create('damaged: the data length');
  dsum := 0;
  for i := 0 to nseg - 1 do
    if segs[i].Kind <> SEG_STORE then begin
      if segs[i].ULen > dlen - dsum then raise ECodec.Create('damaged: the data length');
      Inc(dsum, segs[i].ULen);
    end;
  if dlen <> dsum then raise ECodec.Create('damaged: the data length');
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
  if model = MODEL_NONE then begin
    { read, never taken from modelData: there is nothing slow to spare }
    k := Get;
    if k >= DATA_ALIGN then raise ECodec.Create('damaged: the padding');
    while k > 0 do begin
      if Get <> 0 then raise ECodec.Create('damaged: the padding');
      Dec(k);
    end;
    if QWord(Length(c) - p) <> dlen then raise ECodec.Create('damaged: the data length');
    data := Copy(c, p, Length(c) - p);
  end else if model = MODEL_CM then begin
    if useKnown then begin
      if QWord(Length(known)) <> dlen then raise ECodec.Create('the checked data is not the stream''s length');
      data := Copy(known);
    end else
      data := CmDecompressOne(c, p, Length(c) - p, dlen, ver);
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
  if not arm then E8E9Runs(data, OutsideX86(nodes, filters), False);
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
      if segs[i].Kind = SEG_SWAP then Continue;
      if segs[i].Kind = SEG_STORE then begin
        if segs[i].CLen > 0 then Move(c[sp], Result[o], segs[i].CLen);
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
    rp.c := c;
    rp.data := data;
    rp.outp := Result;
    ParallelFor(rp.n, @rp.One);
    for i := 0 to rp.n - 1 do
      if rp.bad[i] then raise ECodec.Create('damaged: a stream does not pack to its size');
    for i := 0 to nsw - 1 do SwapPairs(Result, swaps[i].First, swaps[i].Len);
  finally
    rp.Free;
  end;
end;

function CodecIsPrepared(const c: TBytes; first: SizeInt): Boolean;
var p, i, n, len: QWord; kind, k: Integer; ok: Boolean;

  function Get: Byte;
  begin
    Result := 0;
    if p >= QWord(Length(c)) then begin ok := False; Exit; end;
    Result := c[SizeInt(p)];
    Inc(p);
  end;

  function GetVar: QWord;
  var sh: Integer; b: Byte;
  begin
    Result := 0; sh := 0;
    repeat
      b := Get;
      if sh > 56 then ok := False;
      if not ok then Exit(0);
      Result := Result or (QWord(b and $7F) shl sh);
      Inc(sh, 7);
    until (b and $80) = 0;
  end;

begin
  Result := False;
  ok := True;
  p := QWord(first);
  n := GetVar;
  i := 0;
  while ok and (i < n) do begin
    kind := Get;
    case kind of
      SEG_RAW, SEG_STORE: GetVar;
      SEG_UPX: begin for k := 1 to 4 do Get; GetVar; GetVar; end;
      SEG_DEFLATE:
        begin
          Get; GetVar; GetVar;
          len := GetVar;
          if len > QWord(Length(c)) - p then Exit;
          p := p + len;
        end;
      SEG_SWAP: begin GetVar; GetVar; end;
    else
      Exit;
    end;
    Inc(i);
  end;
  k := Get;
  Result := ok and (k and not (MODEL_FILTERED or MODEL_V2 or MODEL_ARM64) = MODEL_NONE);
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
