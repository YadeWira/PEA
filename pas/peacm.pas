{ peacm - PEA's model for the bytes of an executable: a binary context
  mixing compressor with a carryless arithmetic coder.

  Integer arithmetic only, so a stream is the same bytes on every platform
  and with every compiler setting.

  Per bit, predictions from:
    - order 0 and 1 (direct tables), orders 2, 3, 4, 6 (hashed tables);
    - two sparse contexts;
    - three x86 contexts from peax86, which follows the instructions: the
      part of the instruction the byte is in with its opcode (and ModRM),
      the opcode with the two instructions' opcodes before it, and the
      opcode and position with the byte before;
    - a match model: the longest earlier occurrence of the last 6 bytes,
      and the bit that followed it;
  mixed by a small neural network whose weights are chosen by the bits
  of the byte seen so far and the part of the instruction, then refined by two APM stages.

  Each counter is a probability in 22 bits with a hit count in 10: it
  adapts fast while young (2/3, 2/5, ...) and then at about 1/limit; the
  hashed contexts adapt fastest (executables change a lot from one part
  to the next).

  That is versions 1 and 2, which open the files of PEA 0.0.1 to 0.6.0;
  version 3 is in C, in peacmx.c, and this unit is its door too.

  SPDX-License-Identifier: MIT }
unit peacm;

{$mode objfpc}{$H+}{$pointermath on}{$inline on}{$R-}{$Q-}

interface

uses SysUtils, peax86;

{ The CM stream of src[first..first+len). }
const
  { the model's versions: 1 is 0.0.1's and 0.1.0's, kept to open their
    files; 2 has more contexts and is what is written. A stream says
    nothing about its version: the payload's model byte does. }
  CM_V1 = 1;
  CM_V2 = 2;
  { version 2 for ARM64 code as peafilter writes it (opcode byte first):
    contexts by the 4-byte instruction in place of the x86 ones }
  CM_V2A64 = 3;
  { version 3 (peacmx.c), what is written since 0.7.0: for x86-64 code, for
    32-bit x86 code, for ARM64 code }
  CM_V3 = 4;
  CM_V3X86 = 5;
  CM_V3A64 = 6;

function CmCompress(const src: TBytes; first, len: SizeInt; ver: Integer): TBytes;

{ outLen bytes from the CM stream c[first..first+clen). Past its end the
  stream reads as zeros: a damaged stream gives other bytes, never a fault;
  the layer above checks size and hash. }
function CmDecompress(const c: TBytes; first, clen: SizeInt; outLen: SizeInt; ver: Integer): TBytes;

{ A CM stream on its way from the encoder to a checker on another thread:
  chunks that never move, and the count of bytes the encoder has handed
  over so far. }
const
  PIPE_CHUNK_BITS = 16;
type
  TCmPipe = record
    chunks: array of PByte;    { allocated as the encoder needs them }
    count: SizeInt;            { bytes handed over (after a write barrier) }
    done: Boolean;             { the encoder has finished: count is final }
    ev: PRTLEvent;             { set at each hand-over and at the end }
    written: SizeInt;          { the encoder's own count }
    ver: Integer;              { CM_*, for both ends }
  end;

{ The CM stream of src[first..first+len) into pipe (CmPipeInit first);
  handed over every few KiB and at the end. }
procedure CmCompressPipe(const src: TBytes; first, len: SizeInt; var pipe: TCmPipe);

{ The checker: decodes the stream as it arrives, exactly as CmDecompress
  would decode the finished one, and compares each byte with
  expect[0..outLen). True when all are the same; False at the first that
  is not. }
function CmDecodeCheck(var pipe: TCmPipe; outLen: SizeInt; expect: PByte): Boolean;

procedure CmPipeInit(var pipe: TCmPipe; len: SizeInt; ver: Integer);
procedure CmPipeDone(var pipe: TCmPipe);
{ the stream, once the encoder has finished }
function CmPipeBytes(const pipe: TCmPipe): TBytes;

{ The E8/E9 transform for x86 code: in each E8 or E9 followed by a 32-bit
  displacement whose top byte is 00 or FF, the low 24 bits become an
  absolute address (displacement + position). Forward reverses Backward. }
procedure E8E9Encode(var b: TBytes; first, len: SizeInt);
procedure E8E9Decode(var b: TBytes; first, len: SizeInt);

{ The x86 code filter (peacmx.c) over b[first..first+len): calls, jumps and,
  in 64-bit code, operands relative to RIP get addresses (from positions in
  b), and every 32-bit field its high byte first. }
procedure X86Filter(var b: TBytes; first, len: SizeInt; code32, back: Boolean);

implementation

{ ------------------------------------------------------ version 3 (in C) }

{$L peacmx.o}
type
  TCmxRefill = function(ctx: Pointer; out p: PByte): SizeUInt; cdecl;

function pea_cmx_size(n: SizeUInt): SizeUInt; cdecl; external;
function pea_cmx_init(mem: Pointer; n: SizeUInt; arch: LongInt): Pointer; cdecl; external;
function pea_cmx_encode(m: Pointer; h: PByte; cnt: SizeUInt; last: LongInt; outp: PByte): SizeUInt; cdecl; external;
procedure pea_cmx_open(m: Pointer; refill: TCmxRefill; ctx: Pointer); cdecl; external;
function pea_cmx_decode(m: Pointer; h: PByte; check: LongInt): LongInt; cdecl; external;
procedure pea_x86_filter(b: PByte; n: SizeUInt; base: LongWord; m32, back: LongInt); cdecl; external;

const
  { bytes coded at a time, and the room their stream may take }
  CMX_STEP = 4096;
  CMX_ROOM = CMX_STEP * 12 + 16;

procedure X86Filter(var b: TBytes; first, len: SizeInt; code32, back: Boolean);
begin
  if len > 0 then pea_x86_filter(@b[first], len, LongWord(first and $FFFFFFFF), Ord(code32), Ord(back));
end;

{ a stream in memory, given whole }
type
  TCmxBytes = record
    p: PByte;
    n: SizeUInt;
  end;
  PCmxBytes = ^TCmxBytes;

function RefillBytes(ctx: Pointer; out p: PByte): SizeUInt; cdecl;
begin
  p := PCmxBytes(ctx)^.p;
  Result := PCmxBytes(ctx)^.n;
  PCmxBytes(ctx)^.n := 0;
end;

function CmxCompress(const src: TBytes; first, len: SizeInt; ver: Integer): TBytes;
var mem, m: Pointer; i, k, n: SizeInt;
begin
  Result := nil;
  if len = 0 then Exit;
  GetMem(mem, pea_cmx_size(len));
  if mem = nil then raise EOutOfMemory.Create('no memory for the model');
  try
    m := pea_cmx_init(mem, len, ver - CM_V3);
    SetLength(Result, len div 2 + CMX_ROOM);
    i := 0; n := 0;
    while i < len do begin
      k := len - i;
      if k > CMX_STEP then k := CMX_STEP;
      if Length(Result) - n < CMX_ROOM then SetLength(Result, Length(Result) + Length(Result) div 2 + CMX_ROOM);
      Inc(n, pea_cmx_encode(m, @src[first], k, Ord(i + k = len), @Result[n]));
      Inc(i, k);
    end;
    SetLength(Result, n);
  finally
    FreeMem(mem);
  end;
end;

function CmxDecompress(const c: TBytes; first, clen, outLen: SizeInt; ver: Integer): TBytes;
var mem, m: Pointer; s: TCmxBytes;
begin
  Result := nil;
  SetLength(Result, outLen);
  if outLen = 0 then Exit;
  GetMem(mem, pea_cmx_size(outLen));
  if mem = nil then raise EOutOfMemory.Create('no memory for the model');
  try
    m := pea_cmx_init(mem, outLen, ver - CM_V3);
    s.p := nil; s.n := 0;
    if clen > 0 then begin s.p := @c[first]; s.n := clen; end;
    pea_cmx_open(m, @RefillBytes, @s);
    { a stream that ends too soon leaves the rest as zeros }
    pea_cmx_decode(m, @Result[0], 0);
  finally
    FreeMem(mem);
  end;
end;

{ ------------------------------------------------------------ squash/stretch }

const
  SQ: array[0..32] of Integer = (1, 2, 3, 6, 10, 16, 27, 45, 73, 120, 194, 310, 488, 747, 1101,
    1546, 2047, 2549, 2994, 3348, 3607, 3785, 3901, 3975, 4022, 4050, 4068, 4079, 4085, 4089,
    4092, 4093, 4094);

var
  StretchTab: array[0..4095] of SmallInt;

{ ln(p / (1 - p)) to probability: d in -2047..2047 -> p in 0..4095 }
function Squash(d: Integer): Integer; inline;
var w: Integer;
begin
  if d > 2047 then Exit(4095);
  if d < -2047 then Exit(0);
  d := d + 2048;         { 1..4095: the same low 7 bits, no signed shift }
  w := d and 127;
  d := d shr 7;
  Result := (SQ[d] * (128 - w) + SQ[d + 1] * w + 64) shr 7;
end;

function Stretch(p: Integer): Integer; inline;
begin
  Result := StretchTab[p];
end;

procedure InitTables;
var x, y, pi: Integer;
begin
  pi := 0;
  for x := -2047 to 2047 do begin
    y := Squash(x);
    while pi <= y do begin
      StretchTab[pi] := x;
      Inc(pi);
    end;
  end;
  while pi < 4096 do begin
    StretchTab[pi] := 2047;
    Inc(pi);
  end;
end;

{ --------------------------------------------------------------- counters }

var
  DT: array[0..1023] of Integer;   { 16384 / (n + n + 3) }

type
  { probability in the top 22 bits, count in the low 10 }
  PCounter = ^LongWord;

function CounterP(c: LongWord): Integer; inline;
begin
  Result := c shr 20;   { 12 bits }
end;

{ Step by step on purpose: in FPC 3.2 a LongWord(...) cast around the whole
  expression makes it evaluate the Int64 arithmetic inside in 32 bits. }
procedure CounterUpdate(var c: LongWord; y, limit: Integer); inline;
var n: Integer; p, delta, v: Int64;
begin
  n := c and 1023;
  p := c shr 10;
  if n < limit then Inc(c);
  delta := ((Int64(y) shl 22) - p) div 8;
  delta := delta * DT[n];
  delta := delta and (not Int64(1023));
  v := c;
  v := v + delta;
  c := LongWord(v);
end;

{ ------------------------------------------------------------------ model }

const
  { mixer inputs: orders 0-1, the hashed ones, match, bias }
  NIN1 = 14;
  NIN2 = 19;
  NIN_MAX = NIN2;
  HBITS_MIN = 16;              { hashed tables: 2^hbits counters each, in buckets of 16; }
  { hbits follows the data's size (both sides know it) }
  HBITS_MAX1 = 22;
  HBITS_MAX2 = 21;
  { version 1: orders 2, 3, 4, 6, sparse 1, sparse 2, three x86.
    version 2: orders 2, 3, 4, 12, sparse 1, three x86, one more sparse, one
    with the instructions before, and four by the position in a record }
  NHASH1 = 9;
  NHASH2 = 14;
  NHASH_MAX = NHASH2;
  MMBITS = 20;                 { match model hash table }
  MINLEN = 6;
  LR = 7;                      { mixer learning rate (shift) }

type
  TModel = record
    ver, nh, nin: Integer;     { version, hashed tables, mixer inputs }
    c0: LongWord;              { 1 + the bits of the current byte so far }
    c4: LongWord;              { the last 4 bytes }
    c8: LongWord;              { the 4 before them }
    bitPos: Integer;
    hist: TBytes;              { the bytes coded so far }
    pos: SizeInt;
    { tables }
    t0: array of LongWord;     { order 0: 256 }
    t1: array of LongWord;     { order 1: 65536 }
    thMem: array of LongWord;  { the hashed tables' memory }
    th: PLongWord;             { hashed: nh * 2^hbits, from a 64-byte boundary }
    hbits: Integer;
    hh: array[0..NHASH_MAX - 1] of LongWord;   { this byte's context hashes }
    bk: array[0..NHASH_MAX - 1] of SizeInt;    { this nibble's bucket in each table }
    idx: array[0..NHASH_MAX + 1] of PCounter;  { the counters used for this bit }
    { x86 context }
    x86: TX86;
    { ARM64 (CM_V2A64): the instruction so far and the one before, the
      first byte at the high end }
    armCur, armW1: LongWord;
    { match model }
    mmTab: array of LongWord;
    mmPtr: SizeInt;
    mmLen: Integer;
    mmBit: Integer;
    mmSM: array of LongWord;   { by (length bucket, expected bit) }
    mmIdx: Integer;
    { mixer }
    w: array of Integer;       { sets of nin weights }
    x: array[0..NIN_MAX - 1] of Integer;
    wSet: Integer;
    w2: array of Integer;      { the second mixer: by the byte before and the bit's position }
    wSet2: Integer;
    prA, prB: Integer;         { each mixer's own output, for its training }
    pr0: Integer;              { mixer output }
    { APMs }
    a1, a2: array of Word;
    a1i, a2i: Integer;
    pr: Integer;               { final, 12 bits }
  end;

procedure ModelInit(var m: TModel; size: SizeInt; ver: Integer);
var i, hmax: Integer;
begin
  m := Default(TModel);
  m.ver := ver;
  if ver = CM_V1 then begin
    m.nh := NHASH1; m.nin := NIN1; hmax := HBITS_MAX1;
  end else begin
    m.nh := NHASH2; m.nin := NIN2; hmax := HBITS_MAX2;
  end;
  m.c0 := 1;
  SetLength(m.hist, size + 8);
  SetLength(m.t0, 256 * 1);
  SetLength(m.t1, 65536);
  { about two counters per bit of data: a small file needs small tables }
  m.hbits := HBITS_MIN;
  while (m.hbits < hmax) and ((Int64(1) shl m.hbits) < Int64(size) * 2) do Inc(m.hbits);
  { a bucket is 64 bytes: aligned, it is one cache line }
  SetLength(m.thMem, (m.nh shl m.hbits) + 16);
  m.th := PLongWord(m.thMem);
  while (PtrUInt(m.th) and 63) <> 0 do Inc(m.th);
  for i := 0 to High(m.t0) do m.t0[i] := LongWord(1) shl 31;
  for i := 0 to High(m.t1) do m.t1[i] := LongWord(1) shl 31;
  for i := 0 to (m.nh shl m.hbits) - 1 do m.th[i] := LongWord(1) shl 31;
  SetLength(m.mmTab, 1 shl MMBITS);
  SetLength(m.mmSM, 64 * 2);
  for i := 0 to High(m.mmSM) do m.mmSM[i] := LongWord(1) shl 31;
  SetLength(m.w, XK_COUNT * 256 * m.nin);
  if ver = CM_V1 then SetLength(m.w2, 256 * 8 * m.nin)
  else SetLength(m.w2, XK_COUNT * 1024 * m.nin);
  X86Init(m.x86);
  for i := 0 to High(m.w) do m.w[i] := 1 shl 14;
  SetLength(m.a1, 256 * 33);
  SetLength(m.a2, 65536 * 33);
  for i := 0 to 256 * 33 - 1 do m.a1[i] := Squash(((i mod 33) - 16) * 128) * 16;
  for i := 0 to 65536 * 33 - 1 do m.a2[i] := Squash(((i mod 33) - 16) * 128) * 16;
  m.pr := 2048;
end;

function Min(a, b: Integer): Integer; inline;
begin
  if a < b then Result := a else Result := b;
end;

function Hash(a, b: LongWord): LongWord; inline;
begin
  { a is a seed or an earlier hash: mixed in after the multiply, so that
    constant seeds fold without overflow }
  Result := (b * LongWord($85EBCA77)) xor (a + LongWord($9E3779B1));
  Result := Result xor (Result shr 15);
  Result := Result * LongWord($C2B2AE3D);
  Result := Result xor (Result shr 13);
end;

{ at a byte boundary: the context hashes for the next byte }
procedure ModelByteContexts(var m: TModel);
var k, kx: LongWord; at4: LongWord; i: Integer; w2: LongWord;
begin
  w2 := 0;
  m.hh[0] := Hash(1, m.c4 and $FFFF);
  m.hh[1] := Hash(2, m.c4 and $FFFFFF);
  m.hh[2] := Hash(3, m.c4);
  m.hh[3] := Hash(Hash(4, m.c4), m.c8 and $FFFF);
  m.hh[4] := Hash(5, m.c4 and $FFFF00);         { sparse: bytes 2 and 3 back }
  m.hh[5] := Hash(6, m.c4 and $FF00FF00);       { sparse: bytes 2 and 4 back }
  { x86: the part of the instruction, the opcode, the field's byte; the
    opcodes before; the byte before }
  with m.x86 do begin
    k := LongWord(Kind) or (LongWord(Op and $3FF) shl 4) or (LongWord(Min(Rem, 7)) shl 14);
    if Kind >= XK_SIB then k := k or (LongWord(ModRM) shl 17);
    m.hh[6] := Hash(7, k);
    m.hh[7] := Hash(LongWord(Kind) or (LongWord(Op and $3FF) shl 4) or $80000000,
                    LongWord(PrevOp and $3FF) or (LongWord(PrevOp2 and $3FF) shl 10));
    m.hh[8] := Hash(LongWord(Kind) or (LongWord(Op and $3FF) shl 4) or (LongWord(Pos) shl 14) or $40000000,
                    m.c4 and $FF);
  end;
  if m.ver = CM_V2A64 then begin
    at4 := LongWord(m.pos and 3);
    { k: this instruction so far; kx, w2: the two before }
    case at4 of
      0: begin k := 0; kx := m.c4; w2 := m.c8; end;
      1: begin k := m.c4 shl 24; kx := (m.c4 shr 8) or (m.c8 shl 24); w2 := m.c8 shr 8; end;
      2: begin k := m.c4 shl 16; kx := (m.c4 shr 16) or (m.c8 shl 16); w2 := m.c8 shr 16; end;
    else begin k := m.c4 shl 8; kx := (m.c4 shr 24) or (m.c8 shl 8); w2 := m.c8 shr 24; end;
    end;
    m.armCur := k; m.armW1 := kx;
    m.hh[6] := Hash(Hash(51, k), at4);
    m.hh[7] := Hash(Hash(52, k), (kx and $FFE00000) or at4);
    m.hh[8] := Hash(Hash(53, kx), at4);
  end;
  if m.ver = CM_V1 then Exit;
  { version 2: order 6 and the second sparse context make way for the
    ones below }
  m.hh[3] := m.hh[6];
  m.hh[5] := m.hh[7];
  m.hh[6] := m.hh[8];
  at4 := LongWord(m.pos and 3);
  m.hh[7] := Hash(33, m.c4 and $E0E0E0);        { the last three bytes' kinds }
  { tables of 4- and 8-byte fields: the bytes one and two fields back, at
    this place }
  m.hh[8] := Hash(40, (m.c4 and $FF000000) or ((m.c8 shr 8) and $FF0000) or at4);
  m.hh[9] := Hash(34, (at4 shl 24) or (m.c4 and $FF000000) or (m.c8 and $FF0000));
  m.hh[10] := Hash(Hash(31, m.c4), m.c8);       { order 8 }
  m.hh[11] := Hash(43, m.c4 and $F0F0F0F0);
  if m.ver = CM_V2A64 then
    { the opcodes of the two instructions before }
    m.hh[12] := Hash(Hash(54, (kx and $FFE00000) or ((w2 and $FFE00000) shr 11)), k xor at4)
  else begin
    kx := LongWord(m.x86.PrevOp and $3FF) or (LongWord(m.x86.PrevOp2 and $3FF) shl 10);
    i := m.x86.Op and $3FF;
    m.hh[12] := Hash(Hash(38, kx), LongWord(m.x86.Kind) or (LongWord(i) shl 4) or ((m.c4 and $FF) shl 16));
  end;
  m.hh[13] := Hash(42, m.c4 and $FF000000);     { the fourth byte back }
end;

{ at bit 0 and bit 4: each table's bucket for this nibble. The bucket's
  first word is a check of the context; a bucket that holds another
  context is taken over, its counters reset. }
procedure ModelBuckets(var m: TModel);
var i, k: Integer; h: LongWord; b: SizeInt; mask: LongWord;
  hs: array[0..NHASH_MAX - 1] of LongWord;
begin
  { the addresses first, each prefetched, so that the cache misses of all
    the tables overlap instead of coming one after the other }
  mask := (LongWord(1) shl m.hbits - 1) shr 4;
  for i := 0 to m.nh - 1 do begin
    if m.bitPos = 0 then h := m.hh[i] else h := Hash(m.hh[i], m.c0);
    hs[i] := h;
    b := (SizeInt(i) shl m.hbits) + SizeInt((h and mask) shl 4);
    m.bk[i] := b;
    Prefetch(m.th[b]);
  end;
  for i := 0 to m.nh - 1 do begin
    b := m.bk[i];
    h := (hs[i] shr 8) or 1;
    if m.th[b] <> h then begin
      m.th[b] := h;
      for k := 1 to 15 do m.th[b + k] := LongWord(1) shl 31;
    end;
  end;
end;

function ModelPredict(var m: TModel): Integer;
var
  i, j, s, p1, p2, expected, lb: Integer;
  dot, dot2: Int64;
  pw, pw2: PInteger;
  pa: PWord;
  lo, wgt, sa, sb, xi: Integer;
  c0: LongWord;
begin
  c0 := m.c0;
  if (m.bitPos = 0) or (m.bitPos = 4) then ModelBuckets(m);
  { counters for this bit }
  m.idx[0] := @m.t0[c0];
  m.idx[1] := @m.t1[(c0 or ((m.c4 and $FF) shl 8)) and $FFFF];
  if m.bitPos < 4 then j := c0
  else j := (c0 and ((1 shl (m.bitPos - 4)) - 1)) or (1 shl (m.bitPos - 4));
  for i := 0 to m.nh - 1 do
    m.idx[2 + i] := @m.th[m.bk[i] + j];
  for i := 0 to m.nh + 1 do
    m.x[i] := Stretch(CounterP(m.idx[i]^));
  { match model }
  if m.mmLen > 0 then begin
    expected := (m.hist[m.mmPtr] shr (7 - m.bitPos)) and 1;
    m.mmBit := expected;
    if m.mmLen < 16 then lb := m.mmLen else if m.mmLen < 64 then lb := 16 + (m.mmLen - 16) div 4 else lb := 28 + Min((m.mmLen - 64) div 32, 31 - 28);
    m.mmIdx := lb * 2 + expected;
    m.x[m.nh + 2] := Stretch(CounterP(m.mmSM[m.mmIdx]));
  end else begin
    m.mmIdx := -1;
    m.x[m.nh + 2] := 0;
  end;
  { in version 1 the input between the match's and the bias stays 0 }
  m.x[m.nin - 1] := 256;   { bias }
  { mix }
  if m.ver = CM_V2A64 then m.wSet := Integer(m.pos and 3) * 256 + Integer(c0)
  else m.wSet := m.x86.Kind * 256 + Integer(c0);
  if m.ver = CM_V1 then m.wSet2 := Integer((m.c4 and $FF) shl 3) or m.bitPos
  else if m.ver = CM_V2A64 then begin
    if m.pos and 3 = 0 then m.wSet2 := Integer(m.armW1 shr 22)
    else m.wSet2 := Integer(m.pos and 3) * 1024 + Integer(m.armCur shr 22);
  end else m.wSet2 := m.x86.Kind * 1024 + (m.x86.Op and $3FF);
  pw := @m.w[m.wSet * m.nin];
  pw2 := @m.w2[m.wSet2 * m.nin];
  dot := 0; dot2 := 0;
  for i := 0 to m.nin - 1 do begin
    xi := m.x[i];
    Inc(dot, Int64(xi) * pw[i]);
    Inc(dot2, Int64(xi) * pw2[i]);
  end;
  dot := SarInt64(dot, 16);
  if dot > 2047 then dot := 2047 else if dot < -2047 then dot := -2047;
  sa := dot;
  m.prA := Squash(sa);
  dot2 := SarInt64(dot2, 16);
  if dot2 > 2047 then dot2 := 2047 else if dot2 < -2047 then dot2 := -2047;
  sb := dot2;
  m.prB := Squash(sb);
  s := SarLongint(sa + sb, 1);
  m.pr0 := Squash(s);
  { APMs }
  { the two APMs, written out (FPC does not inline them) }
  lo := (s + 2048) shr 7;
  wgt := (s + 2048) and 127;
  pa := PWord(m.a1);
  i := Integer(c0) * 33 + lo;
  p1 := (pa[i] * (128 - wgt) + pa[i + 1] * wgt) shr 11;
  if wgt >= 64 then Inc(i);
  m.a1i := i;
  pa := PWord(m.a2);
  i := Integer((c0 or ((m.c4 and $FF) shl 8)) and $FFFF) * 33 + lo;
  p2 := (pa[i] * (128 - wgt) + pa[i + 1] * wgt) shr 11;
  if wgt >= 64 then Inc(i);
  m.a2i := i;
  m.pr := (m.pr0 + p1 + 2 * p2 + 2) shr 2;
  if m.pr < 1 then m.pr := 1 else if m.pr > 4094 then m.pr := 4094;
  Result := m.pr;
end;

procedure ModelUpdate(var m: TModel; y: Integer);
var
  i, err, err2, v, g, xi: Integer;
  pw, pw2: PInteger;
  pa: PWord;
  b: Byte;
  h: LongWord;
  cand: SizeInt;
begin
  { counters }
  CounterUpdate(m.idx[0]^, y, 60);
  CounterUpdate(m.idx[1]^, y, 250);
  for i := 2 to m.nh + 1 do CounterUpdate(m.idx[i]^, y, 4);
  if m.mmIdx >= 0 then CounterUpdate(m.mmSM[m.mmIdx], y, 1000);
  { mixer }
  err := ((y shl 12) - m.prA) * LR;
  err2 := ((y shl 12) - m.prB) * LR;
  pw := @m.w[m.wSet * m.nin];
  pw2 := @m.w2[m.wSet2 * m.nin];
  for i := 0 to m.nin - 1 do begin
    { |x * err| < 2^11 * 2^15: no overflow in 32 bits }
    xi := m.x[i];
    v := pw[i] + SarLongint(xi * err, 14);
    if v > 1 shl 22 then v := 1 shl 22 else if v < -(1 shl 22) then v := -(1 shl 22);
    pw[i] := v;
    v := pw2[i] + SarLongint(xi * err2, 14);
    if v > 1 shl 22 then v := 1 shl 22 else if v < -(1 shl 22) then v := -(1 shl 22);
    pw2[i] := v;
  end;
  g := y * 65535;
  pa := PWord(m.a1);
  pa[m.a1i] := pa[m.a1i] + (g - pa[m.a1i]) div 128;
  pa := PWord(m.a2);
  pa[m.a2i] := pa[m.a2i] + (g - pa[m.a2i]) div 128;
  { the match ends at the first wrong bit }
  if (m.mmLen > 0) and (m.mmBit <> y) then m.mmLen := 0;
  { next bit }
  m.c0 := (m.c0 shl 1) or LongWord(y);
  Inc(m.bitPos);
  if m.bitPos = 8 then begin
    b := Byte(m.c0);
    m.hist[m.pos] := b;
    Inc(m.pos);
    m.c8 := (m.c8 shl 8) or (m.c4 shr 24);
    m.c4 := (m.c4 shl 8) or b;
    m.c0 := 1;
    m.bitPos := 0;
    X86Step(m.x86, b);
    { match model: follow the match, or look up a new one }
    if m.mmLen > 0 then begin
      Inc(m.mmLen);
      Inc(m.mmPtr);
    end;
    if m.pos >= MINLEN then begin
      h := Hash(m.c4, m.c8 and $FFFF) shr (32 - MMBITS);
      if m.mmLen = 0 then begin
        cand := m.mmTab[h];
        if (cand > 0) and (cand < m.pos) then begin
          { count how far back it matches }
          i := 0;
          while (i < 32) and (cand - 1 - i >= 0) and (m.hist[cand - 1 - i] = m.hist[m.pos - 1 - i]) do Inc(i);
          if i >= MINLEN then begin
            m.mmLen := i;
            m.mmPtr := cand;
          end;
        end;
      end;
      m.mmTab[h] := LongWord(m.pos);
    end;
    ModelByteContexts(m);
  end;
end;

{ ------------------------------------------------------- arithmetic coder }

function CmCompress(const src: TBytes; first, len: SizeInt; ver: Integer): TBytes;
var
  m: TModel;
  x1, x2, xmid: LongWord;
  outb: TBytes;
  n: SizeInt;
  i, j, y, p: Integer;
  c: Byte;

  procedure PutByte(v: Byte);
  begin
    if n >= Length(outb) then SetLength(outb, Length(outb) * 2 + 1024);
    outb[n] := v;
    Inc(n);
  end;

begin
  if ver >= CM_V3 then Exit(CmxCompress(src, first, len, ver));
  ModelInit(m, len, ver);
  ModelByteContexts(m);
  outb := nil; n := 0;
  SetLength(outb, len div 2 + 1024);
  x1 := 0; x2 := $FFFFFFFF;
  for i := 0 to len - 1 do begin
    c := src[first + i];
    for j := 7 downto 0 do begin
      y := (c shr j) and 1;
      p := ModelPredict(m);
      xmid := x1 + ((x2 - x1) shr 12) * LongWord(p);
      if y = 1 then x2 := xmid else x1 := xmid + 1;
      ModelUpdate(m, y);
      while ((x1 xor x2) and $FF000000) = 0 do begin
        PutByte(x2 shr 24);
        x1 := x1 shl 8;
        x2 := (x2 shl 8) or 255;
      end;
    end;
  end;
  PutByte(x1 shr 24);
  PutByte(255); PutByte(255); PutByte(255);
  SetLength(outb, n);
  Result := outb;
end;

function CmDecompress(const c: TBytes; first, clen: SizeInt; outLen: SizeInt; ver: Integer): TBytes;
var
  m: TModel;
  x1, x2, xmid, x: LongWord;
  rp: SizeInt;
  i, j, y, p: Integer;
  b: Integer;

  function GetByte: LongWord;
  begin
    if rp < clen then begin
      Result := c[first + rp];
      Inc(rp);
    end else
      Result := 0;
  end;

begin
  if ver >= CM_V3 then Exit(CmxDecompress(c, first, clen, outLen, ver));
  Result := nil;
  SetLength(Result, outLen);
  ModelInit(m, outLen, ver);
  ModelByteContexts(m);
  x1 := 0; x2 := $FFFFFFFF; x := 0; rp := 0;
  for i := 0 to 3 do x := (x shl 8) or GetByte;
  for i := 0 to outLen - 1 do begin
    b := 0;
    for j := 0 to 7 do begin
      p := ModelPredict(m);
      xmid := x1 + ((x2 - x1) shr 12) * LongWord(p);
      if x <= xmid then begin y := 1; x2 := xmid; end else begin y := 0; x1 := xmid + 1; end;
      ModelUpdate(m, y);
      b := (b shl 1) or y;
      while ((x1 xor x2) and $FF000000) = 0 do begin
        x1 := x1 shl 8;
        x2 := (x2 shl 8) or 255;
        x := (x shl 8) or GetByte;
      end;
    end;
    Result[i] := Byte(b);
  end;
end;

{ ------------------------------------------------------------------ pipe }

const
  PIPE_CHUNK = 1 shl PIPE_CHUNK_BITS;
  PIPE_HANDOVER = 4096;

procedure CmPipeInit(var pipe: TCmPipe; len: SizeInt; ver: Integer);
begin
  pipe := Default(TCmPipe);
  pipe.ver := ver;
  { up to 12 bits a bit (the coder's floor of 1/4096) and the flush }
  SetLength(pipe.chunks, (len * 12 + 64) shr PIPE_CHUNK_BITS + 2);
  pipe.ev := RTLEventCreate;
end;

procedure CmPipeDone(var pipe: TCmPipe);
var i: SizeInt;
begin
  for i := 0 to High(pipe.chunks) do
    if pipe.chunks[i] <> nil then FreeMem(pipe.chunks[i]);
  pipe.chunks := nil;
  if pipe.ev <> nil then RTLEventDestroy(pipe.ev);
  pipe.ev := nil;
end;

function CmPipeBytes(const pipe: TCmPipe): TBytes;
var p, n: SizeInt;
begin
  Result := nil;
  SetLength(Result, pipe.written);
  p := 0;
  while p < pipe.written do begin
    n := pipe.written - p;
    if n > PIPE_CHUNK then n := PIPE_CHUNK;
    Move(pipe.chunks[p shr PIPE_CHUNK_BITS]^, Result[p], n);
    Inc(p, n);
  end;
end;

procedure PipeHandOver(var pipe: TCmPipe; final: Boolean);
begin
  WriteBarrier;
  pipe.count := pipe.written;
  if final then begin
    WriteBarrier;
    pipe.done := True;
  end;
  RTLEventSetEvent(pipe.ev);
end;

procedure CmxCompressPipe(const src: TBytes; first, len: SizeInt; var pipe: TCmPipe);
var mem, m, room: Pointer; i, k, n, p, q, ci: SizeInt;
begin
  mem := nil; room := nil;
  try
    GetMem(mem, pea_cmx_size(len));
    GetMem(room, CMX_ROOM);
    if (mem = nil) or (room = nil) then raise EOutOfMemory.Create('no memory for the model');
    m := pea_cmx_init(mem, len, pipe.ver - CM_V3);
    i := 0;
    while i < len do begin
      k := len - i;
      if k > CMX_STEP then k := CMX_STEP;
      n := pea_cmx_encode(m, @src[first], k, Ord(i + k = len), room);
      Inc(i, k);
      p := 0;
      while p < n do begin
        ci := pipe.written shr PIPE_CHUNK_BITS;
        q := pipe.written and (PIPE_CHUNK - 1);
        if q = 0 then begin
          if ci > High(pipe.chunks) then raise Exception.Create('CmCompressPipe: the stream outgrew its bound');
          pipe.chunks[ci] := GetMem(PIPE_CHUNK);
          if pipe.chunks[ci] = nil then raise EOutOfMemory.Create('no memory for the model''s stream');
        end;
        k := PIPE_CHUNK - q;
        if k > n - p then k := n - p;
        Move((PByte(room) + p)^, pipe.chunks[ci][q], k);
        Inc(pipe.written, k);
        Inc(p, k);
      end;
      PipeHandOver(pipe, i = len);
    end;
  finally
    if room <> nil then FreeMem(room);
    if mem <> nil then FreeMem(mem);
  end;
end;

{ the pipe, read as the encoder fills it }
type
  TCmxPipeRead = record
    pipe: ^TCmPipe;
    rp, avail: SizeInt;
    fin: Boolean;
  end;
  PCmxPipeRead = ^TCmxPipeRead;

function RefillPipe(ctx: Pointer; out p: PByte): SizeUInt; cdecl;
var n: SizeInt;
begin
  with PCmxPipeRead(ctx)^ do begin
    while rp >= avail do begin
      if fin then begin p := nil; Exit(0); end;
      RTLEventResetEvent(pipe^.ev);
      fin := pipe^.done;
      ReadBarrier;
      avail := pipe^.count;
      ReadBarrier;
      if (rp >= avail) and not fin then RTLEventWaitFor(pipe^.ev);
    end;
    p := pipe^.chunks[rp shr PIPE_CHUNK_BITS] + (rp and (PIPE_CHUNK - 1));
    n := PIPE_CHUNK - (rp and (PIPE_CHUNK - 1));
    if n > avail - rp then n := avail - rp;
    Inc(rp, n);
    Result := n;
  end;
end;

function CmxDecodeCheck(var pipe: TCmPipe; outLen: SizeInt; expect: PByte): Boolean;
var mem, m: Pointer; r: TCmxPipeRead;
begin
  GetMem(mem, pea_cmx_size(outLen));
  if mem = nil then raise EOutOfMemory.Create('no memory for the model');
  try
    m := pea_cmx_init(mem, outLen, pipe.ver - CM_V3);
    r := Default(TCmxPipeRead);
    r.pipe := @pipe;
    pea_cmx_open(m, @RefillPipe, @r);
    Result := pea_cmx_decode(m, expect, 1) <> 0;
  finally
    FreeMem(mem);
  end;
end;

procedure CmCompressPipe(const src: TBytes; first, len: SizeInt; var pipe: TCmPipe);
var
  m: TModel;
  x1, x2, xmid: LongWord;
  i, j, y, p: Integer;
  c: Byte;
  cur: PByte;
  ci, next: SizeInt;

  procedure PutByte(v: Byte);
  begin
    if (pipe.written and (PIPE_CHUNK - 1)) = 0 then begin
      ci := pipe.written shr PIPE_CHUNK_BITS;
      if ci > High(pipe.chunks) then raise Exception.Create('CmCompressPipe: the stream outgrew its bound');
      pipe.chunks[ci] := GetMem(PIPE_CHUNK);
      cur := pipe.chunks[ci];
    end;
    cur[pipe.written and (PIPE_CHUNK - 1)] := v;
    Inc(pipe.written);
    if pipe.written >= next then begin
      PipeHandOver(pipe, False);
      next := pipe.written + PIPE_HANDOVER;
    end;
  end;

begin
  if pipe.ver >= CM_V3 then begin CmxCompressPipe(src, first, len, pipe); Exit; end;
  ModelInit(m, len, pipe.ver);
  ModelByteContexts(m);
  cur := nil; next := PIPE_HANDOVER;
  x1 := 0; x2 := $FFFFFFFF;
  for i := 0 to len - 1 do begin
    c := src[first + i];
    for j := 7 downto 0 do begin
      y := (c shr j) and 1;
      p := ModelPredict(m);
      xmid := x1 + ((x2 - x1) shr 12) * LongWord(p);
      if y = 1 then x2 := xmid else x1 := xmid + 1;
      ModelUpdate(m, y);
      while ((x1 xor x2) and $FF000000) = 0 do begin
        PutByte(x2 shr 24);
        x1 := x1 shl 8;
        x2 := (x2 shl 8) or 255;
      end;
    end;
  end;
  PutByte(x1 shr 24);
  PutByte(255); PutByte(255); PutByte(255);
  PipeHandOver(pipe, True);
end;

function CmDecodeCheck(var pipe: TCmPipe; outLen: SizeInt; expect: PByte): Boolean;
var
  m: TModel;
  x1, x2, xmid, x: LongWord;
  rp, avail: SizeInt;
  fin: Boolean;
  i, j, y, p: Integer;
  b: Integer;

  { the next byte of the stream, waiting for the encoder if it has not
    handed it over yet; past the stream's end, zeros (as CmDecompress) }
  function GetByte: LongWord;
  begin
    while rp >= avail do begin
      if fin then Exit(0);
      RTLEventResetEvent(pipe.ev);
      fin := pipe.done;
      ReadBarrier;
      avail := pipe.count;
      ReadBarrier;
      if (rp >= avail) and not fin then RTLEventWaitFor(pipe.ev);
    end;
    Result := pipe.chunks[rp shr PIPE_CHUNK_BITS][rp and (PIPE_CHUNK - 1)];
    Inc(rp);
  end;

begin
  if pipe.ver >= CM_V3 then Exit(CmxDecodeCheck(pipe, outLen, expect));
  Result := False;
  ModelInit(m, outLen, pipe.ver);
  ModelByteContexts(m);
  rp := 0; avail := 0; fin := False;
  x1 := 0; x2 := $FFFFFFFF; x := 0;
  for i := 0 to 3 do x := (x shl 8) or GetByte;
  for i := 0 to outLen - 1 do begin
    b := 0;
    for j := 0 to 7 do begin
      p := ModelPredict(m);
      xmid := x1 + ((x2 - x1) shr 12) * LongWord(p);
      if x <= xmid then begin y := 1; x2 := xmid; end else begin y := 0; x1 := xmid + 1; end;
      ModelUpdate(m, y);
      b := (b shl 1) or y;
      while ((x1 xor x2) and $FF000000) = 0 do begin
        x1 := x1 shl 8;
        x2 := (x2 shl 8) or 255;
        x := (x shl 8) or GetByte;
      end;
    end;
    if Byte(b) <> expect[i] then Exit;
  end;
  Result := True;
end;

{ ------------------------------------------------------------------ E8/E9 }

procedure E8E9Encode(var b: TBytes; first, len: SizeInt);
var i: SizeInt; a: LongWord;
begin
  for i := first + len - 5 downto first do
    if ((b[i] and $FE) = $E8) and (((b[i + 4] + 1) and $FE) = 0) then begin
      a := (LongWord(b[i + 1]) or (LongWord(b[i + 2]) shl 8) or (LongWord(b[i + 3]) shl 16)) + LongWord(i - first);
      b[i + 1] := Byte(a);
      b[i + 2] := Byte(a shr 8);
      b[i + 3] := Byte(a shr 16);
    end;
end;

procedure E8E9Decode(var b: TBytes; first, len: SizeInt);
var i: SizeInt; a: LongWord;
begin
  for i := first to first + len - 5 do
    if ((b[i] and $FE) = $E8) and (((b[i + 4] + 1) and $FE) = 0) then begin
      a := (LongWord(b[i + 1]) or (LongWord(b[i + 2]) shl 8) or (LongWord(b[i + 3]) shl 16)) - LongWord(i - first);
      b[i + 1] := Byte(a);
      b[i + 2] := Byte(a shr 8);
      b[i + 3] := Byte(a shr 16);
    end;
end;

var
  k: Integer;
initialization
  InitTables;
  for k := 0 to 1023 do DT[k] := 16384 div (k + k + 3);
end.
