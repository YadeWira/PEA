{ pealzma - the LZMA stream UPX writes: a decoder, and an encoder that gives
  the very bytes of the LZMA SDK 4.43 encoder (CEncoder::Code with the BT4
  match finder) as UPX calls it in compress_lzma.cpp.

  A FreePascal port of the public-domain LZMA SDK 4.43 encoder (LZMAEncoder,
  BinTree/BT4, LZInWindow, RangeCoder) and of its LzmaDecode.c decoder,
  checked byte for byte against the SDK. When the input fits in the SDK's
  window it is read in place; otherwise the window (CLZInWindow) is
  emulated block for block, because GetOptimumFast reads through a pointer
  taken before the window slides, and those stale bytes steer its choices.

  LzmaEncodeRaw writes the raw range-coded stream, without the 5 property
  bytes of an .lzma file and without UPX's 2-byte header (LzmaUpxHeader),
  and without an end marker: UPX never asks for one.

  The core works on raw pointers, so range and overflow checks are off
  here; every length is checked at the edges instead. All state lives in a
  per-call record: the functions are reentrant. The tables built at
  initialization are read-only afterwards.

  SPDX-License-Identifier: MIT }
unit pealzma;

{$mode objfpc}{$H+}{$pointermath on}{$R-}{$Q-}

interface

const
  LZMA_OK = 0;
  LZMA_E_ERROR = -1;            { bad input, or the output does not fit }
  LZMA_E_NOMEM = -2;
  LZMA_E_ARGUMENT = -3;
  LZMA_E_MISMATCH = -4;         { LzmaEncodeMatch: the output left the expected bytes }
  LZMA_E_INPUT_OVERRUN = -5;    { decoder: the stream ends too soon }
  LZMA_E_OUTPUT_OVERRUN = -6;   { decoder: a match runs past dlenExpected }

  { the largest input: positions stay below the SDK's normalization point }
  LZMA_MAX_INPUT = $7FFF0000;

type
  TLzmaParams = record
    lc, lp, pb: Integer;
    dictSize: LongWord;
    fastMode: Integer;          { UPX's kAlgorithm: 0 = GetOptimumFast, else GetOptimum }
    numFastBytes: Integer;
  end;

{ Encodes src[0..slen) like SDK 4.43's CEncoder::Code with the BT4 match
  finder, match_finder_cycles 0 and no end marker; dst[0..dlen) gets the
  range-coded bytes (the first is always 0). LZMA_E_ERROR if they do not fit
  in dcap (LzmaBound(slen) is always enough in practice).
  lc 0..8, lp 0..4, pb 0..4, dictSize 1..2^30, numFastBytes 5..273. }
function LzmaEncodeRaw(src: PByte; slen: SizeUInt; lc, lp, pb: Integer; dictSize: LongWord;
  fastMode, numFastBytes: Integer; dst: PByte; dcap: SizeUInt; out dlen: SizeUInt): Integer;

{ As LzmaEncodeRaw, but stops as soon as the output can no longer be the
  elen bytes at expect: LZMA_OK only if it is exactly them. }
function LzmaEncodeMatch(src: PByte; slen: SizeUInt; lc, lp, pb: Integer; dictSize: LongWord;
  fastMode, numFastBytes: Integer; expect: PByte; elen: SizeUInt): Integer;

{ Decodes a raw stream (as LzmaEncodeRaw writes it) into dst until
  dlenExpected bytes are out, like LzmaDecode.c in UPX (no _LZMA_OUT_READ):
  consumed counts the input it read, including the final normalization, so
  UPX's "input not consumed" check is consumed <> slen. Never reads or
  writes outside src[0..slen) and dst[0..dlenExpected). LZMA_E_ERROR on
  bad data, and also when an end marker comes before dlenExpected. }
function LzmaDecodeRaw(src: PByte; slen: SizeUInt; lc, lp, pb: Integer; dst: PByte;
  dlenExpected: SizeUInt; out consumed, produced: SizeUInt): Integer;

function LzmaBound(slen: SizeUInt): SizeUInt;

{ UPX's choice of parameters (compress_lzma.cpp, prepare_result) for a
  level 1..10, its method (M_LZMA = 14; a method >= $100 carries pb, lp and
  lc in its bits 16, 12 and 8, as M_LZMA_003 and M_LZMA_407 do) and
  maxNumProbs (0 = no limit; some formats set 1846 + 768 shl 4). The
  command line's --lzma options are not modeled. False where UPX fails. }
function LzmaUpxParams(level, method: Integer; srcLen: LongWord; maxNumProbs: LongWord;
  out p: TLzmaParams): Boolean;

{ UPX's 2-byte header in front of the raw stream. }
procedure LzmaUpxHeader(lc, lp, pb: Integer; out b0, b1: Byte);

implementation

const
  kNumStates = 12;
  kNumRepDistances = 4;
  kNumPosSlotBits = 6;
  kNumLenToPosStates = 4;
  kMatchMinLen = 2;
  kNumSymbolsTotal = 8 + 8 + 256;
  kMatchMaxLen = kMatchMinLen + kNumSymbolsTotal - 1;   { 273 }
  kNumAlignBits = 4;
  kAlignTableSize = 1 shl kNumAlignBits;
  kAlignMask = kAlignTableSize - 1;
  kStartPosModelIndex = 4;
  kEndPosModelIndex = 14;
  kNumFullDistances = 1 shl (kEndPosModelIndex div 2);  { 128 }
  kNumOpts = 1 shl 12;
  kIfinityPrice = $FFFFFFF;
  kTopValue = LongWord(1) shl 24;
  kBitModelTotal = 1 shl 11;
  kNumMoveBits = 5;
  kProbInit = kBitModelTotal div 2;
  kHash2Size = 1 shl 10;
  kHash3Size = 1 shl 16;
  kHash3Offset = kHash2Size;
  kFixHashSize = kHash2Size + kHash3Size;

  LitNext: array[0..11] of Byte = (0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5);
  MatchNext: array[0..11] of Byte = (7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10);
  RepNext: array[0..11] of Byte = (8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11);
  ShortRepNext: array[0..11] of Byte = (9, 9, 9, 9, 9, 9, 9, 11, 11, 11, 11, 11);

var
  { read-only after initialization }
  ProbPrices: array[0..(kBitModelTotal shr 2) - 1] of LongWord;
  FastPos: array[0..(1 shl 11) - 1] of Byte;
  CrcTable: array[0..255] of LongWord;

function LzmaBound(slen: SizeUInt): SizeUInt;
begin
  Result := slen + slen div 4 + 64;
end;

procedure LzmaUpxHeader(lc, lp, pb: Integer; out b0, b1: Byte);
begin
  b0 := Byte(((lc + lp) shl 3) or pb);
  b1 := Byte((lp shl 4) or lc);
end;

function LzmaUpxParams(level, method: Integer; srcLen: LongWord; maxNumProbs: LongWord;
  out p: TLzmaParams): Boolean;
var n: QWord;
begin
  p.pb := 2; p.lp := 0; p.lc := 3;
  p.dictSize := 4 * 1024 * 1024;
  p.fastMode := 2;
  p.numFastBytes := 64;
  if method >= $100 then begin
    p.pb := (method shr 16) and 15;
    p.lp := (method shr 12) and 15;
    p.lc := (method shr 8) and 15;
  end;
  case level of
    1: begin p.dictSize := 256 * 1024; p.fastMode := 0; p.numFastBytes := 8; end;
    2: begin p.dictSize := 256 * 1024; p.fastMode := 0; end;
    3..8: ;
    9: p.dictSize := 8 * 1024 * 1024;
    10: p.dictSize := srcLen;
  else
    Exit(False);
  end;
  if p.dictSize > srcLen then p.dictSize := srcLen;
  if maxNumProbs <> 0 then
    while True do begin
      n := 1846 + (QWord(768) shl (p.lc + p.lp));
      if n <= maxNumProbs then Break;
      if p.lp > p.lc then begin
        if p.lp = 0 then Exit(False);
        Dec(p.lp);
      end else begin
        if p.lc = 0 then Exit(False);
        Dec(p.lc);
      end;
    end;
  { UPX's assertValue ranges }
  Result := (p.pb <= 4) and (p.lp <= 4) and (p.lc <= 8) and (p.dictSize >= 1) and
    (p.dictSize <= 1 shl 30);
end;

{ ---------------------------------------------------------------- encoder }

type
  TOptimal = record
    Price, PosPrev, BackPrev, PosPrev2, BackPrev2: LongWord;
    Backs: array[0..kNumRepDistances - 1] of LongWord;
    State: Byte;
    Prev1IsChar, Prev2: Boolean;
  end;
  POptimal = ^TOptimal;

  TLenEnc = record
    choice, choice2: LongWord;
    low: array[0..15, 0..7] of LongWord;
    mid: array[0..15, 0..7] of LongWord;
    high: array[0..255] of LongWord;
    prices: array[0..15, 0..kNumSymbolsTotal - 1] of LongWord;
    tableSize: LongWord;
    counters: array[0..15] of LongWord;
  end;

  PEnc = ^TEnc;
  TEnc = record
    { match finder: buf[pos] is the current byte; positions start at 1, as
      in the SDK, so 0 means an empty hash slot }
    buf: PByte;
    pos, streamPos: LongWord;
    cycPos, cycSize, mfMaxLen, hashMask, cutValue, hashSizeSum: LongWord;
    hash, son: PLongWord;
    { CLZInWindow, when its window can move (see SetupWindow) }
    winBase, src: PByte;
    blockSize, keepBefore, keepAfter, posLimit: LongWord;
    srcLen, srcPos: SizeUInt;
    endReached: Boolean;
    { range coder }
    low: QWord;
    range, cacheSize: LongWord;
    cache: Byte;
    outp, expect: PByte;
    outPos, outCap: SizeUInt;
    failed: Boolean;            { overflow, or the bytes left expect }
    { models }
    isMatch: array[0..kNumStates * 16 - 1] of LongWord;
    isRep, isRepG0, isRepG1, isRepG2: array[0..kNumStates - 1] of LongWord;
    isRep0Long: array[0..kNumStates * 16 - 1] of LongWord;
    posSlotEnc: array[0..kNumLenToPosStates - 1, 0..(1 shl kNumPosSlotBits) - 1] of LongWord;
    posEncoders: array[0..kNumFullDistances - kEndPosModelIndex - 1] of LongWord;
    posAlign: array[0..kAlignTableSize - 1] of LongWord;
    lenEnc, repLenEnc: TLenEnc;
    lit: PLongWord;
    lc: Integer;
    litPosMask: LongWord;
    { encoder state }
    state: Byte;
    previousByte: Byte;
    repDistances: array[0..kNumRepDistances - 1] of LongWord;
    fastMode: Boolean;
    numFastBytes: LongWord;
    posStateMask: LongWord;
    distTableSize: LongWord;
    longestMatchLength, numDistancePairs, additionalOffset: LongWord;
    optimumEndIndex, optimumCurrentIndex: LongWord;
    longestMatchWasFound: Boolean;
    matchPriceCount, alignPriceCount: LongWord;
    matchDistances: array[0..kMatchMaxLen * 2 + 2] of LongWord;
    posSlotPrices: array[0..kNumLenToPosStates - 1, 0..63] of LongWord;
    distancesPrices: array[0..kNumLenToPosStates - 1, 0..kNumFullDistances - 1] of LongWord;
    alignPrices: array[0..kAlignTableSize - 1] of LongWord;
    optimum: array[0..kNumOpts - 1] of TOptimal;
  end;

function GetPosSlot(pos: LongWord): LongWord; inline;
begin
  if pos < (1 shl 11) then Result := FastPos[pos]
  else if pos < (1 shl 21) then Result := FastPos[pos shr 10] + 20
  else Result := FastPos[pos shr 20] + 40;
end;

function GetPosSlot2(pos: LongWord): LongWord; inline;
begin
  if pos < (1 shl 17) then Result := FastPos[pos shr 6] + 12
  else if pos < (1 shl 27) then Result := FastPos[pos shr 16] + 32
  else Result := FastPos[pos shr 26] + 52;
end;

function GetLenToPosState(len: LongWord): LongWord; inline;
begin
  len := len - 2;
  if len < kNumLenToPosStates then Result := len else Result := kNumLenToPosStates - 1;
end;

function Price0(p: LongWord): LongWord; inline;
begin
  Result := ProbPrices[p shr 2];
end;

function Price1(p: LongWord): LongWord; inline;
begin
  Result := ProbPrices[(kBitModelTotal - p) shr 2];
end;

function PriceBit(p, bit: LongWord): LongWord; inline;
begin
  if bit = 0 then Result := ProbPrices[p shr 2] else Result := ProbPrices[(kBitModelTotal - p) shr 2];
end;

{ ---- range encoder }

procedure WriteByte(e: PEnc; b: Byte); inline;
begin
  if e^.outPos >= e^.outCap then begin e^.failed := True; Exit; end;
  if e^.expect <> nil then begin
    if e^.expect[e^.outPos] <> b then e^.failed := True;
  end else
    e^.outp[e^.outPos] := b;
  Inc(e^.outPos);
end;

procedure ShiftLow(e: PEnc);
var temp: Byte;
  lo: LongWord;
begin
  lo := LongWord(e^.low and $FFFFFFFF);
  if (lo < $FF000000) or ((e^.low shr 32) <> 0) then begin
    temp := e^.cache;
    repeat
      WriteByte(e, Byte(temp + Byte(e^.low shr 32)));
      temp := $FF;
      Dec(e^.cacheSize);
    until e^.cacheSize = 0;
    e^.cache := Byte(lo shr 24);
  end;
  Inc(e^.cacheSize);
  e^.low := QWord(lo and $00FFFFFF) shl 8;
end;

procedure RcBit(e: PEnc; p: PLongWord; bit: LongWord); inline;
var nb: LongWord;
begin
  nb := (e^.range shr 11) * p^;
  if bit = 0 then begin
    e^.range := nb;
    p^ := p^ + ((kBitModelTotal - p^) shr kNumMoveBits);
  end else begin
    e^.low := e^.low + nb;
    e^.range := e^.range - nb;
    p^ := p^ - (p^ shr kNumMoveBits);
  end;
  if e^.range < kTopValue then begin
    e^.range := e^.range shl 8;
    ShiftLow(e);
  end;
end;

procedure RcDirectBits(e: PEnc; value: LongWord; numTotalBits: Integer);
var i: Integer;
begin
  i := numTotalBits - 1;
  while i >= 0 do begin
    e^.range := e^.range shr 1;
    if ((value shr i) and 1) = 1 then e^.low := e^.low + e^.range;
    if e^.range < kTopValue then begin
      e^.range := e^.range shl 8;
      ShiftLow(e);
    end;
    Dec(i);
  end;
end;

{ ---- bit trees: models[1 .. 2^numBits - 1] }

procedure BitTreeEncode(e: PEnc; models: PLongWord; numBits: Integer; symbol: LongWord);
var m, bit: LongWord;
  i: Integer;
begin
  m := 1;
  i := numBits;
  while i <> 0 do begin
    Dec(i);
    bit := (symbol shr i) and 1;
    RcBit(e, @models[m], bit);
    m := (m shl 1) or bit;
  end;
end;

procedure ReverseBitTreeEncode(e: PEnc; models: PLongWord; numBits: Integer; symbol: LongWord);
var m, bit: LongWord;
  i: Integer;
begin
  m := 1;
  for i := 1 to numBits do begin
    bit := symbol and 1;
    RcBit(e, @models[m], bit);
    m := (m shl 1) or bit;
    symbol := symbol shr 1;
  end;
end;

function BitTreePrice(models: PLongWord; numBits: Integer; symbol: LongWord): LongWord;
begin
  Result := 0;
  symbol := symbol or (LongWord(1) shl numBits);
  while symbol <> 1 do begin
    Result := Result + PriceBit(models[symbol shr 1], symbol and 1);
    symbol := symbol shr 1;
  end;
end;

function ReverseBitTreePrice(models: PLongWord; numBits: Integer; symbol: LongWord): LongWord;
var m, bit: LongWord;
  i: Integer;
begin
  Result := 0;
  m := 1;
  for i := 1 to numBits do begin
    bit := symbol and 1;
    symbol := symbol shr 1;
    Result := Result + PriceBit(models[m], bit);
    m := (m shl 1) or bit;
  end;
end;

{ ---- literals: 0x300 models per coder }

procedure LitEncode(e: PEnc; probs: PLongWord; symbol: Byte);
var context, bit: LongWord;
  i: Integer;
begin
  context := 1;
  i := 8;
  repeat
    Dec(i);
    bit := (symbol shr i) and 1;
    RcBit(e, @probs[context], bit);
    context := (context shl 1) or bit;
  until i = 0;
end;

procedure LitEncodeMatched(e: PEnc; probs: PLongWord; matchByte, symbol: Byte);
var context, bit, matchBit: LongWord;
  i: Integer;
begin
  context := 1;
  i := 8;
  repeat
    Dec(i);
    bit := (symbol shr i) and 1;
    matchBit := (matchByte shr i) and 1;
    RcBit(e, @probs[$100 + (matchBit shl 8) + context], bit);
    context := (context shl 1) or bit;
    if matchBit <> bit then begin
      while i <> 0 do begin
        Dec(i);
        bit := (symbol shr i) and 1;
        RcBit(e, @probs[context], bit);
        context := (context shl 1) or bit;
      end;
      Break;
    end;
  until i = 0;
end;

function LitPrice(probs: PLongWord; matchMode: Boolean; matchByte, symbol: Byte): LongWord;
var context, bit, matchBit: LongWord;
  i: Integer;
begin
  Result := 0;
  context := 1;
  i := 8;
  if matchMode then
    repeat
      Dec(i);
      matchBit := (matchByte shr i) and 1;
      bit := (symbol shr i) and 1;
      Result := Result + PriceBit(probs[$100 + (matchBit shl 8) + context], bit);
      context := (context shl 1) or bit;
      if matchBit <> bit then Break;
    until i = 0;
  while i <> 0 do begin
    Dec(i);
    bit := (symbol shr i) and 1;
    Result := Result + PriceBit(probs[context], bit);
    context := (context shl 1) or bit;
  end;
end;

function SubCoder(e: PEnc; pos: LongWord; prevByte: Byte): PLongWord; inline;
begin
  Result := e^.lit + $300 * (((pos and e^.litPosMask) shl e^.lc) + (LongWord(prevByte) shr (8 - e^.lc)));
end;

{ ---- lengths }

procedure LenInit(var l: TLenEnc; numPosStates: LongWord);
var ps, i: LongWord;
begin
  l.choice := kProbInit;
  l.choice2 := kProbInit;
  ps := 0;
  while ps < numPosStates do begin
    for i := 0 to 7 do begin l.low[ps, i] := kProbInit; l.mid[ps, i] := kProbInit; end;
    Inc(ps);
  end;
  for i := 0 to 255 do l.high[i] := kProbInit;
end;

procedure LenEncodeSym(e: PEnc; var l: TLenEnc; symbol, posState: LongWord);
begin
  if symbol < 8 then begin
    RcBit(e, @l.choice, 0);
    BitTreeEncode(e, @l.low[posState, 0], 3, symbol);
  end else begin
    RcBit(e, @l.choice, 1);
    if symbol < 16 then begin
      RcBit(e, @l.choice2, 0);
      BitTreeEncode(e, @l.mid[posState, 0], 3, symbol - 8);
    end else begin
      RcBit(e, @l.choice2, 1);
      BitTreeEncode(e, @l.high[0], 8, symbol - 16);
    end;
  end;
end;

procedure LenSetPrices(var l: TLenEnc; posState: LongWord);
var a0, a1, b0, b1, i, n: LongWord;
begin
  n := l.tableSize;
  a0 := Price0(l.choice);
  a1 := Price1(l.choice);
  b0 := a1 + Price0(l.choice2);
  b1 := a1 + Price1(l.choice2);
  i := 0;
  while i < 8 do begin
    if i >= n then Exit;
    l.prices[posState, i] := a0 + BitTreePrice(@l.low[posState, 0], 3, i);
    Inc(i);
  end;
  while i < 16 do begin
    if i >= n then Exit;
    l.prices[posState, i] := b0 + BitTreePrice(@l.mid[posState, 0], 3, i - 8);
    Inc(i);
  end;
  while i < n do begin
    l.prices[posState, i] := b1 + BitTreePrice(@l.high[0], 8, i - 16);
    Inc(i);
  end;
end;

procedure LenUpdateTable(var l: TLenEnc; posState: LongWord);
begin
  LenSetPrices(l, posState);
  l.counters[posState] := l.tableSize;
end;

procedure LenEncode(e: PEnc; var l: TLenEnc; symbol, posState: LongWord; updatePrice: Boolean);
begin
  LenEncodeSym(e, l, symbol, posState);
  if updatePrice then begin
    Dec(l.counters[posState]);
    if l.counters[posState] = 0 then LenUpdateTable(l, posState);
  end;
end;

{ ---- the BT4 match finder }

{ ---- CLZInWindow. buf is its virtual start (_buffer): buf[pos] is the
  current byte. The window keeps keepBefore bytes behind pos and reads
  ahead in blocks; when pos passes the last safe point, MoveBlock slides it
  down. GetOptimumFast reads through a pointer taken before such a slide,
  so the slide has to happen exactly as in the SDK. }

procedure WinReadBlock(e: PEnc);
var size, n: SizeUInt;
begin
  if e^.endReached then Exit;
  while True do begin
    size := SizeUInt((e^.winBase + e^.blockSize) - (e^.buf + e^.streamPos));
    if size = 0 then Exit;
    n := e^.srcLen - e^.srcPos;
    if n > size then n := size;
    if n = 0 then begin
      e^.posLimit := e^.streamPos;
      if (e^.buf + e^.posLimit) - (e^.winBase + e^.blockSize - e^.keepAfter) > 0 then
        e^.posLimit := LongWord((e^.winBase + e^.blockSize - e^.keepAfter) - e^.buf);
      e^.endReached := True;
      Exit;
    end;
    Move(e^.src[e^.srcPos], (e^.buf + e^.streamPos)^, n);
    Inc(e^.srcPos, n);
    e^.streamPos := e^.streamPos + LongWord(n);
    if QWord(e^.streamPos) >= QWord(e^.pos) + e^.keepAfter then begin
      e^.posLimit := e^.streamPos - e^.keepAfter;
      Exit;
    end;
  end;
end;

procedure WinMoveBlock(e: PEnc);
var offset, numBytes: PtrInt;
begin
  { only called past the last safe point, so offset > 0 }
  offset := (e^.buf + e^.pos) - (e^.winBase + e^.keepBefore);
  if offset > 0 then Dec(offset);
  numBytes := (e^.buf + e^.streamPos) - (e^.winBase + offset);
  Move((e^.winBase + offset)^, e^.winBase^, numBytes);
  e^.buf := e^.buf - offset;
end;

procedure MfMovePos(e: PEnc); inline;
begin
  Inc(e^.cycPos);
  if e^.cycPos = e^.cycSize then e^.cycPos := 0;
  Inc(e^.pos);
  if e^.pos > e^.posLimit then begin
    if (e^.buf + e^.pos) - (e^.winBase + e^.blockSize - e^.keepAfter) > 0 then WinMoveBlock(e);
    WinReadBlock(e);
  end;
end;

procedure MfGetMatches(e: PEnc; distances: PLongWord);
var lenLimit, offset, matchMinPos, maxLen, temp, hash2Value, hash3Value, hashValue: LongWord;
  curMatch, curMatch2, curMatch3, len0, len1, count, delta, cyclicPos, len, pos: LongWord;
  cur, pb: PByte;
  ptr0, ptr1, pair, son: PLongWord;
begin
  pos := e^.pos;
  if pos + e^.mfMaxLen <= e^.streamPos then
    lenLimit := e^.mfMaxLen
  else begin
    lenLimit := e^.streamPos - pos;
    if lenLimit < 4 then begin
      distances[0] := 0;
      MfMovePos(e);
      Exit;
    end;
  end;
  offset := 1;
  if pos > e^.cycSize then matchMinPos := pos - e^.cycSize else matchMinPos := 0;
  cur := e^.buf + pos;
  maxLen := 1;
  temp := CrcTable[cur[0]] xor cur[1];
  hash2Value := temp and (kHash2Size - 1);
  hash3Value := (temp xor (LongWord(cur[2]) shl 8)) and (kHash3Size - 1);
  hashValue := (temp xor (LongWord(cur[2]) shl 8) xor (CrcTable[cur[3]] shl 5)) and e^.hashMask;

  curMatch := e^.hash[kFixHashSize + hashValue];
  curMatch2 := e^.hash[hash2Value];
  curMatch3 := e^.hash[kHash3Offset + hash3Value];
  e^.hash[hash2Value] := pos;
  if curMatch2 > matchMinPos then
    if e^.buf[curMatch2] = cur[0] then begin
      maxLen := 2;
      distances[offset] := 2;
      distances[offset + 1] := pos - curMatch2 - 1;
      Inc(offset, 2);
    end;
  e^.hash[kHash3Offset + hash3Value] := pos;
  if curMatch3 > matchMinPos then
    if e^.buf[curMatch3] = cur[0] then begin
      if curMatch3 = curMatch2 then Dec(offset, 2);
      maxLen := 3;
      distances[offset] := 3;
      distances[offset + 1] := pos - curMatch3 - 1;
      Inc(offset, 2);
      curMatch2 := curMatch3;
    end;
  if (offset <> 1) and (curMatch2 = curMatch) then begin
    Dec(offset, 2);
    maxLen := 1;
  end;
  e^.hash[kFixHashSize + hashValue] := pos;

  son := e^.son;
  ptr0 := son + (e^.cycPos shl 1) + 1;
  ptr1 := son + (e^.cycPos shl 1);
  len0 := 0; len1 := 0;
  count := e^.cutValue;
  while True do begin
    if (curMatch <= matchMinPos) or (count = 0) then begin
      ptr0^ := 0; ptr1^ := 0;
      Break;
    end;
    Dec(count);
    delta := pos - curMatch;
    if delta <= e^.cycPos then cyclicPos := e^.cycPos - delta
    else cyclicPos := e^.cycPos - delta + e^.cycSize;
    pair := son + (cyclicPos shl 1);
    pb := e^.buf + curMatch;
    if len0 < len1 then len := len0 else len := len1;
    if pb[len] = cur[len] then begin
      Inc(len);
      while (len <> lenLimit) and (pb[len] = cur[len]) do Inc(len);
      if maxLen < len then begin
        maxLen := len;
        distances[offset] := len;
        distances[offset + 1] := delta - 1;
        Inc(offset, 2);
        if len = lenLimit then begin
          ptr1^ := pair[0];
          ptr0^ := pair[1];
          Break;
        end;
      end;
    end;
    if pb[len] < cur[len] then begin
      ptr1^ := curMatch;
      ptr1 := pair + 1;
      curMatch := ptr1^;
      len1 := len;
    end else begin
      ptr0^ := curMatch;
      ptr0 := pair;
      curMatch := ptr0^;
      len0 := len;
    end;
  end;
  distances[0] := offset - 1;
  MfMovePos(e);
end;

procedure MfSkip(e: PEnc; num: LongWord);
var lenLimit, matchMinPos, temp, hash2Value, hash3Value, hashValue: LongWord;
  curMatch, len0, len1, count, delta, cyclicPos, len, pos: LongWord;
  cur, pb: PByte;
  ptr0, ptr1, pair, son: PLongWord;
begin
  repeat
    pos := e^.pos;
    if pos + e^.mfMaxLen <= e^.streamPos then
      lenLimit := e^.mfMaxLen
    else begin
      lenLimit := e^.streamPos - pos;
      if lenLimit < 4 then begin
        MfMovePos(e);
        Dec(num);
        Continue;
      end;
    end;
    if pos > e^.cycSize then matchMinPos := pos - e^.cycSize else matchMinPos := 0;
    cur := e^.buf + pos;
    temp := CrcTable[cur[0]] xor cur[1];
    hash2Value := temp and (kHash2Size - 1);
    hash3Value := (temp xor (LongWord(cur[2]) shl 8)) and (kHash3Size - 1);
    hashValue := (temp xor (LongWord(cur[2]) shl 8) xor (CrcTable[cur[3]] shl 5)) and e^.hashMask;
    e^.hash[kHash3Offset + hash3Value] := pos;
    e^.hash[hash2Value] := pos;
    curMatch := e^.hash[kFixHashSize + hashValue];
    e^.hash[kFixHashSize + hashValue] := pos;

    son := e^.son;
    ptr0 := son + (e^.cycPos shl 1) + 1;
    ptr1 := son + (e^.cycPos shl 1);
    len0 := 0; len1 := 0;
    count := e^.cutValue;
    while True do begin
      if (curMatch <= matchMinPos) or (count = 0) then begin
        ptr0^ := 0; ptr1^ := 0;
        Break;
      end;
      Dec(count);
      delta := pos - curMatch;
      if delta <= e^.cycPos then cyclicPos := e^.cycPos - delta
      else cyclicPos := e^.cycPos - delta + e^.cycSize;
      pair := son + (cyclicPos shl 1);
      pb := e^.buf + curMatch;
      if len0 < len1 then len := len0 else len := len1;
      if pb[len] = cur[len] then begin
        Inc(len);
        while (len <> lenLimit) and (pb[len] = cur[len]) do Inc(len);
        if len = lenLimit then begin
          ptr1^ := pair[0];
          ptr0^ := pair[1];
          Break;
        end;
      end;
      if pb[len] < cur[len] then begin
        ptr1^ := curMatch;
        ptr1 := pair + 1;
        curMatch := ptr1^;
        len1 := len;
      end else begin
        ptr0^ := curMatch;
        ptr0 := pair;
        curMatch := ptr0^;
        len0 := len;
      end;
    end;
    MfMovePos(e);
    Dec(num);
  until num = 0;
end;

function MfGetMatchLen(e: PEnc; index: LongWord; distance, limit: LongWord): LongWord;
var p, q: PByte;
  at: LongWord;
begin
  at := e^.pos + index;
  if e^.endReached and (QWord(at) + limit > e^.streamPos) then limit := e^.streamPos - at;
  p := e^.buf + at;
  q := p - (distance + 1);
  Result := 0;
  while (Result < limit) and (p[Result] = q[Result]) do Inc(Result);
end;

{ ---- the encoder }

procedure ReadMatchDistances(e: PEnc; out lenRes, numPairs: LongWord);
begin
  lenRes := 0;
  MfGetMatches(e, @e^.matchDistances[0]);
  numPairs := e^.matchDistances[0];
  if numPairs > 0 then begin
    lenRes := e^.matchDistances[1 + numPairs - 2];
    if lenRes = e^.numFastBytes then
      lenRes := lenRes + MfGetMatchLen(e, lenRes - 1, e^.matchDistances[1 + numPairs - 1], kMatchMaxLen - lenRes);
  end;
  Inc(e^.additionalOffset);
end;

procedure MovePos(e: PEnc; num: LongWord); inline;
begin
  if num = 0 then Exit;
  Inc(e^.additionalOffset, num);
  MfSkip(e, num);
end;

function GetRepLen1Price(e: PEnc; state: Byte; posState: LongWord): LongWord; inline;
begin
  Result := Price0(e^.isRepG0[state]) + Price0(e^.isRep0Long[state * 16 + posState]);
end;

function GetPureRepPrice(e: PEnc; repIndex: LongWord; state: Byte; posState: LongWord): LongWord;
begin
  if repIndex = 0 then begin
    Result := Price0(e^.isRepG0[state]);
    Result := Result + Price1(e^.isRep0Long[state * 16 + posState]);
  end else begin
    Result := Price1(e^.isRepG0[state]);
    if repIndex = 1 then
      Result := Result + Price0(e^.isRepG1[state])
    else begin
      Result := Result + Price1(e^.isRepG1[state]);
      Result := Result + PriceBit(e^.isRepG2[state], repIndex - 2);
    end;
  end;
end;

function GetRepPrice(e: PEnc; repIndex, len: LongWord; state: Byte; posState: LongWord): LongWord; inline;
begin
  Result := e^.repLenEnc.prices[posState, len - kMatchMinLen] + GetPureRepPrice(e, repIndex, state, posState);
end;

function GetPosLenPrice(e: PEnc; pos, len, posState: LongWord): LongWord; inline;
var lps: LongWord;
begin
  lps := GetLenToPosState(len);
  if pos < kNumFullDistances then
    Result := e^.distancesPrices[lps, pos]
  else
    Result := e^.posSlotPrices[lps, GetPosSlot2(pos)] + e^.alignPrices[pos and kAlignMask];
  Result := Result + e^.lenEnc.prices[posState, len - kMatchMinLen];
end;

procedure MakeAsChar(var o: TOptimal); inline;
begin
  o.BackPrev := $FFFFFFFF;
  o.Prev1IsChar := False;
end;

procedure MakeAsShortRep(var o: TOptimal); inline;
begin
  o.BackPrev := 0;
  o.Prev1IsChar := False;
end;

function Backward(e: PEnc; out backRes: LongWord; cur: LongWord): LongWord;
var posMem, backMem, posPrev, backCur: LongWord;
  o: ^TOptimal;
begin
  o := @e^.optimum[0];
  e^.optimumEndIndex := cur;
  posMem := o[cur].PosPrev;
  backMem := o[cur].BackPrev;
  repeat
    if o[cur].Prev1IsChar then begin
      MakeAsChar(o[posMem]);
      o[posMem].PosPrev := posMem - 1;
      if o[cur].Prev2 then begin
        o[posMem - 1].Prev1IsChar := False;
        o[posMem - 1].PosPrev := o[cur].PosPrev2;
        o[posMem - 1].BackPrev := o[cur].BackPrev2;
      end;
    end;
    posPrev := posMem;
    backCur := backMem;
    backMem := o[posPrev].BackPrev;
    posMem := o[posPrev].PosPrev;
    o[posPrev].BackPrev := backCur;
    o[posPrev].PosPrev := cur;
    cur := posPrev;
  until cur = 0;
  backRes := o[0].BackPrev;
  e^.optimumCurrentIndex := o[0].PosPrev;
  Result := e^.optimumCurrentIndex;
end;

function MinL(a, b: LongWord): LongWord; inline;
begin
  if a < b then Result := a else Result := b;
end;

{ CEncoder::GetOptimum; returns lenRes. (lenRes = 1, backRes = $FFFFFFFF)
  is a literal }
function GetOptimum(e: PEnc; position: LongWord; out backRes: LongWord): LongWord;
var
  lenMain, numPairs, numAvail, numAvailFull, repMaxIndex, i, backOffset, lenTest, len, offs: LongWord;
  distance, curAndLenPrice, c2, cur, newLen, posPrev, pos, curPrice, posState, curAnd1Price: LongWord;
  matchPrice, repMatchPrice, shortRepPrice, lenEnd, normalMatchPrice, price, repLen, limit: LongWord;
  temp, lenTest2, posStateNext, nextRepMatchPrice, offset, startLen, repIndex, lenTestTemp: LongWord;
  curAndLenCharPrice, curBack, posSlot, lps, fb, psMask: LongWord;
  reps, repLens: array[0..kNumRepDistances - 1] of LongWord;
  data, pb: PByte;
  currentByte, matchByte, state, state2: Byte;
  md: PLongWord;
  nextIsChar: Boolean;
  o, curOpt, nextOpt, prevOpt, op: POptimal;
begin
  o := @e^.optimum[0];
  if e^.optimumEndIndex <> e^.optimumCurrentIndex then begin
    op := @o[e^.optimumCurrentIndex];
    Result := op^.PosPrev - e^.optimumCurrentIndex;
    backRes := op^.BackPrev;
    e^.optimumCurrentIndex := op^.PosPrev;
    Exit;
  end;
  e^.optimumCurrentIndex := 0;
  e^.optimumEndIndex := 0;
  fb := e^.numFastBytes;
  psMask := e^.posStateMask;

  if not e^.longestMatchWasFound then
    ReadMatchDistances(e, lenMain, numPairs)
  else begin
    lenMain := e^.longestMatchLength;
    numPairs := e^.numDistancePairs;
    e^.longestMatchWasFound := False;
  end;

  data := e^.buf + e^.pos - 1;
  numAvail := e^.streamPos - e^.pos + 1;
  if numAvail < 2 then begin
    backRes := $FFFFFFFF;
    Exit(1);
  end;
  if numAvail > kMatchMaxLen then numAvail := kMatchMaxLen;

  repMaxIndex := 0;
  for i := 0 to kNumRepDistances - 1 do begin
    reps[i] := e^.repDistances[i];
    backOffset := reps[i] + 1;
    pb := data - backOffset;
    if (data[0] <> pb[0]) or (data[1] <> pb[1]) then begin
      repLens[i] := 0;
      Continue;
    end;
    lenTest := 2;
    while (lenTest < numAvail) and (data[lenTest] = pb[lenTest]) do Inc(lenTest);
    repLens[i] := lenTest;
    if lenTest > repLens[repMaxIndex] then repMaxIndex := i;
  end;
  if repLens[repMaxIndex] >= fb then begin
    backRes := repMaxIndex;
    Result := repLens[repMaxIndex];
    MovePos(e, Result - 1);
    Exit;
  end;

  md := @e^.matchDistances[1];
  if lenMain >= fb then begin
    backRes := md[numPairs - 1] + kNumRepDistances;
    Result := lenMain;
    MovePos(e, lenMain - 1);
    Exit;
  end;
  currentByte := data[0];
  matchByte := (data - reps[0] - 1)^;

  if (lenMain < 2) and (currentByte <> matchByte) and (repLens[repMaxIndex] < 2) then begin
    backRes := $FFFFFFFF;
    Exit(1);
  end;

  state := e^.state;
  o[0].State := state;
  posState := position and psMask;

  o[1].Price := Price0(e^.isMatch[state * 16 + posState]) +
    LitPrice(SubCoder(e, position, e^.previousByte), state >= 7, matchByte, currentByte);
  MakeAsChar(o[1]);

  matchPrice := Price1(e^.isMatch[state * 16 + posState]);
  repMatchPrice := matchPrice + Price1(e^.isRep[state]);

  if matchByte = currentByte then begin
    shortRepPrice := repMatchPrice + GetRepLen1Price(e, state, posState);
    if shortRepPrice < o[1].Price then begin
      o[1].Price := shortRepPrice;
      MakeAsShortRep(o[1]);
    end;
  end;
  if lenMain >= repLens[repMaxIndex] then lenEnd := lenMain else lenEnd := repLens[repMaxIndex];

  if lenEnd < 2 then begin
    backRes := o[1].BackPrev;
    Exit(1);
  end;

  o[1].PosPrev := 0;
  for i := 0 to kNumRepDistances - 1 do o[0].Backs[i] := reps[i];

  len := lenEnd;
  repeat
    o[len].Price := kIfinityPrice;
    Dec(len);
  until len < 2;

  for i := 0 to kNumRepDistances - 1 do begin
    repLen := repLens[i];
    if repLen < 2 then Continue;
    price := repMatchPrice + GetPureRepPrice(e, i, state, posState);
    repeat
      curAndLenPrice := price + e^.repLenEnc.prices[posState, repLen - 2];
      op := @o[repLen];
      if curAndLenPrice < op^.Price then begin
        op^.Price := curAndLenPrice;
        op^.PosPrev := 0;
        op^.BackPrev := i;
        op^.Prev1IsChar := False;
      end;
      Dec(repLen);
    until repLen < 2;
  end;

  normalMatchPrice := matchPrice + Price0(e^.isRep[state]);

  if repLens[0] >= 2 then len := repLens[0] + 1 else len := 2;
  if len <= lenMain then begin
    offs := 0;
    while len > md[offs] do Inc(offs, 2);
    while True do begin
      distance := md[offs + 1];
      curAndLenPrice := normalMatchPrice + GetPosLenPrice(e, distance, len, posState);
      op := @o[len];
      if curAndLenPrice < op^.Price then begin
        op^.Price := curAndLenPrice;
        op^.PosPrev := 0;
        op^.BackPrev := distance + kNumRepDistances;
        op^.Prev1IsChar := False;
      end;
      if len = md[offs] then begin
        Inc(offs, 2);
        if offs = numPairs then Break;
      end;
      Inc(len);
    end;
  end;

  cur := 0;
  while True do begin
    Inc(cur);
    if cur = lenEnd then begin
      Result := Backward(e, backRes, cur);
      Exit;
    end;
    ReadMatchDistances(e, newLen, numPairs);
    if newLen >= fb then begin
      e^.numDistancePairs := numPairs;
      e^.longestMatchLength := newLen;
      e^.longestMatchWasFound := True;
      Result := Backward(e, backRes, cur);
      Exit;
    end;
    Inc(position);
    curOpt := @o[cur];
    posPrev := curOpt^.PosPrev;
    if curOpt^.Prev1IsChar then begin
      Dec(posPrev);
      if curOpt^.Prev2 then begin
        state := o[curOpt^.PosPrev2].State;
        if curOpt^.BackPrev2 < kNumRepDistances then state := RepNext[state]
        else state := MatchNext[state];
      end else
        state := o[posPrev].State;
      state := LitNext[state];
    end else
      state := o[posPrev].State;
    if posPrev = cur - 1 then begin
      if curOpt^.BackPrev = 0 then state := ShortRepNext[state]
      else state := LitNext[state];
    end else begin
      if curOpt^.Prev1IsChar and curOpt^.Prev2 then begin
        posPrev := curOpt^.PosPrev2;
        pos := curOpt^.BackPrev2;
        state := RepNext[state];
      end else begin
        pos := curOpt^.BackPrev;
        if pos < kNumRepDistances then state := RepNext[state]
        else state := MatchNext[state];
      end;
      prevOpt := @o[posPrev];
      if pos < kNumRepDistances then begin
        reps[0] := prevOpt^.Backs[pos];
        i := 1;
        while i <= pos do begin reps[i] := prevOpt^.Backs[i - 1]; Inc(i); end;
        while i < kNumRepDistances do begin reps[i] := prevOpt^.Backs[i]; Inc(i); end;
      end else begin
        reps[0] := pos - kNumRepDistances;
        for i := 1 to kNumRepDistances - 1 do reps[i] := prevOpt^.Backs[i - 1];
      end;
    end;
    curOpt^.State := state;
    for i := 0 to kNumRepDistances - 1 do curOpt^.Backs[i] := reps[i];
    curPrice := curOpt^.Price;
    data := e^.buf + e^.pos - 1;
    currentByte := data[0];
    matchByte := (data - reps[0] - 1)^;

    posState := position and psMask;

    curAnd1Price := curPrice + Price0(e^.isMatch[state * 16 + posState]) +
      LitPrice(SubCoder(e, position, (data - 1)^), state >= 7, matchByte, currentByte);

    nextOpt := @o[cur + 1];

    nextIsChar := False;
    if curAnd1Price < nextOpt^.Price then begin
      nextOpt^.Price := curAnd1Price;
      nextOpt^.PosPrev := cur;
      MakeAsChar(nextOpt^);
      nextIsChar := True;
    end;

    matchPrice := curPrice + Price1(e^.isMatch[state * 16 + posState]);
    repMatchPrice := matchPrice + Price1(e^.isRep[state]);

    if (matchByte = currentByte) and not ((nextOpt^.PosPrev < cur) and (nextOpt^.BackPrev = 0)) then begin
      shortRepPrice := repMatchPrice + GetRepLen1Price(e, state, posState);
      if shortRepPrice <= nextOpt^.Price then begin
        nextOpt^.Price := shortRepPrice;
        nextOpt^.PosPrev := cur;
        MakeAsShortRep(nextOpt^);
        nextIsChar := True;
      end;
    end;

    numAvailFull := MinL(kNumOpts - 1 - cur, e^.streamPos - e^.pos + 1);
    numAvail := numAvailFull;

    if numAvail < 2 then Continue;
    if numAvail > fb then numAvail := fb;
    if (not nextIsChar) and (matchByte <> currentByte) then begin
      { try Literal + rep0 }
      backOffset := reps[0] + 1;
      pb := data - backOffset;
      limit := MinL(numAvailFull, fb + 1);
      temp := 1;
      while (temp < limit) and (data[temp] = pb[temp]) do Inc(temp);
      lenTest2 := temp - 1;
      if lenTest2 >= 2 then begin
        state2 := LitNext[state];
        posStateNext := (position + 1) and psMask;
        nextRepMatchPrice := curAnd1Price + Price1(e^.isMatch[state2 * 16 + posStateNext]) +
          Price1(e^.isRep[state2]);
        offset := cur + 1 + lenTest2;
        while lenEnd < offset do begin
          Inc(lenEnd);
          o[lenEnd].Price := kIfinityPrice;
        end;
        curAndLenPrice := nextRepMatchPrice + GetRepPrice(e, 0, lenTest2, state2, posStateNext);
        op := @o[offset];
        if curAndLenPrice < op^.Price then begin
          op^.Price := curAndLenPrice;
          op^.PosPrev := cur + 1;
          op^.BackPrev := 0;
          op^.Prev1IsChar := True;
          op^.Prev2 := False;
        end;
      end;
    end;

    startLen := 2;
    for repIndex := 0 to kNumRepDistances - 1 do begin
      backOffset := reps[repIndex] + 1;
      pb := data - backOffset;
      if (data[0] <> pb[0]) or (data[1] <> pb[1]) then Continue;
      lenTest := 2;
      while (lenTest < numAvail) and (data[lenTest] = pb[lenTest]) do Inc(lenTest);
      while lenEnd < cur + lenTest do begin
        Inc(lenEnd);
        o[lenEnd].Price := kIfinityPrice;
      end;
      lenTestTemp := lenTest;
      price := repMatchPrice + GetPureRepPrice(e, repIndex, state, posState);
      repeat
        curAndLenPrice := price + e^.repLenEnc.prices[posState, lenTest - 2];
        op := @o[cur + lenTest];
        if curAndLenPrice < op^.Price then begin
          op^.Price := curAndLenPrice;
          op^.PosPrev := cur;
          op^.BackPrev := repIndex;
          op^.Prev1IsChar := False;
        end;
        Dec(lenTest);
      until lenTest < 2;
      lenTest := lenTestTemp;

      if repIndex = 0 then startLen := lenTest + 1;

      lenTest2 := lenTest + 1;
      limit := MinL(numAvailFull, lenTest2 + fb);
      while (lenTest2 < limit) and (data[lenTest2] = pb[lenTest2]) do Inc(lenTest2);
      lenTest2 := lenTest2 - (lenTest + 1);
      if lenTest2 >= 2 then begin
        state2 := RepNext[state];
        posStateNext := (position + lenTest) and psMask;
        curAndLenCharPrice := price + e^.repLenEnc.prices[posState, lenTest - 2] +
          Price0(e^.isMatch[state2 * 16 + posStateNext]) +
          LitPrice(SubCoder(e, position + lenTest, data[lenTest - 1]), True, pb[lenTest], data[lenTest]);
        state2 := LitNext[state2];
        posStateNext := (position + lenTest + 1) and psMask;
        nextRepMatchPrice := curAndLenCharPrice + Price1(e^.isMatch[state2 * 16 + posStateNext]) +
          Price1(e^.isRep[state2]);
        offset := cur + lenTest + 1 + lenTest2;
        while lenEnd < offset do begin
          Inc(lenEnd);
          o[lenEnd].Price := kIfinityPrice;
        end;
        curAndLenPrice := nextRepMatchPrice + GetRepPrice(e, 0, lenTest2, state2, posStateNext);
        op := @o[offset];
        if curAndLenPrice < op^.Price then begin
          op^.Price := curAndLenPrice;
          op^.PosPrev := cur + lenTest + 1;
          op^.BackPrev := 0;
          op^.Prev1IsChar := True;
          op^.Prev2 := True;
          op^.PosPrev2 := cur;
          op^.BackPrev2 := repIndex;
        end;
      end;
    end;

    if newLen > numAvail then begin
      newLen := numAvail;
      numPairs := 0;
      while newLen > md[numPairs] do Inc(numPairs, 2);
      md[numPairs] := newLen;
      Inc(numPairs, 2);
    end;
    if newLen >= startLen then begin
      normalMatchPrice := matchPrice + Price0(e^.isRep[state]);
      while lenEnd < cur + newLen do begin
        Inc(lenEnd);
        o[lenEnd].Price := kIfinityPrice;
      end;

      offs := 0;
      while startLen > md[offs] do Inc(offs, 2);
      curBack := md[offs + 1];
      posSlot := GetPosSlot2(curBack);
      lenTest := startLen;
      while True do begin
        curAndLenPrice := normalMatchPrice;
        lps := GetLenToPosState(lenTest);
        if curBack < kNumFullDistances then
          curAndLenPrice := curAndLenPrice + e^.distancesPrices[lps, curBack]
        else
          curAndLenPrice := curAndLenPrice + e^.posSlotPrices[lps, posSlot] + e^.alignPrices[curBack and kAlignMask];
        curAndLenPrice := curAndLenPrice + e^.lenEnc.prices[posState, lenTest - kMatchMinLen];

        op := @o[cur + lenTest];
        if curAndLenPrice < op^.Price then begin
          op^.Price := curAndLenPrice;
          op^.PosPrev := cur;
          op^.BackPrev := curBack + kNumRepDistances;
          op^.Prev1IsChar := False;
        end;

        if lenTest = md[offs] then begin
          { try Match + Literal + Rep0 }
          backOffset := curBack + 1;
          pb := data - backOffset;
          lenTest2 := lenTest + 1;
          limit := MinL(numAvailFull, lenTest2 + fb);
          while (lenTest2 < limit) and (data[lenTest2] = pb[lenTest2]) do Inc(lenTest2);
          lenTest2 := lenTest2 - (lenTest + 1);
          if lenTest2 >= 2 then begin
            state2 := MatchNext[state];
            posStateNext := (position + lenTest) and psMask;
            curAndLenCharPrice := curAndLenPrice + Price0(e^.isMatch[state2 * 16 + posStateNext]) +
              LitPrice(SubCoder(e, position + lenTest, data[lenTest - 1]), True, pb[lenTest], data[lenTest]);
            state2 := LitNext[state2];
            posStateNext := (posStateNext + 1) and psMask;
            nextRepMatchPrice := curAndLenCharPrice + Price1(e^.isMatch[state2 * 16 + posStateNext]) +
              Price1(e^.isRep[state2]);
            offset := cur + lenTest + 1 + lenTest2;
            while lenEnd < offset do begin
              Inc(lenEnd);
              o[lenEnd].Price := kIfinityPrice;
            end;
            c2 := nextRepMatchPrice + GetRepPrice(e, 0, lenTest2, state2, posStateNext);
            op := @o[offset];
            if c2 < op^.Price then begin
              op^.Price := c2;
              op^.PosPrev := cur + lenTest + 1;
              op^.BackPrev := 0;
              op^.Prev1IsChar := True;
              op^.Prev2 := True;
              op^.PosPrev2 := cur;
              op^.BackPrev2 := curBack + kNumRepDistances;
            end;
          end;
          Inc(offs, 2);
          if offs = numPairs then Break;
          curBack := md[offs + 1];
          if curBack >= kNumFullDistances then posSlot := GetPosSlot2(curBack);
        end;
        Inc(lenTest);
      end;
    end;
  end;
end;

function ChangePair(smallDist, bigDist: LongWord): Boolean; inline;
begin
  Result := (bigDist shr 7) > smallDist;
end;

function GetOptimumFast(e: PEnc; out backRes: LongWord): LongWord;
var lenMain, numPairs, numAvail, repMaxIndex, i, backOffset, len, backMain, newDistance, fb, lml: LongWord;
  repLens: array[0..kNumRepDistances - 1] of LongWord;
  data, pb: PByte;
  md: PLongWord;
begin
  fb := e^.numFastBytes;
  if not e^.longestMatchWasFound then
    ReadMatchDistances(e, lenMain, numPairs)
  else begin
    lenMain := e^.longestMatchLength;
    numPairs := e^.numDistancePairs;
    e^.longestMatchWasFound := False;
  end;

  data := e^.buf + e^.pos - 1;
  numAvail := e^.streamPos - e^.pos + 1;
  if numAvail > kMatchMaxLen then numAvail := kMatchMaxLen;
  if numAvail < 2 then begin
    backRes := $FFFFFFFF;
    Exit(1);
  end;

  repMaxIndex := 0;
  for i := 0 to kNumRepDistances - 1 do begin
    backOffset := e^.repDistances[i] + 1;
    pb := data - backOffset;
    if (data[0] <> pb[0]) or (data[1] <> pb[1]) then begin
      repLens[i] := 0;
      Continue;
    end;
    len := 2;
    while (len < numAvail) and (data[len] = pb[len]) do Inc(len);
    if len >= fb then begin
      backRes := i;
      Result := len;
      MovePos(e, len - 1);
      Exit;
    end;
    repLens[i] := len;
    if len > repLens[repMaxIndex] then repMaxIndex := i;
  end;
  md := @e^.matchDistances[1];
  if lenMain >= fb then begin
    backRes := md[numPairs - 1] + kNumRepDistances;
    Result := lenMain;
    MovePos(e, lenMain - 1);
    Exit;
  end;

  backMain := 0;
  if lenMain >= 2 then begin
    backMain := md[numPairs - 1];
    while (numPairs > 2) and (lenMain = md[numPairs - 4] + 1) do begin
      if not ChangePair(md[numPairs - 3], backMain) then Break;
      Dec(numPairs, 2);
      lenMain := md[numPairs - 2];
      backMain := md[numPairs - 1];
    end;
    if (lenMain = 2) and (backMain >= $80) then lenMain := 1;
  end;

  if repLens[repMaxIndex] >= 2 then
    if (repLens[repMaxIndex] + 1 >= lenMain) or
       ((repLens[repMaxIndex] + 2 >= lenMain) and (backMain > (1 shl 9))) or
       ((repLens[repMaxIndex] + 3 >= lenMain) and (backMain > (1 shl 15))) then begin
      backRes := repMaxIndex;
      Result := repLens[repMaxIndex];
      MovePos(e, Result - 1);
      Exit;
    end;

  if (lenMain >= 2) and (numAvail > 2) then begin
    ReadMatchDistances(e, e^.longestMatchLength, e^.numDistancePairs);
    lml := e^.longestMatchLength;
    if lml >= 2 then begin
      newDistance := md[e^.numDistancePairs - 1];
      if ((lml >= lenMain) and (newDistance < backMain)) or
         ((lml = lenMain + 1) and not ChangePair(backMain, newDistance)) or
         (lml > lenMain + 1) or
         ((lml + 1 >= lenMain) and (lenMain >= 3) and ChangePair(newDistance, backMain)) then begin
        e^.longestMatchWasFound := True;
        backRes := $FFFFFFFF;
        Exit(1);
      end;
    end;
    Inc(data);
    Dec(numAvail);
    for i := 0 to kNumRepDistances - 1 do begin
      backOffset := e^.repDistances[i] + 1;
      pb := data - backOffset;
      if (data[1] <> pb[1]) or (data[2] <> pb[2]) then begin
        repLens[i] := 0;
        Continue;
      end;
      len := 2;
      while (len < numAvail) and (data[len] = pb[len]) do Inc(len);
      if len + 1 >= lenMain then begin
        e^.longestMatchWasFound := True;
        backRes := $FFFFFFFF;
        Exit(1);
      end;
    end;
    backRes := backMain + kNumRepDistances;
    Result := lenMain;
    MovePos(e, lenMain - 2);
    Exit;
  end;
  backRes := $FFFFFFFF;
  Result := 1;
end;

procedure FillDistancesPrices(e: PEnc);
var tempPrices: array[0..kNumFullDistances - 1] of LongWord;
  i, posSlot, footerBits, base, lps: LongWord;
begin
  for i := kStartPosModelIndex to kNumFullDistances - 1 do begin
    posSlot := GetPosSlot(i);
    footerBits := (posSlot shr 1) - 1;
    base := (2 or (posSlot and 1)) shl footerBits;
    tempPrices[i] := ReverseBitTreePrice(PLongWord(@e^.posEncoders[0]) + (PtrInt(base) - PtrInt(posSlot) - 1),
      footerBits, i - base);
  end;
  for lps := 0 to kNumLenToPosStates - 1 do begin
    posSlot := 0;
    while posSlot < e^.distTableSize do begin
      e^.posSlotPrices[lps, posSlot] := BitTreePrice(@e^.posSlotEnc[lps, 0], kNumPosSlotBits, posSlot);
      Inc(posSlot);
    end;
    posSlot := kEndPosModelIndex;
    while posSlot < e^.distTableSize do begin
      e^.posSlotPrices[lps, posSlot] := e^.posSlotPrices[lps, posSlot] +
        ((((posSlot shr 1) - 1) - kNumAlignBits) shl 6);
      Inc(posSlot);
    end;
    for i := 0 to kStartPosModelIndex - 1 do
      e^.distancesPrices[lps, i] := e^.posSlotPrices[lps, i];
    for i := kStartPosModelIndex to kNumFullDistances - 1 do
      e^.distancesPrices[lps, i] := e^.posSlotPrices[lps, GetPosSlot(i)] + tempPrices[i];
  end;
  e^.matchPriceCount := 0;
end;

procedure FillAlignPrices(e: PEnc);
var i: LongWord;
begin
  for i := 0 to kAlignTableSize - 1 do
    e^.alignPrices[i] := ReverseBitTreePrice(@e^.posAlign[0], kNumAlignBits, i);
  e^.alignPriceCount := 0;
end;

procedure Flush(e: PEnc);
var i: Integer;
begin
  for i := 1 to 5 do ShiftLow(e);
end;

procedure EncodeAll(e: PEnc);
var len, back, numPairs, posState, nowPos, distance, posSlot, footerBits, base, posReduced: LongWord;
  curByte, matchByte: Byte;
  sub: PLongWord;
  cur: PByte;
begin
  if e^.streamPos - e^.pos = 0 then begin Flush(e); Exit; end;
  ReadMatchDistances(e, len, numPairs);
  RcBit(e, @e^.isMatch[e^.state * 16 + 0], 0);
  e^.state := LitNext[e^.state];
  curByte := (e^.buf + e^.pos - e^.additionalOffset)^;
  LitEncode(e, SubCoder(e, 0, e^.previousByte), curByte);
  e^.previousByte := curByte;
  Dec(e^.additionalOffset);
  nowPos := 1;
  if e^.streamPos - e^.pos = 0 then begin Flush(e); Exit; end;

  while True do begin
    if e^.fastMode then len := GetOptimumFast(e, back)
    else len := GetOptimum(e, nowPos, back);

    posState := nowPos and e^.posStateMask;
    cur := e^.buf + e^.pos;
    if (len = 1) and (back = $FFFFFFFF) then begin
      RcBit(e, @e^.isMatch[e^.state * 16 + posState], 0);
      curByte := (cur - e^.additionalOffset)^;
      sub := SubCoder(e, nowPos, e^.previousByte);
      if e^.state < 7 then
        LitEncode(e, sub, curByte)
      else begin
        matchByte := (cur - e^.repDistances[0] - 1 - e^.additionalOffset)^;
        LitEncodeMatched(e, sub, matchByte, curByte);
      end;
      e^.state := LitNext[e^.state];
      e^.previousByte := curByte;
    end else begin
      RcBit(e, @e^.isMatch[e^.state * 16 + posState], 1);
      if back < kNumRepDistances then begin
        RcBit(e, @e^.isRep[e^.state], 1);
        if back = 0 then begin
          RcBit(e, @e^.isRepG0[e^.state], 0);
          RcBit(e, @e^.isRep0Long[e^.state * 16 + posState], Ord(len <> 1));
        end else begin
          distance := e^.repDistances[back];
          RcBit(e, @e^.isRepG0[e^.state], 1);
          if back = 1 then
            RcBit(e, @e^.isRepG1[e^.state], 0)
          else begin
            RcBit(e, @e^.isRepG1[e^.state], 1);
            RcBit(e, @e^.isRepG2[e^.state], back - 2);
            if back = 3 then e^.repDistances[3] := e^.repDistances[2];
            e^.repDistances[2] := e^.repDistances[1];
          end;
          e^.repDistances[1] := e^.repDistances[0];
          e^.repDistances[0] := distance;
        end;
        if len = 1 then
          e^.state := ShortRepNext[e^.state]
        else begin
          LenEncode(e, e^.repLenEnc, len - kMatchMinLen, posState, not e^.fastMode);
          e^.state := RepNext[e^.state];
        end;
      end else begin
        RcBit(e, @e^.isRep[e^.state], 0);
        e^.state := MatchNext[e^.state];
        LenEncode(e, e^.lenEnc, len - kMatchMinLen, posState, not e^.fastMode);
        back := back - kNumRepDistances;
        posSlot := GetPosSlot(back);
        BitTreeEncode(e, @e^.posSlotEnc[GetLenToPosState(len), 0], kNumPosSlotBits, posSlot);
        if posSlot >= kStartPosModelIndex then begin
          footerBits := (posSlot shr 1) - 1;
          base := (2 or (posSlot and 1)) shl footerBits;
          posReduced := back - base;
          if posSlot < kEndPosModelIndex then
            ReverseBitTreeEncode(e, PLongWord(@e^.posEncoders[0]) + (PtrInt(base) - PtrInt(posSlot) - 1),
              footerBits, posReduced)
          else begin
            RcDirectBits(e, posReduced shr kNumAlignBits, footerBits - kNumAlignBits);
            ReverseBitTreeEncode(e, @e^.posAlign[0], kNumAlignBits, posReduced and kAlignMask);
            Inc(e^.alignPriceCount);
          end;
        end;
        e^.repDistances[3] := e^.repDistances[2];
        e^.repDistances[2] := e^.repDistances[1];
        e^.repDistances[1] := e^.repDistances[0];
        e^.repDistances[0] := back;
        Inc(e^.matchPriceCount);
      end;
      e^.previousByte := (cur + len - 1 - e^.additionalOffset)^;
    end;
    e^.additionalOffset := e^.additionalOffset - len;
    nowPos := nowPos + len;
    if e^.failed then Exit;
    if e^.additionalOffset = 0 then begin
      if not e^.fastMode then begin
        if e^.matchPriceCount >= (1 shl 7) then FillDistancesPrices(e);
        if e^.alignPriceCount >= kAlignTableSize then FillAlignPrices(e);
      end;
      if e^.streamPos - e^.pos = 0 then begin Flush(e); Exit; end;
    end;
  end;
end;

function Encode(src: PByte; slen: SizeUInt; lc, lp, pb: Integer; dictSize: LongWord;
  fastMode, numFastBytes: Integer; dst, expect: PByte; dcap: SizeUInt; out dlen: SizeUInt): Integer;
var e: PEnc;
  hs, dicLog, i, j, numLit, sonPairs: LongWord;
  numItems: QWord;
begin
  dlen := 0;
  if (lc < 0) or (lc > 8) or (lp < 0) or (lp > 4) or (pb < 0) or (pb > 4) or
     (dictSize < 1) or (dictSize > 1 shl 30) or (numFastBytes < 5) or (numFastBytes > kMatchMaxLen) or
     (slen > LZMA_MAX_INPUT) or ((src = nil) and (slen > 0)) then
    Exit(LZMA_E_ARGUMENT);
  e := GetMem(SizeOf(TEnc));
  if e = nil then Exit(LZMA_E_NOMEM);
  FillChar(e^, SizeOf(TEnc), 0);
  try
    numLit := LongWord($300) shl (lc + lp);
    e^.lit := GetMem(numLit * SizeOf(LongWord));
    if e^.lit = nil then Exit(LZMA_E_NOMEM);
    for i := 0 to numLit - 1 do e^.lit[i] := kProbInit;
    e^.lc := lc;
    e^.litPosMask := (LongWord(1) shl lp) - 1;
    e^.fastMode := fastMode = 0;
    e^.numFastBytes := numFastBytes;
    e^.posStateMask := (LongWord(1) shl pb) - 1;
    dicLog := 0;
    while dicLog < 30 do begin
      if dictSize <= (LongWord(1) shl dicLog) then Break;
      Inc(dicLog);
    end;
    e^.distTableSize := dicLog * 2;

    { the match finder (CMatchFinder::Create with historySize = dictSize,
      matchMaxLen = numFastBytes) }
    e^.cutValue := 16 + (LongWord(numFastBytes) shr 1);
    e^.mfMaxLen := numFastBytes;
    e^.cycSize := dictSize + 1;
    hs := dictSize - 1;
    hs := hs or (hs shr 1);
    hs := hs or (hs shr 2);
    hs := hs or (hs shr 4);
    hs := hs or (hs shr 8);
    hs := hs shr 1;
    hs := hs or $FFFF;
    if hs > (1 shl 24) then hs := hs shr 1;
    e^.hashMask := hs;
    Inc(hs);
    e^.hashSizeSum := hs + kFixHashSize;
    { the cyclic buffer never wraps when the input is shorter: only its
      first slen + 1 pairs are used then }
    if QWord(e^.cycSize) > QWord(slen) + 2 then sonPairs := slen + 2 else sonPairs := e^.cycSize;
    numItems := QWord(e^.hashSizeSum) + QWord(sonPairs) * 2;
    if numItems > High(SizeUInt) div SizeOf(LongWord) then Exit(LZMA_E_NOMEM);
    e^.hash := GetMem(SizeUInt(numItems) * SizeOf(LongWord));
    if e^.hash = nil then Exit(LZMA_E_NOMEM);
    FillChar(e^.hash^, SizeUInt(e^.hashSizeSum) * SizeOf(LongWord), 0);
    e^.son := e^.hash + e^.hashSizeSum;
    { CLZInWindow::Create(dictSize + kNumOpts, numFastBytes + kMatchMaxLen + 1, reserve) }
    e^.keepBefore := dictSize + kNumOpts;
    e^.keepAfter := LongWord(numFastBytes) + kMatchMaxLen + 1;
    e^.blockSize := e^.keepBefore + e^.keepAfter + (e^.keepBefore + e^.keepAfter) div 2 + 256;
    if QWord(slen) + e^.keepAfter <= e^.blockSize then begin
      { the window never moves (pos stays below its last safe point), and
        its first read takes the whole input: read src in place }
      e^.buf := src - 1;
      e^.pos := 1;
      e^.streamPos := LongWord(slen) + 1;
      e^.posLimit := High(LongWord);
      e^.endReached := True;
    end else begin
      e^.winBase := GetMem(e^.blockSize);
      if e^.winBase = nil then Exit(LZMA_E_NOMEM);
      FillChar(e^.winBase^, e^.blockSize, 0);
      e^.src := src;
      e^.srcLen := slen;
      e^.buf := e^.winBase;
      e^.pos := 0;
      e^.streamPos := 0;
      WinReadBlock(e);
      { CMatchFinder::Init: ReduceOffsets(-1) }
      e^.buf := e^.buf - 1;
      Inc(e^.posLimit);
      Inc(e^.pos);
      Inc(e^.streamPos);
    end;
    e^.cycPos := 0;

    { CEncoder::Init }
    e^.range := $FFFFFFFF;
    e^.cacheSize := 1;
    e^.outp := dst;
    e^.expect := expect;
    e^.outCap := dcap;
    for i := 0 to kNumStates - 1 do begin
      for j := 0 to 15 do begin
        e^.isMatch[i * 16 + j] := kProbInit;
        e^.isRep0Long[i * 16 + j] := kProbInit;
      end;
      e^.isRep[i] := kProbInit;
      e^.isRepG0[i] := kProbInit;
      e^.isRepG1[i] := kProbInit;
      e^.isRepG2[i] := kProbInit;
    end;
    for i := 0 to kNumLenToPosStates - 1 do
      for j := 0 to 63 do e^.posSlotEnc[i, j] := kProbInit;
    for i := 0 to High(e^.posEncoders) do e^.posEncoders[i] := kProbInit;
    for i := 0 to kAlignTableSize - 1 do e^.posAlign[i] := kProbInit;
    LenInit(e^.lenEnc, LongWord(1) shl pb);
    LenInit(e^.repLenEnc, LongWord(1) shl pb);

    { CEncoder::SetStreams }
    if not e^.fastMode then begin
      FillDistancesPrices(e);
      FillAlignPrices(e);
    end;
    e^.lenEnc.tableSize := LongWord(numFastBytes) + 1 - kMatchMinLen;
    e^.repLenEnc.tableSize := e^.lenEnc.tableSize;
    i := 0;
    while i < (LongWord(1) shl pb) do begin
      LenUpdateTable(e^.lenEnc, i);
      LenUpdateTable(e^.repLenEnc, i);
      Inc(i);
    end;

    EncodeAll(e);
    if e^.failed then begin
      if expect <> nil then Exit(LZMA_E_MISMATCH);
      Exit(LZMA_E_ERROR);
    end;
    if (expect <> nil) and (e^.outPos <> dcap) then Exit(LZMA_E_MISMATCH);
    dlen := e^.outPos;
    Result := LZMA_OK;
  finally
    if e^.hash <> nil then FreeMem(e^.hash);
    if e^.winBase <> nil then FreeMem(e^.winBase);
    if e^.lit <> nil then FreeMem(e^.lit);
    FreeMem(e);
  end;
end;

function LzmaEncodeRaw(src: PByte; slen: SizeUInt; lc, lp, pb: Integer; dictSize: LongWord;
  fastMode, numFastBytes: Integer; dst: PByte; dcap: SizeUInt; out dlen: SizeUInt): Integer;
begin
  Result := Encode(src, slen, lc, lp, pb, dictSize, fastMode, numFastBytes, dst, nil, dcap, dlen);
end;

function LzmaEncodeMatch(src: PByte; slen: SizeUInt; lc, lp, pb: Integer; dictSize: LongWord;
  fastMode, numFastBytes: Integer; expect: PByte; elen: SizeUInt): Integer;
var n: SizeUInt;
begin
  if (expect = nil) and (elen > 0) then Exit(LZMA_E_ARGUMENT);
  if expect = nil then Exit(LZMA_E_MISMATCH);
  Result := Encode(src, slen, lc, lp, pb, dictSize, fastMode, numFastBytes, nil, expect, elen, n);
end;

{ ---------------------------------------------------------------- decoder }

const
  kLenNumLowBits = 3;
  kLenNumMidBits = 3;
  kLenNumHighBits = 8;
  LenChoice = 0;
  LenChoice2 = 1;
  LenLow = 2;
  LenMid = LenLow + (16 shl kLenNumLowBits);
  LenHigh = LenMid + (16 shl kLenNumMidBits);
  kNumLenProbs = LenHigh + (1 shl kLenNumHighBits);
  IsMatchP = 0;
  IsRepP = IsMatchP + (kNumStates shl 4);
  IsRepG0P = IsRepP + kNumStates;
  IsRepG1P = IsRepG0P + kNumStates;
  IsRepG2P = IsRepG1P + kNumStates;
  IsRep0LongP = IsRepG2P + kNumStates;
  PosSlotP = IsRep0LongP + (kNumStates shl 4);
  SpecPosP = PosSlotP + (kNumLenToPosStates shl kNumPosSlotBits);
  AlignP = SpecPosP + kNumFullDistances - kEndPosModelIndex;
  LenCoderP = AlignP + kAlignTableSize;
  RepLenCoderP = LenCoderP + kNumLenProbs;
  LiteralP = RepLenCoderP + kNumLenProbs;   { 1846 }

type
  TRcDec = record
    buf, lim: PByte;
    range, code: LongWord;
    overrun: Boolean;
  end;

procedure DecNormalize(var d: TRcDec); inline;
begin
  if d.range < kTopValue then begin
    if d.buf = d.lim then d.overrun := True
    else begin
      d.code := (d.code shl 8) or d.buf^;
      Inc(d.buf);
    end;
    d.range := d.range shl 8;
  end;
end;

function DecBit(var d: TRcDec; p: PWord): LongWord; inline;
var bound, v: LongWord;
begin
  DecNormalize(d);
  v := p^;
  bound := (d.range shr 11) * v;
  if d.code < bound then begin
    d.range := bound;
    p^ := Word(v + ((kBitModelTotal - v) shr kNumMoveBits));
    Result := 0;
  end else begin
    d.range := d.range - bound;
    d.code := d.code - bound;
    p^ := Word(v - (v shr kNumMoveBits));
    Result := 1;
  end;
end;

function DecTree(var d: TRcDec; probs: PWord; numLevels: Integer): LongWord;
var i: Integer;
begin
  Result := 1;
  for i := 1 to numLevels do
    Result := (Result shl 1) + DecBit(d, probs + Result);
  Result := Result - (LongWord(1) shl numLevels);
end;

function LzmaDecodeRaw(src: PByte; slen: SizeUInt; lc, lp, pb: Integer; dst: PByte;
  dlenExpected: SizeUInt; out consumed, produced: SizeUInt): Integer;
var
  p, prob, probLen: PWord;
  d: TRcDec;
  numProbs, i: SizeUInt;
  nowPos: SizeUInt;
  previousByte: Byte;
  posStateMask, literalPosMask, posState: LongWord;
  state: Integer;
  rep0, rep1, rep2, rep3, distance, symbol, matchByte, bit, len, offset, posSlot, mi, ibit: LongWord;
  numBits, numDirectBits, k: Integer;

  function Finish(r: Integer): Integer;
  begin
    consumed := SizeUInt(d.buf - src);
    produced := nowPos;
    if d.overrun then Result := LZMA_E_INPUT_OVERRUN else Result := r;
  end;

begin
  consumed := 0;
  produced := 0;
  if (lc < 0) or (lc > 8) or (lp < 0) or (lp > 4) or (pb < 0) or (pb > 4) or
     ((src = nil) and (slen > 0)) or ((dst = nil) and (dlenExpected > 0)) then
    Exit(LZMA_E_ARGUMENT);
  numProbs := LiteralP + (SizeUInt($300) shl (lc + lp));
  p := GetMem(numProbs * SizeOf(Word));
  if p = nil then Exit(LZMA_E_NOMEM);
  try
    for i := 0 to numProbs - 1 do p[i] := kBitModelTotal shr 1;
    nowPos := 0;
    previousByte := 0;
    posStateMask := (LongWord(1) shl pb) - 1;
    literalPosMask := (LongWord(1) shl lp) - 1;
    state := 0;
    rep0 := 1; rep1 := 1; rep2 := 1; rep3 := 1;
    d.buf := src;
    d.lim := src + slen;
    d.overrun := False;
    d.code := 0;
    d.range := $FFFFFFFF;
    for k := 1 to 5 do begin
      if d.buf = d.lim then begin d.overrun := True; Exit(Finish(LZMA_E_INPUT_OVERRUN)); end;
      d.code := (d.code shl 8) or d.buf^;
      Inc(d.buf);
    end;

    while nowPos < dlenExpected do begin
      if d.overrun then Exit(Finish(LZMA_E_INPUT_OVERRUN));
      posState := LongWord(nowPos) and posStateMask;
      prob := p + IsMatchP + (state shl 4) + posState;
      if DecBit(d, prob) = 0 then begin
        symbol := 1;
        prob := p + LiteralP + $300 * (((LongWord(nowPos) and literalPosMask) shl lc) +
          (LongWord(previousByte) shr (8 - lc)));
        if state >= 7 then begin
          { state >= 7 follows a match, whose rep0 <= nowPos was checked }
          matchByte := dst[nowPos - rep0];
          repeat
            matchByte := matchByte shl 1;
            bit := matchByte and $100;
            ibit := DecBit(d, prob + $100 + bit + symbol);
            symbol := (symbol shl 1) + ibit;
            if (ibit = 0) <> (bit = 0) then Break;
          until symbol >= $100;
        end;
        while symbol < $100 do
          symbol := (symbol shl 1) + DecBit(d, prob + symbol);
        previousByte := Byte(symbol);
        dst[nowPos] := previousByte;
        Inc(nowPos);
        if state < 4 then state := 0
        else if state < 10 then Dec(state, 3)
        else Dec(state, 6);
        Continue;
      end;
      if DecBit(d, p + IsRepP + state) = 0 then begin
        rep3 := rep2; rep2 := rep1; rep1 := rep0;
        if state < 7 then state := 0 else state := 3;
        prob := p + LenCoderP;
      end else begin
        if DecBit(d, p + IsRepG0P + state) = 0 then begin
          if DecBit(d, p + IsRep0LongP + (state shl 4) + posState) = 0 then begin
            if nowPos = 0 then Exit(Finish(LZMA_E_ERROR));
            if state < 7 then state := 9 else state := 11;
            if rep0 > nowPos then Exit(Finish(LZMA_E_ERROR));   { cannot happen; kept for safety }
            previousByte := dst[nowPos - rep0];
            dst[nowPos] := previousByte;
            Inc(nowPos);
            Continue;
          end;
        end else begin
          if DecBit(d, p + IsRepG1P + state) = 0 then
            distance := rep1
          else begin
            if DecBit(d, p + IsRepG2P + state) = 0 then
              distance := rep2
            else begin
              distance := rep3;
              rep3 := rep2;
            end;
            rep2 := rep1;
          end;
          rep1 := rep0;
          rep0 := distance;
        end;
        if state < 7 then state := 8 else state := 11;
        prob := p + RepLenCoderP;
      end;
      probLen := prob + LenChoice;
      if DecBit(d, probLen) = 0 then begin
        probLen := prob + LenLow + (posState shl kLenNumLowBits);
        offset := 0;
        numBits := kLenNumLowBits;
      end else begin
        probLen := prob + LenChoice2;
        if DecBit(d, probLen) = 0 then begin
          probLen := prob + LenMid + (posState shl kLenNumMidBits);
          offset := 8;
          numBits := kLenNumMidBits;
        end else begin
          probLen := prob + LenHigh;
          offset := 16;
          numBits := kLenNumHighBits;
        end;
      end;
      len := DecTree(d, probLen, numBits) + offset;
      if state < 4 then begin
        Inc(state, 7);
        if len < kNumLenToPosStates then
          prob := p + PosSlotP + (len shl kNumPosSlotBits)
        else
          prob := p + PosSlotP + ((kNumLenToPosStates - 1) shl kNumPosSlotBits);
        posSlot := DecTree(d, prob, kNumPosSlotBits);
        if posSlot >= kStartPosModelIndex then begin
          numDirectBits := Integer(posSlot shr 1) - 1;
          rep0 := 2 or (posSlot and 1);
          if posSlot < kEndPosModelIndex then begin
            rep0 := rep0 shl numDirectBits;
            prob := p + SpecPosP + rep0 - posSlot - 1;
          end else begin
            Dec(numDirectBits, kNumAlignBits);
            repeat
              DecNormalize(d);
              d.range := d.range shr 1;
              rep0 := rep0 shl 1;
              if d.code >= d.range then begin
                d.code := d.code - d.range;
                rep0 := rep0 or 1;
              end;
              Dec(numDirectBits);
            until numDirectBits = 0;
            prob := p + AlignP;
            rep0 := rep0 shl kNumAlignBits;
            numDirectBits := kNumAlignBits;
          end;
          k := 1;
          mi := 1;
          repeat
            if DecBit(d, prob + mi) = 0 then
              mi := mi shl 1
            else begin
              mi := (mi shl 1) + 1;
              rep0 := rep0 or LongWord(k);
            end;
            k := k shl 1;
            Dec(numDirectBits);
          until numDirectBits = 0;
        end else
          rep0 := posSlot;
        rep0 := rep0 + 1;
        if rep0 = 0 then
          Break;   { the end marker }
      end;
      len := len + kMatchMinLen;
      if rep0 > nowPos then Exit(Finish(LZMA_E_ERROR));
      repeat
        previousByte := dst[nowPos - rep0];
        Dec(len);
        dst[nowPos] := previousByte;
        Inc(nowPos);
      until (len = 0) or (nowPos >= dlenExpected);
      if len <> 0 then Exit(Finish(LZMA_E_OUTPUT_OVERRUN));
    end;
    DecNormalize(d);
    if nowPos <> dlenExpected then Exit(Finish(LZMA_E_ERROR));
    Result := Finish(LZMA_OK);
  finally
    FreeMem(p);
  end;
end;

{ ---------------------------------------------------------------- tables }

procedure InitTables;
var i, j, k, start, stop: LongWord;
  c: Integer;
  slot: Byte;
  r: LongWord;
begin
  { CPriceTables::Init: kNumBits = 11 - 2 }
  for c := 8 downto 0 do begin
    start := LongWord(1) shl (9 - c - 1);
    stop := LongWord(1) shl (9 - c);
    for j := start to stop - 1 do
      ProbPrices[j] := (LongWord(c) shl 6) + (((stop - j) shl 6) shr (9 - c - 1));
  end;
  FastPos[0] := 0;
  FastPos[1] := 1;
  c := 2;
  for slot := 2 to 21 do begin
    k := LongWord(1) shl ((slot shr 1) - 1);
    for j := 1 to k do begin
      FastPos[c] := slot;
      Inc(c);
    end;
  end;
  for i := 0 to 255 do begin
    r := i;
    for j := 1 to 8 do
      if (r and 1) <> 0 then r := (r shr 1) xor $EDB88320 else r := r shr 1;
    CrcTable[i] := r;
  end;
end;

initialization
  InitTables;
end.
