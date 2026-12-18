{ peanrv - the NRV2B, NRV2D and NRV2E formats UPX uses: a decoder for each,
  and a compressor that gives the very bytes of UCL 1.03's
  ucl_nrv2x_99_compress at levels 1..10 (UPX's NRV methods when UPX is built
  from source, as Linux distributions do).

  A clean FreePascal implementation, written from the format and checked
  byte for byte against UCL; it shares no code with it. The bit buffer is
  8, 16 or 32 bits wide (UPX's _8, _LE16 and _LE32 methods).

  The core works on raw pointers, so range and overflow checks are off
  here; every length is checked at the edges instead. All state lives in a
  per-call record: the functions are reentrant.

  SPDX-License-Identifier: MIT }
unit peanrv;

{$mode objfpc}{$H+}{$pointermath on}{$R-}{$Q-}

interface

const
  NRV_2B = 0;
  NRV_2D = 1;
  NRV_2E = 2;

  NRV_OK = 0;
  NRV_E_ERROR = -1;          { bad input, or the output does not fit }
  NRV_E_NOMEM = -2;
  NRV_E_ARGUMENT = -3;
  NRV_E_MISMATCH = -4;       { NrvCompressMatch: the output left the expected bytes }

  NRV_NO_LIMIT = High(LongWord);

{ Decodes src[0..slen) into dst[0..dcap). OK only if the stream ends with
  its end marker exactly at slen; dlen gets the bytes written. }
function NrvDecode(fam, bbsize: Integer; src: PByte; slen: SizeUInt;
  dst: PByte; dcap: SizeUInt; out dlen: SizeUInt): Integer;

{ Compresses like ucl_nrv2x_99_compress(level, conf) with conf's bb_size and,
  when not NRV_NO_LIMIT, its max_offset and max_match. dst needs room for
  NrvBound(slen) bytes. }
function NrvCompress(fam, bbsize, level: Integer; maxOffset, maxMatch: LongWord;
  src: PByte; slen: SizeUInt; dst: PByte; out dlen: SizeUInt): Integer;

{ As NrvCompress, but stops as soon as the output can no longer be the
  elen bytes at expect: NRV_OK only if it is exactly them. }
function NrvCompressMatch(fam, bbsize, level: Integer; maxOffset, maxMatch: LongWord;
  src: PByte; slen: SizeUInt; dst: PByte; expect: PByte; elen: SizeUInt): Integer;

function NrvBound(slen: SizeUInt): SizeUInt;

{ UPX's choice: levels 1..3 limit the offset to 8 KiB - 1, level 4 to
  32 KiB - 1 (compress_ucl.cpp). Returns NRV_NO_LIMIT otherwise. }
function NrvUpxMaxOffset(level: Integer): LongWord;

implementation

function NrvBound(slen: SizeUInt): SizeUInt;
begin
  Result := slen + slen div 8 + 256;
end;

function NrvUpxMaxOffset(level: Integer): LongWord;
begin
  if level <= 3 then Result := 8 * 1024 - 1
  else if level = 4 then Result := 32 * 1024 - 1
  else Result := NRV_NO_LIMIT;
end;

{ ---------------------------------------------------------------- decoder }

type
  TBitIn = record
    src: PByte;
    slen, ilen: SizeUInt;
    bb: LongWord;
    bc: LongWord;
    width: Integer;
    bad: Boolean;
  end;

function GetBit(var r: TBitIn): LongWord; inline;
begin
  case r.width of
    32:
      begin
        if r.bc > 0 then begin
          Dec(r.bc);
          Exit((r.bb shr r.bc) and 1);
        end;
        if r.ilen + 4 > r.slen then begin r.bad := True; Exit(0); end;
        r.bb := LongWord(r.src[r.ilen]) or (LongWord(r.src[r.ilen + 1]) shl 8) or
                (LongWord(r.src[r.ilen + 2]) shl 16) or (LongWord(r.src[r.ilen + 3]) shl 24);
        Inc(r.ilen, 4);
        r.bc := 31;
        Result := (r.bb shr 31) and 1;
      end;
    16:
      begin
        r.bb := r.bb * 2;
        if (r.bb and $FFFF) <> 0 then Exit((r.bb shr 16) and 1);
        if r.ilen + 2 > r.slen then begin r.bad := True; Exit(0); end;
        r.bb := (LongWord(r.src[r.ilen]) or (LongWord(r.src[r.ilen + 1]) shl 8)) * 2 + 1;
        Inc(r.ilen, 2);
        Result := (r.bb shr 16) and 1;
      end;
  else
    begin
      if (r.bb and $7F) <> 0 then r.bb := r.bb * 2
      else begin
        if r.ilen >= r.slen then begin r.bad := True; Exit(0); end;
        r.bb := LongWord(r.src[r.ilen]) * 2 + 1;
        Inc(r.ilen);
      end;
      Result := (r.bb shr 8) and 1;
    end;
  end;
end;

function NrvDecode(fam, bbsize: Integer; src: PByte; slen: SizeUInt;
  dst: PByte; dcap: SizeUInt; out dlen: SizeUInt): Integer;
var
  r: TBitIn;
  olen, k: SizeUInt;
  moff, mlen, last: LongWord;
begin
  dlen := 0;
  if not (fam in [NRV_2B, NRV_2D, NRV_2E]) or not ((bbsize = 8) or (bbsize = 16) or (bbsize = 32)) then
    Exit(NRV_E_ARGUMENT);
  r.src := src; r.slen := slen; r.ilen := 0; r.bb := 0; r.bc := 0; r.width := bbsize; r.bad := False;
  olen := 0; last := 1;
  Result := NRV_E_ERROR;
  while True do begin
    while GetBit(r) = 1 do begin
      if r.bad or (r.ilen >= slen) or (olen >= dcap) then Exit;
      dst[olen] := src[r.ilen];
      Inc(olen); Inc(r.ilen);
    end;
    if r.bad then Exit;
    moff := 1;
    if fam = NRV_2B then begin
      repeat
        moff := moff * 2 + GetBit(r);
        if r.bad or (moff > $FFFFFF + 3) then Exit;
      until GetBit(r) = 1;
    end else begin
      while True do begin
        moff := moff * 2 + GetBit(r);
        if r.bad or (moff > $FFFFFF + 3) then Exit;
        if GetBit(r) = 1 then Break;
        moff := (moff - 1) * 2 + GetBit(r);
      end;
    end;
    if r.bad then Exit;
    if moff = 2 then begin
      moff := last;
      if fam = NRV_2B then mlen := 0 else mlen := GetBit(r);
    end else begin
      if r.ilen >= slen then Exit;
      moff := (moff - 3) * 256 + src[r.ilen];
      Inc(r.ilen);
      if moff = $FFFFFFFF then Break;
      if fam = NRV_2B then mlen := 0
      else begin
        mlen := (moff xor $FFFFFFFF) and 1;
        moff := moff shr 1;
      end;
      Inc(moff);
      last := moff;
    end;
    case fam of
      NRV_2B:
        begin
          mlen := GetBit(r);
          mlen := mlen * 2 + GetBit(r);
          if mlen = 0 then begin
            mlen := 1;
            repeat
              mlen := mlen * 2 + GetBit(r);
              if r.bad or (mlen >= dcap) then Exit;
            until GetBit(r) = 1;
            Inc(mlen, 2);
          end;
          if moff > $D00 then Inc(mlen);
        end;
      NRV_2D:
        begin
          mlen := mlen * 2 + GetBit(r);
          if mlen = 0 then begin
            mlen := 1;
            repeat
              mlen := mlen * 2 + GetBit(r);
              if r.bad or (mlen >= dcap) then Exit;
            until GetBit(r) = 1;
            Inc(mlen, 2);
          end;
          if moff > $500 then Inc(mlen);
        end;
    else
      begin
        if mlen <> 0 then mlen := 1 + GetBit(r)
        else if GetBit(r) = 1 then mlen := 3 + GetBit(r)
        else begin
          mlen := 1;
          repeat
            mlen := mlen * 2 + GetBit(r);
            if r.bad or (mlen >= dcap) then Exit;
          until GetBit(r) = 1;
          Inc(mlen, 3);
        end;
        if moff > $500 then Inc(mlen);
      end;
    end;
    if r.bad then Exit;
    { mlen + 1 bytes from moff back }
    if (moff > olen) or (olen + mlen + 1 > dcap) then Exit;
    for k := 0 to mlen do
      dst[olen + k] := dst[olen + k - moff];
    Inc(olen, mlen + 1);
  end;
  if r.bad then Exit;
  dlen := olen;
  if r.ilen = slen then Result := NRV_OK;
end;

{ ------------------------------------------------------------- compressor }

const
  SWD_N = 8 * 1024 * 1024;
  SWD_F = 2048;
  SWD_THRESHOLD = 1;
  HSIZE = 65536;
  HMASK = HSIZE - 1;
  NIL2 = High(LongWord);

type
  TLevel = record
    tryLazy, goodLength, maxLazy, niceLength, maxChain, flags, maxOffset: LongWord;
  end;

const
  LEVELS: array[1..10] of TLevel = (
    (tryLazy: 0; goodLength: 0;     maxLazy: 0;     niceLength: 8;     maxChain: 4;    flags: 0; maxOffset: 48 * 1024),
    (tryLazy: 0; goodLength: 0;     maxLazy: 0;     niceLength: 16;    maxChain: 8;    flags: 0; maxOffset: 48 * 1024),
    (tryLazy: 0; goodLength: 0;     maxLazy: 0;     niceLength: 32;    maxChain: 16;   flags: 0; maxOffset: 48 * 1024),
    (tryLazy: 1; goodLength: 4;     maxLazy: 4;     niceLength: 16;    maxChain: 16;   flags: 0; maxOffset: 48 * 1024),
    (tryLazy: 1; goodLength: 8;     maxLazy: 16;    niceLength: 32;    maxChain: 32;   flags: 0; maxOffset: 48 * 1024),
    (tryLazy: 1; goodLength: 8;     maxLazy: 16;    niceLength: 128;   maxChain: 128;  flags: 0; maxOffset: 48 * 1024),
    (tryLazy: 2; goodLength: 8;     maxLazy: 32;    niceLength: 128;   maxChain: 256;  flags: 0; maxOffset: 128 * 1024),
    (tryLazy: 2; goodLength: 32;    maxLazy: 128;   niceLength: SWD_F; maxChain: 2048; flags: 1; maxOffset: 128 * 1024),
    (tryLazy: 2; goodLength: 32;    maxLazy: 128;   niceLength: SWD_F; maxChain: 2048; flags: 1; maxOffset: 256 * 1024),
    (tryLazy: 2; goodLength: SWD_F; maxLazy: SWD_F; niceLength: SWD_F; maxChain: 4096; flags: 1; maxOffset: SWD_N));

type
  PLongWordArr = ^LongWord;

  TNrvState = record
    fam: Integer;
    m2Max, m3Max, m4Max: LongWord;
    maxOffsetConf, maxMatch: LongWord;
    { input }
    inp, inEnd, ip: PByte;   { ip: next byte to read into the window }
    { match state seen by the coder }
    look, mLen, mOff, lastMOff: LongWord;
    bpPtr: PByte;            { the coder's current position in the input }
    textsize: SizeUInt;
    { bit buffer }
    bbB: LongWord;
    bbK, bbS, bbS8: LongWord;
    bbP, bbOp: PByte;
    { NrvCompressMatch: the bytes the output has to be }
    expect: PByte;
    elen: SizeUInt;
    checked: PByte;            { output before this was compared }
    dst0: PByte;
    { window }
    n, f: LongWord;
    maxChain, niceLength: LongWord;
    sMLen, sMOff, sLook, sMPos: LongWord;
    bChar: Integer;
    wip, wbp, wrp, bSize: LongWord;
    nodeCount, firstRp: LongWord;
    b: PByte;
    bWrap: PByte;
    head3, succ3, best3, llen3, head2: PLongWordArr;
  end;

{ --- bit output (bbPutBit and friends) }

procedure BbWriteBits(var c: TNrvState); inline;
var p: PByte; v: LongWord;
begin
  p := c.bbP; v := c.bbB;
  p[0] := Byte(v);
  if c.bbS >= 16 then begin
    p[1] := Byte(v shr 8);
    if c.bbS = 32 then begin
      p[2] := Byte(v shr 16);
      p[3] := Byte(v shr 24);
    end;
  end;
end;

procedure BbPutBit(var c: TNrvState; bit: LongWord); inline;
begin
  if c.bbK < c.bbS then begin
    if c.bbK = 0 then begin
      c.bbP := c.bbOp;
      Inc(c.bbOp, c.bbS8);
    end;
    c.bbB := (c.bbB shl 1) + bit;
    Inc(c.bbK);
  end else begin
    BbWriteBits(c);
    c.bbP := c.bbOp;
    Inc(c.bbOp, c.bbS8);
    c.bbB := bit;
    c.bbK := 1;
  end;
end;

procedure BbPutByte(var c: TNrvState; v: LongWord); inline;
begin
  c.bbOp^ := Byte(v);
  Inc(c.bbOp);
end;

procedure BbFlushBits(var c: TNrvState);
begin
  if c.bbK > 0 then begin
    while c.bbK <> c.bbS do BbPutBit(c, 0);
    BbWriteBits(c);
    c.bbK := 0;
  end;
  c.bbP := nil;
end;

{ --- the start-step-stop prefix codes }

procedure CodePrefixSS11(var c: TNrvState; i: LongWord);
var t: LongWord;
begin
  if i >= 2 then begin
    t := 4;
    Inc(i, 2);
    repeat t := t shl 1; until i < t;
    t := t shr 1;
    repeat
      t := t shr 1;
      if (i and t) <> 0 then BbPutBit(c, 1) else BbPutBit(c, 0);
      BbPutBit(c, 0);
    until t <= 2;
  end;
  BbPutBit(c, i and 1);
  BbPutBit(c, 1);
end;

procedure CodePrefixSS12(var c: TNrvState; i: LongWord);
var t: LongWord;
begin
  if i >= 2 then begin
    t := 2;
    repeat
      Dec(i, t);
      t := t shl 2;
    until i < t;
    repeat
      t := t shr 1;
      if (i and t) <> 0 then BbPutBit(c, 1) else BbPutBit(c, 0);
      BbPutBit(c, 0);
      t := t shr 1;
      if (i and t) <> 0 then BbPutBit(c, 1) else BbPutBit(c, 0);
    until t <= 2;
  end;
  BbPutBit(c, i and 1);
  BbPutBit(c, 1);
end;

procedure CodeMatch(var c: TNrvState; mLen: LongWord; const mOff: LongWord);
var mLow: LongWord;
begin
  while mLen > c.maxMatch do begin
    CodeMatch(c, c.maxMatch - 3, mOff);
    Dec(mLen, c.maxMatch - 3);
  end;
  BbPutBit(c, 0);
  case c.fam of
    NRV_2B:
      begin
        if mOff = c.lastMOff then begin
          BbPutBit(c, 0);
          BbPutBit(c, 1);
        end else begin
          CodePrefixSS11(c, 1 + ((mOff - 1) shr 8));
          BbPutByte(c, (mOff - 1) and $FF);
        end;
        mLen := mLen - 1 - Ord(mOff > c.m2Max);
        if mLen >= 4 then begin
          BbPutBit(c, 0);
          BbPutBit(c, 0);
          CodePrefixSS11(c, mLen - 4);
        end else begin
          BbPutBit(c, Ord(mLen > 1));
          BbPutBit(c, mLen and 1);
        end;
      end;
    NRV_2D:
      begin
        mLen := mLen - 1 - Ord(mOff > c.m2Max);
        if mLen >= 4 then mLow := 0 else mLow := mLen;
        if mOff = c.lastMOff then begin
          BbPutBit(c, 0);
          BbPutBit(c, 1);
          BbPutBit(c, Ord(mLow > 1));
          BbPutBit(c, mLow and 1);
        end else begin
          CodePrefixSS12(c, 1 + ((mOff - 1) shr 7));
          BbPutByte(c, (((mOff - 1) and $7F) shl 1) or LongWord(Ord(not (mLow > 1))));
          BbPutBit(c, mLow and 1);
        end;
        if mLen >= 4 then CodePrefixSS11(c, mLen - 4);
      end;
  else
    begin
      mLen := mLen - 1 - Ord(mOff > c.m2Max);
      mLow := Ord(mLen <= 2);
      if mOff = c.lastMOff then begin
        BbPutBit(c, 0);
        BbPutBit(c, 1);
        BbPutBit(c, mLow);
      end else begin
        CodePrefixSS12(c, 1 + ((mOff - 1) shr 7));
        BbPutByte(c, (((mOff - 1) and $7F) shl 1) or (mLow xor 1));
      end;
      if mLow <> 0 then BbPutBit(c, mLen - 1)
      else if mLen <= 4 then begin
        BbPutBit(c, 1);
        BbPutBit(c, mLen - 3);
      end else begin
        BbPutBit(c, 0);
        CodePrefixSS11(c, mLen - 5);
      end;
    end;
  end;
  c.lastMOff := mOff;
end;

procedure CodeRun(var c: TNrvState; ii: PByte; lit: LongWord);
begin
  while lit > 0 do begin
    BbPutBit(c, 1);
    BbPutByte(c, ii^);
    Inc(ii);
    Dec(lit);
  end;
end;

function LenOfCodedMatch(var c: TNrvState; mLen, mOff: LongWord): Integer;
var b: Integer;
begin
  if (mLen < 2) or ((mLen = 2) and (mOff > c.m2Max)) or
     ((mLen = 3) and (mOff > c.m3Max) and (mOff <> c.lastMOff)) or
     ((mLen = 4) and (mOff > c.m4Max) and (mOff <> c.lastMOff)) or
     (mOff > c.maxOffsetConf) then
    Exit(-1);
  mLen := mLen - 2 - Ord(mOff > c.m2Max);
  if mOff = c.lastMOff then b := 1 + 2
  else if c.fam = NRV_2B then begin
    b := 1 + 10;
    mOff := (mOff - 1) shr 8;
    while mOff > 0 do begin Inc(b, 2); mOff := mOff shr 1; end;
  end else begin
    b := 1 + 9;
    mOff := (mOff - 1) shr 7;
    while mOff > 0 do begin Inc(b, 3); mOff := mOff shr 2; end;
  end;
  Inc(b, 2);
  if c.fam <> NRV_2E then begin
    if mLen < 3 then Exit(b);
    Dec(mLen, 3);
  end else begin
    if mLen < 2 then Exit(b);
    if mLen < 4 then Exit(b + 1);
    Dec(mLen, 4);
  end;
  repeat
    Inc(b, 2);
    mLen := mLen shr 1;
  until mLen = 0;
  Result := b;
end;

{ --- the sliding window: a ring buffer of n + f bytes (plus f mirrored at
  its end), 3-byte hash chains with their lengths, and a 2-byte table }

function Head3(const s: TNrvState; p: LongWord): LongWord; inline;
begin
  Result := (((LongWord($9F5F) * ((((LongWord(s.b[p]) shl 5) xor s.b[p + 1]) shl 5) xor s.b[p + 2])) shr 5) and HMASK);
end;

function Head2(const s: TNrvState; p: LongWord): LongWord; inline;
begin
  Result := LongWord(s.b[p]) or (LongWord(s.b[p + 1]) shl 8);
end;

function GetByte(var s: TNrvState): Integer; inline;
begin
  if s.ip < s.inEnd then begin
    Result := s.ip^;
    Inc(s.ip);
  end else
    Result := -1;
end;

function SwdInit(var s: TNrvState): Integer;
begin
  s.b := nil; s.head3 := nil; s.succ3 := nil; s.best3 := nil; s.llen3 := nil; s.head2 := nil;
  if s.n = 0 then s.n := SWD_N;
  if s.f = 0 then s.f := SWD_F;
  if (s.n > SWD_N) or (s.f > SWD_F) then Exit(NRV_E_ARGUMENT);
  s.b := GetMem(s.n + s.f + s.f);
  s.head3 := GetMem(HSIZE * SizeOf(LongWord));
  s.succ3 := GetMem((s.n + s.f) * SizeOf(LongWord));
  s.best3 := GetMem((s.n + s.f) * SizeOf(LongWord));
  s.llen3 := GetMem(HSIZE * SizeOf(LongWord));
  s.head2 := GetMem(65536 * SizeOf(LongWord));
  if (s.b = nil) or (s.head3 = nil) or (s.succ3 = nil) or (s.best3 = nil) or (s.llen3 = nil) or (s.head2 = nil) then
    Exit(NRV_E_NOMEM);
  { head3 is read only where llen3 says the chain is not empty, but a chain
    whose nodes were all removed still links to them: give it a value }
  FillChar(s.head3^, HSIZE * SizeOf(LongWord), 0);
  FillChar(s.succ3^, (s.n + s.f) * SizeOf(LongWord), 0);
  FillChar(s.best3^, (s.n + s.f) * SizeOf(LongWord), 0);
  FillChar(s.b^, s.n + s.f + s.f, 0);
  s.maxChain := 2048;
  s.niceLength := s.f;
  s.bSize := s.n + s.f;
  s.bWrap := s.b + s.bSize;
  s.nodeCount := s.n;
  FillChar(s.llen3^, HSIZE * SizeOf(LongWord), 0);
  FillChar(s.head2^, 65536 * SizeOf(LongWord), $FF);
  s.wip := 0;
  s.wbp := s.wip;
  s.firstRp := s.wip;
  s.sLook := s.inEnd - s.ip;
  if s.sLook > 0 then begin
    if s.sLook > s.f then s.sLook := s.f;
    Move(s.ip^, s.b[s.wip], s.sLook);
    Inc(s.ip, s.sLook);
    Inc(s.wip, s.sLook);
  end;
  if s.wip = s.bSize then s.wip := 0;
  s.wrp := s.firstRp;
  if s.wrp >= s.nodeCount then Dec(s.wrp, s.nodeCount)
  else s.wrp := s.wrp + s.bSize - s.nodeCount;
  if s.sLook < 3 then FillChar(s.b[s.wbp + s.sLook], 3, 0);
  Result := NRV_OK;
end;

procedure SwdExit(var s: TNrvState);
begin
  FreeMem(s.head2); s.head2 := nil;
  FreeMem(s.llen3); s.llen3 := nil;
  FreeMem(s.best3); s.best3 := nil;
  FreeMem(s.succ3); s.succ3 := nil;
  FreeMem(s.head3); s.head3 := nil;
  FreeMem(s.b); s.b := nil;
end;

function SwdPos2Off(const s: TNrvState; pos: LongWord): LongWord; inline;
begin
  if s.wbp > pos then Result := s.wbp - pos
  else Result := s.bSize - (pos - s.wbp);
end;

procedure SwdGetByte(var s: TNrvState);
var ch: Integer;
begin
  ch := GetByte(s);
  if ch < 0 then begin
    if s.sLook > 0 then Dec(s.sLook);
    s.b[s.wip] := 0;
    if s.wip < s.f then s.bWrap[s.wip] := 0;
  end else begin
    s.b[s.wip] := Byte(ch);
    if s.wip < s.f then s.bWrap[s.wip] := Byte(ch);
  end;
  Inc(s.wip); if s.wip = s.bSize then s.wip := 0;
  Inc(s.wbp); if s.wbp = s.bSize then s.wbp := 0;
  Inc(s.wrp); if s.wrp = s.bSize then s.wrp := 0;
end;

procedure SwdRemoveNode(var s: TNrvState; node: LongWord);
var key: LongWord;
begin
  if s.nodeCount = 0 then begin
    key := Head3(s, node);
    Dec(s.llen3[key]);
    key := Head2(s, node);
    if s.head2[key] = node then s.head2[key] := NIL2;
  end else
    Dec(s.nodeCount);
end;

procedure SwdAccept(var s: TNrvState; n: LongWord);
var key: LongWord;
begin
  while n > 0 do begin
    SwdRemoveNode(s, s.wrp);
    key := Head3(s, s.wbp);
    s.succ3[s.wbp] := s.head3[key];
    s.head3[key] := s.wbp;
    s.best3[s.wbp] := s.f + 1;
    Inc(s.llen3[key]);
    key := Head2(s, s.wbp);
    s.head2[key] := s.wbp;
    SwdGetByte(s);
    Dec(n);
  end;
end;

procedure SwdSearch(var s: TNrvState; node, cnt: LongWord);
var
  p1, p2, px, bp, b: PByte;
  mLen, i: LongWord;
  scanEnd1: Byte;
begin
  mLen := s.sMLen;
  b := s.b;
  bp := s.b + s.wbp;
  px := s.b + s.wbp + s.sLook;
  scanEnd1 := bp[mLen - 1];
  while cnt > 0 do begin
    Dec(cnt);
    p1 := bp;
    p2 := b + node;
    if (p2[mLen - 1] = scanEnd1) and (p2[mLen] = p1[mLen]) and (p2[0] = p1[0]) and (p2[1] = p1[1]) then begin
      Inc(p1, 2); Inc(p2, 2);
      repeat
        Inc(p1); Inc(p2);
      until not ((p1 < px) and (p1^ = p2^));
      i := p1 - bp;
      if i > mLen then begin
        mLen := i;
        s.sMLen := i;
        s.sMPos := node;
        if mLen = s.sLook then Exit;
        if mLen >= s.niceLength then Exit;
        if mLen > s.best3[node] then Exit;
        scanEnd1 := bp[mLen - 1];
      end;
    end;
    node := s.succ3[node];
  end;
end;

function SwdSearch2(var s: TNrvState): Boolean;
var key: LongWord;
begin
  key := s.head2[Head2(s, s.wbp)];
  if key = NIL2 then Exit(False);
  if s.sMLen < 2 then begin
    s.sMLen := 2;
    s.sMPos := key;
  end;
  Result := True;
end;

procedure SwdFindBest(var s: TNrvState);
var key, cnt, node, len: LongWord;
begin
  key := Head3(s, s.wbp);
  node := s.head3[key];
  s.succ3[s.wbp] := node;
  cnt := s.llen3[key];
  Inc(s.llen3[key]);
  if (cnt > s.maxChain) and (s.maxChain > 0) then cnt := s.maxChain;
  s.head3[key] := s.wbp;
  s.bChar := s.b[s.wbp];
  len := s.sMLen;
  if s.sMLen >= s.sLook then begin
    if s.sLook = 0 then s.bChar := -1;
    s.sMOff := 0;
    s.best3[s.wbp] := s.f + 1;
  end else begin
    if SwdSearch2(s) and (s.sLook >= 3) then SwdSearch(s, node, cnt);
    if s.sMLen > len then s.sMOff := SwdPos2Off(s, s.sMPos);
    s.best3[s.wbp] := s.sMLen;
  end;
  SwdRemoveNode(s, s.wrp);
  key := Head2(s, s.wbp);
  s.head2[key] := s.wbp;
end;

{ find_match: accept this_len - skip bytes, then search at the new position }
procedure FindMatch(var c: TNrvState; thisLen, skip: LongWord);
begin
  if skip > 0 then begin
    SwdAccept(c, thisLen - skip);
    Inc(c.textsize, thisLen - skip + 1);
  end else
    Inc(c.textsize, thisLen - skip);
  c.sMLen := SWD_THRESHOLD;
  SwdFindBest(c);
  c.mLen := c.sMLen;
  c.mOff := c.sMOff;
  SwdGetByte(c);
  if c.bChar < 0 then begin
    c.look := 0;
    c.mLen := 0;
  end else
    c.look := c.sLook + 1;
  c.bpPtr := c.ip - c.look;
end;

{ the output before the current bit word is final: compare what is new }
function Diverged(var c: TNrvState): Boolean;
var fin: PByte; k, a, z: SizeUInt;
begin
  if c.bbK > 0 then fin := c.bbP else fin := c.bbOp;
  a := c.checked - c.dst0;
  z := fin - c.dst0;
  if z > c.elen then Exit(True);
  k := a;
  while k < z do begin   { not a for loop: z - 1 would wrap when z = 0 }
    if c.dst0[k] <> c.expect[k] then Exit(True);
    Inc(k);
  end;
  c.checked := fin;
  Result := False;
end;

function NrvCompressCore(fam, bbsize, level: Integer; maxOffset, maxMatch: LongWord;
  src: PByte; slen: SizeUInt; dst: PByte; out dlen: SizeUInt; expect: PByte; elen: SizeUInt): Integer;
var
  c: TNrvState;
  sc: TLevel;
  ii: PByte;
  lit, mLen, mOff, ahead, maxAhead: LongWord;
  l1, l2: Integer;
  lazyDone: Boolean;
begin
  dlen := 0;
  if (level < 1) or (level > 10) or not (fam in [NRV_2B, NRV_2D, NRV_2E]) or
     not ((bbsize = 8) or (bbsize = 16) or (bbsize = 32)) or (slen >= SWD_N * 64) then
    Exit(NRV_E_ARGUMENT);
  sc := LEVELS[level];
  FillChar(c, SizeOf(c), 0);
  c.fam := fam;
  if fam = NRV_2B then begin
    c.m2Max := $D00; c.m3Max := $1FD00; c.m4Max := $1FFD00;
  end else begin
    c.m2Max := $500; c.m3Max := $55480; c.m4Max := $1555480;
  end;
  c.maxOffsetConf := maxOffset;
  c.maxMatch := maxMatch;
  c.inp := src; c.ip := src; c.inEnd := src + slen;
  c.bbS := bbsize; c.bbS8 := bbsize div 8;
  c.bbOp := dst;
  c.dst0 := dst;
  c.checked := dst;
  c.expect := expect;
  c.elen := elen;
  ii := c.ip;
  lit := 0;
  if SWD_F < c.maxMatch then c.f := SWD_F else c.f := c.maxMatch;
  if SWD_N < sc.maxOffset then c.n := SWD_N else c.n := sc.maxOffset;
  if c.maxOffsetConf <> NRV_NO_LIMIT then begin
    if SWD_N < c.maxOffsetConf then c.n := SWD_N else c.n := c.maxOffsetConf;
  end;
  if slen < c.n then begin
    if slen > 256 then c.n := slen else c.n := 256;
  end;
  if (c.f < 8) or (c.n < 256) then Exit(NRV_E_ARGUMENT);
  Result := SwdInit(c);
  if Result <> NRV_OK then begin SwdExit(c); Exit; end;
  if sc.maxChain > 0 then c.maxChain := sc.maxChain;
  if sc.niceLength > 0 then c.niceLength := sc.niceLength;
  if c.maxMatch < c.niceLength then c.niceLength := c.maxMatch;
  c.lastMOff := 1;
  FindMatch(c, 0, 0);
  while c.look > 0 do begin
    mLen := c.mLen;
    mOff := c.mOff;
    if lit = 0 then ii := c.bpPtr;
    if (mLen < 2) or ((mLen = 2) and (mOff > c.m2Max)) or
       ((mLen = 3) and (mOff > c.m3Max) and (mOff <> c.lastMOff)) or
       ((mLen = 4) and (mOff > c.m4Max) and (mOff <> c.lastMOff)) or
       (mOff > c.maxOffsetConf) then begin
      Inc(lit);
      c.maxChain := sc.maxChain;
      FindMatch(c, 1, 0);
      Continue;
    end;
    ahead := 0;
    if (sc.tryLazy <= 0) or (mLen >= sc.maxLazy) or (mOff = c.lastMOff) then begin
      l1 := 0;
      maxAhead := 0;
    end else begin
      l1 := LenOfCodedMatch(c, mLen, mOff);
      maxAhead := sc.tryLazy;
      if mLen - 1 < maxAhead then maxAhead := mLen - 1;
    end;
    lazyDone := False;
    while (ahead < maxAhead) and (c.look > mLen) do begin
      if mLen >= sc.goodLength then c.maxChain := sc.maxChain shr 2
      else c.maxChain := sc.maxChain;
      FindMatch(c, 1, 0);
      Inc(ahead);
      if c.mLen < 2 then Continue;
      l2 := LenOfCodedMatch(c, c.mLen, c.mOff);
      if l2 < 0 then Continue;
      if l1 + Integer(LongWord(ahead + c.mLen - mLen)) * 5 > l2 + Integer(ahead) * 9 then begin
        Inc(lit, ahead);
        lazyDone := True;
        Break;
      end;
    end;
    if lazyDone then Continue;
    CodeRun(c, ii, lit);
    lit := 0;
    CodeMatch(c, mLen, mOff);
    if (expect <> nil) and Diverged(c) then begin SwdExit(c); Exit(NRV_E_MISMATCH); end;
    c.maxChain := sc.maxChain;
    FindMatch(c, mLen, 1 + ahead);
  end;
  CodeRun(c, ii, lit);
  BbPutBit(c, 0);
  if fam = NRV_2B then CodePrefixSS11(c, $1000000)
  else CodePrefixSS12(c, $1000000);
  BbPutByte(c, $FF);
  BbFlushBits(c);
  SwdExit(c);
  dlen := c.bbOp - dst;
  Result := NRV_OK;
  if expect <> nil then begin
    if (dlen <> elen) or Diverged(c) then Result := NRV_E_MISMATCH;
  end;
end;

function NrvCompress(fam, bbsize, level: Integer; maxOffset, maxMatch: LongWord;
  src: PByte; slen: SizeUInt; dst: PByte; out dlen: SizeUInt): Integer;
begin
  Result := NrvCompressCore(fam, bbsize, level, maxOffset, maxMatch, src, slen, dst, dlen, nil, 0);
end;

function NrvCompressMatch(fam, bbsize, level: Integer; maxOffset, maxMatch: LongWord;
  src: PByte; slen: SizeUInt; dst: PByte; expect: PByte; elen: SizeUInt): Integer;
var n: SizeUInt;
begin
  Result := NrvCompressCore(fam, bbsize, level, maxOffset, maxMatch, src, slen, dst, n, expect, elen);
end;

end.
