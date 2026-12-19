{ peaupx - finds the compressed streams UPX left in a file, and which of
  them peanrv (NRV2B/2D/2E) or pealzma (LZMA) rebuilds byte for byte.

  Two ways to find a stream, so that no single UPX version's layout has to
  be known:
  - from a PackHeader ("UPX!" with its checksum): the stream is the c_len
    bytes whose Adler-32 is the header's c_adler; a rolling Adler-32 over
    the file finds them wherever the loader put them (PE: right after the
    header);
  - from a b_info record (ELF, Mach-O: sz_unc, sz_cpr, method, filter,
    filter parameter, then the compressed bytes): any 12 bytes that read as
    one, followed by sz_cpr bytes that decode to exactly sz_unc bytes.
  A stream counts only if it decodes, the decoder takes exactly its bytes,
  and the encoder at some UPX level gives them back exactly. An LZMA stream
  is UPX's 2-byte header ((lc+lp) shl 3 or pb, lp shl 4 or lc) and then
  the raw range-coded bytes. Everything else of the
  file stays as it is.

  SPDX-License-Identifier: MIT }
unit peaupx;

{$I pea.inc}
{$ifopt R-}{$fatal peaupx: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peaupx: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peanrv, pealzma, peablocks;

const
  { UPX's method numbers (conf.h) }
  UPX_M_NRV2B_LE32 = 2;
  UPX_M_NRV2E_LE16 = 10;
  UPX_M_LZMA = 14;

type
  TUpxStream = record
    Pos, CLen, ULen: SizeInt;   { where in the file, packed and unpacked sizes }
    Method: Integer;            { UPX's number: 2..10 NRV, 14 LZMA }
    Fam, BB: Integer;           { NRV: peanrv's family and bit-buffer width }
    Props: Integer;             { LZMA: pb * 45 + lp * 9 + lc }
    Filter: Integer;            { the UPX filter applied before packing (0: none) }
    Level: Integer;             { 1..10: the level that rebuilds it; 0: none found }
    Plain: TBytes;              { the unpacked bytes }
  end;
  TUpxStreams = array of TUpxStream;

  TUpxHeader = record
    Pos: SizeInt;
    Version, Format, Method, Level: Integer;
    ULen, CLen: LongWord;
    UAdler, CAdler: LongWord;
    Filter, FilterCto: Integer;
  end;
  TUpxHeaders = array of TUpxHeader;

{ The PackHeaders in a (little-endian formats, not the DOS ones). }
function UpxFindHeaders(const a: TBytes): TUpxHeaders;

{ The streams of a, in file order, without overlaps; UpxPack rebuilds each
  exactly from its Plain bytes. Streams no level rebuilds are left out
  (they stay as bytes). }
function UpxFindStreams(const a: TBytes): TUpxStreams;

{ The packed stream for method (2..10 or 14), level (1..10) and props
  (LZMA only) from plain[0..ulen); False on bad arguments. }
function UpxPack(method, level, props: Integer; plain: PByte; ulen: SizeUInt; out outb: TBytes): Boolean;

{ Whether method and props name a stream UpxPack can make. }
function UpxRecipeValid(method, level, props: Integer): Boolean;

procedure UpxMethodToNrv(method: Integer; out fam, bb: Integer);

function Adler32(const a: TBytes; first, len: SizeInt): LongWord;

implementation

procedure UpxMethodToNrv(method: Integer; out fam, bb: Integer);
const WIDTH: array[0..2] of Integer = (32, 8, 16);
begin
  fam := (method - UPX_M_NRV2B_LE32) div 3;
  bb := WIDTH[(method - UPX_M_NRV2B_LE32) mod 3];
end;

function Le32(const a: TBytes; p: SizeInt): LongWord;
begin
  Result := LongWord(a[p]) or (LongWord(a[p + 1]) shl 8) or (LongWord(a[p + 2]) shl 16) or (LongWord(a[p + 3]) shl 24);
end;

function Adler32(const a: TBytes; first, len: SizeInt): LongWord;
var s1, s2: LongWord; i: SizeInt;
begin
  s1 := 1; s2 := 0;
  for i := first to first + len - 1 do begin
    s1 := (s1 + a[i]) mod 65521;
    s2 := (s2 + s1) mod 65521;
  end;
  Result := (s2 shl 16) or s1;
end;

function UpxFindHeaders(const a: TBytes): TUpxHeaders;
var
  p, k, n: SizeInt;
  sum: LongWord;
  h: TUpxHeader;
begin
  Result := nil;
  n := 0;
  for p := 0 to Length(a) - 32 do begin
    if (a[p] <> Ord('U')) or (a[p + 1] <> Ord('P')) or (a[p + 2] <> Ord('X')) or (a[p + 3] <> Ord('!')) then Continue;
    h.Format := a[p + 5];
    if (h.Format >= 128) or (h.Format <= 3) or (h.Format = 7) then Continue;
    { UPX's header versions go up to 14 so far; an ELF's l_info also holds
      "UPX!" and can pass the checksum below (when its last byte is 0) }
    h.Version := a[p + 4];
    if (h.Version < 1) or (h.Version > 20) then Continue;
    { versions 10 and up close the 32 bytes with a checksum (0: none) }
    if (h.Version >= 10) and (a[p + 31] <> 0) then begin
      sum := 0;
      for k := 4 to 30 do Inc(sum, a[p + k]);
      if (sum mod 251) <> a[p + 31] then Continue;
    end;
    h.Pos := p;
    h.Method := a[p + 6];
    h.Level := a[p + 7] and 15;
    h.UAdler := Le32(a, p + 8);
    h.CAdler := Le32(a, p + 12);
    h.ULen := Le32(a, p + 16);
    h.CLen := Le32(a, p + 20);
    h.Filter := a[p + 28];
    h.FilterCto := a[p + 29];
    if (h.CLen = 0) or (h.CLen > LongWord(Length(a))) then Continue;
    SetLength(Result, n + 1);
    Result[n] := h;
    Inc(n);
  end;
end;

{ every position whose next len bytes have Adler-32 want }
function FindByAdler(const a: TBytes; len: SizeInt; want: LongWord): SizeInt;
var
  s1, s2, x: QWord;
  i: SizeInt;
begin
  Result := -1;
  if (len <= 0) or (len > Length(a)) then Exit;
  s1 := 1; s2 := 0;
  for i := 0 to Length(a) - 1 do begin
    s1 := (s1 + a[i]) mod 65521;
    s2 := (s2 + s1) mod 65521;
    if i >= len then begin
      { drop a[i - len]: the window grew to len + 1 bytes }
      x := a[i - len];
      s1 := (s1 + 65521 - x) mod 65521;
      s2 := (s2 + QWord(65521) * 65521 * 2 - (QWord(len + 1) mod 65521) * x - 1) mod 65521;
    end;
    if (i >= len - 1) and (((s2 shl 16) or s1) = want) then Exit(i - len + 1);
  end;
end;

function LzmaParamsFor(level, props: Integer; ulen: SizeUInt; out p: TLzmaParams): Boolean;
begin
  Result := LzmaUpxParams(level, UPX_M_LZMA, ulen, 0, p);
  if not Result then Exit;
  p.lc := props mod 9;
  p.lp := (props div 9) mod 5;
  p.pb := props div 45;
end;

{ UPX's 2-byte LZMA header, read: False if it is not one }
function LzmaHeaderProps(b0, b1: Byte; out props: Integer): Boolean;
var lc, lp, pb: Integer;
begin
  lc := b1 and 15; lp := b1 shr 4; pb := b0 and 7;
  Result := (lc <= 8) and (lp <= 4) and (pb <= 4) and ((b0 shr 3) = lc + lp);
  props := pb * 45 + lp * 9 + lc;
end;

function UpxRecipeValid(method, level, props: Integer): Boolean;
begin
  Result := (level >= 1) and (level <= 10) and
    (((method >= UPX_M_NRV2B_LE32) and (method <= UPX_M_NRV2E_LE16)) or
     ((method = UPX_M_LZMA) and (props >= 0) and (props < 225)));
end;

function UpxPack(method, level, props: Integer; plain: PByte; ulen: SizeUInt; out outb: TBytes): Boolean;
var fam, bb: Integer; n: SizeUInt; p: TLzmaParams; b0, b1: Byte;
begin
  outb := nil;
  Result := False;
  if not UpxRecipeValid(method, level, props) or (ulen = 0) then Exit;
  if method = UPX_M_LZMA then begin
    if not LzmaParamsFor(level, props, ulen, p) then Exit;
    SetLength(outb, LzmaBound(ulen) + 2);
    LzmaUpxHeader(p.lc, p.lp, p.pb, b0, b1);
    outb[0] := b0; outb[1] := b1;
    if LzmaEncodeRaw(plain, ulen, p.lc, p.lp, p.pb, p.dictSize, p.fastMode, p.numFastBytes,
                     @outb[2], Length(outb) - 2, n) <> LZMA_OK then Exit;
    SetLength(outb, n + 2);
  end else begin
    UpxMethodToNrv(method, fam, bb);
    SetLength(outb, NrvBound(ulen));
    if NrvCompress(fam, bb, level, NrvUpxMaxOffset(level), NRV_NO_LIMIT, plain, ulen, PByte(outb), n) <> NRV_OK then Exit;
    SetLength(outb, n);
  end;
  Result := True;
end;

{ Decodes the LZMA stream at a[pos..pos+clen) (UPX header included) into
  ulen bytes; it has to take exactly its bytes. }
function LzmaStreamDecodes(const a: TBytes; pos, clen, ulen: SizeInt; dst: PByte; out props: Integer): Boolean;
var cons, prod: SizeUInt;
begin
  Result := False;
  if (clen < 3) or not LzmaHeaderProps(a[pos], a[pos + 1], props) then Exit;
  if a[pos + 2] <> 0 then Exit;
  if LzmaDecodeRaw(@a[pos + 2], clen - 2, props mod 9, (props div 9) mod 5, props div 45,
                   dst, ulen, cons, prod) <> LZMA_OK then Exit;
  Result := (prod = SizeUInt(ulen)) and (cons = SizeUInt(clen - 2));
end;

type
  TCand = record
    Pos, CLen, ULen: SizeInt;
    Method, Filter: Integer;
  end;

{ The levels to try, most likely first: the headers' levels (the last
  header's first), then 10 down to 1. }
function LevelOrder(const hs: TUpxHeaders): TBytes;
var i, k, n: Integer; seen: array[1..10] of Boolean;
begin
  Result := nil;
  SetLength(Result, 10);
  FillChar(seen, SizeOf(seen), 0);
  n := 0;
  { the last header first: in ELF and Mach-O files the PackHeader is at the
    end, and an earlier "UPX!" can be another structure that happens to
    pass the checksum }
  for i := High(hs) downto 0 do begin
    k := hs[i].Level;
    if (k >= 1) and (k <= 10) and not seen[k] then begin seen[k] := True; Result[n] := k; Inc(n); end;
  end;
  for k := 10 downto 1 do
    if not seen[k] then begin seen[k] := True; Result[n] := k; Inc(n); end;
end;

function TryCand(const a: TBytes; const c: TCand; const order: TBytes; out s: TUpxStream): Boolean;
var
  got: SizeUInt;
  re: TBytes;
  i, j: Integer;
  lp, lq: TLzmaParams;
  dup: Boolean;
begin
  Result := False;
  s := Default(TUpxStream);
  s.Pos := c.Pos; s.CLen := c.CLen; s.ULen := c.ULen; s.Method := c.Method; s.Filter := c.Filter;
  SetLength(s.Plain, c.ULen);
  if c.Method = UPX_M_LZMA then begin
    if not LzmaStreamDecodes(a, c.Pos, c.CLen, c.ULen, PByte(s.Plain), s.Props) then Exit;
    for i := 0 to High(order) do begin
      { levels with the same parameters give the same bytes: try each once }
      if not LzmaParamsFor(order[i], s.Props, c.ULen, lp) then Continue;
      dup := False;
      for j := 0 to i - 1 do
        if LzmaParamsFor(order[j], s.Props, c.ULen, lq) and (lq.dictSize = lp.dictSize) and
           (lq.fastMode = lp.fastMode) and (lq.numFastBytes = lp.numFastBytes) then dup := True;
      if dup then Continue;
      if LzmaEncodeMatch(PByte(s.Plain), c.ULen, lp.lc, lp.lp, lp.pb, lp.dictSize, lp.fastMode,
                         lp.numFastBytes, @a[c.Pos + 2], c.CLen - 2) = LZMA_OK then begin
        s.Level := order[i];
        Exit(True);
      end;
    end;
    s.Plain := nil;
    Exit;
  end;
  UpxMethodToNrv(c.Method, s.Fam, s.BB);
  if NrvDecode(s.Fam, s.BB, @a[c.Pos], c.CLen, PByte(s.Plain), c.ULen, got) <> NRV_OK then Exit;
  if got <> SizeUInt(c.ULen) then Exit;
  re := nil;
  SetLength(re, NrvBound(c.ULen));
  for i := 0 to High(order) do begin
    if NrvCompressMatch(s.Fam, s.BB, order[i], NrvUpxMaxOffset(order[i]), NRV_NO_LIMIT,
                   PByte(s.Plain), c.ULen, PByte(re), @a[c.Pos], c.CLen) = NRV_OK then begin
      s.Level := order[i];
      Exit(True);
    end;
  end;
  { it decodes, but no level gives these bytes (NRV's own compressor): it
    stays as bytes for now }
  s.Plain := nil;
end;

type
  TCandRun = class
    a: TBytes;
    order: TBytes;
    cands: array of TCand;
    res: TUpxStreams;
    ok: array of Boolean;
    procedure One(k: SizeInt);
  end;

procedure TCandRun.One(k: SizeInt);
begin
  ok[k] := TryCand(a, cands[k], order, res[k]);
end;

function UpxFindStreams(const a: TBytes): TUpxStreams;
var
  run: TCandRun;
  hs: TUpxHeaders;
  order: TBytes;
  cands: array of TCand;
  nc, i, j, n: SizeInt;
  p: SizeInt;
  su, sc: LongWord;
  m: Integer;
  c: TCand;
  s: TUpxStream;
  probe: TBytes;
  fam, bb, props: Integer;
  got: SizeUInt;
  last: SizeInt;

  procedure Add(pos, clen, ulen: SizeInt; method, filter: Integer);
  begin
    SetLength(cands, nc + 1);
    cands[nc].Pos := pos; cands[nc].CLen := clen; cands[nc].ULen := ulen; cands[nc].Method := method;
    cands[nc].Filter := filter;
    Inc(nc);
  end;

begin
  Result := nil;
  cands := nil; nc := 0;
  hs := UpxFindHeaders(a);
  if Length(hs) = 0 then Exit;
  order := LevelOrder(hs);
  { from the headers }
  for i := 0 to High(hs) do
    if ((hs[i].Method >= UPX_M_NRV2B_LE32) and (hs[i].Method <= UPX_M_NRV2E_LE16)) or
       (hs[i].Method = UPX_M_LZMA) then begin
      p := FindByAdler(a, hs[i].CLen, hs[i].CAdler);
      if p >= 0 then Add(p, hs[i].CLen, hs[i].ULen, hs[i].Method, hs[i].Filter);
    end;
  { from b_info records: sz_unc, sz_cpr, method; the bytes after them have
    to decode to exactly sz_unc bytes }
  probe := nil;
  for p := 0 to Length(a) - 13 do begin
    m := a[p + 8];
    if ((m < UPX_M_NRV2B_LE32) or (m > UPX_M_NRV2E_LE16)) and (m <> UPX_M_LZMA) then Continue;
    su := Le32(a, p); sc := Le32(a, p + 4);
    if (sc = 0) or (sc >= su) or (su > 256 * 1024 * 1024) then Continue;
    if QWord(p) + 12 + sc > QWord(Length(a)) then Continue;
    if m = UPX_M_LZMA then begin
      if (sc < 3) or not LzmaHeaderProps(a[p + 12], a[p + 13], props) or (a[p + 14] <> 0) then Continue;
      if Length(probe) < SizeInt(su) then SetLength(probe, su);
      if not LzmaStreamDecodes(a, p + 12, sc, su, PByte(probe), props) then Continue;
    end else begin
      UpxMethodToNrv(m, fam, bb);
      if Length(probe) < SizeInt(su) then SetLength(probe, su);
      if NrvDecode(fam, bb, @a[p + 12], sc, PByte(probe), su, got) <> NRV_OK then Continue;
      if got <> su then Continue;
    end;
    Add(p + 12, sc, su, m, a[p + 9]);
  end;
  probe := nil;
  { file order, the same stream found twice only once }
  for i := 1 to nc - 1 do begin
    c := cands[i]; j := i - 1;
    while (j >= 0) and (cands[j].Pos > c.Pos) do begin cands[j + 1] := cands[j]; Dec(j); end;
    cands[j + 1] := c;
  end;
  { each candidate tried on its own (on the threads peablocks can borrow:
    rebuilding a large LZMA stream takes seconds), then kept in file order
    unless it overlaps one kept before: the same as one after the other }
  run := TCandRun.Create;
  try
    run.a := a; run.order := order;
    SetLength(run.cands, nc); SetLength(run.res, nc); SetLength(run.ok, nc);
    m := 0;
    for i := 0 to nc - 1 do begin
      if (i > 0) and (cands[i].Pos = cands[i - 1].Pos) then Continue;
      run.cands[m] := cands[i];
      Inc(m);
    end;
    SetLength(run.cands, m); SetLength(run.res, m); SetLength(run.ok, m);
    ParallelFor(m, @run.One);
    n := 0; last := 0;
    for i := 0 to m - 1 do begin
      if run.cands[i].Pos < last then Continue;
      if not run.ok[i] then Continue;
      SetLength(Result, n + 1);
      Result[n] := run.res[i];
      Inc(n);
      last := run.res[i].Pos + run.res[i].CLen;
    end;
  finally
    run.Free;
  end;
end;

end.
