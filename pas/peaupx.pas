{ peaupx - finds the compressed streams UPX left in a file, and which of
  them peanrv rebuilds byte for byte.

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
  and peanrv at some level gives them back exactly. Everything else of the
  file stays as it is.

  SPDX-License-Identifier: MIT }
unit peaupx;

{$I pea.inc}
{$ifopt R-}{$fatal peaupx: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peaupx: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peanrv;

const
  { UPX's method numbers (conf.h) }
  UPX_M_NRV2B_LE32 = 2;
  UPX_M_NRV2E_LE16 = 10;
  UPX_M_LZMA = 14;

type
  TUpxStream = record
    Pos, CLen, ULen: SizeInt;   { where in the file, packed and unpacked sizes }
    Method: Integer;            { UPX's number: 2..10 NRV }
    Fam, BB: Integer;           { peanrv's family and bit-buffer width }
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

{ The streams of a, in file order, without overlaps; each with Level > 0
  is rebuilt exactly by NrvCompress(Fam, BB, Level, NrvUpxMaxOffset(Level)).
  Streams no level rebuilds are left out (they stay as bytes). }
function UpxFindStreams(const a: TBytes): TUpxStreams;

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
    { versions 10 and up close the 32 bytes with a checksum (0: none) }
    h.Version := a[p + 4];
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

type
  TCand = record
    Pos, CLen, ULen: SizeInt;
    Method: Integer;
  end;

{ The levels to try, most likely first: the headers' levels, then 10 down to 1. }
function LevelOrder(const hs: TUpxHeaders): TBytes;
var i, k, n: Integer; seen: array[1..10] of Boolean;
begin
  Result := nil;
  SetLength(Result, 10);
  FillChar(seen, SizeOf(seen), 0);
  n := 0;
  for i := 0 to High(hs) do begin
    k := hs[i].Level;
    if (k >= 1) and (k <= 10) and not seen[k] then begin seen[k] := True; Result[n] := k; Inc(n); end;
  end;
  for k := 10 downto 1 do
    if not seen[k] then begin seen[k] := True; Result[n] := k; Inc(n); end;
end;

function TryCand(const a: TBytes; const c: TCand; const order: TBytes; out s: TUpxStream): Boolean;
var
  got, n: SizeUInt;
  re: TBytes;
  i: Integer;
begin
  Result := False;
  s := Default(TUpxStream);
  s.Pos := c.Pos; s.CLen := c.CLen; s.ULen := c.ULen; s.Method := c.Method;
  UpxMethodToNrv(c.Method, s.Fam, s.BB);
  SetLength(s.Plain, c.ULen);
  if NrvDecode(s.Fam, s.BB, @a[c.Pos], c.CLen, PByte(s.Plain), c.ULen, got) <> NRV_OK then Exit;
  if got <> SizeUInt(c.ULen) then Exit;
  re := nil;
  SetLength(re, NrvBound(c.ULen));
  for i := 0 to High(order) do begin
    if NrvCompress(s.Fam, s.BB, order[i], NrvUpxMaxOffset(order[i]), NRV_NO_LIMIT,
                   PByte(s.Plain), c.ULen, PByte(re), n) <> NRV_OK then Continue;
    if (n = SizeUInt(c.CLen)) and CompareMem(PByte(re), @a[c.Pos], n) then begin
      s.Level := order[i];
      Exit(True);
    end;
  end;
  { it decodes, but no level gives these bytes (NRV's own compressor): it
    stays as bytes for now }
  s.Plain := nil;
end;

function UpxFindStreams(const a: TBytes): TUpxStreams;
var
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
  fam, bb: Integer;
  got: SizeUInt;
  last: SizeInt;

  procedure Add(pos, clen, ulen: SizeInt; method: Integer);
  begin
    SetLength(cands, nc + 1);
    cands[nc].Pos := pos; cands[nc].CLen := clen; cands[nc].ULen := ulen; cands[nc].Method := method;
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
    if (hs[i].Method >= UPX_M_NRV2B_LE32) and (hs[i].Method <= UPX_M_NRV2E_LE16) then begin
      p := FindByAdler(a, hs[i].CLen, hs[i].CAdler);
      if p >= 0 then Add(p, hs[i].CLen, hs[i].ULen, hs[i].Method);
    end;
  { from b_info records: sz_unc, sz_cpr, method; the bytes after them have
    to decode to exactly sz_unc bytes }
  probe := nil;
  for p := 0 to Length(a) - 13 do begin
    m := a[p + 8];
    if (m < UPX_M_NRV2B_LE32) or (m > UPX_M_NRV2E_LE16) then Continue;
    su := Le32(a, p); sc := Le32(a, p + 4);
    if (sc = 0) or (sc >= su) or (su > 256 * 1024 * 1024) then Continue;
    if QWord(p) + 12 + sc > QWord(Length(a)) then Continue;
    UpxMethodToNrv(m, fam, bb);
    if Length(probe) < SizeInt(su) then SetLength(probe, su);
    if NrvDecode(fam, bb, @a[p + 12], sc, PByte(probe), su, got) <> NRV_OK then Continue;
    if got <> su then Continue;
    Add(p + 12, sc, su, m);
  end;
  probe := nil;
  { file order, the same stream found twice only once }
  for i := 1 to nc - 1 do begin
    c := cands[i]; j := i - 1;
    while (j >= 0) and (cands[j].Pos > c.Pos) do begin cands[j + 1] := cands[j]; Dec(j); end;
    cands[j + 1] := c;
  end;
  n := 0; last := 0;
  for i := 0 to nc - 1 do begin
    if (i > 0) and (cands[i].Pos = cands[i - 1].Pos) then Continue;
    if cands[i].Pos < last then Continue;
    if not TryCand(a, cands[i], order, s) then Continue;
    SetLength(Result, n + 1);
    Result[n] := s;
    Inc(n);
    last := s.Pos + s.CLen;
  end;
end;

end.
