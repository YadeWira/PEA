{ peaswap - regions of a file whose bytes are swapped in pairs.

  Installer VISE writes its archive as 16-bit words of the other byte
  order: its zlib streams, back to back at odd and even offsets, are plain
  ones once every pair of bytes is swapped. A region is where that is so;
  peacodec swaps it back first, and then its streams are found as any.

  A region is looked for only in a file with VISE's mark (its own "VISE",
  swapped: ESIV), and is a run of deflate streams of the swapped bytes.
  A region that is wrong costs ratio, never bytes: the swap undoes itself.

  SPDX-License-Identifier: MIT }
unit peaswap;

{$I pea.inc}
{$ifopt R-}{$fatal peaswap: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peaswap: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils;

type
  { a[First .. First+Len), Len even }
  TSwapRegion = record First, Len: SizeInt; end;
  TSwapRegions = array of TSwapRegion;

{ The regions of a, in order, none over another; nil for most files. }
function FindSwapped(const a: TBytes): TSwapRegions;

{ d[first .. first+len): every pair of bytes swapped. len even. }
procedure SwapPairs(var d: TBytes; first, len: SizeInt);

implementation

uses peadefl;

const
  { streams this close are one region }
  GAP = 65536;
  { the shortest stream without a zlib header that makes a region }
  BARE_MIN = 4096;

procedure SwapPairs(var d: TBytes; first, len: SizeInt);
var i: SizeInt; b: Byte;
begin
  i := first;
  while i < first + len - 1 do begin
    b := d[i]; d[i] := d[i + 1]; d[i + 1] := b;
    Inc(i, 2);
  end;
end;

function Marked(const a: TBytes): Boolean;
var i: SizeInt;
begin
  for i := 0 to Length(a) - 4 do
    if (a[i] = $45) and (a[i + 1] = $53) and (a[i + 2] = $49) and (a[i + 3] = $56) then Exit(True);
  Result := False;
end;

function FindSwapped(const a: TBytes): TSwapRegions;
var
  d: TBytes;
  f: TDeflFounds;
  r: array[0..1] of TSwapRegions;
  n, at: array[0..1] of SizeInt;
  p, w, k: Integer;
  i, cnt, s, e: SizeInt;
begin
  Result := nil;
  if (Length(a) < 4) or not Marked(a) then Exit;
  for p := 0 to 1 do begin
    { the pairs from offset p }
    d := Copy(a);
    SwapPairs(d, p, (Length(d) - p) and not SizeInt(1));
    f := nil; cnt := 0;
    FindDeflate(d, 0, Length(d), f, cnt);
    r[p] := nil; n[p] := 0;
    for i := 0 to cnt - 1 do begin
      s := f[i].Pos;
      e := s + f[i].Len;
      if s < p + 2 then Continue;
      { whole pairs, from a zlib stream's header to its Adler-32; a bare
        stream (VISE's larger files) when it is long and does not start
        with a stored block, which chance makes }
      if IsZlibHeader(d, s - 2) then begin Dec(s, 2); Inc(e, 4); end
      else if (f[i].Len < BARE_MIN) or ((d[s] and 6) = 0) then Continue;
      Dec(s, (s - p) and 1);
      Inc(e, (e - p) and 1);
      if e > Length(d) then Dec(e, 2 * ((e - Length(d) + 1) div 2));
      if (n[p] > 0) and (s - (r[p][n[p] - 1].First + r[p][n[p] - 1].Len) <= GAP) then begin
        if e > r[p][n[p] - 1].First + r[p][n[p] - 1].Len then
          r[p][n[p] - 1].Len := e - r[p][n[p] - 1].First;
      end else begin
        if n[p] >= Length(r[p]) then SetLength(r[p], 2 * n[p] + 8);
        r[p][n[p]].First := s;
        r[p][n[p]].Len := e - s;
        Inc(n[p]);
      end;
    end;
  end;
  { both in order; where two meet, the first keeps its place }
  at[0] := 0; at[1] := 0; k := 0; e := 0;
  SetLength(Result, n[0] + n[1]);
  while (at[0] < n[0]) or (at[1] < n[1]) do begin
    if at[0] >= n[0] then w := 1
    else if at[1] >= n[1] then w := 0
    else if r[1][at[1]].First < r[0][at[0]].First then w := 1
    else w := 0;
    if r[w][at[w]].First >= e then begin
      Result[k] := r[w][at[w]];
      e := Result[k].First + Result[k].Len;
      Inc(k);
    end;
    Inc(at[w]);
  end;
  SetLength(Result, k);
end;

end.
