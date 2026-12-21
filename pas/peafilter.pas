{ peafilter - reversible transforms for the tables inside executables, so
  that the model sees small, repeating numbers in place of addresses that
  only grow: relocations, symbol tables, the GOT, the index of the unwind
  tables (ELF), base relocations (PE).

  A filter is a region of the data with a width W, a stride S and a record
  R. Forward: if W > 0, each W-byte little-endian number of the region has
  the one S numbers before it subtracted (modulo 2^(8W)); then, if R > 0,
  the region's whole R-byte records are written by columns (every record's
  first byte, then every record's second byte, ...). Bytes past the last
  whole number or record stay. Backward undoes it. The decoder needs only
  the list: it reads no executable.

  The writer finds the regions in the original's ELF or PE headers; a file
  whose headers make no sense gets no filter.

  SPDX-License-Identifier: MIT }
unit peafilter;

{$I pea.inc}

interface

uses SysUtils;

type
  TFilter = record
    First, Len: SizeInt;
    W, S, R: Integer;
  end;
  TFilters = array of TFilter;

{ The filters for the tables of a, by its headers: in a's own offsets,
  sorted and not overlapping. }
function FindFilters(const a: TBytes): TFilters;

{ Whether w, s, r are a filter the format allows. }
function FilterValid(w, s, r: Integer): Boolean;

{ One filter, over d (f.First, f.Len within d). }
procedure FilterForward(var d: TBytes; const f: TFilter);
procedure FilterBackward(var d: TBytes; const f: TFilter);

implementation

const
  MIN_REGION = 64;        { below it a filter costs more than it gives }
  MAX_SECTIONS = 65535;

function FilterValid(w, s, r: Integer): Boolean;
begin
  if not ((w = 0) or (w = 1) or (w = 2) or (w = 4) or (w = 8)) then Exit(False);
  if (w = 0) and (s <> 0) then Exit(False);
  if (w > 0) and ((s < 1) or (s > 255)) then Exit(False);
  Result := (r = 0) or ((r >= 2) and (r <= 255));
end;

{$push}{$Q-}{$R-}
function GetNum(const d: TBytes; p: SizeInt; w: Integer): QWord;
var k: Integer;
begin
  Result := 0;
  for k := w - 1 downto 0 do Result := (Result shl 8) or d[p + k];
end;

procedure PutNum(var d: TBytes; p: SizeInt; w: Integer; v: QWord);
var k: Integer;
begin
  for k := 0 to w - 1 do begin
    d[p + k] := Byte(v and $FF);
    v := v shr 8;
  end;
end;

{ sub: each number minus the one s before it (from the end); else the sum
  (from the start) }
procedure Delta(var d: TBytes; first, len: SizeInt; w, s: Integer; sub: Boolean);
var i, n, p: SizeInt;
begin
  n := len div w;
  if sub then
    for i := n - 1 downto s do begin
      p := first + i * w;
      PutNum(d, p, w, GetNum(d, p, w) - GetNum(d, p - SizeInt(s) * w, w));
    end
  else
    for i := s to n - 1 do begin
      p := first + i * w;
      PutNum(d, p, w, GetNum(d, p, w) + GetNum(d, p - SizeInt(s) * w, w));
    end;
end;
{$pop}

{ records to columns (there), or columns back to records }
procedure Columns(var d: TBytes; first, len: SizeInt; r: Integer; there: Boolean);
var n, i: SizeInt; k: Integer; t: TBytes;
begin
  n := len div r;
  if n < 2 then Exit;
  t := Copy(d, first, n * r);
  if there then
    for k := 0 to r - 1 do
      for i := 0 to n - 1 do d[first + SizeInt(k) * n + i] := t[i * r + k]
  else
    for k := 0 to r - 1 do
      for i := 0 to n - 1 do d[first + i * r + k] := t[SizeInt(k) * n + i];
end;

procedure FilterForward(var d: TBytes; const f: TFilter);
begin
  if f.W > 0 then Delta(d, f.First, f.Len, f.W, f.S, True);
  if f.R > 0 then Columns(d, f.First, f.Len, f.R, True);
end;

procedure FilterBackward(var d: TBytes; const f: TFilter);
begin
  if f.R > 0 then Columns(d, f.First, f.Len, f.R, False);
  if f.W > 0 then Delta(d, f.First, f.Len, f.W, f.S, False);
end;

{ ------------------------------------------------------------ the headers }

{ the w-byte number at p, 0 if it is not all in a }
function At(const a: TBytes; p: QWord; w: Integer): QWord;
begin
  if (p > QWord(Length(a))) or (QWord(w) > QWord(Length(a)) - p) then Exit(0);
  Result := GetNum(a, SizeInt(p), w);
end;

{ adds the region if it is inside the file and large enough }
procedure Add(var list: TFilters; const a: TBytes; off, len: QWord; w, s, r: Integer);
var n: SizeInt;
begin
  if (len < MIN_REGION) or (off > QWord(Length(a))) or (len > QWord(Length(a)) - off) then Exit;
  n := Length(list);
  SetLength(list, n + 1);
  list[n].First := SizeInt(off);
  list[n].Len := SizeInt(len);
  list[n].W := w; list[n].S := s; list[n].R := r;
end;

{ whether the name at p (in a) is s }
function NameIs(const a: TBytes; p: QWord; const s: string): Boolean;
var i: Integer;
begin
  for i := 1 to Length(s) do
    if At(a, p + QWord(i - 1), 1) <> Ord(s[i]) then Exit(False);
  Result := (p + QWord(Length(s)) < QWord(Length(a))) and (a[SizeInt(p) + Length(s)] = 0);
end;

procedure FindElf(const a: TBytes; var list: TFilters);
var
  is64: Boolean;
  shoff, ent, num, strx, h, typ, off, size, nameAt, strOff: QWord;
  i: SizeInt;
begin
  if (Length(a) < 64) or (a[5] <> 1) then Exit;            { little-endian }
  is64 := a[4] = 2;
  if not is64 and (a[4] <> 1) then Exit;
  if is64 then begin
    shoff := At(a, 40, 8); ent := At(a, 58, 2); num := At(a, 60, 2); strx := At(a, 62, 2);
    if ent < 64 then Exit;
  end else begin
    shoff := At(a, 32, 4); ent := At(a, 46, 2); num := At(a, 48, 2); strx := At(a, 50, 2);
    if ent < 40 then Exit;
  end;
  if (shoff = 0) or (shoff >= QWord(Length(a))) or (num = 0) or (num > MAX_SECTIONS) or (strx >= num) then Exit;
  h := shoff + strx * ent;
  if is64 then strOff := At(a, h + 24, 8) else strOff := At(a, h + 16, 4);
  if strOff >= QWord(Length(a)) then Exit;
  for i := 0 to SizeInt(num) - 1 do begin
    h := shoff + QWord(i) * ent;
    typ := At(a, h + 4, 4);
    if is64 then begin off := At(a, h + 24, 8); size := At(a, h + 32, 8); end
    else begin off := At(a, h + 16, 4); size := At(a, h + 20, 4); end;
    nameAt := strOff + At(a, h, 4);
    case typ of
      4:  { SHT_RELA: offset and addend each against the record before }
        if is64 then Add(list, a, off, size, 4, 6, 24) else Add(list, a, off, size, 4, 3, 12);
      9:  { SHT_REL }
        if is64 then Add(list, a, off, size, 4, 4, 16) else Add(list, a, off, size, 4, 2, 8);
      2, 11:  { SHT_SYMTAB, SHT_DYNSYM }
        if is64 then Add(list, a, off, size, 0, 0, 24) else Add(list, a, off, size, 0, 0, 16);
      1, 14, 15:  { SHT_PROGBITS, INIT_ARRAY, FINI_ARRAY }
        if NameIs(a, nameAt, '.eh_frame_hdr') then begin
          { a 12-byte header, then pairs of 4-byte numbers }
          if size > 12 then Add(list, a, off + 12, size - 12, 4, 2, 0);
        end else if NameIs(a, nameAt, '.got') or NameIs(a, nameAt, '.got.plt') or
                    NameIs(a, nameAt, '.init_array') then begin
          if is64 then Add(list, a, off, size, 8, 1, 0) else Add(list, a, off, size, 4, 1, 0);
        end;
    end;
  end;
end;

procedure FindPe(const a: TBytes; var list: TFilters);
var pe, num, opt, h, size, off: QWord; i: SizeInt;
begin
  if Length(a) < 64 then Exit;
  pe := At(a, 60, 4);
  if At(a, pe, 4) <> $4550 then Exit;                     { "PE\0\0" }
  num := At(a, pe + 6, 2);
  opt := At(a, pe + 20, 2);
  if num = 0 then Exit;
  for i := 0 to SizeInt(num) - 1 do begin
    h := pe + 24 + opt + 40 * QWord(i);
    if h + 40 > QWord(Length(a)) then Exit;
    size := At(a, h + 16, 4);
    off := At(a, h + 20, 4);
    { ".reloc": blocks of 2-byte offsets that grow }
    if (At(a, h, 4) = $6C65722E) and (At(a, h + 4, 4) = $636F) then
      Add(list, a, off, size, 2, 1, 0);
  end;
end;

function FindFilters(const a: TBytes): TFilters;
var i, j, n: SizeInt; t: TFilter;
begin
  Result := nil;
  if (Length(a) >= 4) and (a[0] = $7F) and (a[1] = Ord('E')) and (a[2] = Ord('L')) and (a[3] = Ord('F')) then
    FindElf(a, Result)
  else if (Length(a) >= 2) and (a[0] = Ord('M')) and (a[1] = Ord('Z')) then
    FindPe(a, Result);
  { by offset; one that starts inside the one before is dropped }
  for i := 1 to High(Result) do begin
    t := Result[i];
    j := i - 1;
    while (j >= 0) and (Result[j].First > t.First) do begin
      Result[j + 1] := Result[j];
      Dec(j);
    end;
    Result[j + 1] := t;
  end;
  n := 0;
  for i := 0 to High(Result) do
    if (n = 0) or (Result[i].First >= Result[n - 1].First + Result[n - 1].Len) then begin
      Result[n] := Result[i];
      Inc(n);
    end;
  SetLength(Result, n);
end;

end.
