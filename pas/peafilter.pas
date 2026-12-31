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

  W = 3 (S = R = 0) is another kind, ARM64 code: in every 4-byte instruction
  of the region, the targets of BL and the pages of ADRP become absolute
  (numbered from the start of the data), and the bytes are written from the
  highest to the lowest, so that the model meets the opcode first.

  The writer finds the regions in the original's ELF, PE or Mach-O headers;
  a file whose headers make no sense gets no filter.

  SPDX-License-Identifier: MIT }
unit peafilter;

{$I pea.inc}

interface

uses SysUtils, peacm;

type
  TFilter = record
    First, Len: SizeInt;
    W, S, R: Integer;
  end;
  TFilters = array of TFilter;

const
  FILTER_ARM64 = 3;       { W of an ARM64 code region }
  FILTER_X64 = 5;         { of x86-64 code }
  FILTER_X86 = 6;         { of 32-bit x86 code }

{ The filters for the tables (and ARM64 code) of a, by its headers: in a's
  own offsets, sorted and not overlapping. }
function FindFilters(const a: TBytes): TFilters;

{ Whether a's headers say it holds ARM64 code and no other: ELF, PE, Mach-O
  (thin, or universal with only ARM64 inside). }
function Arm64Only(const a: TBytes): Boolean;

{ Whether a's headers say its code is 32-bit x86 (or 16-bit: an MZ that is
  no PE), rather than x86-64 or something else. }
function X86Code32(const a: TBytes): Boolean;

{ Whether f is one of the x86 code filters: E8/E9 leaves its region alone. }
function IsX86Filter(const f: TFilter): Boolean; inline;

{ Whether w, s, r are a filter the format allows. }
function FilterValid(w, s, r: Integer): Boolean;

{ One filter, over d (f.First, f.Len within d). }
procedure FilterForward(var d: TBytes; const f: TFilter);
procedure FilterBackward(var d: TBytes; const f: TFilter);

implementation

const
  MIN_REGION = 64;        { below it a filter costs more than it gives }
  MAX_SECTIONS = 65535;
  EM_AARCH64 = 183;            { ELF e_machine }
  EM_386 = 3;
  EM_X86_64 = 62;
  PE_ARM64 = $AA64;            { PE Machine }
  PE_I386 = $14C;
  PE_AMD64 = $8664;
  MACHO_64 = $FEEDFACF;
  CPU_ARM64 = $0100000C;       { Mach-O cputype }

function IsX86Filter(const f: TFilter): Boolean; inline;
begin
  Result := (f.W = FILTER_X64) or (f.W = FILTER_X86);
end;

function FilterValid(w, s, r: Integer): Boolean;
begin
  if (w = FILTER_ARM64) or (w = FILTER_X64) or (w = FILTER_X86) then Exit((s = 0) and (r = 0));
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

{$push}{$Q-}{$R-}
{ the ARM64 code of d[first..first+len): see the header. Both branch tests
  are on bits the change leaves alone, so it undoes itself }
procedure Arm64(var d: TBytes; first, len: SizeInt; there: Boolean);
var p: SizeInt; w, imm, at_: LongWord;
begin
  p := first;
  while p + 4 <= first + len do begin
    if there then
      w := LongWord(d[p]) or (LongWord(d[p + 1]) shl 8) or (LongWord(d[p + 2]) shl 16) or (LongWord(d[p + 3]) shl 24)
    else
      w := LongWord(d[p + 3]) or (LongWord(d[p + 2]) shl 8) or (LongWord(d[p + 1]) shl 16) or (LongWord(d[p]) shl 24);
    if (w and $FC000000) = $94000000 then begin                 { BL: imm26, in words }
      at_ := LongWord(QWord(p) shr 2);
      if there then w := $94000000 or ((w + at_) and $03FFFFFF)
      else w := $94000000 or ((w - at_) and $03FFFFFF);
    end else if (w and $9F000000) = $90000000 then begin        { ADRP: imm21, in 4 KiB pages }
      at_ := LongWord(QWord(p) shr 12);
      imm := (((w shr 5) and $7FFFF) shl 2) or ((w shr 29) and 3);
      if there then imm := (imm + at_) and $1FFFFF else imm := (imm - at_) and $1FFFFF;
      w := (w and $9F00001F) or ((imm and 3) shl 29) or ((imm shr 2) shl 5);
    end;
    if there then begin
      d[p] := Byte(w shr 24); d[p + 1] := Byte(w shr 16); d[p + 2] := Byte(w shr 8); d[p + 3] := Byte(w);
    end else begin
      d[p] := Byte(w); d[p + 1] := Byte(w shr 8); d[p + 2] := Byte(w shr 16); d[p + 3] := Byte(w shr 24);
    end;
    Inc(p, 4);
  end;
end;
{$pop}

procedure FilterForward(var d: TBytes; const f: TFilter);
begin
  if f.W = FILTER_ARM64 then begin Arm64(d, f.First, f.Len, True); Exit; end;
  if IsX86Filter(f) then begin X86Filter(d, f.First, f.Len, f.W = FILTER_X86, False); Exit; end;
  if f.W > 0 then Delta(d, f.First, f.Len, f.W, f.S, True);
  if f.R > 0 then Columns(d, f.First, f.Len, f.R, True);
end;

procedure FilterBackward(var d: TBytes; const f: TFilter);
begin
  if f.W = FILTER_ARM64 then begin Arm64(d, f.First, f.Len, False); Exit; end;
  if IsX86Filter(f) then begin X86Filter(d, f.First, f.Len, f.W = FILTER_X86, True); Exit; end;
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
    { ARM64 code: SHT_PROGBITS with SHF_EXECINSTR }
    if is64 and (typ = 1) and (At(a, 18, 2) = EM_AARCH64) and (At(a, h + 8, 8) and 4 <> 0) then
      Add(list, a, off, size, FILTER_ARM64, 0, 0);
    if (typ = 1) and (At(a, h + 8, 4) and 4 <> 0) then
      if is64 and (At(a, 18, 2) = EM_X86_64) then Add(list, a, off, size, FILTER_X64, 0, 0)
      else if not is64 and (At(a, 18, 2) = EM_386) then Add(list, a, off, size, FILTER_X86, 0, 0);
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
          if (size > 12) and (off <= QWord(Length(a))) then Add(list, a, off + 12, size - 12, 4, 2, 0);
        end else if NameIs(a, nameAt, '.got') or NameIs(a, nameAt, '.got.plt') or
                    NameIs(a, nameAt, '.init_array') then begin
          if is64 then Add(list, a, off, size, 8, 1, 0) else Add(list, a, off, size, 4, 1, 0);
        end;
    end;
  end;
end;

procedure FindPe(const a: TBytes; var list: TFilters);
var pe, num, opt, h, size, off, vsize, machine: QWord; i: SizeInt; arm: Boolean;
begin
  if Length(a) < 64 then Exit;
  pe := At(a, 60, 4);
  if At(a, pe, 4) <> $4550 then Exit;                     { "PE\0\0" }
  num := At(a, pe + 6, 2);
  machine := At(a, pe + 4, 2);
  arm := machine = PE_ARM64;
  opt := At(a, pe + 20, 2);
  if num = 0 then Exit;
  for i := 0 to SizeInt(num) - 1 do begin
    h := pe + 24 + opt + 40 * QWord(i);
    if h + 40 > QWord(Length(a)) then Exit;
    size := At(a, h + 16, 4);
    off := At(a, h + 20, 4);
    { ARM64 code: IMAGE_SCN_MEM_EXECUTE }
    if arm and (At(a, h + 36, 4) and $20000000 <> 0) then Add(list, a, off, size, FILTER_ARM64, 0, 0);
    { x86 code: IMAGE_SCN_CNT_CODE; what the section uses, not the padding }
    if At(a, h + 36, 4) and $20 <> 0 then begin
      vsize := At(a, h + 8, 4);
      if (vsize = 0) or (vsize > size) then vsize := size;
      if machine = PE_AMD64 then Add(list, a, off, vsize, FILTER_X64, 0, 0)
      else if machine = PE_I386 then Add(list, a, off, vsize, FILTER_X86, 0, 0);
    end;
    { ".reloc": blocks of 2-byte offsets that grow }
    if (At(a, h, 4) = $6C65722E) and (At(a, h + 4, 4) = $636F) then
      Add(list, a, off, size, 2, 1, 0);
  end;
end;

{ the sections of the ARM64 Mach-O at base that hold instructions }
procedure FindMacho(const a: TBytes; base: QWord; var list: TFilters);
var ncmds, p, cmd, size, ns, h, i, j: QWord;
begin
  if (At(a, base, 4) <> MACHO_64) or (At(a, base + 4, 4) <> CPU_ARM64) then Exit;
  ncmds := At(a, base + 16, 4);
  if ncmds > MAX_SECTIONS then Exit;
  p := base + 32;
  i := 0;
  while i < ncmds do begin
    cmd := At(a, p, 4); size := At(a, p + 4, 4);
    if (size < 8) or (p + size > QWord(Length(a))) then Exit;
    if (cmd = $19) and (size >= 72) then begin            { LC_SEGMENT_64 }
      ns := At(a, p + 64, 4);
      if ns > (size - 72) div 80 then Exit;
      j := 0;
      while j < ns do begin
        h := p + 72 + 80 * j;
        { S_ATTR_PURE_INSTRUCTIONS or S_ATTR_SOME_INSTRUCTIONS }
        if At(a, h + 64, 4) and $80000400 <> 0 then
          Add(list, a, base + At(a, h + 48, 4), At(a, h + 40, 8), FILTER_ARM64, 0, 0);
        Inc(j);
      end;
    end;
    Inc(p, size);
    Inc(i);
  end;
end;

{ a 4-byte big-endian number }
function AtBE(const a: TBytes; p: QWord): QWord;
begin
  Result := SwapEndian(LongWord(At(a, p, 4)));
end;

{ a universal Mach-O: its slices, up to 32 (a Java class file starts the
  same way, with a version there) }
function FatSlices(const a: TBytes): Integer;
var n: QWord;
begin
  Result := 0;
  if (Length(a) < 8) or (AtBE(a, 0) <> $CAFEBABE) then Exit;
  n := AtBE(a, 4);
  if (n >= 1) and (n <= 32) then Result := n;
end;

function Arm64Only(const a: TBytes): Boolean;
var i, n: Integer; pe: QWord;
begin
  Result := False;
  if Length(a) < 64 then Exit;
  if (a[0] = $7F) and (a[1] = Ord('E')) and (a[2] = Ord('L')) and (a[3] = Ord('F')) then
    Result := (a[4] = 2) and (a[5] = 1) and (At(a, 18, 2) = EM_AARCH64)
  else if (a[0] = Ord('M')) and (a[1] = Ord('Z')) then begin
    pe := At(a, 60, 4);
    Result := (At(a, pe, 4) = $4550) and (At(a, pe + 4, 2) = PE_ARM64);
  end else if At(a, 0, 4) = MACHO_64 then
    Result := At(a, 4, 4) = CPU_ARM64
  else begin
    n := FatSlices(a);
    Result := n > 0;
    for i := 0 to n - 1 do
      if AtBE(a, 8 + 20 * i) <> CPU_ARM64 then Result := False;
  end;
end;

function X86Code32(const a: TBytes): Boolean;
var pe: QWord;
begin
  if Length(a) < 64 then Exit(False);
  if (a[0] = $7F) and (a[1] = Ord('E')) and (a[2] = Ord('L')) and (a[3] = Ord('F')) then
    Exit((a[4] = 1) and (At(a, 18, 2) = EM_386));
  if (a[0] <> Ord('M')) or (a[1] <> Ord('Z')) then Exit(False);
  pe := At(a, 60, 4);
  Result := (At(a, pe, 4) <> $4550) or (At(a, pe + 4, 2) = PE_I386);
end;

{ By offset, those at the same one in the order they came (which of them is
  kept depends on it): merges, for a file may name 65535 sections backwards. }
procedure SortFilters(var f: TFilters);
var g, h: TFilters; w, lo, mid, hi, i, j, k, n: SizeInt;
begin
  n := Length(f);
  g := nil; SetLength(g, n);
  w := 1;
  while w < n do begin
    lo := 0;
    while lo < n do begin
      mid := lo + w; if mid > n then mid := n;
      hi := mid + w; if hi > n then hi := n;
      i := lo; j := mid;
      for k := lo to hi - 1 do
        if (i < mid) and ((j >= hi) or (f[i].First <= f[j].First)) then begin
          g[k] := f[i]; Inc(i);
        end else begin
          g[k] := f[j]; Inc(j);
        end;
      lo := hi;
    end;
    h := f; f := g; g := h;
    w := 2 * w;
  end;
end;

function FindFilters(const a: TBytes): TFilters;
var i, n: SizeInt;
begin
  Result := nil;
  if (Length(a) >= 4) and (a[0] = $7F) and (a[1] = Ord('E')) and (a[2] = Ord('L')) and (a[3] = Ord('F')) then
    FindElf(a, Result)
  else if (Length(a) >= 2) and (a[0] = Ord('M')) and (a[1] = Ord('Z')) then
    FindPe(a, Result)
  else if At(a, 0, 4) = MACHO_64 then
    FindMacho(a, 0, Result)
  else
    for i := 0 to FatSlices(a) - 1 do
      FindMacho(a, AtBE(a, 8 + 20 * i + 8), Result);
  { by offset; one that starts inside the one before is dropped }
  SortFilters(Result);
  n := 0;
  for i := 0 to High(Result) do
    if (n = 0) or (Result[i].First >= Result[n - 1].First + Result[n - 1].Len) then begin
      Result[n] := Result[i];
      Inc(n);
    end;
  SetLength(Result, n);
end;

end.
