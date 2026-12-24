{ The info provider (peainfo) of executables: PE, ELF and Mach-O, read
  just enough to name them (format, machine, bits), then what UPX left in
  them: its PackHeaders and the streams PEA rebuilds byte for byte. }
unit peainfoexe;

{$I pea.inc}
{$ifopt R-}{$fatal peainfoexe: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peainfoexe: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peainfo;

function ProbeExe(const d: TBytes): Boolean;
procedure DescribeExe(const d: TBytes; n: TInfoNode);

implementation

uses peaupx, peadefl, peaswap;

function U16(const d: TBytes; p: SizeInt; be: Boolean): LongWord;
begin
  if (p < 0) or (p + 2 > Length(d)) then Exit(0);
  if be then Result := (LongWord(d[p]) shl 8) or d[p + 1]
  else Result := d[p] or (LongWord(d[p + 1]) shl 8);
end;

function U32(const d: TBytes; p: SizeInt; be: Boolean): LongWord;
begin
  if (p < 0) or (p + 4 > Length(d)) then Exit(0);
  if be then Result := (LongWord(d[p]) shl 24) or (LongWord(d[p + 1]) shl 16) or (LongWord(d[p + 2]) shl 8) or d[p + 3]
  else Result := d[p] or (LongWord(d[p + 1]) shl 8) or (LongWord(d[p + 2]) shl 16) or (LongWord(d[p + 3]) shl 24);
end;

type
  TExeKind = (ekNone, ekPE, ekELF, ekMachO, ekMachOFat);

function Kind(const d: TBytes; out peOff: SizeInt): TExeKind;
var m: LongWord;
begin
  Result := ekNone;
  peOff := -1;
  if Length(d) < 64 then Exit;
  if (d[0] = $7F) and (d[1] = Ord('E')) and (d[2] = Ord('L')) and (d[3] = Ord('F')) then Exit(ekELF);
  if (d[0] = Ord('M')) and (d[1] = Ord('Z')) then begin
    peOff := U32(d, $3C, False);
    if (peOff > 0) and (peOff + 24 <= Length(d)) and (d[peOff] = Ord('P')) and (d[peOff + 1] = Ord('E')) and
       (d[peOff + 2] = 0) and (d[peOff + 3] = 0) then Exit(ekPE);
    peOff := -1;
    Exit;
  end;
  m := U32(d, 0, True);
  if (m = $FEEDFACE) or (m = $FEEDFACF) or (m = $CEFAEDFE) or (m = $CFFAEDFE) then Exit(ekMachO);
  { CAFEBABE is also Java's class file: a fat Mach-O has few architectures }
  if (m = $CAFEBABE) and (U32(d, 4, True) >= 1) and (U32(d, 4, True) <= 16) then Exit(ekMachOFat);
end;

function ProbeExe(const d: TBytes): Boolean;
var p: SizeInt;
begin
  Result := Kind(d, p) <> ekNone;
end;

function PeMachine(m: LongWord): string;
begin
  case m of
    $014C: Result := 'x86';
    $8664: Result := 'x86-64';
    $01C0, $01C4: Result := 'ARM';
    $AA64: Result := 'ARM64';
    $0200: Result := 'IA-64';
  else
    Result := 'machine 0x' + IntToHex(m, 4);
  end;
end;

function ElfMachine(m: LongWord): string;
begin
  case m of
    3: Result := 'x86';
    62: Result := 'x86-64';
    40: Result := 'ARM';
    183: Result := 'ARM64';
    8: Result := 'MIPS';
    20: Result := 'PowerPC';
    21: Result := 'PowerPC64';
    243: Result := 'RISC-V';
  else
    Result := 'machine ' + IntToStr(m);
  end;
end;

function MachoCpu(c: LongWord): string;
begin
  case c of
    7: Result := 'x86';
    $01000007: Result := 'x86-64';
    12: Result := 'ARM';
    $0100000C: Result := 'ARM64';
    18: Result := 'PowerPC';
  else
    Result := 'cpu 0x' + IntToHex(c, 8);
  end;
end;

function MethodName(m: Integer): string;
begin
  case m of
    2, 3, 4: Result := 'NRV2B';
    5, 6, 7: Result := 'NRV2D';
    8, 9, 10: Result := 'NRV2E';
    14: Result := 'LZMA';
    16: Result := 'zstd';
  else
    Result := 'method ' + IntToStr(m);
  end;
end;

{ the deflate streams in it (an installer's files, compressed resources):
  what the search finds; pea a takes those it can write again bit for bit }
procedure DescribeDeflate(const original: TBytes; n: TInfoNode);
var d: TBytes; sw: TSwapRegions; swapped: QWord; f: TDeflFounds; cnt, i: SizeInt; o: TInfoNode; packed_, plain: QWord;
begin
  d := original;
  sw := FindSwapped(d);
  swapped := 0;
  if sw <> nil then begin
    d := Copy(original);
    for i := 0 to High(sw) do begin
      SwapPairs(d, sw[i].First, sw[i].Len);
      Inc(swapped, sw[i].Len);
    end;
  end;
  f := nil; cnt := 0;
  FindDeflate(d, 0, Length(d), f, cnt);
  if cnt = 0 then Exit;
  packed_ := 0; plain := 0;
  for i := 0 to cnt - 1 do begin
    Inc(packed_, f[i].Len);
    Inc(plain, f[i].Plain);
  end;
  o := n.Obj('deflate');
  o.Num('found_streams', cnt);
  o.Num('packed_bytes', packed_);
  o.Num('unpacked_bytes', plain);
  { Installer VISE's archive }
  if swapped > 0 then o.Num('byte_swapped_region_bytes', swapped);
end;

procedure DescribeExe(const d: TBytes; n: TInfoNode);
var
  k: TExeKind;
  p: SizeInt;
  be: Boolean;
  hs: TUpxHeaders;
  ss: TUpxStreams;
  i: SizeInt;
  u, l, it: TInfoNode;
  packed_, plain: QWord;
begin
  k := Kind(d, p);
  n.Num('size', Length(d));
  case k of
    ekPE:
      begin
        n.Str('format', 'PE');
        n.Str('machine', PeMachine(U16(d, p + 4, False)));
        if U16(d, p + 24, False) = $20B then n.Num('bits', 64) else n.Num('bits', 32);
        if (U16(d, p + 22, False) and $2000) <> 0 then n.Str('kind', 'DLL') else n.Str('kind', 'executable');
      end;
    ekELF:
      begin
        n.Str('format', 'ELF');
        be := d[5] = 2;
        n.Str('machine', ElfMachine(U16(d, 18, be)));
        if d[4] = 2 then n.Num('bits', 64) else n.Num('bits', 32);
        if be then n.Str('byte_order', 'big-endian') else n.Str('byte_order', 'little-endian');
      end;
    ekMachO:
      begin
        n.Str('format', 'Mach-O');
        be := (d[0] = $FE);
        n.Str('machine', MachoCpu(U32(d, 4, be)));
        if (d[3] = $CF) or (d[0] = $CF) then n.Num('bits', 64) else n.Num('bits', 32);
      end;
    ekMachOFat:
      begin
        n.Str('format', 'Mach-O universal');
        n.Num('architectures', U32(d, 4, True));
      end;
  end;
  if InfoDepth <> idStructure then DescribeDeflate(d, n);
  u := n.Obj('upx');
  hs := UpxFindHeaders(d);
  if Length(hs) = 0 then begin
    u.Str('packed', 'no');
    Exit;
  end;
  u.Str('packed', 'yes');
  l := u.List('headers');
  for i := 0 to High(hs) do begin
    it := l.Obj;
    it.Num('offset', hs[i].Pos);
    it.Num('version', hs[i].Version);
    it.Str('method', MethodName(hs[i].Method));
    it.Num('level', hs[i].Level);
    it.Num('filter', hs[i].Filter);
    it.line := Format('at %d: UPX header version %d, %s level %d, filter 0x%.2x',
      [hs[i].Pos, hs[i].Version, MethodName(hs[i].Method), hs[i].Level, hs[i].Filter]);
  end;
  if InfoDepth = idStructure then Exit;
  ss := UpxFindStreams(d);
  packed_ := 0; plain := 0;
  l := u.List('rebuilt_streams');
  for i := 0 to High(ss) do begin
    it := l.Obj;
    it.Num('offset', ss[i].Pos);
    it.Num('packed', ss[i].CLen);
    it.Num('unpacked', ss[i].ULen);
    it.Str('method', MethodName(ss[i].Method));
    it.Num('level', ss[i].Level);
    it.line := Format('at %d: %s level %d, %d -> %d bytes', [ss[i].Pos, MethodName(ss[i].Method),
      ss[i].Level, ss[i].CLen, ss[i].ULen]);
    Inc(packed_, ss[i].CLen);
    Inc(plain, ss[i].ULen);
  end;
  u.Num('rebuilt_packed_bytes', packed_);
  u.Num('rebuilt_unpacked_bytes', plain);
  if packed_ < QWord(Length(d)) then
    u.Num('other_bytes', QWord(Length(d)) - packed_);
end;

initialization
  RegisterInfoProvider('exe', @ProbeExe, @DescribeExe);
end.
