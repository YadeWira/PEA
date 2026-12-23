{ peafilter: every filter goes back byte for byte; damaged or made-up
  executable headers never fault and give regions inside the file, sorted
  and apart. }
program test_filter;

{$I pea.inc}

uses SysUtils, peafilter;

var
  failures: Integer = 0;
  seed: QWord = 12345;

procedure Check(ok: Boolean; const what: string);
begin
  if not ok then begin Inc(failures); if failures < 10 then Writeln('FAIL: ', what); end;
end;

function Rnd(n: SizeInt): SizeInt;
begin
  seed := (seed * 1103515245 + 12345) and $FFFFFFFF;
  Result := SizeInt((seed shr 8) mod QWord(n));
end;

procedure RoundTrips;
const WS: array[0..4] of Integer = (0, 1, 2, 4, 8);
var t, i, n: SizeInt; a, b: TBytes; f: TFilter;
begin
  for t := 1 to 3000 do begin
    n := 1 + Rnd(700);
    a := nil; SetLength(a, n);
    for i := 0 to n - 1 do a[i] := Rnd(256);
    f.First := Rnd(n);
    f.Len := Rnd(n - f.First + 1);
    f.W := WS[Rnd(5)];
    if f.W = 0 then f.S := 0 else f.S := 1 + Rnd(9);
    if Rnd(3) = 0 then f.R := 0 else f.R := 2 + Rnd(30);
    Check(FilterValid(f.W, f.S, f.R), 'valid');
    b := Copy(a);
    FilterForward(b, f);
    FilterBackward(b, f);
    Check(CompareMem(@a[0], @b[0], n), 'round trip w=' + IntToStr(f.W) + ' s=' + IntToStr(f.S) + ' r=' + IntToStr(f.R));
  end;
  Check(not FilterValid(3, 1, 0), 'ARM64 code with a stride');
  Check(FilterValid(FILTER_ARM64, 0, 0), 'ARM64 code');
  { ARM64 code: any bytes come back, BL and ADRP among them, at any place }
  for t := 1 to 3000 do begin
    n := 1 + Rnd(700);
    a := nil; SetLength(a, n);
    for i := 0 to n - 1 do a[i] := Rnd(256);
    i := 3;
    while i < n do begin
      if Rnd(3) = 0 then a[i] := $94 + Rnd(4);
      if Rnd(3) = 0 then a[i] := $90 + 32 * Rnd(4) - 0;
      Inc(i, 4);
    end;
    f.First := Rnd(n);
    f.Len := Rnd(n - f.First + 1);
    f.W := FILTER_ARM64; f.S := 0; f.R := 0;
    b := Copy(a);
    FilterForward(b, f);
    FilterBackward(b, f);
    Check(CompareMem(@a[0], @b[0], n), 'ARM64 round trip');
  end;
  Check(not FilterValid(4, 0, 0), 'stride 0');
  Check(not FilterValid(0, 1, 8), 'stride without width');
  Check(not FilterValid(4, 1, 1), 'record 1');
end;

{ an ELF64 with one section of each kind peafilter takes: 64-byte file
  header, five 128-byte sections, the names, the section headers }
function MakeElf: TBytes;
const
  NAMES: string = #0'.rela.dyn'#0'.symtab'#0'.eh_frame_hdr'#0'.got'#0'.shstrtab'#0;
  TYPES: array[1..5] of Integer = (4, 2, 1, 1, 3);
  NAMEAT: array[1..5] of Integer = (1, 11, 19, 33, 38);
  SHOFF = 64 + 5 * 128;
var a: TBytes; i, h, k: Integer;

  procedure Put(p, v, w: Integer);
  var j: Integer;
  begin
    for j := 0 to w - 1 do begin a[p + j] := v and $FF; v := v shr 8; end;
  end;

begin
  a := nil; SetLength(a, SHOFF + 6 * 64);
  Put(0, $464C457F, 4); Put(4, 2, 1); Put(5, 1, 1);
  Put(40, SHOFF, 4); Put(58, 64, 2); Put(60, 6, 2); Put(62, 5, 2);
  for i := 1 to 5 do begin
    h := SHOFF + i * 64;
    Put(h, NAMEAT[i], 4); Put(h + 4, TYPES[i], 4);
    Put(h + 24, 64 + (i - 1) * 128, 4); Put(h + 32, 128, 4);
  end;
  for k := 1 to Length(NAMES) do a[64 + 4 * 128 + k - 1] := Ord(NAMES[k]);
  Result := a;
end;

{ the made-up ELF as it is, then damaged and cut at random }
procedure Headers;
var a, b: TBytes; n, t, i, k: SizeInt; list: TFilters; last: SizeInt;
begin
  a := MakeElf;
  n := Length(a);
  list := FindFilters(a);
  Check(Length(list) = 4, 'the four tables found, not ' + IntToStr(Length(list)));
  for t := 1 to 20000 do begin
    b := Copy(a);
    for k := 0 to Rnd(20) do
      if Rnd(3) = 0 then b[Rnd(64)] := Rnd(256) else b[64 + 4 * 128 + Rnd(n - 64 - 4 * 128)] := Rnd(256);
    if Rnd(8) = 0 then SetLength(b, Rnd(n) + 1);
    if Rnd(10) = 0 then begin b[0] := Ord('M'); b[1] := Ord('Z'); end;
    try
      list := FindFilters(b);
    except
      on E: Exception do begin Check(False, 'headers: ' + E.Message); Continue; end;
    end;
    last := 0;
    for i := 0 to High(list) do begin
      Check((list[i].First >= last) and (list[i].Len > 0) and (list[i].First + list[i].Len <= Length(b)), 'region inside');
      Check(FilterValid(list[i].W, list[i].S, list[i].R), 'region filter');
      last := list[i].First + list[i].Len;
    end;
  end;
end;

begin
  RoundTrips;
  Headers;
  if failures = 0 then Writeln('test_filter: ok') else Writeln('test_filter: ', failures, ' failures');
  Halt(Ord(failures <> 0));
end.
