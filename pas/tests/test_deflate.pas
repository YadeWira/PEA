{ Deflate streams in the codec (peadefl, peacodec's segment kind 3):
  test_deflate SAMPLES-DIR RECIPES-DIR
  setup.bin and vise.bin (streams of swapped bytes) of tests/samples have
  their streams found and taken, come back, and give the same payload with no thread to borrow and with three;
  every stream of vendor/ppa/tests/recipes (zlib, miniz, libdeflate, zopfli,
  7-Zip...) comes back from between other bytes; a payload damaged or cut
  anywhere is refused or gives other bytes, never a fault. }
program test_deflate;

{$I pea.inc}

uses {$ifdef unix}cthreads,{$endif} SysUtils, Classes, peacodec, peablocks, peadefl;

var
  failures: Integer = 0;
  checks: Integer = 0;
  seed: QWord = 20261224;

procedure Check(ok: Boolean; const what: string);
begin
  Inc(checks);
  if not ok then begin Inc(failures); Writeln('FAIL: ', what); end;
end;

function Rnd(n: SizeInt): SizeInt;
begin
  seed := (seed * 1103515245 + 12345) and $FFFFFFFF;
  Result := SizeInt((seed shr 8) mod QWord(n));
end;

function Same(const a, b: TBytes): Boolean;
begin
  Result := (Length(a) = Length(b)) and ((Length(a) = 0) or CompareMem(@a[0], @b[0], Length(a)));
end;

function Load(const path: string): TBytes;
var f: TFileStream;
begin
  Result := nil;
  f := TFileStream.Create(path, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, f.Size);
    if f.Size > 0 then f.ReadBuffer(Result[0], f.Size);
  finally
    f.Free;
  end;
end;

procedure Sample(const a: TBytes; want: SizeInt);
var p, q, b, md: TBytes; st: TCodecStats; spare: LongInt; i, n, t: SizeInt; refused, other: Integer;
begin
  CmBudget := nil;
  p := CodecEncode(a, st);
  Check(st.DeflStreams = want, IntToStr(want) + ' streams taken, not ' + IntToStr(st.DeflStreams));
  Check(Same(CodecDecode(p, 0, QWord(Length(a))), a), 'the sample comes back');
  spare := 3;
  CmBudget := @spare;
  q := CodecEncode(a, st);
  Check(Same(p, q), 'the same payload on more threads');
  Check(Same(CodecDecode(p, 0, QWord(Length(a))), a), 'the sample comes back on more threads');
  CmBudget := nil;
  Check(Same(CodecEncodeChecked(a, st, md), p), 'checked: the same payload');
  { damage: the segment table and the recipes most of the time }
  refused := 0; other := 0;
  for t := 1 to 2000 do begin
    b := Copy(p);
    if t mod 8 = 0 then SetLength(b, Rnd(Length(b)))
    else for i := 0 to Rnd(3) do begin
      if Rnd(8) = 0 then n := Length(b) else n := 260;
      b[Rnd(n)] := Rnd(256);
    end;
    try
      { with the data the model gives, so that a check costs no pass of it;
        now and then with the model too }
      if t mod 200 = 0 then q := CodecDecode(b, 0, QWord(Length(a)))
      else q := CodecDecode(b, 0, QWord(Length(a)), md);
      if not Same(q, a) then Inc(other);
    except
      on ECodec do Inc(refused);
      on e: Exception do Check(False, 'damage gives ' + e.ClassName + ': ' + e.Message);
    end;
  end;
  Check(refused > 500, 'damage refused');
  Writeln('damage: ', refused, ' refused, ', other, ' other bytes');
end;

{ all of them in one file: a pass of the model, not one each }
procedure Recipes(const dir: string);
var r: TSearchRec; names: TStringList; z, a, md: TBytes; st: TCodecStats; i, k, n, at: SizeInt;
begin
  names := TStringList.Create;
  a := nil; at := 0; n := 0;
  if FindFirst(dir + '/*.raw', faAnyFile, r) = 0 then
    repeat names.Add(r.Name); until FindNext(r) <> 0;
  FindClose(r);
  names.Sort;
  for k := 0 to names.Count - 1 do begin
    z := Load(dir + '/' + names[k]);
    if (Length(z) < DEFL_MIN) or (Length(z) > 30000) then Continue;
    SetLength(a, at + Length(z) + 32);
    Move(z[0], a[at], Length(z));
    Inc(at, Length(z));
    for i := 0 to 31 do a[at + i] := $CC;
    Inc(at, 32);
    Inc(n);
  end;
  names.Free;
  z := CodecEncodeChecked(a, st, md);
  Check(Same(CodecDecode(z, 0, QWord(Length(a)), md), a), 'the other encoders'' streams come back');
  Writeln(n, ' streams of other encoders (', Length(a), ' bytes), ', st.DeflStreams, ' taken');
  Check(st.DeflStreams >= n - 6, 'most streams of other encoders taken');
end;

{ vise.bin cut short near a region's end, byte by byte }
procedure Cuts(const a: TBytes);
var b, p, md: TBytes; st: TCodecStats; k: SizeInt;
begin
  for k := 1 to 12 do begin
    b := Copy(a, 0, Length(a) - 507 - k);
    { the mark, now before the region }
    b[0] := $45; b[1] := $53; b[2] := $49; b[3] := $56;
    p := CodecEncodeChecked(b, st, md);
    Check(st.DeflStreams >= 4, 'a cut file: its streams taken');
    Check(Same(CodecDecode(p, 0, QWord(Length(b)), md), b), 'a cut file comes back');
  end;
end;

begin
  { seven streams, one of random bytes that zlib stored: not worth it }
  Sample(Load(ParamStr(1) + '/setup.bin'), 6);
  Sample(Load(ParamStr(1) + '/vise.bin'), 5);
  Cuts(Load(ParamStr(1) + '/vise.bin'));
  Recipes(ParamStr(2));
  Writeln('test_deflate: ', checks, ' checks, ', failures, ' failures');
  if failures > 0 then Halt(1);
end.
