{ The runnable mode (peaexe): a made-up ELF x86-64 program packed and back
  byte for byte; a non-ELF, an ELF for another processor and a shared
  library refused; a damaged trailer refused and never a fault. The packed
  bytes are not written to hash.txt: the loader (peastub.inc) is built per
  platform, so pea exe's output is the same only on Linux x86-64, and the
  CI shell step runs a real .pex there. }
program test_exe;

{$I pea.inc}

uses {$ifdef unix}cthreads,{$endif} SysUtils, peaexe, peablake3;

var failures: Integer = 0;

procedure Check(ok: Boolean; const what: string);
begin
  if not ok then begin Inc(failures); Writeln('FAIL: ', what); end;
end;

{ A smallest ELF64 header the packer accepts: x86-64, e_type given, no
  program headers (phnum 0: ET_EXEC needs none), then code-like body. }
function FakeElf(etype: Word; n: SizeInt): TBytes;
var i: SizeInt; seed: QWord;
begin
  Result := nil;
  SetLength(Result, n);
  FillChar(Result[0], n, 0);
  Result[0] := $7F; Result[1] := Ord('E'); Result[2] := Ord('L'); Result[3] := Ord('F');
  Result[4] := 2; Result[5] := 1; Result[6] := 1;              { 64-bit, LE, version }
  Result[16] := Byte(etype and $FF); Result[17] := Byte(etype shr 8);
  Result[18] := 62; Result[19] := 0;                            { EM_X86_64 }
  { e_phoff 32 = 0, e_phentsize 54 = 0, e_phnum 56 = 0 }
  seed := 99;
  for i := 64 to n - 1 do begin
    seed := (seed * 1103515245 + 12345) and $FFFFFFFF;
    { calls scattered in, for E8/E9 to bite }
    if (seed shr 16) and 15 = 3 then Result[i] := $E8 else Result[i] := Byte((seed shr 16) and $FF);
  end;
end;

procedure RoundTrip(n: SizeInt);
var a, pk, back: TBytes; why: string;
begin
  a := FakeElf(2, n);
  Check(ExePack(a, pk, why), 'pack ' + IntToStr(n) + ': ' + why);
  if pk = nil then Exit;
  Check(ExeIsPacked(pk), 'packed ' + IntToStr(n) + ' is recognised');
  back := nil;
  Check(ExeUnpack(pk, 1 shl 30, back, why), 'unpack ' + IntToStr(n) + ': ' + why);
  Check((Length(back) = Length(a)) and ((a = nil) or CompareMem(@back[0], @a[0], Length(a))),
        'round trip ' + IntToStr(n) + ' is exact');
end;

var a, pk, back: TBytes; why: string; i: Integer;
begin
  RoundTrip(64);
  RoundTrip(1000);
  RoundTrip(200000);

  { not an ELF }
  SetLength(a, 100); FillChar(a[0], 100, Ord('x'));
  Check(not ExeCanPack(a, why), 'a non-ELF is refused');

  { an ELF for another processor (change EM to 40, ARM) }
  a := FakeElf(2, 200); a[18] := 40;
  Check(not ExeCanPack(a, why), 'an ELF for another processor is refused');

  { a shared library (ET_DYN, no PT_INTERP) }
  a := FakeElf(3, 200);
  Check(not ExeCanPack(a, why), 'a shared library is refused');

  { damage anywhere (the trailer, the payload, the loader) is refused or
    comes back wrong, but never a fault }
  a := FakeElf(2, 5000);
  Check(ExePack(a, pk, why), 'pack for the damage test: ' + why);
  for i := 0 to High(pk) do
    if (i < 300) or (i >= Length(pk) - 300) then begin   { the loader's start, the payload's tail and the trailer }
      pk[i] := pk[i] xor $A5;
      try
        back := nil;
        if ExeUnpack(pk, 1 shl 30, back, why) then
          Check((Length(back) = Length(a)) and CompareMem(@back[0], @a[0], Length(a)),
                'damage at ' + IntToStr(i) + ' passed but gave other bytes');
      except
        on E: Exception do Check(False, 'damage at ' + IntToStr(i) + ' faulted: ' + E.Message);
      end;
      pk[i] := pk[i] xor $A5;
    end;

  if failures = 0 then Writeln('test_exe: OK') else Writeln('test_exe: ', failures, ' FAILED');
  Halt(Ord(failures <> 0));
end.
