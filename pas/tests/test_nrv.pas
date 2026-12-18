{ peanrv against UCL 1.03: every line of nrv_golden.txt (made with UCL)
  names a sample, a format, a bit-buffer width and a level, and the size
  and BLAKE3-128 UCL gave; peanrv has to give the very same bytes, and its
  decoder has to give the sample back. Then the decoder on broken streams:
  it has to refuse them (or decode them to something), never read or write
  outside its buffers.
    test_nrv GOLDEN SAMPLES_DIR }
program test_nrv;
{$I ../pea.inc}
uses SysUtils, Classes, peablake3, peanrv;
var cells, failures: Integer;
procedure Check(ok: Boolean; const what: string);
begin Inc(cells); if not ok then begin Inc(failures); Writeln('  FAIL ', what); end; end;
function Hex(const x: array of Byte): string; var i: Integer;
begin Result := ''; for i := 0 to High(x) do Result := Result + LowerCase(IntToHex(x[i], 2)); end;
function ReadAll(const fn: string): TBytes;
var fs: TFileStream;
begin
  Result := nil;
  fs := TFileStream.Create(fn, fmOpenRead or fmShareDenyNone);
  try SetLength(Result, fs.Size); if Length(Result) > 0 then fs.ReadBuffer(Result[0], Length(Result)); finally fs.Free; end;
end;

{$push}{$R-}{$Q-}
function NextRand(var x: LongWord): LongWord;
begin
  x := x xor (x shl 13); x := x xor (x shr 17); x := x xor (x shl 5);
  Result := x;
end;
function Seed(i: Integer): LongWord;
begin
  Result := LongWord(i) * 2654435761 + 1;
end;
{$pop}

var
  golden: TStringList;
  parts: TStringArray;
  i, fam, bb, lvl, k, j: Integer;
  smp, outb, back, bad: TBytes;
  n, m: SizeUInt;
  x: LongWord;
begin
  cells := 0; failures := 0;
  golden := TStringList.Create;
  golden.LoadFromFile(ParamStr(1));
  outb := nil; back := nil; bad := nil;
  for i := 0 to golden.Count - 1 do begin
    if (golden[i] = '') or (golden[i][1] = '#') then Continue;
    parts := golden[i].Split(' ');
    smp := ReadAll(IncludeTrailingPathDelimiter(ParamStr(2)) + parts[0]);
    fam := StrToInt(parts[1]); bb := StrToInt(parts[2]); lvl := StrToInt(parts[3]);
    SetLength(outb, NrvBound(Length(smp)));
    Check(NrvCompress(fam, bb, lvl, NrvUpxMaxOffset(lvl), NRV_NO_LIMIT, PByte(smp), Length(smp), PByte(outb), n) = NRV_OK,
      golden[i] + ': compress');
    SetLength(outb, n);
    Check((IntToStr(n) = parts[4]) and (Hex(Blake3_128(outb)) = parts[5]), golden[i] + ': the bytes of UCL');
    { the early-stopping compare: the same bytes pass, one changed byte
      anywhere does not }
    SetLength(back, NrvBound(Length(smp)));
    Check(NrvCompressMatch(fam, bb, lvl, NrvUpxMaxOffset(lvl), NRV_NO_LIMIT, PByte(smp), Length(smp),
      PByte(back), PByte(outb), Length(outb)) = NRV_OK, golden[i] + ': match accepts its bytes');
    for k := 0 to 2 do begin
      bad := Copy(outb);
      j := (Length(bad) - 1) * k div 2;
      bad[j] := bad[j] xor $10;
      Check(NrvCompressMatch(fam, bb, lvl, NrvUpxMaxOffset(lvl), NRV_NO_LIMIT, PByte(smp), Length(smp),
        PByte(back), PByte(bad), Length(bad)) = NRV_E_MISMATCH, golden[i] + ': match refuses a changed byte');
    end;
    SetLength(back, Length(smp) + 16);
    Check((NrvDecode(fam, bb, PByte(outb), Length(outb), PByte(back), Length(back), m) = NRV_OK) and
      (m = SizeUInt(Length(smp))) and CompareMem(PByte(back), PByte(smp), m), golden[i] + ': decode');
    { broken copies: flipped bits and cut ends, each decoded into a buffer
      just the sample's size }
    x := Seed(i);
    for k := 1 to 4 do begin
      bad := Copy(outb);
      for j := 1 to k do begin
        NextRand(x);
        bad[x mod LongWord(Length(bad))] := bad[x mod LongWord(Length(bad))] xor Byte(1 shl (x shr 29));
      end;
      if k = 4 then SetLength(bad, x mod LongWord(Length(bad)));
      SetLength(back, Length(smp));
      NrvDecode(fam, bb, PByte(bad), Length(bad), PByte(back), Length(back), m);
      Check(m <= SizeUInt(Length(back)), golden[i] + ': broken stream stays in its buffer');
    end;
  end;
  golden.Free;
  Writeln(cells, ' cells, ', failures, ' failures');
  if failures > 0 then Halt(1);
end.
