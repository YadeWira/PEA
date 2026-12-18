{ pealzma against the LZMA SDK 4.43 encoder UPX vendors: every line of
  lzma_golden.txt (made with the SDK) names an input, lc lp pb, the
  dictionary size, fast_mode and fb, and the size and BLAKE3-128 the SDK
  gave; pealzma has to give the very same bytes, LzmaEncodeMatch has to
  accept them and refuse a changed byte, and the decoder has to give the
  input back, reading the whole stream. Then the decoder on broken streams:
  it has to refuse them (or decode them to something), never read or write
  outside its buffers. "synth" is an input made here (the same generator is
  in the script that made the golden file).
    test_lzma GOLDEN SAMPLES_DIR }
program test_lzma;
{$I ../pea.inc}
uses SysUtils, Classes, peablake3, pealzma;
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

{ random bytes, text and copies of earlier bytes, in runs }
function Synth(n: SizeInt): TBytes;
const TXT: string = ' etaoinshrdlu';
var x, kind, ln, s, j: LongWord;
  len: SizeInt;
  buf: TBytes;
  procedure Put(b: Byte);
  begin
    if len = Length(buf) then SetLength(buf, 2 * len + 4096);
    buf[len] := b;
    Inc(len);
  end;
begin
  buf := nil;
  len := 0;
  x := 2463534242;
  while len < n do begin
    kind := NextRand(x) mod 4;
    ln := 16 + NextRand(x) mod 1000;
    if (kind = 0) or (len < 2000) then
      for j := 1 to ln do Put(Byte(NextRand(x) and $FF))
    else if kind = 1 then
      for j := 1 to ln do Put(Byte(TXT[1 + NextRand(x) mod 13]))
    else begin
      s := NextRand(x) mod LongWord(len);
      for j := 0 to ln - 1 do Put(buf[SizeInt(s) + SizeInt(j)]);
    end;
  end;
  SetLength(buf, n);
  Result := buf;
end;

var
  golden: TStringList;
  parts: TStringArray;
  i, lc, lp, pb, fm, fb, k, j, r: Integer;
  dict: LongWord;
  smp, synthBuf, outb, back, bad: TBytes;
  n, c, m: SizeUInt;
  x: LongWord;
  p: TLzmaParams;
  hb0, hb1: Byte;
begin
  cells := 0; failures := 0;
  golden := TStringList.Create;
  golden.LoadFromFile(ParamStr(1));
  outb := nil; back := nil; bad := nil;
  synthBuf := Synth(60000);
  for i := 0 to golden.Count - 1 do begin
    if (golden[i] = '') or (golden[i][1] = '#') then Continue;
    parts := golden[i].Split(' ');
    if parts[0] = 'synth' then smp := synthBuf
    else smp := ReadAll(IncludeTrailingPathDelimiter(ParamStr(2)) + parts[0]);
    lc := StrToInt(parts[1]); lp := StrToInt(parts[2]); pb := StrToInt(parts[3]);
    dict := StrToInt64(parts[4]); fm := StrToInt(parts[5]); fb := StrToInt(parts[6]);
    SetLength(outb, LzmaBound(Length(smp)));
    Check(LzmaEncodeRaw(PByte(smp), Length(smp), lc, lp, pb, dict, fm, fb, PByte(outb), Length(outb), n) = LZMA_OK,
      golden[i] + ': compress');
    SetLength(outb, n);
    Check((IntToStr(n) = parts[7]) and (Hex(Blake3_128(outb)) = parts[8]), golden[i] + ': the bytes of the SDK');
    Check(LzmaEncodeMatch(PByte(smp), Length(smp), lc, lp, pb, dict, fm, fb, PByte(outb), Length(outb)) = LZMA_OK,
      golden[i] + ': match accepts its bytes');
    for k := 0 to 2 do begin
      bad := Copy(outb);
      j := (Length(bad) - 1) * k div 2;
      bad[j] := bad[j] xor $10;
      Check(LzmaEncodeMatch(PByte(smp), Length(smp), lc, lp, pb, dict, fm, fb, PByte(bad), Length(bad)) = LZMA_E_MISMATCH,
        golden[i] + ': match refuses a changed byte');
    end;
    Check(LzmaEncodeMatch(PByte(smp), Length(smp), lc, lp, pb, dict, fm, fb, PByte(outb), Length(outb) - 1) = LZMA_E_MISMATCH,
      golden[i] + ': match refuses a short stream');
    SetLength(back, Length(smp) + 1);
    r := LzmaDecodeRaw(PByte(outb), Length(outb), lc, lp, pb, PByte(back), Length(smp), c, m);
    Check((r = LZMA_OK) and (c = n) and (m = SizeUInt(Length(smp))) and CompareMem(PByte(back), PByte(smp), m),
      golden[i] + ': decode');
    { broken copies: flipped bits and cut ends, each decoded into a buffer
      just the input's size }
    x := Seed(i);
    for k := 1 to 6 do begin
      bad := Copy(outb);
      for j := 1 to k do begin
        NextRand(x);
        bad[x mod LongWord(Length(bad))] := bad[x mod LongWord(Length(bad))] xor Byte(1 shl (x shr 29));
      end;
      if k >= 5 then SetLength(bad, x mod LongWord(Length(bad)));
      SetLength(back, Length(smp));
      r := LzmaDecodeRaw(PByte(bad), Length(bad), lc, lp, pb, PByte(back), Length(back), c, m);
      Check((m <= SizeUInt(Length(back))) and (c <= SizeUInt(Length(bad))), golden[i] + ': broken stream stays in its buffers');
      if k >= 5 then Check(r <> LZMA_OK, golden[i] + ': a cut stream is refused');
    end;
  end;
  golden.Free;
  { UPX's choice of parameters }
  Check(LzmaUpxParams(1, 14, 100000, 0, p) and (p.dictSize = 100000) and (p.fastMode = 0) and (p.numFastBytes = 8) and
    (p.lc = 3) and (p.lp = 0) and (p.pb = 2), 'UPX level 1');
  Check(LzmaUpxParams(2, 14, 1 shl 20, 0, p) and (p.dictSize = 256 * 1024) and (p.fastMode = 0) and (p.numFastBytes = 64),
    'UPX level 2');
  Check(LzmaUpxParams(7, 14, 10 shl 20, 0, p) and (p.dictSize = 4 shl 20) and (p.fastMode = 2) and (p.numFastBytes = 64),
    'UPX level 7');
  Check(LzmaUpxParams(9, 14, 10 shl 20, 0, p) and (p.dictSize = 8 shl 20), 'UPX level 9');
  Check(LzmaUpxParams(10, 14, 10 shl 20, 0, p) and (p.dictSize = 10 shl 20), 'UPX level 10');
  Check(LzmaUpxParams(8, 14 or $40700, 1000, 0, p) and (p.pb = 4) and (p.lp = 0) and (p.lc = 7), 'UPX M_LZMA_407');
  Check(LzmaUpxParams(8, 14 or $40700, 1000, 1846 + (768 shl 4), p) and (p.lc = 4) and (p.lp = 0), 'UPX max_num_probs');
  Check(not LzmaUpxParams(11, 14, 1000, 0, p) and not LzmaUpxParams(5, 14, 0, 0, p), 'UPX refuses');
  LzmaUpxHeader(3, 0, 2, hb0, hb1);
  Check((hb0 = $1A) and (hb1 = $03), 'UPX header');
  { arguments }
  SetLength(outb, 64);
  Check(LzmaEncodeRaw(PByte(outb), 1, 9, 0, 2, 1, 2, 64, PByte(outb), 64, n) = LZMA_E_ARGUMENT, 'lc 9 refused');
  Check(LzmaEncodeRaw(PByte(outb), 1, 3, 0, 2, 0, 2, 64, PByte(outb), 64, n) = LZMA_E_ARGUMENT, 'dict 0 refused');
  Check(LzmaEncodeRaw(PByte(outb), 1, 3, 0, 2, 1, 2, 4, PByte(outb), 64, n) = LZMA_E_ARGUMENT, 'fb 4 refused');
  SetLength(smp, 1000); FillChar(smp[0], 1000, 7);
  Check(LzmaEncodeRaw(PByte(smp), 1000, 3, 0, 2, 1000, 2, 64, PByte(outb), 6, n) = LZMA_E_ERROR, 'no room refused');
  Writeln(cells, ' cells, ', failures, ' failures');
  if failures > 0 then Halt(1);
end.
