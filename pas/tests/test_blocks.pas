{ The model's data in blocks (peablocks, the codec's model 2): with the
  block target made small (1 MiB) so that a test file of 1.2 MB has two
  blocks. The same payload with no thread to borrow and with three; back
  byte for byte; damage to the block table refused, a damaged block never
  a fault. Writes the payload to the file given, for hash.txt (the same on
  every platform). }
program test_blocks;

{$I pea.inc}

uses {$ifdef unix}cthreads,{$endif} SysUtils, Classes, peacodec, peablocks, peaupx, peacm;

var failures: Integer = 0;

procedure Check(ok: Boolean; const what: string);
begin
  if not ok then begin Inc(failures); Writeln('FAIL: ', what); end;
end;

function Same(const a, b: TBytes): Boolean;
begin
  Result := (Length(a) = Length(b)) and ((Length(a) = 0) or CompareMem(@a[0], @b[0], Length(a)));
end;

{ n bytes a model can learn something from: words of a small dictionary
  picked by a plain LCG (kept below 2^32 by hand: $Q+ is on), with x86-
  like calls among them }
function Data(n: SizeInt): TBytes;
const W: array[0..7] of string = ('push ebp', 'mov eax, ', 'call ', 'ret', 'xor ecx, ecx',
  'lea rdi, [rsp+', 'jmp short ', 'nop');
var i, k: SizeInt; seed: QWord; s: string;
begin
  Result := nil;
  SetLength(Result, n);
  seed := 12345; i := 0;
  while i < n do begin
    seed := (seed * 1103515245 + 12345) and $FFFFFFFF;
    if (seed shr 16) and 7 = 2 then begin
      { E8 and a displacement }
      s := #$E8 + Chr((seed shr 8) and $FF) + Chr((seed shr 20) and $0F) + #0#0;
    end else
      s := W[(seed shr 16) and 7] + Chr(48 + (seed shr 24) and 7) + #10;
    for k := 1 to Length(s) do begin
      if i >= n then Break;
      Result[i] := Ord(s[k]);
      Inc(i);
    end;
  end;
end;

function Bytes(const v: array of Byte): TBytes;
var i: Integer;
begin
  Result := nil;
  SetLength(Result, Length(v));
  for i := 0 to High(v) do Result[i] := v[i];
end;

{ n zeros packed as UPX does: a b_info, the stream, UPX's header }
function UpxLike(n: SizeInt): TBytes;
var plain, z, h: TBytes; k: Integer; sum: LongWord;
  procedure Le(var t: TBytes; at: SizeInt; v: LongWord);
  begin
    t[at] := v and 255; t[at + 1] := (v shr 8) and 255;
    t[at + 2] := (v shr 16) and 255; t[at + 3] := v shr 24;
  end;
begin
  plain := nil; h := nil;
  SetLength(plain, n);
  if not UpxPack(2, 1, 0, @plain[0], n, z) then begin Check(False, 'UpxPack of zeros'); Exit(nil); end;
  SetLength(h, 12);
  Le(h, 0, n); Le(h, 4, Length(z)); h[8] := 2;
  Result := Concat(h, z);
  h := nil;
  SetLength(h, 36);
  h[0] := Ord('U'); h[1] := Ord('P'); h[2] := Ord('X'); h[3] := Ord('!');
  h[4] := 13; h[5] := 22; h[6] := 2; h[7] := 1;
  Le(h, 8, Adler32(plain, 0, n)); Le(h, 12, Adler32(z, 0, Length(z)));
  Le(h, 16, n); Le(h, 20, Length(z));
  sum := 0;
  for k := 4 to 30 do Inc(sum, h[k]);
  h[31] := sum mod 251;
  Result := Concat(Result, h);
end;

procedure Save(const p: TBytes; const path: string);
var f: TFileStream;
begin
  f := TFileStream.Create(path, fmCreate);
  try
    if Length(p) > 0 then f.WriteBuffer(p[0], Length(p));
  finally
    f.Free;
  end;
end;


function TryDecode(const p: TBytes; cap: QWord): TBytes; forward;

{ the model's versions one by one: back, the same stream from the pipe with
  a checker on another thread, and a stream cut or damaged gives bytes of
  the right length, soon }
procedure Versions(const a: TBytes);
const SIZES: array[0..5] of SizeInt = (1, 3, 17, 4096, 4097, 20000);
var ver: Integer; n: SizeInt; d, c, x: TBytes; spare: LongInt; t: QWord;
begin
  for ver in [CM_V1, CM_V2, CM_V2A64, CM_V3, CM_V3X86, CM_V3A64] do
    for n in SIZES do begin
      d := Copy(a, 1000, n);
      CmBudget := nil;
      c := CmCompressChecked(d, 0, n, ver);
      Check(Same(CmDecompress(c, 0, Length(c), n, ver), d), 'version ' + IntToStr(ver) + ' back');
      spare := 1; CmBudget := @spare;
      Check(Same(CmCompressChecked(d, 0, n, ver), c), 'version ' + IntToStr(ver) + ': the same with a checker');
      CmBudget := nil;
      if ver < CM_V3 then Continue;
      x := CmDecompress(c, 0, Length(c) div 2, n, ver);
      Check(Length(x) = n, 'version 3, cut: the length');
      c[Length(c) div 2] := c[Length(c) div 2] xor 4;
      x := CmDecompress(c, 0, Length(c), n, ver);
      Check(Length(x) = n, 'version 3, damaged: the length');
    end;
  { a few bytes that promise 64 MiB: the decoder stops where they end }
  c := nil; SetLength(c, 20);
  t := GetTickCount64;
  x := CmDecompress(c, 0, 20, 64 shl 20, CM_V3);
  Check((Length(x) = 64 shl 20) and (GetTickCount64 - t < 20000), 'version 3: a short stream for long data ends soon');
end;

{ CodecDecode of p: the bytes, or nil when it refused (ECodec) }
function TryDecode(const p: TBytes; cap: QWord): TBytes;
begin
  try
    Result := CodecDecode(p, 0, cap);
  except
    on ECodec do Result := nil;
  end;
end;

var
  a, p1, p3, back, d, pc, pf, md: TBytes;
  k: SizeInt;
  st: TCodecStats;
  spare: LongInt;
  t: QWord;
begin
  CmBlockTarget := CM_BLOCK_MIN;
  a := Data(1200000);
  t := GetTickCount64;
  Versions(a);
  { no thread to borrow }
  CmBudget := nil;
  p1 := CodecEncode(a, st);
  { three }
  spare := 3;
  CmBudget := @spare;
  p3 := CodecEncode(a, st);
  Check(spare = 3, 'the borrowed threads given back');
  Check(Same(p1, p3), 'the same payload with no thread and with three');
  Check(Length(p1) < Length(a) div 4, 'the blocks compress');
  back := CodecDecode(p3, 0, QWord(Length(a)));
  Check(Same(back, a), 'back byte for byte (threads)');
  { checked as it is coded: the same payload, with a checker thread and
    without, and the data the checker saw takes the model's place }
  spare := 6;
  pc := CodecEncodeChecked(a, st, md);
  Check(spare = 6, 'the checkers given back');
  Check(Same(pc, p1), 'checked: the same payload (threads)');
  Check(Same(CodecDecode(pc, 0, QWord(Length(a)), md), a), 'checked: back with the checked data');
  CmBudget := nil;
  pc := CodecEncodeChecked(a, st, md);
  Check(Same(pc, p1), 'checked: the same payload (no thread)');
  { the checked data of another length: refused }
  SetLength(md, Length(md) - 1);
  try
    CodecDecode(pc, 0, QWord(Length(a)), md);
    Check(False, 'checked data of another length refused');
  except
    on ECodec do ;
  end;
  { a small file (model 1), checked }
  spare := 2; CmBudget := @spare;
  d := Copy(a, 0, 300000);
  pc := CodecEncodeChecked(d, st, md);
  Check(Same(pc, CodecEncode(d, st)), 'checked, one stream: the same payload');
  Check(Same(CodecDecode(pc, 0, QWord(Length(d)), md), d), 'checked, one stream: back');
  spare := 3;
  CmBudget := nil;
  back := CodecDecode(p3, 0, QWord(Length(a)));
  Check(Same(back, a), 'back byte for byte (no thread)');
  { damage: the payload is: varint 1 (one segment), kind 0, varint len (3 bytes
    for 1200000), model, varint data length (3 bytes), varint block
    size (3 bytes), then the blocks' lengths }
  Check((p3[0] = 1) and (p3[1] = 0) and (p3[5] = $50 + 2), 'the payload starts as expected');
  d := Copy(p3); d[5] := $40 + 5;
  Check(TryDecode(d, Length(a)) = nil, 'an unknown model refused');
  { version 3's bits where they do not belong: without the 64, for 32-bit
    x86 without version 3 or with ARM64, with LZMA, with no model }
  for k in [$12, $4A, $7A, $54, $50, $5C] do begin
    d := Copy(p3); d[5] := k;
    Check(TryDecode(d, Length(a)) = nil, 'a model byte of ' + IntToStr(k) + ' refused');
  end;
  { block size below CM_BLOCK_MIN: 1 MiB is $80 $80 $40; $3F makes it smaller }
  d := Copy(p3); d[11] := $3F;
  Check(TryDecode(d, Length(a)) = nil, 'a block size below the minimum refused');
  { the payload cut inside the blocks }
  d := Copy(p3, 0, Length(p3) - 100);
  Check(TryDecode(d, Length(a)) = nil, 'a payload cut short refused');
  { a damaged block: other bytes or a refusal, never a fault }
  d := Copy(p3); d[Length(d) - 5000] := d[Length(d) - 5000] xor $40;
  back := TryDecode(d, Length(a));
  Check((back = nil) or not Same(back, a), 'a damaged block does not give the file');
  { LZMA in the model's place (-m1), the same way }
  spare := 3; CmBudget := @spare;
  pf := CodecEncode(a, st, cmFast);
  Check(pf[5] = $40 + 4, 'fast: its model byte');
  Check(Same(CodecEncodeChecked(a, st, md, cmFast), pf), 'fast: the same payload checked');
  CmBudget := nil;
  Check(Same(CodecEncode(a, st, cmFast), pf), 'fast: the same payload with no thread');
  d := Copy(a, 0, 300000);
  pc := CodecEncodeChecked(d, st, md, cmFast);
  Check(pc[5] = $40 + 3, 'fast, one stream: its model byte');
  Check(Same(CodecDecode(pc, 0, QWord(Length(d))), d), 'fast, one stream: back');
  Check(Same(CodecDecode(pf, 0, QWord(Length(a))), a), 'fast: back byte for byte');
  { without the 64 there is no such model }
  d := Copy(pf); d[5] := 4;
  Check(TryDecode(d, Length(a)) = nil, 'fast: an unknown model refused');
  { damage anywhere: a refusal or other bytes }
  k := 0;
  while k < Length(pf) do begin
    d := Copy(pf); d[k] := d[k] xor $10;
    back := TryDecode(d, Length(a));
    Check((back = nil) or (Length(back) = Length(a)), 'fast: damage at ' + IntToStr(k));
    Inc(k, 1 + Length(pf) div 60);
  end;
  d := Copy(pf, 0, Length(pf) - 100);
  Check(TryDecode(d, Length(a)) = nil, 'fast: a payload cut short refused');
  { no model at all (libpea's PEA_LEVEL_PREPARE): the data as it is, from a
    multiple of 16 counted with the .pea's 30 bytes of header }
  pf := CodecEncodeChecked(a, st, md, cmPrepare);
  Check(Same(CodecEncode(a, st, cmPrepare), pf), 'prepared: the same payload unchecked');
  Check(pf[5] = $40, 'prepared: its model byte');
  Check(Length(pf) > Length(a), 'prepared: nothing coded');
  Check((Length(pf) - Length(a) + 30) mod 16 = 0, 'prepared: the data aligned');
  Check(Same(CodecDecode(pf, 0, QWord(Length(a))), a), 'prepared: back byte for byte');
  Check(Same(CodecDecode(pf, 0, QWord(Length(a)), md), a), 'prepared: back, modelData given');
  d := Copy(pf); d[5] := 0;
  Check(TryDecode(d, Length(a)) = nil, 'prepared: an unknown model refused');
  d := Copy(pf); d[9] := 16;
  Check(TryDecode(d, Length(a)) = nil, 'prepared: too much padding refused');
  if pf[9] > 0 then begin
    d := Copy(pf); d[10] := 1;
    Check(TryDecode(d, Length(a)) = nil, 'prepared: padding that is not zero refused');
  end;
  Check(TryDecode(Copy(pf, 0, Length(pf) - 1), Length(a)) = nil, 'prepared: cut short refused');
  d := Copy(pf); SetLength(d, Length(d) + 1);
  Check(TryDecode(d, Length(a)) = nil, 'prepared: a byte too many refused');
  Check(CodecIsPrepared(pf, 0) and not CodecIsPrepared(p3, 0) and not CodecIsPrepared(Copy(pf, 0, 4), 0),
        'prepared: told from the others');
  { an empty segment of kept bytes at the end: valid, one byte back }
  d := Bytes([2, 2, 1, 2, 0, $40, 0, $FF, 0]);
  Check(Same(CodecDecode(d, 0, 1), Bytes([$FF])), 'an empty kind 2 segment');
  { three UPX streams whose unpacked lengths pass a QWord together: refused as
    damage (ECodec), not an overflow }
  d := Bytes([3, 1, 2, 1, 0, 0, 10, $FF, $FF, $FF, $FF, $FF, $FF, $FF, $FF, $7F,
              1, 2, 1, 0, 0, 10, $FF, $FF, $FF, $FF, $FF, $FF, $FF, $FF, $7F,
              1, 2, 1, 0, 0, 10, 102, $40, 100, 0]);
  Check(TryDecode(d, 30) = nil, 'lengths that pass a QWord together');
  { UPX streams that unpack to more than a decoder takes for a file this
    small: left packed, and the file back; one that fits is opened }
  for k := 0 to 3 do begin
    if k = 3 then d := UpxLike(300000) else d := UpxLike(8 shl 20);
    if k = 1 then pf := CodecEncode(d, st, cmFast)
    else if k = 2 then pf := CodecEncode(d, st, cmPrepare)
    else pf := CodecEncode(d, st);
    Check(Same(CodecDecode(pf, 0, Length(d)), d), 'a UPX stream of zeros: back');
    Check(st.Streams = Ord(k = 3), 'a UPX stream of zeros: opened when it fits');
  end;
  Check(CodecEncode(a, st, cmPrepareData) = nil, 'prepared data: nothing without streams');
  if ParamCount >= 1 then Save(p3, ParamStr(1));
  Writeln('blocks: ', Length(a), ' -> ', Length(p3), ' B, ', GetTickCount64 - t, ' ms');
  if failures = 0 then Writeln('test_blocks: ok') else begin
    Writeln('test_blocks: ', failures, ' failures');
    Halt(1);
  end;
end.
