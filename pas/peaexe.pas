{ peaexe - PEA's runnable mode: a program packed into one that still runs
  (pea exe), and back byte for byte (pea x).

  A packed program is the loader (pas/stub/linux_x64.c, embedded from
  peastub.inc), then the original whole: E8/E9 over it, then PXL1
  (peapxl), then a 64-byte trailer (the loader's comment has its layout)
  with the original's size and BLAKE3-128. The loader decodes the original
  into memory and runs it; pea x decodes the same bytes and checks the
  hash. What runs is the original, not a rebuilt one, and what comes back
  is the original file: nothing of it is changed or dropped.

  Linux x86-64 only for now: an ELF executable (a program, not a shared
  library) for x86-64.

  SPDX-License-Identifier: MIT }
unit peaexe;

{$I pea.inc}
{$ifopt R-}{$fatal peaexe: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peaexe: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peablake3, peacm, peapxl;

const
  EXE_TRAILER = 64;
  EXE_METHOD_PXL1 = 1;
  EXE_FLAG_E8E9 = 1;
  { matches looked at per position by the encoder }
  EXE_DEPTH = 64;

type
  TExeTrailer = record
    origSize, payloadSize, payloadOff: QWord;
    flags, method: LongWord;
    hash: THash16;
  end;

{ Whether d ends with a packed program's trailer (its fields not checked). }
function ExeIsPacked(const d: TBytes): Boolean;

{ The trailer of a packed program; False with why when it is not one or
  its fields do not fit the file. }
function ExeReadTrailer(const d: TBytes; out t: TExeTrailer; out why: string): Boolean;

{ Whether PEA can pack a: an ELF executable for x86-64; why it cannot. }
function ExeCanPack(const a: TBytes; out why: string): Boolean;

{ a packed (loader, payload, trailer), checked: the payload decoded back
  and compared before it is returned. False with why when a cannot be
  packed or (a bug) does not come back. }
function ExePack(const a: TBytes; out pk: TBytes; out why: string): Boolean;

{ The original of a packed program, at most cap bytes; its size and
  BLAKE3-128 checked. False with why otherwise. }
function ExeUnpack(const d: TBytes; cap: QWord; out orig: TBytes; out why: string): Boolean;

implementation

{$I peastub.inc}

const
  MAGIC: array[0..7] of Byte = (Ord('P'), Ord('E'), Ord('A'), Ord('E'), Ord('X'), Ord('E'), $1A, $01);

function Rd16(const b: TBytes; p: SizeInt): LongWord;
begin
  Result := LongWord(b[p]) or (LongWord(b[p + 1]) shl 8);
end;

function Rd32(const b: TBytes; p: SizeInt): LongWord;
begin
  Result := LongWord(b[p]) or (LongWord(b[p + 1]) shl 8) or (LongWord(b[p + 2]) shl 16) or (LongWord(b[p + 3]) shl 24);
end;

function Rd64(const b: TBytes; p: SizeInt): QWord;
begin
  Result := QWord(Rd32(b, p)) or (QWord(Rd32(b, p + 4)) shl 32);
end;

procedure Wr32(var b: TBytes; p: SizeInt; v: LongWord);
var i: Integer;
begin
  for i := 0 to 3 do begin b[p + i] := Byte(v and $FF); v := v shr 8; end;
end;

procedure Wr64(var b: TBytes; p: SizeInt; v: QWord);
var i: Integer;
begin
  for i := 0 to 7 do begin b[p + i] := Byte(v and $FF); v := v shr 8; end;
end;

function ExeIsPacked(const d: TBytes): Boolean;
var i: Integer; t: SizeInt;
begin
  Result := False;
  if Length(d) < EXE_TRAILER then Exit;
  t := Length(d) - EXE_TRAILER;
  for i := 0 to 7 do if d[t + i] <> MAGIC[i] then Exit;
  Result := True;
end;

function ExeReadTrailer(const d: TBytes; out t: TExeTrailer; out why: string): Boolean;
var p: SizeInt; i: Integer; body: QWord;
begin
  Result := False;
  t := Default(TExeTrailer);
  why := '';
  if not ExeIsPacked(d) then begin why := 'not a program packed by pea exe'; Exit; end;
  p := Length(d) - EXE_TRAILER;
  t.origSize := Rd64(d, p + 8);
  t.payloadSize := Rd64(d, p + 16);
  t.payloadOff := Rd64(d, p + 24);
  t.flags := Rd32(d, p + 32);
  t.method := Rd32(d, p + 36);
  for i := 0 to 15 do t.hash[i] := d[p + 40 + i];
  body := QWord(p);
  if t.method <> EXE_METHOD_PXL1 then begin why := 'an unknown method (' + IntToStr(t.method) + ')'; Exit; end;
  if (t.flags and not EXE_FLAG_E8E9) <> 0 then begin why := 'damaged trailer (flags)'; Exit; end;
  if (t.payloadOff > body) or (t.payloadSize > body - t.payloadOff) or (t.payloadOff + t.payloadSize <> body) then begin
    why := 'damaged trailer (the payload''s place)'; Exit;
  end;
  if t.origSize = 0 then begin why := 'damaged trailer (an empty original)'; Exit; end;
  Result := True;
end;

function ExeCanPack(const a: TBytes; out why: string): Boolean;
var etype, machine, phnum, phentsize, i: LongWord; phoff, p: QWord; interp: Boolean;
begin
  Result := False;
  why := '';
  if (Length(a) < 64) or (a[0] <> $7F) or (a[1] <> Ord('E')) or (a[2] <> Ord('L')) or (a[3] <> Ord('F')) then begin
    why := 'not an ELF program (pea exe packs Linux x86-64 programs)'; Exit;
  end;
  if (a[4] <> 2) or (a[5] <> 1) then begin why := 'not a 64-bit little-endian ELF (pea exe packs Linux x86-64 programs)'; Exit; end;
  etype := Rd16(a, 16);
  machine := Rd16(a, 18);
  if machine <> 62 then begin why := 'an ELF for another processor (pea exe packs x86-64 programs)'; Exit; end;
  if ExeIsPacked(a) then begin why := 'already packed by pea exe'; Exit; end;
  { a program: ET_EXEC, or ET_DYN with a program interpreter (a PIE);
    a shared library cannot be run }
  phoff := Rd64(a, 32);
  phentsize := Rd16(a, 54);
  phnum := Rd16(a, 56);
  interp := False;
  if (phentsize >= 56) and (phoff < QWord(Length(a))) and (QWord(phnum) * phentsize <= QWord(Length(a)) - phoff) then
    for i := 0 to phnum - 1 do begin
      p := phoff + QWord(i) * phentsize;
      if Rd32(a, SizeInt(p)) = 3 then interp := True;     { PT_INTERP }
    end;
  if not ((etype = 2) or ((etype = 3) and interp)) then begin
    why := 'not a program (a shared library or an object file cannot run on its own)'; Exit;
  end;
  Result := True;
end;

function ExePack(const a: TBytes; out pk: TBytes; out why: string): Boolean;
var f, c, back: TBytes; n, p: SizeInt; t: TExeTrailer; h: THash16; i: Integer;
begin
  Result := False;
  pk := nil;
  if not ExeCanPack(a, why) then Exit;
  f := Copy(a);
  E8E9Encode(f, 0, Length(f));
  c := PxlCompress(@f[0], Length(f), EXE_DEPTH);
  { checked: the payload decoded as pea x will, then compared }
  back := nil;
  SetLength(back, Length(a));
  if not PxlDecode(@c[0], Length(c), @back[0], Length(back)) then begin
    why := 'the packed stream does not decode (a bug in PEA)'; Exit;
  end;
  E8E9Decode(back, 0, Length(back));
  if not CompareMem(@back[0], @a[0], Length(a)) then begin
    why := 'the packed stream decodes to other bytes (a bug in PEA)'; Exit;
  end;
  h := Blake3_128(a);
  n := Length(STUB_LINUX_X64) + Length(c) + EXE_TRAILER;
  SetLength(pk, n);
  Move(STUB_LINUX_X64[0], pk[0], Length(STUB_LINUX_X64));
  Move(c[0], pk[Length(STUB_LINUX_X64)], Length(c));
  p := n - EXE_TRAILER;
  FillChar(pk[p], EXE_TRAILER, 0);
  for i := 0 to 7 do pk[p + i] := MAGIC[i];
  Wr64(pk, p + 8, QWord(Length(a)));
  Wr64(pk, p + 16, QWord(Length(c)));
  Wr64(pk, p + 24, QWord(Length(STUB_LINUX_X64)));
  Wr32(pk, p + 32, EXE_FLAG_E8E9);
  Wr32(pk, p + 36, EXE_METHOD_PXL1);
  for i := 0 to 15 do pk[p + 40 + i] := h[i];
  { the trailer as pea x reads it }
  if not ExeReadTrailer(pk, t, why) then begin why := 'the trailer does not read back (a bug in PEA): ' + why; pk := nil; Exit; end;
  Result := True;
end;

function ExeUnpack(const d: TBytes; cap: QWord; out orig: TBytes; out why: string): Boolean;
var t: TExeTrailer; h: THash16;
begin
  Result := False;
  orig := nil;
  if not ExeReadTrailer(d, t, why) then Exit;
  if t.origSize > cap then begin why := 'its original (' + IntToStr(t.origSize) + ' bytes) is above --max-output'; Exit; end;
  SetLength(orig, SizeInt(t.origSize));
  if not PxlDecode(@d[SizeInt(t.payloadOff)], SizeInt(t.payloadSize), @orig[0], Length(orig)) then begin
    orig := nil; why := 'damaged: the packed stream does not decode'; Exit;
  end;
  if (t.flags and EXE_FLAG_E8E9) <> 0 then E8E9Decode(orig, 0, Length(orig));
  h := Blake3_128(orig);
  if not CompareMem(@h[0], @t.hash[0], SizeOf(h)) then begin
    orig := nil; why := 'damaged: the BLAKE3-128 differs from the declared one'; Exit;
  end;
  Result := True;
end;

end.
