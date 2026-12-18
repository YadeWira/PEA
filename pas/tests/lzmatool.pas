{ lzmatool - pealzma from the command line, for checking it against the
  LZMA SDK 4.43 encoder:
    lzmatool c LC LP PB DICT FASTMODE FB IN OUT    raw stream (no header)
    lzmatool u LEVEL IN OUT                        UPX's parameters for LEVEL (M_LZMA)
    lzmatool m LC LP PB DICT FASTMODE FB IN EXPECTED   does LzmaEncodeMatch accept it?
    lzmatool d LC LP PB IN SIZE OUT                decode SIZE bytes
  It prints the time the encoder took to stderr. }
program lzmatool;

{$mode objfpc}{$H+}

uses SysUtils, Classes, pealzma;

function ReadAll(const fn: string): TBytes;
var fs: TFileStream;
begin
  Result := nil;
  fs := TFileStream.Create(fn, fmOpenRead or fmShareDenyNone);
  try
    SetLength(Result, fs.Size);
    if Length(Result) > 0 then fs.ReadBuffer(Result[0], Length(Result));
  finally fs.Free; end;
end;

procedure WriteAll(const fn: string; p: PByte; n: SizeUInt);
var fs: TFileStream;
begin
  fs := TFileStream.Create(fn, fmCreate);
  try if n > 0 then fs.WriteBuffer(p^, n); finally fs.Free; end;
end;

var
  inb, outb, exb: TBytes;
  n, c, m: SizeUInt;
  r: Integer;
  p: TLzmaParams;
  t0: QWord;
begin
  inb := nil; outb := nil; exb := nil;
  if (ParamStr(1) = 'c') or (ParamStr(1) = 'u') then begin
    if ParamStr(1) = 'c' then begin
      p.lc := StrToInt(ParamStr(2)); p.lp := StrToInt(ParamStr(3)); p.pb := StrToInt(ParamStr(4));
      p.dictSize := StrToInt64(ParamStr(5)); p.fastMode := StrToInt(ParamStr(6));
      p.numFastBytes := StrToInt(ParamStr(7));
      inb := ReadAll(ParamStr(8));
    end else begin
      inb := ReadAll(ParamStr(3));
      if not LzmaUpxParams(StrToInt(ParamStr(2)), 14, Length(inb), 0, p) then begin
        Writeln('UPX refuses these parameters'); Halt(1);
      end;
    end;
    SetLength(outb, LzmaBound(Length(inb)));
    t0 := GetTickCount64;
    r := LzmaEncodeRaw(PByte(inb), Length(inb), p.lc, p.lp, p.pb, p.dictSize, p.fastMode, p.numFastBytes,
      PByte(outb), Length(outb), n);
    if r <> LZMA_OK then begin Writeln('error ', r); Halt(1); end;
    Writeln(ErrOutput, Length(inb), ' -> ', n, ' in ', GetTickCount64 - t0, ' ms');
    WriteAll(ParamStr(ParamCount), PByte(outb), n);
  end else if ParamStr(1) = 'm' then begin
    inb := ReadAll(ParamStr(8));
    exb := ReadAll(ParamStr(9));
    r := LzmaEncodeMatch(PByte(inb), Length(inb), StrToInt(ParamStr(2)), StrToInt(ParamStr(3)),
      StrToInt(ParamStr(4)), StrToInt64(ParamStr(5)), StrToInt(ParamStr(6)), StrToInt(ParamStr(7)),
      PByte(exb), Length(exb));
    Writeln('match: ', r);
  end else if ParamStr(1) = 'd' then begin
    inb := ReadAll(ParamStr(5));
    SetLength(outb, StrToInt64(ParamStr(6)));
    r := LzmaDecodeRaw(PByte(inb), Length(inb), StrToInt(ParamStr(2)), StrToInt(ParamStr(3)),
      StrToInt(ParamStr(4)), PByte(outb), Length(outb), c, m);
    Writeln(ErrOutput, 'consumed ', c, ' of ', Length(inb), ', produced ', m);
    if r <> LZMA_OK then begin Writeln('error ', r); Halt(1); end;
    WriteAll(ParamStr(7), PByte(outb), m);
  end else begin
    Writeln('usage: see the header of lzmatool.pas'); Halt(2);
  end;
end.
