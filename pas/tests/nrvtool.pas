{ nrvtool - peanrv from the command line, for checking it against UCL:
    nrvtool c FAM BB LEVEL IN OUT     compress (FAM 0=2B 1=2D 2=2E, BB 8/16/32), UPX's max_offset
    nrvtool d FAM BB IN SIZE OUT      decode }
program nrvtool;

{$mode objfpc}{$H+}

uses SysUtils, Classes, peanrv;

function ReadAll(const fn: string): TBytes;
var fs: TFileStream;
begin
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
  n: SizeUInt;
  r, lvl: Integer;
begin
  if ParamStr(1) = 'c' then begin
    inb := ReadAll(ParamStr(5));
    SetLength(outb, NrvBound(Length(inb)));
    lvl := StrToInt(ParamStr(4));
    r := NrvCompress(StrToInt(ParamStr(2)), StrToInt(ParamStr(3)), lvl, NrvUpxMaxOffset(lvl), NRV_NO_LIMIT,
      PByte(inb), Length(inb), PByte(outb), n);
    if r <> NRV_OK then begin Writeln('error ', r); Halt(1); end;
    WriteAll(ParamStr(6), PByte(outb), n);
  end else if ParamStr(1) = 'm' then begin
    { m FAM BB LEVEL IN EXPECTED : does NrvCompressMatch accept it? }
    inb := ReadAll(ParamStr(5));
    outb := ReadAll(ParamStr(6));
    SetLength(exb, NrvBound(Length(inb)));
    lvl := StrToInt(ParamStr(4));
    r := NrvCompressMatch(StrToInt(ParamStr(2)), StrToInt(ParamStr(3)), lvl, NrvUpxMaxOffset(lvl), NRV_NO_LIMIT,
      PByte(inb), Length(inb), PByte(exb), PByte(outb), Length(outb));
    Writeln('match: ', r);
  end else begin
    inb := ReadAll(ParamStr(4));
    SetLength(outb, StrToInt(ParamStr(5)) + 1);
    r := NrvDecode(StrToInt(ParamStr(2)), StrToInt(ParamStr(3)), PByte(inb), Length(inb), PByte(outb), Length(outb), n);
    if r <> NRV_OK then begin Writeln('error ', r); Halt(1); end;
    WriteAll(ParamStr(6), PByte(outb), n);
  end;
end.
