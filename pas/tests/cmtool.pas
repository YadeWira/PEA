{ cmtool - peacm from the command line: c IN OUT [e8] / d IN SIZE OUT [e8] }
program cmtool;
{$mode objfpc}{$H+}
uses SysUtils, Classes, peacm;
function ReadAll(const fn: string): TBytes;
var fs: TFileStream;
begin
  Result := nil;
  fs := TFileStream.Create(fn, fmOpenRead or fmShareDenyNone);
  try SetLength(Result, fs.Size); if Length(Result) > 0 then fs.ReadBuffer(Result[0], Length(Result)); finally fs.Free; end;
end;
procedure WriteAll(const fn: string; const b: TBytes);
var fs: TFileStream;
begin
  fs := TFileStream.Create(fn, fmCreate);
  try if Length(b) > 0 then fs.WriteBuffer(b[0], Length(b)); finally fs.Free; end;
end;
var a, o: TBytes; t: QWord;
begin
  t := GetTickCount64;
  if ParamStr(1) = 'c' then begin
    a := ReadAll(ParamStr(2));
    if ParamStr(4) = 'e8' then E8E9Encode(a, 0, Length(a));
    o := CmCompress(a, 0, Length(a), CM_V2);
    WriteAll(ParamStr(3), o);
    Writeln(Length(a), ' -> ', Length(o), '  ', GetTickCount64 - t, ' ms');
  end else begin
    a := ReadAll(ParamStr(2));
    o := CmDecompress(a, 0, Length(a), StrToInt(ParamStr(3)), CM_V2);
    if ParamStr(5) = 'e8' then E8E9Decode(o, 0, Length(o));
    WriteAll(ParamStr(4), o);
    Writeln(Length(o), '  ', GetTickCount64 - t, ' ms');
  end;
end.
