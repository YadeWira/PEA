{ Ported from PMPA's pas/pmpainfopmpa.pas (itself from PJA's pas/pjainfopja.pas).

  The info provider (peainfo) of the .pea: its header (peaformat), read as
  the unit lays it out, without decoding the stream: the format, the flags,
  the original's size and BLAKE3-128, whether it is stored as is, and the
  size of the coded stream. Whether it extracts is DescribeAction's (it
  decodes). A .pea keeps no name nor extension: x names the output after
  the .pea (NAME.pea -> NAME). }
unit peainfopea;

{$I pea.inc}
{$ifopt R-}{$fatal peainfopea: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peainfopea: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, peainfo;

function ProbePea(const d: TBytes): Boolean;
procedure DescribePea(const d: TBytes; n: TInfoNode);

implementation

uses peacodec, peaformat, peapack;

function ProbePea(const d: TBytes): Boolean;
begin
  Result := PeaIsPea(d);
end;

procedure DescribePea(const d: TBytes; n: TInfoNode);
var h: TPeaHeader; why, flags: string; c, st: TInfoNode; ok: Boolean;
begin
  n.Str('format', '.pea');
  n.Num('size', Length(d));
  c := n.Obj('container');
  ok := PeaOpen(d, h, why);
  c.Num('format', h.format);
  flags := '';
  if h.flags and PEA_FLAG_STORED <> 0 then flags := 'stored';
  if h.flags and not PEA_FLAG_STORED <> 0 then begin
    if flags <> '' then flags := flags + ', ';
    flags := flags + 'unknown ' + IntToStr(h.flags and not PEA_FLAG_STORED);
  end;
  if flags = '' then flags := 'none';
  c.Str('flags', flags);
  c.Bool('valid', ok);
  if not ok then begin
    c.Str('error', why);
    Exit;
  end;
  c.Num('original_size', h.origSize);
  c.Str('blake3_128', HexBytes(h.hash));
  c.Bool('stored', h.stored);
  c.Num('payload_size', h.payloadSize);
  st := n.Obj('stream');
  if h.stored then st.Str('kind', 'none: the original stored as is')
  else begin
    if CodecIsPrepared(d, PEA_HEADER) then
      st.Str('kind', 'prepared: the file''s data opened and transformed for another compressor, not coded')
    else
      st.Str('kind', 'coded: the file through PEA''s model or LZMA (-m1), its UPX and deflate streams unpacked');
    st.Num('coded_bytes', h.payloadSize);
    if h.origSize > 0 then st.Fixed('ratio_percent', 100 * Length(d) / h.origSize);
  end;
end;

initialization
  RegisterInfoProvider('pea', @ProbePea, @DescribePea);
end.
