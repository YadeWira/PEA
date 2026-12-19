{ peapxl - PXL1, the fast LZ of PEA's runnable mode: a stream the loader
  decodes at memory speed, so that a packed program starts nearly as fast
  as the program itself.

  The stream is a run of sequences; each one:
    byte    token: high nibble L (literals), low nibble M (match length - 4)
    L = 15: more bytes, each added to L, while a byte is 255
    L literal bytes
    (if the output is complete here, the stream ends)
    offset: LEB128 (7 bits a byte, low first, bit 7 = more), at least 1;
            a single 0 byte is the last sequence's offset again
    M = 15: more bytes, each added to M, while a byte is 255
    the match: M + 4 bytes from offset bytes back (it may overlap itself)
  The decoder knows the output's length; the first sequence cannot reuse
  an offset.

  The encoder parses optimally for that cost (bytes), in windows of 1 MiB,
  over a hash chain that reaches 16 MiB back.

  SPDX-License-Identifier: MIT }
unit peapxl;

{$I pea.inc}
{$ifopt R-}{$fatal peapxl: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peapxl: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils;

type
  EPxl = class(Exception);

{ The PXL1 stream of src[0..len). depth: matches looked at per position
  (more: smaller and slower). }
function PxlCompress(src: PByte; len: SizeInt; depth: Integer): TBytes;

{ outLen bytes from the PXL1 stream c[0..clen) into dst. False when the
  stream is damaged (it never reads or writes outside its buffers). }
function PxlDecode(c: PByte; clen: SizeInt; dst: PByte; outLen: SizeInt): Boolean;

implementation

{$push}{$R-}{$Q-}

const
  MINMATCH = 4;
  WINDOW = 1 shl 24;            { offsets below 2^24 }
  HASH_BITS = 20;
  PARSE = 1 shl 20;             { the optimal parse's window }
  NICE = 256;                   { a match this long is taken as it is }
  MAXMATCH = 65535;

type
  TNode = record
    cost: LongInt;              { bytes to here }
    len: LongInt;               { 0: a literal; else the match that ends here }
    off: LongInt;
    rep: LongInt;               { the last offset on the way here }
    lits: LongInt;              { literals since the last match }
  end;

function OffCost(off, rep: LongInt): LongInt; inline;
begin
  if off = rep then Exit(1);
  if off < 128 then Exit(1);
  if off < 16384 then Exit(2);
  if off < 1 shl 21 then Exit(3);
  Result := 4;
end;

function ExtraCost(v: LongInt): LongInt; inline;
begin
  if v < 15 then Exit(0);
  Result := (v - 15) div 255 + 1;
end;

{ the bytes a literal adds when lits literals come before it in the run }
function LitCost(lits: LongInt): LongInt; inline;
begin
  if (lits = 14) or ((lits > 14) and ((lits - 15) mod 255 = 254)) then Result := 2 else Result := 1;
end;

type
  TOut = record
    d: TBytes;
    n: SizeInt;
    procedure Put(b: Byte); inline;
    procedure PutLen(v: SizeInt);
  end;

procedure TOut.Put(b: Byte);
begin
  if n >= Length(d) then SetLength(d, Length(d) * 2 + 4096);
  d[n] := b;
  Inc(n);
end;

{ the extra bytes of a nibble that was 15 }
procedure TOut.PutLen(v: SizeInt);
begin
  while v >= 255 do begin Put(255); Dec(v, 255); end;
  Put(Byte(v));
end;

function PxlCompress(src: PByte; len: SizeInt; depth: Integer): TBytes;
var
  head: array of LongInt;
  prv: array of LongInt;           { by position mod WINDOW }
  nodes: array of TNode;
  o: TOut;
  base, wlen, i, j, k, c, L, best, ql, off, mc, dd, skip: SizeInt;
  h: LongWord;
  rep, lastOff: LongInt;
  litStart: SizeInt;
  seqLen, seqOff, seqStart: array of LongInt;
  nseq: SizeInt;
  cur: SizeInt;

  procedure Insert(p: SizeInt); inline;
  begin
    if p + MINMATCH > len then Exit;
    h := LongWord((QWord(PLongWord(@src[p])^) * 2654435761) and $FFFFFFFF) shr (32 - HASH_BITS);
    prv[p and (WINDOW - 1)] := head[h];
    head[h] := LongInt(p);
  end;

  procedure Relax(from, n, off: SizeInt); inline;
  begin
    mc := nodes[from].cost + 1 + OffCost(off, nodes[from].rep) + ExtraCost(n - MINMATCH);
    if mc < nodes[from + n].cost then begin
      nodes[from + n].cost := mc;
      nodes[from + n].len := n;
      nodes[from + n].off := off;
      nodes[from + n].rep := off;
      nodes[from + n].lits := 0;
    end;
  end;

  { one sequence: the literals from litStart to p, then a match }
  procedure Emit(p, mlen, moff: SizeInt);
  var nl, q: SizeInt; t, v: LongWord;
  begin
    nl := p - litStart;
    t := 0;
    if nl >= 15 then t := $F0 else t := LongWord(nl) shl 4;
    if mlen > 0 then begin
      if mlen - MINMATCH >= 15 then t := t or 15 else t := t or LongWord(mlen - MINMATCH);
    end;
    o.Put(Byte(t));
    if nl >= 15 then o.PutLen(nl - 15);
    for q := litStart to p - 1 do o.Put(src[q]);
    if mlen > 0 then begin
      if moff = lastOff then o.Put(0)
      else begin
        v := LongWord(moff);
        while v >= 128 do begin o.Put(Byte(v and 127) or 128); v := v shr 7; end;
        o.Put(Byte(v));
      end;
      lastOff := moff;
      if mlen - MINMATCH >= 15 then o.PutLen(mlen - MINMATCH - 15);
      litStart := p + mlen;
    end;
  end;

begin
  o.d := nil; o.n := 0;
  SetLength(o.d, len div 2 + 4096);
  head := nil; prv := nil; nodes := nil; seqLen := nil; seqOff := nil; seqStart := nil;
  SetLength(head, 1 shl HASH_BITS);
  for i := 0 to High(head) do head[i] := -1;
  if len < WINDOW then SetLength(prv, len + 1) else SetLength(prv, WINDOW);
  SetLength(nodes, PARSE + 1);
  SetLength(seqLen, PARSE + 1); SetLength(seqOff, PARSE + 1); SetLength(seqStart, PARSE + 1);
  seqStart[0] := 0;
  rep := 0; lastOff := 0;
  litStart := 0;
  base := 0;
  while base < len do begin
    wlen := len - base;
    if wlen > PARSE then wlen := PARSE;
    for i := 0 to wlen do nodes[i].cost := High(LongInt);
    nodes[0].cost := 0; nodes[0].len := 0; nodes[0].rep := rep;
    nodes[0].lits := LongInt(base - litStart);
    skip := 0;
    for i := 0 to wlen - 1 do begin
      { a literal }
      mc := nodes[i].cost + LitCost(nodes[i].lits);
      if mc < nodes[i + 1].cost then begin
        nodes[i + 1].cost := mc; nodes[i + 1].len := 0;
        nodes[i + 1].rep := nodes[i].rep; nodes[i + 1].lits := nodes[i].lits + 1;
      end;
      cur := base + i;
      if (skip > 0) or (cur + MINMATCH > len) then begin
        if skip > 0 then Dec(skip);
        Insert(cur);
        Continue;
      end;
      best := MINMATCH - 1;
      { the last offset again }
      off := nodes[i].rep;
      if (off > 0) and (off <= cur) then begin
        L := 0;
        while (cur + L < len) and (L < MAXMATCH) and (src[cur + L] = src[cur + L - off]) do Inc(L);
        if i + L > wlen then L := wlen - i;
        if L >= MINMATCH then begin
          for ql := MINMATCH to L do Relax(i, ql, off);
          best := L;
        end;
      end;
      { the chain }
      h := LongWord((QWord(PLongWord(@src[cur])^) * 2654435761) and $FFFFFFFF) shr (32 - HASH_BITS);
      c := head[h];
      dd := 0;
      while (c >= 0) and (dd < depth) do begin
        off := cur - c;
        if off >= WINDOW then Break;
        if (best < MINMATCH) or ((cur + best < len) and (src[c + best] = src[cur + best])) then begin
          L := 0;
          while (cur + L < len) and (L < MAXMATCH) and (src[c + L] = src[cur + L]) do Inc(L);
          if i + L > wlen then L := wlen - i;
          if L > best then begin
            if best < MINMATCH then j := MINMATCH else j := best + 1;
            { nearer offsets come first: the shorter lengths have a cheaper one }
            for ql := j to L do Relax(i, ql, off);
            best := L;
            if L >= NICE then Break;
          end;
        end;
        c := prv[c and (WINDOW - 1)];
        Inc(dd);
      end;
      Insert(cur);
      if best >= NICE then skip := best - 1;
    end;
    { the path back from the window's end, then its matches in order }
    nseq := 0;
    k := wlen;
    while k > 0 do
      if nodes[k].len = 0 then Dec(k)
      else begin
        seqLen[nseq] := nodes[k].len;
        seqOff[nseq] := nodes[k].off;
        k := k - nodes[k].len;
        seqStart[nseq] := LongInt(k);
        Inc(nseq);
      end;
    for j := nseq - 1 downto 0 do Emit(base + seqStart[j], seqLen[j], seqOff[j]);
    rep := nodes[wlen].rep;
    Inc(base, wlen);
  end;
  { the literals after the last match }
  if litStart < len then Emit(len, 0, 0);
  Result := Copy(o.d, 0, o.n);
end;

{$pop}

function PxlDecode(c: PByte; clen: SizeInt; dst: PByte; outLen: SizeInt): Boolean;
var
  ip, op, nl, ml, off, rep, q: SizeInt;
  t: Byte;
  v: QWord;
  sh: Integer;
  b: Byte;

  function More(var n: SizeInt): Boolean;
  var x: Byte;
  begin
    Result := False;
    repeat
      if ip >= clen then Exit;
      x := c[ip]; Inc(ip);
      Inc(n, x);
      if n > outLen then Exit;
    until x <> 255;
    Result := True;
  end;

begin
  Result := False;
  ip := 0; op := 0; rep := 0;
  while op < outLen do begin
    if ip >= clen then Exit;
    t := c[ip]; Inc(ip);
    nl := t shr 4;
    if (nl = 15) and not More(nl) then Exit;
    if (nl > outLen - op) or (nl > clen - ip) then Exit;
    if nl > 0 then Move(c[ip], dst[op], nl);
    Inc(ip, nl); Inc(op, nl);
    if op = outLen then Break;
    { the offset }
    if ip >= clen then Exit;
    if c[ip] = 0 then begin
      Inc(ip);
      if rep = 0 then Exit;
      off := rep;
    end else begin
      v := 0; sh := 0;
      repeat
        if (ip >= clen) or (sh > 28) then Exit;
        b := c[ip]; Inc(ip);
        v := v or (QWord(b and 127) shl sh);
        Inc(sh, 7);
      until (b and 128) = 0;
      if (v = 0) or (v > QWord(op)) then Exit;
      off := SizeInt(v);
    end;
    rep := off;
    ml := t and 15;
    if (ml = 15) and not More(ml) then Exit;
    Inc(ml, MINMATCH);
    if (off > op) or (ml > outLen - op) then Exit;
    if off >= ml then Move(dst[op - off], dst[op], ml)
    else for q := 0 to ml - 1 do dst[op + q] := dst[op - off + q];
    Inc(op, ml);
  end;
  Result := ip = clen;
end;

end.
