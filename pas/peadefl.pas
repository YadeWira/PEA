{ Ported from PZA's pas/pzadefl.pas (commit 98d8b87), with the search for
  streams in any file added.

  One deflate stream at a time, over PPA's engine (vendor/ppa: ppapreflate,
  PREFLATE.md there): a stream -> the bytes it holds and a recipe, and back
  to the same bits.

  A recipe's bytes: the codec stream version of PPA that holds its encoder
  (ppapreflate.RecipeVersion, kind 0's taken as 3), then RecipeBytes with
  no tail: what follows the stream is the caller's (consumed).

  A context is one thread's. It keeps the last stream's recipe and tries it
  first on the next one: an installer's streams are mostly made by one
  encoder with one setting. It also keeps the predictor's parameters of the
  last kind-3 recipe searched for (an encoder PPA does not emulate) and
  tries them on the next streams, taking their corrections while not many
  more than the search's. The hints change how long the search takes, and
  which of the recipes that give the stream back is found; never the stream
  a recipe gives back. So the streams a context sees, and their order, must
  not depend on the threads (peacodec cuts them into fixed batches). }
unit peadefl;

{$I pea.inc}
{$ifopt R-}{$fatal peadefl: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peadefl: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, ppadeflate, ppazlib, ppapreflate, ppacorr;

const
  { the highest recipe version this PEA reads: 4, libdeflate's. PPA's 5 and
    6 are zopfli's: PEA does not search for them (its streams get
    corrections), and one of a few bytes can ask for hours of work }
  PEA_RECIPE_VERSION_MAX = 4;

type
  TStreamFraming = (sfRaw, sfZlib);

  TPeaDefl = class
    maxPlain: SizeInt;
    havePrev: Boolean;
    prev: TDeflRecipe;
    { the last kind-3 recipe searched for: its predictor's parameters and
      its corrections' bytes per stream byte; apart for the streams with
      zlib's or libdeflate's trees (False) and with trees of their own }
    haveCorr: array[Boolean] of Boolean;
    corrPrm: array[Boolean] of TPredParams;
    corrRate: array[Boolean] of Double;
    { streams the hints gave (the tests') }
    hits: SizeInt;
    scratch: TZlibScratch;
    constructor Create(aMaxPlain: SizeInt);
    { a[start .. start+n) holds a stream at its start, maybe followed by
      other bytes. True when it is a deflate stream a recipe gives back bit
      for bit: plain, the recipe's bytes, and consumed, the stream's length
      (with its Adler-32 when zlib-framed and it is the right one). }
    function Analyze(const a: TBytes; start, n: SizeInt; framing: TStreamFraming;
      out plain, recipe: TBytes; out consumed: SizeInt): Boolean;
    { plain and a recipe of Analyze's -> the stream. False on a recipe this
      version does not read or that does not fit plain. }
    function Rebuild(const plain, recipe: TBytes; out stream: TBytes): Boolean;
    { whether a recipe's first byte is a later PEA's (a version above
      PEA_RECIPE_VERSION_MAX) }
    class function TooNew(version: Byte): Boolean;
  private
    procedure TrimScratch;
  end;

type
  { a stream the search found: at a[Pos], Len bytes (a zlib header before
    it and an Adler-32 after it not counted), holding Plain bytes }
  TDeflFound = record
    Pos, Len: SizeInt;
    Plain: QWord;
  end;
  TDeflFounds = array of TDeflFound;

const
  { the shortest stream searched for }
  DEFL_MIN = 512;

{ The deflate streams of a[first .. first+n), in order, none over another:
  candidates, for Analyze to take or not. Added to f after its first cnt. }
procedure FindDeflate(const a: TBytes; first, n: SizeInt; var f: TDeflFounds; var cnt: SizeInt);
{ whether a[p] and a[p + 1] are the header of a zlib stream (no dictionary) }
function IsZlibHeader(const a: TBytes; p: SizeInt): Boolean;

implementation

{$L peadeflscan.o}
function pea_defl_work(n: SizeUInt): SizeUInt; cdecl; external;
function pea_defl_next(a: PByte; n, from, min: SizeUInt; out start, len: SizeUInt;
  out plain: QWord; work: Pointer): LongInt; cdecl; external;

procedure FindDeflate(const a: TBytes; first, n: SizeInt; var f: TDeflFounds; var cnt: SizeInt);
var w: TBytes; at, s, l: SizeUInt; p: QWord;
begin
  if n < DEFL_MIN then Exit;
  w := nil;
  SetLength(w, pea_defl_work(n));
  at := 0;
  while pea_defl_next(@a[first], n, at, DEFL_MIN, s, l, p, @w[0]) <> 0 do begin
    if cnt >= Length(f) then SetLength(f, 2 * cnt + 16);
    f[cnt].Pos := first + SizeInt(s);
    f[cnt].Len := SizeInt(l);
    f[cnt].Plain := p;
    Inc(cnt);
    at := s + l;
    { past the Adler-32 of a zlib stream: read as deflate, it and what
      follows it may look like a stream }
    if (s >= 2) and IsZlibHeader(a, first + SizeInt(s) - 2) then Inc(at, 4);
  end;
end;

function IsZlibHeader(const a: TBytes; p: SizeInt): Boolean;
begin
  Result := (p >= 0) and (p + 2 <= Length(a)) and ((a[p] and $0F) = 8) and ((a[p] shr 4) <= 7) and
            ((a[p + 1] and $20) = 0) and ((((LongWord(a[p]) shl 8) or a[p + 1]) mod 31) = 0);
end;

const
  { the most tokens kept in the scratch between streams (4 bytes each) }
  SCRATCH_TOKENS_KEPT = 1 shl 20;

function RecipeVer(const r: TDeflRecipe): Integer;
begin
  Result := RecipeVersion(r);
  if Result < 3 then Result := 3;
end;

function Same(const a, b: TBytes): Boolean;
begin
  Result := (Length(a) = Length(b)) and ((Length(a) = 0) or CompareMem(@a[0], @b[0], Length(a)));
end;

constructor TPeaDefl.Create(aMaxPlain: SizeInt);
begin
  inherited Create;
  maxPlain := aMaxPlain;
end;

var
  { a length's and a distance's symbol (ppadeflate's own are not in its
    interface) }
  LenSymT: array[3..258] of Word;
  DistSymT: array[1..32768] of Byte;

procedure InitSyms;
const
  LBASE: array[0..28] of Word = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258);
  DBASE: array[0..29] of Word = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577);
var s, l, d: Integer;
begin
  for s := 0 to 27 do
    for l := LBASE[s] to LBASE[s + 1] - 1 do LenSymT[l] := 257 + s;
  LenSymT[258] := 285;
  for s := 0 to 29 do begin
    if s = 29 then l := 32768 else l := DBASE[s + 1] - 1;
    for d := DBASE[s] to l do DistSymT[d] := s;
  end;
end;

{ whether dynamic block bi of z has the code lengths and code-length code
  zlib builds from its symbol counts (PPA 0.8.0's ZlibTreesAre, not in
  0.7.3's interface) }
function ZlibTreesAre(const z: TZStream; bi: SizeInt): Boolean;
var t, L, i: SizeInt; lf: array[0..285] of Integer; df: array[0..29] of Integer;
  sf: array[0..18] of Integer; pb: TDeflateBlock; cl: array[0..18] of Byte; w: Word;
  fx: Boolean; h: Integer;
begin
  Result := False;
  if (bi < 0) or (bi > High(z.blocks)) then Exit;
  with z.blocks[bi] do begin
    if btype <> btDynamic then Exit;
    FillChar(lf, SizeOf(lf), 0); FillChar(df, SizeOf(df), 0);
    lf[256] := 1;
    for t := firstToken to firstToken + nTokens - 1 do begin
      L := z.tokLen[t];
      if L = 0 then begin w := z.tokVal[t]; Inc(lf[w and 255]); end
      else begin
        if L = LEN_258_AS_284 then Inc(lf[284]) else Inc(lf[LenSymT[L]]);
        Inc(df[DistSymT[z.tokVal[t]]]);
      end;
    end;
    pb := Default(TDeflateBlock);
    ZlibTrees(lf, df, pb, fx);
    for i := 0 to 285 do if pb.litLen[i] <> litLen[i] then Exit;
    for i := 0 to 29 do if pb.distLen[i] <> distLen[i] then Exit;
    FillChar(sf, SizeOf(sf), 0);
    for i := 0 to High(clenSeq) do begin w := clenSeq[i]; Inc(sf[w and $1F]); end;
    ZlibBlTree(sf, cl, h);
    for i := 0 to 18 do if cl[i] <> clen[i] then Exit;
  end;
  Result := True;
end;

{ whether z's first dynamic block has code lengths neither zlib's (nor
  miniz's, zlib-ng's: the same) nor libdeflate's: an encoder of its own.
  False with no dynamic block. }
function OwnTrees(const z: TZStream): Boolean;
var bi: SizeInt;
begin
  for bi := 0 to High(z.blocks) do
    if z.blocks[bi].btype = btDynamic then
      Exit(not ZlibTreesAre(z, bi) and not LibdeflateTrees(z, bi));
  Result := False;
end;

{ The kind-3 recipe of a stream whose trees are neither zlib's nor
  libdeflate's: what ppapreflate.FindRecipe does last. The kinds before it
  write zlib's, miniz's or libdeflate's trees, so none can give the stream
  back, and looking for them is most of the search (seconds on a stream of
  60 KB). zopfli's trees are its own too: its streams get corrections, not
  a zopfli run (0.2 MB/s, here and when rebuilding). }
function FindCorr(const s: TBytes; const z: TZStream; out r: TDeflRecipe): Boolean;
var memo: TLongMemo; back: TBytes;
begin
  Result := False;
  r := Default(TDeflRecipe);
  r.kind := RECIPE_CORR;
  r.raw := z.raw; r.adlerOk := z.adlerOk; r.header := z.header;
  r.endPad := z.endPad; r.tail := nil;
  if Length(z.plain) < CORR_MEMO_MAX then CorrMemoInit(memo, Length(z.plain))
  else CorrMemoInit(memo, CORR_MEMO_MAX);
  try
    CorrChooseParams(z, r.pred, 1, @memo);
    r.corr := CorrEncode(z, r.pred, -1, @memo);
  except
    on EOutOfMemory do raise;
    on Exception do Exit;
  end;
  Result := ppapreflate.Rebuild(z.plain, r, back, 1) and Same(back, s);
end;

procedure TPeaDefl.TrimScratch;
begin
  if Length(scratch.tokLen) > SCRATCH_TOKENS_KEPT then begin
    scratch.tokLen := nil;
    scratch.tokVal := nil;
  end;
end;

{ a zlib header with FDICT: the stream needs a dictionary it does not hold }
function IsFdict(const a: TBytes; p: SizeInt): Boolean;
var b0, b1: Byte;
begin
  if p + 2 > Length(a) then Exit(False);
  b0 := a[p]; b1 := a[p + 1];
  Result := ((b0 and $0F) = 8) and ((b0 shr 4) <= 7) and ((b1 and $20) <> 0) and
            (((LongWord(b0) shl 8) or b1) mod 31 = 0);
end;

function TPeaDefl.Analyze(const a: TBytes; start, n: SizeInt; framing: TStreamFraming;
  out plain, recipe: TBytes; out consumed: SizeInt): Boolean;
var s, back, rb, c: TBytes; z: TZStream; res: TZResult; r: TDeflRecipe; df: TDeflFraming;
    found, own: Boolean;
begin
  plain := nil; recipe := nil; consumed := 0;
  Result := False;
  if (start < 0) or (n <= 0) or (start > Length(a) - n) then Exit;
  if framing = sfZlib then begin
    if IsFdict(a, start) then Exit;
    df := dfZlib;
  end else df := dfRaw;
  s := Copy(a, start, n);
  res := Parse(s, df, maxPlain, z);
  if not res.Ok then Exit;
  consumed := n - Length(z.tail);
  if Length(z.tail) > 0 then begin
    SetLength(s, consumed);
    z.tail := nil;
  end;
  r := Default(TDeflRecipe);
  back := nil;
  found := False;
  if havePrev then begin
    r := prev;
    r.raw := z.raw; r.adlerOk := z.adlerOk; r.header := z.header;
    r.endPad := z.endPad; r.tail := nil;
    found := ppapreflate.Rebuild(z.plain, r, back, 1, @scratch) and Same(back, s);
    TrimScratch;
    if found then Inc(hits);
  end;
  { the last kind-3 recipe's parameters: their corrections, while not many
    more than the search's were. (A stream zlib made that this takes has
    corrections where its parameters would do: a few bytes more, for
    seconds less on an installer whose encoder has zlib's trees and
    matches of its own) }
  own := not found and OwnTrees(z);
  if not found and haveCorr[own] then begin
    r := Default(TDeflRecipe);
    r.kind := RECIPE_CORR;
    r.pred := corrPrm[own];
    r.raw := z.raw; r.adlerOk := z.adlerOk; r.header := z.header;
    r.endPad := z.endPad; r.tail := nil;
    try
      c := CorrEncode(z, r.pred);
    except
      on EOutOfMemory do raise;
      on Exception do c := nil;
    end;
    if (Length(c) > 0) and (Length(c) <= 16 + 2 * corrRate[own] * Length(s)) then begin
      r.corr := c;
      found := ppapreflate.Rebuild(z.plain, r, back, 1, @scratch) and Same(back, s);
      TrimScratch;
    end;
    if found then Inc(hits);
  end;
  if not found then begin
    if own then found := FindCorr(s, z, r)
    else found := FindRecipe(s, z, r, RECIPE_KIND_LAST, 1, ENC_LIBDEFLATE, 0) = dsOk;
    if not found then begin
      consumed := 0;
      Exit;
    end;
    { worth trying again: what costs one encode (zlib's parameters, miniz,
      libdeflate) }
    if (r.kind = RECIPE_ZLIB) or
      ((r.kind = RECIPE_ENCODER) and (r.encoder in [ENC_MINIZ, ENC_LIBDEFLATE])) then begin
      havePrev := True;
      prev := r;
    end else if r.kind = RECIPE_CORR then begin
      haveCorr[own] := True;
      corrPrm[own] := r.pred;
      corrRate[own] := Length(r.corr) / Length(s);
    end;
  end;
  rb := RecipeBytes(r);
  SetLength(recipe, Length(rb) + 1);
  recipe[0] := RecipeVer(r);
  Move(rb[0], recipe[1], Length(rb));
  plain := z.plain;
  Result := True;
end;

class function TPeaDefl.TooNew(version: Byte): Boolean;
begin
  Result := version > PEA_RECIPE_VERSION_MAX;
end;

function TPeaDefl.Rebuild(const plain, recipe: TBytes; out stream: TBytes): Boolean;
var pos: SizeInt; r: TDeflRecipe;
begin
  stream := nil;
  Result := False;
  if (Length(recipe) < 2) or (recipe[0] < 3) or (recipe[0] > PEA_RECIPE_VERSION_MAX) then Exit;
  pos := 1;
  if ReadRecipe(recipe, pos, Length(plain), 0, r) <> rrOk then Exit;
  if (pos <> Length(recipe)) or (RecipeVer(r) <> recipe[0]) then Exit;
  Result := ppapreflate.Rebuild(plain, r, stream, 1, @scratch);
  TrimScratch;
  if not Result then stream := nil;
end;

initialization
  InitSyms;
end.
