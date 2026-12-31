{ peablocks - the model's data in blocks of a fixed size, each its own CM
  stream, so that a large file is coded on several threads.

  The blocks are cut at fixed offsets (the block size the stream records),
  so the bytes do not depend on how many threads code them: threads change
  the time only. Each block starts from an empty model, which costs a
  little: 1.7% on a 10 MB program in two blocks, 1.2% on a 5.6 MB one.

  The threads are borrowed: CmBudget points at a count of threads that
  nothing else uses (the pea command's workers with no file left, or what
  a library call was given beyond its own). A block run takes what it can
  from it, without waiting, and gives it back when done; with none, the
  calling thread codes every block itself.

  SPDX-License-Identifier: MIT }
unit peablocks;

{$I pea.inc}
{$ifopt R-}{$fatal peablocks: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peablocks: overflow checks ($Q+) are mandatory}{$endif}

interface

uses SysUtils, Classes, peacm, pealzma, peathread;

const
  { the block size this version writes; a stream records its own }
  CM_BLOCK = 8 shl 20;
  { the sizes a stream may record }
  CM_BLOCK_MIN = 1 shl 20;
  CM_BLOCK_MAX = 1 shl 30;
  { `ver` below: peacm's CM_*, or LZMA in the model's place (pea a -m1),
    with the literal's position taken into account for ARM64's 4-byte
    instructions }
  CM_LZMA = 16;
  CM_LZMA_A64 = 17;

var
  { above it the codec writes blocks (CM_BLOCK; the tests make it smaller,
    to cover blocks with less data) }
  CmBlockTarget: SizeInt = CM_BLOCK;

threadvar
  { spare threads the calling thread may borrow (nil: none) }
  CmBudget: PLongInt;

type
  TBlockStreams = array of TBytes;

{ The block size for len bytes of data: as few blocks as CmBlockTarget allows,
  all of the same size but the last (a few bytes shorter). }
function CmBlockSize(len: SizeInt): SizeInt;

{ The CM stream of each block of src[first..first+len), block bytes each
  (the last one what is left). }
function CmCompressBlocks(const src: TBytes; first, len, block: SizeInt; ver: Integer): TBlockStreams;

type
  ECmCheck = class(Exception);

{ CmCompress, checked: the stream decoded back (as CmDecompress does) and
  compared with the input, on a borrowed thread while it is coded when
  there is one, after it on this thread otherwise. Raises ECmCheck when
  it does not come back. }
function CmCompressChecked(const src: TBytes; first, len: SizeInt; ver: Integer): TBytes;

{ One stream, by peacm or LZMA as `ver` says. }
function CmCompressOne(const src: TBytes; first, len: SizeInt; ver: Integer): TBytes;
function CmDecompressOne(const c: TBytes; first, clen, outLen: SizeInt; ver: Integer): TBytes;

{ CmCompressBlocks, each block checked the same way. }
function CmCompressBlocksChecked(const src: TBytes; first, len, block: SizeInt; ver: Integer): TBlockStreams;

type
  TIndexProc = procedure(k: SizeInt) of object;

{ proc(0) .. proc(n - 1), on this thread and on what it can borrow, in any
  order: each has to touch only its own k's state. An exception in one
  stops the others at their next k and is raised here (its class and
  message in the text; EOutOfMemory as itself). }
procedure ParallelFor(n: SizeInt; proc: TIndexProc);

{ outLen bytes from the blocks' CM streams: block k is c[pos[k]..pos[k]+
  clen[k]) and gives block bytes (the last one what is left). As
  CmDecompress, a damaged stream gives other bytes, never a fault. }
function CmDecompressBlocks(const c: TBytes; const pos, clen: array of SizeInt;
  block, outLen: SizeInt; ver: Integer): TBytes;

implementation

const
  LZMA_LC = 3;
  LZMA_PB = 2;
  { 64 and more give the same size within 0.2% and take longer }
  LZMA_FB = 32;

function LzmaLp(ver: Integer): Integer;
begin
  if ver = CM_LZMA_A64 then Result := 1 else Result := 0;
end;

function CmCompressOne(const src: TBytes; first, len: SizeInt; ver: Integer): TBytes;
var dict: LongWord; n: SizeUInt; r: Integer;
begin
  if ver < CM_LZMA then Exit(CmCompress(src, first, len, ver));
  Result := nil;
  if len = 0 then Exit;
  dict := 1 shl 16;
  while (dict < 1 shl 30) and (SizeInt(dict) < len) do dict := dict shl 1;
  SetLength(Result, LzmaBound(len));
  r := LzmaEncodeRaw(@src[first], len, LZMA_LC, LzmaLp(ver), LZMA_PB, dict, 1, LZMA_FB,
    @Result[0], Length(Result), n);
  if r = LZMA_E_NOMEM then raise EOutOfMemory.Create('LZMA: no memory');
  if r <> LZMA_OK then raise Exception.Create('LZMA: error ' + IntToStr(r));
  SetLength(Result, n);
end;

{ as CmDecompress, a damaged stream gives other bytes (what it could not
  decode: zeros), never a fault }
function CmDecompressOne(const c: TBytes; first, clen, outLen: SizeInt; ver: Integer): TBytes;
var used, got: SizeUInt; src: PByte; r: Integer;
begin
  if ver < CM_LZMA then Exit(CmDecompress(c, first, clen, outLen, ver));
  Result := nil;
  SetLength(Result, outLen);
  if outLen = 0 then Exit;
  if clen > 0 then src := @c[first] else src := nil;
  r := LzmaDecodeRaw(src, clen, LZMA_LC, LzmaLp(ver), LZMA_PB, @Result[0], outLen, used, got);
  if r = LZMA_E_NOMEM then raise EOutOfMemory.Create('LZMA: no memory');
end;

type
  TBlockRun = class
    ver: Integer;            { the model's version }
    decoding: Boolean;
    checked: Boolean;        { encoding: each block decoded back and compared }
    src: TBytes;            { encoding: the data; decoding: the streams }
    first, len, block: SizeInt;
    n: SizeInt;
    next: LongInt;
    streams: TBlockStreams;  { encoding's output }
    pos, clen: array of SizeInt;
    outp: TBytes;            { decoding's output }
    failed: Boolean;
    failOOM: Boolean;
    failMsg: string;
    budget: PLongInt;        { the caller's CmBudget, for the helpers' own borrowing }
    forProc: TIndexProc;     { ParallelFor's: in place of a block }
    procedure One(k: SizeInt);
    procedure Loop;
  end;

  THelper = class(TJoinThread)
    run: TBlockRun;
    procedure Execute; override;
  end;

procedure TBlockRun.One(k: SizeInt);
var p, m: SizeInt; d: TBytes;
begin
  if Assigned(forProc) then begin forProc(k); Exit; end;
  p := k * block;
  m := len - p;
  if m > block then m := block;
  if not decoding then begin
    if checked then streams[k] := CmCompressChecked(src, first + p, m, ver)
    else streams[k] := CmCompressOne(src, first + p, m, ver);
  end else begin
    d := CmDecompressOne(src, pos[k], clen[k], m, ver);
    Move(d[0], outp[p], m);
  end;
end;

procedure TBlockRun.Loop;
var k: LongInt;
begin
  try
    repeat
      k := InterLockedIncrement(next) - 1;
      if (k >= n) or failed then Break;
      One(k);
    until False;
  except
    on e: Exception do begin
      { the first failure counts; the other threads stop at their next block }
      if not failed then begin
        failOOM := e is EOutOfMemory;
        failed := True;
        { the text needs memory: without it the failure still counts, and
          nothing leaves here, since the caller has helpers to wait for }
        try
          failMsg := e.ClassName + ': ' + e.Message;
        except
          failOOM := True;
        end;
      end;
    end;
  end;
end;

procedure THelper.Execute;
begin
  { a threadvar starts nil on a new thread: the helper borrows (a checker
    for its blocks) from the same count as its caller }
  CmBudget := run.budget;
  run.Loop;
end;

{ the run's blocks on this thread and on what it can borrow }
procedure RunBlocks(r: TBlockRun);
var budget: PLongInt; v: LongInt; helpers: array of THelper; h, i: Integer;
begin
  helpers := nil;
  h := 0;
  budget := CmBudget;
  r.budget := budget;
  if (budget <> nil) and (r.n > 1) then begin
    SetLength(helpers, r.n - 1);
    while h < r.n - 1 do begin
      v := budget^;
      if v <= 0 then Break;
      if InterLockedCompareExchange(budget^, v - 1, v) <> v then Continue;
      try
        helpers[h] := THelper.Create(True);
      except
        { a thread the system refuses: this one does the work }
        on EThread do begin InterLockedIncrement(budget^); Break; end;
        { nor memory for its object: the helpers already started use r }
        on EOutOfMemory do begin InterLockedIncrement(budget^); Break; end;
      end;
      helpers[h].run := r;
      helpers[h].Start;
      Inc(h);
    end;
  end;
  r.Loop;
  for i := 0 to h - 1 do begin
    helpers[i].Join;
    helpers[i].Free;
  end;
  if h > 0 then InterLockedExchangeAdd(budget^, h);
  if r.failed then begin
    if r.failOOM then raise EOutOfMemory.Create(r.failMsg);
    if Pos(ECmCheck.ClassName + ':', r.failMsg) = 1 then raise ECmCheck.Create(r.failMsg);
    raise Exception.Create('a block of the model: ' + r.failMsg);
  end;
end;

function BlockCount(len, block: SizeInt): SizeInt;
begin
  Result := (len + block - 1) div block;
end;

function CmBlockSize(len: SizeInt): SizeInt;
begin
  Result := (len + BlockCount(len, CmBlockTarget) - 1) div BlockCount(len, CmBlockTarget);
  if Result < CM_BLOCK_MIN then Result := CM_BLOCK_MIN;
end;

type
  TChecker = class(TJoinThread)
    pipe: ^TCmPipe;
    outLen: SizeInt;
    expect: PByte;
    same: Boolean;
    failOOM: Boolean;
    failMsg: string;
    procedure Execute; override;
  end;

procedure TChecker.Execute;
begin
  try
    same := CmDecodeCheck(pipe^, outLen, expect);
  except
    on e: Exception do begin
      same := False;
      failOOM := e is EOutOfMemory;
      failMsg := e.ClassName + ': ' + e.Message;
    end;
  end;
end;

{ one spare thread taken from the budget, or False }
function Borrow: Boolean;
var budget: PLongInt; v: LongInt;
begin
  Result := False;
  budget := CmBudget;
  if budget = nil then Exit;
  repeat
    v := budget^;
    if v <= 0 then Exit;
  until InterLockedCompareExchange(budget^, v - 1, v) = v;
  Result := True;
end;

function CmCompressChecked(const src: TBytes; first, len: SizeInt; ver: Integer): TBytes;
var pipe: TCmPipe; chk: TChecker; d: TBytes;
begin
  chk := nil;
  { LZMA decodes so much faster than it codes that a thread is not worth it }
  if (len > 0) and (ver < CM_LZMA) and Borrow then begin
    CmPipeInit(pipe, len, ver);
    try
      try
        chk := TChecker.Create(True);
      except
        on EThread do chk := nil;
      end;
      if chk <> nil then begin
        chk.pipe := @pipe; chk.outLen := len; chk.expect := @src[first];
        chk.Start;
        try
          CmCompressPipe(src, first, len, pipe);
        finally
          { the checker ends: it has the whole stream, or stops at a byte
            that is not the same }
          if not pipe.done then begin pipe.done := True; RTLEventSetEvent(pipe.ev); end;
          chk.Join;
        end;
        if chk.failOOM then raise EOutOfMemory.Create(chk.failMsg);
        if chk.failMsg <> '' then raise Exception.Create('the model''s checker: ' + chk.failMsg);
        if not chk.same then raise ECmCheck.Create('the model''s stream does not decode back to its input');
        Result := CmPipeBytes(pipe);
      end;
    finally
      chk.Free;
      CmPipeDone(pipe);
      InterLockedIncrement(CmBudget^);
    end;
    if chk <> nil then Exit;
  end;
  { no thread to borrow: one after the other }
  Result := CmCompressOne(src, first, len, ver);
  d := CmDecompressOne(Result, 0, Length(Result), len, ver);
  if (len > 0) and not CompareMem(@d[0], @src[first], len) then
    raise ECmCheck.Create('the model''s stream does not decode back to its input');
end;

function CmCompressBlocksChecked(const src: TBytes; first, len, block: SizeInt; ver: Integer): TBlockStreams;
var r: TBlockRun;
begin
  r := TBlockRun.Create;
  try
    r.ver := ver;
    r.decoding := False;
    r.checked := True;
    r.src := src; r.first := first; r.len := len; r.block := block;
    r.n := BlockCount(len, block);
    SetLength(r.streams, r.n);
    r.next := 0;
    RunBlocks(r);
    Result := r.streams;
  finally
    r.Free;
  end;
end;

function CmCompressBlocks(const src: TBytes; first, len, block: SizeInt; ver: Integer): TBlockStreams;
var r: TBlockRun;
begin
  r := TBlockRun.Create;
  try
    r.ver := ver;
    r.decoding := False;
    r.src := src; r.first := first; r.len := len; r.block := block;
    r.n := BlockCount(len, block);
    SetLength(r.streams, r.n);
    r.next := 0;
    RunBlocks(r);
    Result := r.streams;
  finally
    r.Free;
  end;
end;

function CmDecompressBlocks(const c: TBytes; const pos, clen: array of SizeInt;
  block, outLen: SizeInt; ver: Integer): TBytes;
var r: TBlockRun; k: SizeInt;
begin
  r := TBlockRun.Create;
  try
    r.ver := ver;
    r.decoding := True;
    r.src := c; r.first := 0; r.len := outLen; r.block := block;
    r.n := BlockCount(outLen, block);
    if (Length(pos) <> r.n) or (Length(clen) <> r.n) then
      raise Exception.Create('CmDecompressBlocks: the block count');
    SetLength(r.pos, r.n); SetLength(r.clen, r.n);
    for k := 0 to r.n - 1 do begin r.pos[k] := pos[k]; r.clen[k] := clen[k]; end;
    SetLength(r.outp, outLen);
    r.next := 0;
    RunBlocks(r);
    Result := r.outp;
  finally
    r.Free;
  end;
end;

procedure ParallelFor(n: SizeInt; proc: TIndexProc);
var r: TBlockRun;
begin
  if n <= 0 then Exit;
  r := TBlockRun.Create;
  try
    r.forProc := proc;
    r.n := n;
    r.next := 0;
    RunBlocks(r);
  finally
    r.Free;
  end;
end;

end.
