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

uses SysUtils, Classes, peacm, peathread;

const
  { the block size this version writes; a stream records its own }
  CM_BLOCK = 8 shl 20;
  { the sizes a stream may record }
  CM_BLOCK_MIN = 1 shl 20;
  CM_BLOCK_MAX = 1 shl 30;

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
function CmCompressBlocks(const src: TBytes; first, len, block: SizeInt): TBlockStreams;

{ outLen bytes from the blocks' CM streams: block k is c[pos[k]..pos[k]+
  clen[k]) and gives block bytes (the last one what is left). As
  CmDecompress, a damaged stream gives other bytes, never a fault. }
function CmDecompressBlocks(const c: TBytes; const pos, clen: array of SizeInt;
  block, outLen: SizeInt): TBytes;

implementation

type
  TBlockRun = class
    decoding: Boolean;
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
  p := k * block;
  m := len - p;
  if m > block then m := block;
  if not decoding then
    streams[k] := CmCompress(src, first + p, m)
  else begin
    d := CmDecompress(src, pos[k], clen[k], m);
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
        failMsg := e.ClassName + ': ' + e.Message;
      end;
      failed := True;
    end;
  end;
end;

procedure THelper.Execute;
begin
  run.Loop;
end;

{ the run's blocks on this thread and on what it can borrow }
procedure RunBlocks(r: TBlockRun);
var budget: PLongInt; v: LongInt; helpers: array of THelper; h, i: Integer;
begin
  helpers := nil;
  h := 0;
  budget := CmBudget;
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

function CmCompressBlocks(const src: TBytes; first, len, block: SizeInt): TBlockStreams;
var r: TBlockRun;
begin
  r := TBlockRun.Create;
  try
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
  block, outLen: SizeInt): TBytes;
var r: TBlockRun; k: SizeInt;
begin
  r := TBlockRun.Create;
  try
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

end.
