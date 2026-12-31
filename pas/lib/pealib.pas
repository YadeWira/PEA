{ libpea: PEA as a shared library with a C interface (pea.h), for archivers
  and other programs. Ported from POA's pas/lib/poalib.pas (itself from
  PPA's ppalib.pas, shaped as PJA's libpja).

    pas/lib/build.sh <out dir>   -> pea.so / pea.dll / pea.dylib

  pea_compress and pea_decompress are peaformat's PeaEncode (verified by
  decoding it back) and PeaDecode: a .pea, the same bytes the pea command
  writes. The filter is C (peafilter.c): it finds the executables inside a
  stream and calls back here for memory and for the codec on each one. The
  same file is a 7-Zip / 7-Zip-zstd plugin: the functions 7-Zip looks for
  (GetNumberOfMethods, GetMethodProperty, CreateDecoder, CreateEncoder,
  CreateObject, GetModuleProp) are pea7z.c's, exported from here.

  PEA's codec keeps its state in records on the stack and the heap; its
  global tables are filled once, at start, and only read after (peacm,
  peax86, pealzma): several files may be coded at once, on several
  threads.

  No exception leaves the library: every export catches them and returns
  an error code. }
library pea;

{$mode objfpc}{$H+}

uses
  {$ifdef unix}cthreads,{$endif}{$ifdef windows}peaheap,{$endif}
  SysUtils, peareserve, peacpu, peacodec, peaformat, peapack, peasysinfo, peablocks;

{$L peafilter.o}
{$L pea7z.o}

const
  PEA_OK = 0;
  PEA_E_NOT_TAKEN = 1;
  PEA_E_DATA = 2;
  PEA_E_MEMORY = 3;
  PEA_E_ARG = 6;
  PEA_E_VERSION = 7;
  { pea_decompress's own cap on an original's size; pea_compress does not
    take a larger file, so that every .pea it gives opens again }
  MAX_ORIGINAL = QWord(1) shl 31;
  { the levels: the data ready for another compressor; the command's -m1
    and -m2 }
  LEVEL_PREPARE = 0;
  LEVEL_FAST = 1;
  LEVEL_DEFAULT = 2;
  VERSION_TEXT: PChar = 'pea ' + PEA_VERSION;

type
  {$packrecords c}
  { peafilter.c's job_t: a file to compress, or a stream to decompress }
  TJob = record
    input: PByte;
    size, expected: SizeUInt;
    output: PByte;
    outSize: SizeUInt;
    ok, threads: LongInt;
    done: LongInt;
    { decoding, not ok: 1 when the stream is of a later version
      (PEA_E_VERSION), 2 when there was no memory for it (PEA_E_MEMORY) }
    cause: LongInt;
    { preparing: not an executable, but the bytes after one }
    other: LongInt;
  end;
  PJob = ^TJob;
  { peafilter.c's host_t }
  THost = record
    alloc: function(size: SizeUInt): Pointer; cdecl;
    release: procedure(p: Pointer); cdecl;
    { packing: 0 decoding; encoding, LEVEL_* + 1 }
    poolOpen: function(threads, packing: LongInt): Pointer; cdecl;
    poolSubmit: procedure(pool: Pointer; job: PJob); cdecl;
    poolWait: procedure(pool: Pointer; job: PJob); cdecl;
    poolClose: procedure(pool: Pointer); cdecl;
  end;
  {$packrecords default}
  TReadFn = function(ctx, buf: Pointer; size: SizeUInt): PtrInt; cdecl;
  TWriteFn = function(ctx: Pointer; buf: Pointer; size: SizeUInt): LongInt; cdecl;

procedure peafilter_host(constref h: THost); cdecl; external;
function peafilter_encode(read: TReadFn; readCtx: Pointer; write: TWriteFn; writeCtx: Pointer;
  threads, level: LongInt): LongInt; cdecl; external;
function peafilter_decode(read: TReadFn; readCtx: Pointer; write: TWriteFn; writeCtx: Pointer;
  threads: LongInt): LongInt; cdecl; external;

type
  { pea7z.c's host7z_t }
  THost7z = record
    bstr: function(bytes: Pointer; len: LongWord): Pointer; cdecl;
    alloc: function(size: SizeUInt): Pointer; cdecl;
    release: procedure(p: Pointer); cdecl;
    threads: LongInt;
    room: function: LongInt; cdecl;
  end;
  { 7-Zip's calling convention for its exports and interfaces }
  HRESULT = LongInt;

procedure pea7z_host(constref h: THost7z); cdecl; external;
function pea7z_GetNumberOfMethods(n: PLongWord): HRESULT; cdecl; external;
function pea7z_GetMethodProperty(index, prop: LongWord; v: Pointer): HRESULT; cdecl; external;
function pea7z_CreateDecoder(index: LongWord; iid: Pointer; out obj: Pointer): HRESULT; cdecl; external;
function pea7z_CreateEncoder(index: LongWord; iid: Pointer; out obj: Pointer): HRESULT; cdecl; external;
function pea7z_CreateObject(clsid, iid: Pointer; out obj: Pointer): HRESULT; cdecl; external;
function pea7z_GetModuleProp(prop: LongWord; v: Pointer): HRESULT; cdecl; external;

{$ifdef windows}
function SysAllocStringByteLen(s: Pointer; len: LongWord): Pointer; stdcall; external 'oleaut32.dll';

function MakeBstr(bytes: Pointer; len: LongWord): Pointer; cdecl;
begin
  Result := SysAllocStringByteLen(bytes, len);
end;
{$else}
function malloc(size: SizeUInt): Pointer; cdecl; external 'c';

{ 7-Zip's BSTR outside Windows (CPP/Common/MyWindows.cpp): from malloc, a
  32-bit byte count, the bytes, and two zero bytes; 7-Zip frees it }
function MakeBstr(bytes: Pointer; len: LongWord): Pointer; cdecl;
var p: PByte;
begin
  p := malloc(SizeUInt(len) + 4 + 4);
  if p = nil then Exit(nil);
  PLongWord(p)^ := len;
  Result := p + 4;
  if len > 0 then Move(bytes^, Result^, len);
  FillChar((p + 4 + len)^, 4, 0);
end;
{$endif}

function HostAlloc(size: SizeUInt): Pointer; cdecl;
begin
  try
    Result := GetMem(size);
  except
    Result := nil;
  end;
end;

procedure HostRelease(p: Pointer); cdecl;
begin
  FreeOrLater(p);
end;

{ pea7z.c asks it first in every call of 7-Zip's }
function CallRoom: LongInt; cdecl;
begin
  Result := Ord(RoomForCall);
end;

{ bytes -> a fresh buffer for the caller, nil when there is no memory; one
  byte more, so that an empty result is not a null pointer }
function Hand(const b: TBytes; out output: PByte; out outSize: SizeUInt): Boolean;
begin
  outSize := Length(b);
  output := HostAlloc(outSize + 1);
  Result := output <> nil;
  if Result and (outSize > 0) then Move(b[0], output^, outSize);
end;

function InBytes(input: PByte; size: SizeUInt): TBytes;
begin
  Result := nil;
  SetLength(Result, size);
  if size > 0 then Move(input^, Result[0], size);
end;

function SameBytes(const a, b: TBytes): Boolean;
begin
  Result := (Length(a) = Length(b)) and ((Length(a) = 0) or CompareMem(@a[0], @b[0], Length(a)));
end;

{ a caller's thread count: 1 to 64, as the 7-Zip plugin takes them; the
  filter keeps 8 jobs a thread, and a count past that would overflow }
function Threads1to64(threads: LongInt): LongInt;
begin
  if threads < 1 then Result := 1
  else if threads > 64 then Result := 64
  else Result := threads;
end;

{ PEA's .pea of a, verified: decoded back and compared. False when PEA
  would store it (the model does not make it smaller: the .pea's stored
  flag) or when the .pea is not smaller than a: the caller keeps a its own
  way. Also False for an empty file and one above MAX_ORIGINAL. }
{ other: at LEVEL_PREPARE, bytes that are no executable (cmPrepareData) }
function EncodeVerified(const a: TBytes; out c: TBytes; level: LongInt; other: Boolean = False): Boolean;
const MODES: array[LEVEL_PREPARE..LEVEL_DEFAULT] of TCodecMode = (cmPrepare, cmFast, cmModel);
var mode: TCodecMode; st: TPeaStats; back, md: TBytes;
begin
  Result := False;
  c := nil;
  if (Length(a) = 0) or (QWord(Length(a)) > MAX_ORIGINAL) then Exit;
  { the model's streams checked as they are coded, then the rest decoded
    with what they gave (peapack's Pack does the same) }
  mode := MODES[level];
  if other then mode := cmPrepareData;
  try
    c := PeaEncodeChecked(a, st, md, mode);
  except
    on ECmCheck do Exit;
  end;
  if (Length(c) < PEA_HEADER) or ((c[5] and PEA_FLAG_STORED) <> 0) then Exit;
  if (level <> LEVEL_PREPARE) and (Length(c) >= Length(a)) then Exit;
  back := PeaDecode(c, md);
  Result := SameBytes(back, a);
end;

{ The checks before a .pea is decoded: PEA_OK, PEA_E_DATA (not a .pea,
  or a header peapack's PeaOpen refuses, as the command does),
  PEA_E_VERSION (a later format), PEA_E_MEMORY (an original above cap). }
function CheckHeader(const c: TBytes; cap: QWord; out declared: QWord): LongInt;
var h: TPeaHeader; why: string;
begin
  declared := 0;
  if not PeaIsPea(c) then Exit(PEA_E_DATA);
  if c[4] > PEA_FORMAT then Exit(PEA_E_VERSION);
  if not PeaOpen(c, h, why) then Exit(PEA_E_DATA);
  declared := h.origSize;
  if declared > cap then Exit(PEA_E_MEMORY);
  Result := PEA_OK;
end;

{ c decoded: PEA_OK with the original in b, or the error. A damaged
  stream may raise other exceptions than EPeaFormat in the codec (range
  checks are on): data errors all, but for memory. }
function DecodeChecked(const c: TBytes; cap: QWord; out b: TBytes; out declared: QWord): LongInt;
begin
  b := nil;
  Result := CheckHeader(c, cap, declared);
  if Result <> PEA_OK then Exit;
  try
    b := PeaDecode(c);
  except
    on EOutOfMemory do begin b := nil; Exit(PEA_E_MEMORY); end;
    else begin b := nil; Exit(PEA_E_DATA); end;
  end;
end;

{ one of the filter's jobs. Encoding: the executable as a .pea, not ok when
  PEA does not take it. Decoding: the file back, of `expected` bytes. }
procedure RunJob(var j: TJob; packing: LongInt);
var b, c: TBytes; r: LongInt; declared: QWord;
begin
  j.output := nil; j.outSize := 0; j.ok := 0; j.cause := 0;
  try
    { its bytes held once: peafilter.c takes nil for given back }
    c := InBytes(j.input, j.size);
    HostRelease(j.input);
    j.input := nil;
    if packing <> 0 then begin
      if not EncodeVerified(c, b, packing - 1, j.other <> 0) then Exit;
    end else begin
      r := DecodeChecked(c, j.expected, b, declared);
      c := nil;
      if r = PEA_E_VERSION then begin j.cause := 1; Exit; end;
      if r = PEA_E_MEMORY then begin
        { a declared size above the record's is damage, not memory }
        if declared <= j.expected then j.cause := 2;
        Exit;
      end;
      if r <> PEA_OK then Exit;
      if QWord(Length(b)) <> QWord(j.expected) then Exit;
    end;
    if Hand(b, j.output, j.outSize) then j.ok := 1
    else if packing = 0 then j.cause := 2;
  except
    on EOutOfMemory do begin
      if j.output <> nil then FreeMem(j.output);
      j.output := nil; j.ok := 0;
      if packing = 0 then j.cause := 2;
    end;
    else begin
      if j.output <> nil then FreeMem(j.output);
      j.output := nil; j.ok := 0;
    end;
  end;
end;

type
  { the filter's pool: threads that take the jobs in the order they come
    and run them; the filter waits for each one in its own order. The
    RTL's threads, not TThread: TThread.WaitFor on the main thread waits
    in steps of 100 ms on Unix (CheckSynchronize), which made every filter
    call 100 ms longer }
  TPool = class
    lock: TRTLCriticalSection;
    work, finished: PRTLEvent;
    queue: array of PJob;
    head, count: Integer;
    stop: Boolean;
    packing: LongInt;        { as THost.poolOpen's }
    workers: array of TThreadID;
    started: Integer;        { how many of them }
    function Take(out j: PJob): Boolean;
  end;

{ the next job, or nil; False when the pool is closing and nothing is left }
function TPool.Take(out j: PJob): Boolean;
begin
  EnterCriticalSection(lock);
  j := nil;
  if head < count then begin j := queue[head]; Inc(head); end;
  if head = count then begin head := 0; count := 0; end;
  Result := (j <> nil) or not stop;
  LeaveCriticalSection(lock);
end;

function PoolWorker(param: Pointer): PtrInt;
var pool: TPool; j: PJob;
begin
  pool := TPool(param);
  while pool.Take(j) do
    if j = nil then RTLEventWaitFor(pool.work, 20)
    else begin
      RunJob(j^, pool.packing);
      InterLockedExchange(j^.done, 1);
      RTLEventSetEvent(pool.finished);
    end;
  Result := 0;
end;

{ the pool's threads stopped (they end when nothing is left) and given back }
procedure StopWorkers(p: TPool);
var k: Integer;
begin
  EnterCriticalSection(p.lock);
  p.stop := True;
  LeaveCriticalSection(p.lock);
  for k := 0 to p.started - 1 do begin
    RTLEventSetEvent(p.work);
    WaitForThreadTerminate(p.workers[k], 0);
    {$ifdef windows}CloseThread(p.workers[k]);{$endif}
  end;
  p.started := 0;
end;

{ one more thread for the pool; False when the system has none to give, or
  no memory for it (peareserve). Windows: created suspended, since it takes
  its threadvars when it starts, and their room is held until then }
function StartWorker(p: TPool): Boolean;
var h, id: TThreadID; room: Pointer;
begin
  if not HoldRoom(room) then Exit(False);
  h := TThreadID(0);
  OurThread(True);
  try
    h := BeginThread(nil, DefaultStackSize, @PoolWorker, p, {$ifdef windows}4 { CREATE_SUSPENDED }{$else}0{$endif}, id);
  except
    on EOutOfMemory do h := TThreadID(0);
  end;
  OurThread(False);
  Result := h <> TThreadID(0);
  if Result then begin
    ThreadBegun;
    p.workers[p.started] := h;
    Inc(p.started);
  end;
  ThreadStarting(room);
  {$ifdef windows}if Result then ResumeThread(h);{$endif}
  if Result then ThreadStarted;
end;

procedure FreePool(p: TPool);
begin
  if p.work <> nil then RTLEventDestroy(p.work);
  if p.finished <> nil then RTLEventDestroy(p.finished);
  DoneCriticalSection(p.lock);
  p.Free;
end;

function OpenPool(threads, packing: LongInt): Pointer; cdecl;
var p: TPool; k: Integer;
begin
  Result := nil;
  p := nil;
  try
    threads := Threads1to64(threads);
    p := TPool.Create;
    InitCriticalSection(p.lock);
    p.work := RTLEventCreate;
    p.finished := RTLEventCreate;
    p.packing := packing;
    SetLength(p.queue, 64);
    SetLength(p.workers, threads);
    { a thread the system refuses (a host at its limit): the pool goes on
      with the ones it gave; with none, no pool }
    for k := 1 to threads do
      if not StartWorker(p) then Break;
    if p.started = 0 then FreePool(p) else Result := p;
  except
    { the workers started before the failure: stopped, or they would wait
      on a pool nobody holds }
    if p <> nil then begin StopWorkers(p); FreePool(p); end;
    Result := nil;
  end;
end;

procedure SubmitJob(pool: Pointer; job: PJob); cdecl;
var p: TPool;
begin
  p := TPool(pool);
  EnterCriticalSection(p.lock);
  if p.count = Length(p.queue) then
    try
      SetLength(p.queue, 2 * Length(p.queue));
    except
      { no memory for a longer queue: this one here and now }
      LeaveCriticalSection(p.lock);
      RunJob(job^, p.packing);
      InterLockedExchange(job^.done, 1);
      Exit;
    end;
  p.queue[p.count] := job;
  Inc(p.count);
  LeaveCriticalSection(p.lock);
  RTLEventSetEvent(p.work);
end;

procedure WaitJob(pool: Pointer; job: PJob); cdecl;
begin
  while InterLockedCompareExchange(job^.done, 1, 1) = 0 do
    RTLEventWaitFor(TPool(pool).finished, 20);
end;

procedure ClosePool(pool: Pointer); cdecl;
var p: TPool;
begin
  p := TPool(pool);
  StopWorkers(p);
  FreePool(p);
end;

function pea_version: PChar; cdecl;
begin
  Result := VERSION_TEXT;
end;

{ pea_compress and pea_decompress run the codec on the caller's thread,
  and a large file's blocks also on up to threads - 1 more (peablocks):
  the same bytes with any count. out and outSize are pointers, not out
  parameters, so that a null one is an error and not a crash. }
function DoCompress(input: PByte; size: SizeUInt; output: PPByte; outSize: PSizeUInt;
                    threads, level: LongInt): LongInt;
var c: TBytes; spare: LongInt;
begin
  if (output = nil) or (outSize = nil) then Exit(PEA_E_ARG);
  output^ := nil; outSize^ := 0;
  if (input = nil) and (size > 0) then Exit(PEA_E_ARG);
  if QWord(size) > MAX_ORIGINAL then Exit(PEA_E_NOT_TAKEN);
  spare := Threads1to64(threads) - 1;
  CmBudget := @spare;
  try
    { empty, stored by PEA, not made smaller, or (a bug) not given back:
      the caller keeps the bytes its own way }
    if not EncodeVerified(InBytes(input, size), c, level) then Exit(PEA_E_NOT_TAKEN);
    if Hand(c, output^, outSize^) then Result := PEA_OK else Result := PEA_E_MEMORY;
  except
    on EOutOfMemory do Result := PEA_E_MEMORY;
    { the codec failed on this file (a bug): stored by the caller, safe }
    else Result := PEA_E_NOT_TAKEN;
  end;
  CmBudget := nil;
end;

{ apart from DoCompress, whose arrays need the thread's threadvars before
  its first line }
function pea_compress_level(input: PByte; size: SizeUInt; output: PPByte; outSize: PSizeUInt;
                            threads, level: LongInt): LongInt; cdecl;
begin
  if (level < LEVEL_PREPARE) or (level > LEVEL_DEFAULT) then begin
    if output <> nil then output^ := nil;
    if outSize <> nil then outSize^ := 0;
    Exit(PEA_E_ARG);
  end;
  if RoomForCall then Exit(DoCompress(input, size, output, outSize, threads, level));
  if output <> nil then output^ := nil;
  if outSize <> nil then outSize^ := 0;
  Result := PEA_E_MEMORY;
end;

function pea_compress(input: PByte; size: SizeUInt; output: PPByte; outSize: PSizeUInt;
                      threads: LongInt): LongInt; cdecl;
begin
  Result := pea_compress_level(input, size, output, outSize, threads, LEVEL_DEFAULT);
end;

function DoDecompress(input: PByte; size: SizeUInt; output: PPByte; outSize: PSizeUInt;
                      maxSize: SizeUInt; threads: LongInt): LongInt;
var original: TBytes; cap, declared: QWord; spare: LongInt;
begin
  if (output = nil) or (outSize = nil) then Exit(PEA_E_ARG);
  output^ := nil; outSize^ := 0;
  if (input = nil) and (size > 0) then Exit(PEA_E_ARG);
  cap := MAX_ORIGINAL;
  if (maxSize > 0) and (QWord(maxSize) < cap) then cap := maxSize;
  spare := Threads1to64(threads) - 1;
  CmBudget := @spare;
  try
    Result := DecodeChecked(InBytes(input, size), cap, original, declared);
    if Result = PEA_OK then
      if Hand(original, output^, outSize^) then Result := PEA_OK else Result := PEA_E_MEMORY;
  except
    Result := PEA_E_MEMORY;
  end;
  CmBudget := nil;
end;

function pea_decompress(input: PByte; size: SizeUInt; output: PPByte; outSize: PSizeUInt;
                        maxSize: SizeUInt; threads: LongInt): LongInt; cdecl;
begin
  if RoomForCall then Exit(DoDecompress(input, size, output, outSize, maxSize, threads));
  if output <> nil then output^ := nil;
  if outSize <> nil then outSize^ := 0;
  Result := PEA_E_MEMORY;
end;

procedure pea_free(p: Pointer); cdecl;
begin
  FreeOrLater(p);
end;

function pea_filter_encode_level(read: TReadFn; readCtx: Pointer; write: TWriteFn; writeCtx: Pointer;
                                 threads, level: LongInt): LongInt; cdecl;
begin
  if (level < LEVEL_PREPARE) or (level > LEVEL_DEFAULT) then Exit(PEA_E_ARG);
  if not RoomForCall then Exit(PEA_E_MEMORY);
  try
    Result := peafilter_encode(read, readCtx, write, writeCtx, Threads1to64(threads), level);
  except
    Result := PEA_E_MEMORY;
  end;
end;

function pea_filter_encode(read: TReadFn; readCtx: Pointer; write: TWriteFn; writeCtx: Pointer;
                           threads: LongInt): LongInt; cdecl;
begin
  Result := pea_filter_encode_level(read, readCtx, write, writeCtx, threads, LEVEL_DEFAULT);
end;

function pea_filter_decode(read: TReadFn; readCtx: Pointer; write: TWriteFn; writeCtx: Pointer;
                           threads: LongInt): LongInt; cdecl;
begin
  if not RoomForCall then Exit(PEA_E_MEMORY);
  try
    Result := peafilter_decode(read, readCtx, write, writeCtx, Threads1to64(threads));
  except
    Result := PEA_E_MEMORY;
  end;
end;

{ the 7-Zip plugin's exports: STDAPI, __stdcall on Windows x86 }
function GetNumberOfMethods(n: PLongWord): HRESULT; {$ifdef windows}stdcall{$else}cdecl{$endif};
begin
  Result := pea7z_GetNumberOfMethods(n);
end;

function GetMethodProperty(index, prop: LongWord; v: Pointer): HRESULT; {$ifdef windows}stdcall{$else}cdecl{$endif};
begin
  Result := pea7z_GetMethodProperty(index, prop, v);
end;

function CreateDecoder(index: LongWord; iid: Pointer; out obj: Pointer): HRESULT; {$ifdef windows}stdcall{$else}cdecl{$endif};
begin
  Result := pea7z_CreateDecoder(index, iid, obj);
end;

function CreateEncoder(index: LongWord; iid: Pointer; out obj: Pointer): HRESULT; {$ifdef windows}stdcall{$else}cdecl{$endif};
begin
  Result := pea7z_CreateEncoder(index, iid, obj);
end;

function CreateObject(clsid, iid: Pointer; out obj: Pointer): HRESULT; {$ifdef windows}stdcall{$else}cdecl{$endif};
begin
  Result := pea7z_CreateObject(clsid, iid, obj);
end;

function GetModuleProp(prop: LongWord; v: Pointer): HRESULT; {$ifdef windows}stdcall{$else}cdecl{$endif};
begin
  Result := pea7z_GetModuleProp(prop, v);
end;

var host: THost; host7z: THost7z;

exports
  pea_version, pea_compress, pea_compress_level, pea_decompress, pea_free, pea_filter_encode,
  pea_filter_encode_level, pea_filter_decode,
  GetNumberOfMethods, GetMethodProperty, CreateDecoder, CreateEncoder, CreateObject, GetModuleProp;

begin
  InstallReserve({$ifdef windows}True{$endif});
  IsMultiThread := True;
  host.alloc := @HostAlloc;
  host.release := @HostRelease;
  host.poolOpen := @OpenPool;
  host.poolSubmit := @SubmitJob;
  host.poolWait := @WaitJob;
  host.poolClose := @ClosePool;
  peafilter_host(host);
  host7z.bstr := @MakeBstr;
  host7z.alloc := @HostAlloc;
  host7z.release := @HostRelease;
  host7z.room := @CallRoom;
  { 7-Zip on 32 bits: fewer, each file's model takes up to about 150 MB
    (peacm's hashed tables follow the file's size) }
  host7z.threads := CpuCount;
  if host7z.threads > 8 then host7z.threads := 8;
  if (SizeOf(Pointer) = 4) and (host7z.threads > 2) then host7z.threads := 2;
  pea7z_host(host7z);
end.
