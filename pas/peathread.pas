{ Ported from PJA's pas/pjathread.pas via PMPA and POA.

  Threads the main thread can wait for without a nap.

  FreePascal's TThread.WaitFor, on Unix and called from the main thread,
  polls: CheckSynchronize(100) until the thread is finished, and nothing
  wakes that wait when a thread merely ends. So it returned up to 100 ms
  after the thread did. The command works on the main thread too (one file,
  or the last of several) and waits there for the other workers and the
  committer: in PJA, `pja a -th 2` on a 15 KB photo took 110 ms instead of
  33 because of it.

  TJoinThread sets an event once the thread is done (DoTerminate, which
  the RTL calls after setting Finished), and Join waits for it before
  WaitFor, which then joins at once. Only the waiting changes: no value. }
unit peathread;

{$I pea.inc}
{$ifopt R-}{$fatal peathread: range checks ($R+) are mandatory}{$endif}
{$ifopt Q-}{$fatal peathread: overflow checks ($Q+) are mandatory}{$endif}

interface

uses Classes;

type
  TJoinThread = class(TThread)
  private
    doneEvent: PRTLEvent;
    waits: Boolean;          { created suspended }
    room: Pointer;           { for the thread to start (peareserve: Windows) }
  protected
    procedure DoTerminate; override;
  public
    { EThread when there is no memory for a thread (peareserve): here, before
      there is an object, since FreePascal's TThread.Destroy breaks every
      later thread if TThread.Create did not run. The event too: nothing may
      raise in Create before the inherited one (from PJA 0.9.26) }
    class function NewInstance: TObject; override;
    constructor Create(CreateSuspended: Boolean);
    procedure AfterConstruction; override;
    destructor Destroy; override;
    { TThread's, with memory for the thread to start; it hides that one, so
      only through a TJoinThread or a class of it }
    procedure Start;
    { WaitFor without its 100 ms naps; only for a thread that was started }
    procedure Join;
  end;

implementation

uses peareserve;

class function TJoinThread.NewInstance: TObject;
var held: Pointer; event: PRTLEvent;
begin
  if not HoldRoom(held) then raise EThread.Create('no memory for a thread');
  event := nil;
  try
    { before the thread exists: started at once, it may end before the
      inherited constructor returns }
    event := RTLEventCreate;
    Result := inherited NewInstance;
  except
    if event <> nil then RTLEventDestroy(event);
    if held <> nil then ThreadStarting(held);
    raise;
  end;
  TJoinThread(Result).room := held;
  TJoinThread(Result).doneEvent := event;
end;

constructor TJoinThread.Create(CreateSuspended: Boolean);
begin
  OurThread(True);
  try
    inherited Create(CreateSuspended);
  finally
    OurThread(False);
  end;
  ThreadBegun;
  waits := CreateSuspended;
end;

{ TThread starts it here when it was not to be created suspended }
procedure TJoinThread.AfterConstruction;
begin
  if waits then begin inherited AfterConstruction; Exit; end;
  ThreadStarting(room);
  inherited AfterConstruction;
  ThreadStarted;
end;

procedure TJoinThread.Start;
begin
  ThreadStarting(room);
  inherited Start;
  ThreadStarted;
end;

destructor TJoinThread.Destroy;
begin
  { one never started, or not created }
  if room <> nil then ThreadStarting(room);
  inherited Destroy;
  if doneEvent <> nil then RTLEventDestroy(doneEvent);
  doneEvent := nil;
end;

procedure TJoinThread.DoTerminate;
begin
  inherited DoTerminate;
  RTLEventSetEvent(doneEvent);
end;

procedure TJoinThread.Join;
begin
  { waiting clears the event: set again, so that a second Join (a cleanup
    after an exception between the first and the Free) does not wait }
  if GetCurrentThreadID = MainThreadID then begin
    RTLEventWaitFor(doneEvent);
    RTLEventSetEvent(doneEvent);
  end;
  WaitFor;
end;

end.
