#!/usr/bin/env python3
"""libpea with little memory left: a call may fail, with PEA_E_MEMORY, but
never end the host's process, hang, give wrong bytes or call a good file
damaged, and the next call, with memory again, works (pas/peareserve.pas).
After PJA's test of the same name; low_memory_win.c is Windows'.

    check_low_memory.py <pea.so> <from KB> <to KB> <step KB> <file> ...

Each file goes through the library's four functions with 1 and 4 threads, in
a process of its own for each limit: RLIMIT_AS at what it has plus so many
KB. The limited call is the first in the process. A limit where the process
ends fails the test if it does so three times in a row: FreePascal's start
of a thread has a gap that cannot be closed from here. LEVEL=1 in the
environment tries the fast level (pea_compress_level's). Linux."""
import collections, ctypes as C, os, resource, signal, sys
from concurrent.futures import ThreadPoolExecutor

READ = C.CFUNCTYPE(C.c_ssize_t, C.c_void_p, C.c_void_p, C.c_size_t)
WRITE = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_void_p, C.c_size_t)
WRONG, AFTER, FAILED = 1, 2, 10
OPS = 'compress', 'decompress', 'filter', 'unfilter'
LEVEL = int(os.environ.get('LEVEL', '2'))
AS, NONE = resource.RLIMIT_AS, resource.RLIM_INFINITY


def caller(lib, op, data, threads):
    """a call ready to run, with nothing left to allocate, and its result"""
    out, size, room = C.c_void_p(), C.c_size_t(), 2 * len(data) + (1 << 24)
    if op in ('compress', 'decompress'):
        args = [data, C.c_size_t(len(data)), C.byref(out), C.byref(size)]
        args += [C.c_size_t(0)] if op == 'decompress' else []
        run = lib.pea_compress_level if op == 'compress' else lib.pea_decompress
        last = [threads, LEVEL] if op == 'compress' else [threads]

        def result(k):
            if k:
                return None
            b = C.string_at(out, size.value)
            lib.pea_free(out)
            return b
        return lambda: run(*args, *last), result
    buf, src, at = C.create_string_buffer(room), C.create_string_buffer(data, len(data)), [0, 0]

    def read(_, p, n):
        n = min(n, len(data) - at[0])
        C.memmove(p, C.addressof(src) + at[0], n)
        at[0] += n
        return n

    def write(_, p, n):
        if at[1] + n > room:
            return -1
        C.memmove(C.addressof(buf) + at[1], p, n)
        at[1] += n
        return 0
    r, w = READ(read), WRITE(write)
    run = lib.pea_filter_encode_level if op == 'filter' else lib.pea_filter_decode
    last = [threads, LEVEL] if op == 'filter' else [threads]

    def call():
        at[0] = at[1] = 0
        return run(r, None, w, None, *last)
    return call, lambda k: None if k else C.string_at(buf, at[1])


def child(path, op, data, want, threads, kb):
    signal.alarm(60)
    lib = C.CDLL(path)
    call, result = caller(lib, op, data, threads)
    with open('/proc/self/status') as f:
        have = int([x for x in f if x.startswith('VmSize')][0].split()[1])
    resource.setrlimit(AS, ((have + kb) * 1024, NONE))
    k = call()
    resource.setrlimit(AS, (NONE, NONE))
    got = result(k)
    if got is not None and got != want:
        # the filter leaves a file as it is when there is no memory to code it
        if op != 'filter':
            return WRONG
        back, res = caller(lib, 'unfilter', got, threads)
        if res(back()) != data_of(want):
            return WRONG
    if result(call()) != want:
        return AFTER
    return FAILED + k if k else 0


def one(job):
    for _ in range(3):
        pid = os.spawnv(os.P_NOWAIT, sys.executable, [sys.executable, os.path.abspath(__file__), '--child'] + [str(x) for x in job])
        s = os.waitpid(pid, 0)[1]
        code = -os.WTERMSIG(s) if os.WIFSIGNALED(s) else os.WEXITSTATUS(s)
        if code == 0 or code == FAILED + 3:
            break
    return job, code


def load(name):
    with open(name, 'rb') as f:
        return f.read()


if len(sys.argv) > 1 and sys.argv[1] == '--child':
    path, name, op, threads, kb = sys.argv[2:]
    streams = {'compress': ('', '.st'), 'decompress': ('.st', ''), 'filter': ('', '.sf'), 'unfilter': ('.sf', '')}
    src, dst = streams[op]
    data_of = lambda _: load(name)
    code = 90
    try:
        code = child(path, op, load(name + src), load(name + dst), int(threads), int(kb))
    finally:
        os._exit(code)

if len(sys.argv) < 6:
    sys.exit(__doc__)
path = os.path.abspath(sys.argv[1])
low, high, step = (int(x) for x in sys.argv[2:5])
jobs = []
lib = C.CDLL(path)
for name in sys.argv[5:]:
    for op, ext in ('compress', '.st'), ('filter', '.sf'):
        call, result = caller(lib, op, load(name), 4)
        got = result(call())
        if got is None:
            sys.exit('FAIL: %s: %s without a limit' % (name, op))
        with open(name + ext, 'wb') as f:
            f.write(got)
    jobs += [(path, name, op, t, kb) for op in OPS for t in (1, 4) for kb in range(low, high + 1, step)]
bad, seen = 0, collections.defaultdict(collections.Counter)
with ThreadPoolExecutor(int(os.environ.get('JOBS', '4'))) as pool:
    for (_, name, op, t, kb), code in pool.map(one, jobs):
        ok = code == 0 or code == FAILED + 3
        seen[op, t][code] += 1
        if not ok:
            bad += 1
            if seen[op, t][code] <= 3:
                print('FAIL: %s, %s, %d threads, %d KB left: %s' % (os.path.basename(name), op, t, kb,
                      'wrong bytes' if code == WRONG else 'the next call, with memory, fails' if code == AFTER
                      else 'ended by signal %d' % -code if code < 0
                      else 'error %d' % (code - FAILED) if FAILED < code < 90 else 'ended with %d' % code))
for (op, t), c in seen.items():
    if op != 'filter' and not c[FAILED + 3]:
        bad += 1
        print('FAIL: %s: the limits test nothing' % op)
print('low memory, level %d: %d calls, %d had enough, %d failures' % (LEVEL, len(jobs), sum(c[0] for c in seen.values()), bad))
sys.exit(bad > 0)
