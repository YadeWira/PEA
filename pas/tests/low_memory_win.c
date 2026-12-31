/* libpea with little memory left, on Windows: a call may fail, with its
   error, but never end the host's process, damage its heap, hang or give
   wrong bytes, and the next call, with memory again, works. From PJA's test
   of the same name; here the 7-Zip filter is tried too.

       low_memory_win <pea.dll> <file> <threads> <from KB> <to KB> <step KB>

   The file goes through pea_compress, pea_decompress, pea_filter_encode and
   pea_filter_decode once for each limit, in a process of its own that puts
   itself in a job object: it may commit so many KB more than it has. After
   the call, HeapValidate on the process heap, which is the library's too;
   then the same call without the limit. A process that ends with 226 is
   tried again, up to three times: another thread took the memory a new one
   needed to start, a gap FreePascal leaves (peareserve; PZA saw it in 4 of
   3216 calls). Writes <file>.st and <file>.sf (the
   two streams). LEVEL=1 in the environment tries the fast level. Built
   with MinGW:
       gcc -O1 -static low_memory_win.c -lpsapi */
#define _WIN32_WINNT 0x0601
#define PSAPI_VERSION 1
#include <windows.h>
#include <psapi.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { OK, FAILED = 10, HEAP = 80, WRONG, AFTER, HANG, BROKEN = 90, PAR = 4 };
enum { COMPRESS, DECOMPRESS, FILTER, UNFILTER, OPS };
static const char *opName[OPS] = { "compress", "decompress", "filter", "unfilter" };

typedef ptrdiff_t (__cdecl *read_fn)(void *, void *, size_t);
typedef int (__cdecl *write_fn)(void *, const void *, size_t);
static int (__cdecl *pea_compress)(const void *, size_t, void **, size_t *, int, int);
static int (__cdecl *pea_decompress)(const void *, size_t, void **, size_t *, size_t, int);
static void (__cdecl *pea_free)(void *);
static int (__cdecl *pea_encode)(read_fn, void *, write_fn, void *, int, int);
static int (__cdecl *pea_decode)(read_fn, void *, write_fn, void *, int);
static int threads, level;
static unsigned char *in, *st, *sf, *room;
static size_t inSize, stSize, sfSize, roomSize;

typedef struct { unsigned char *p; size_t n, at; } mem;

static ptrdiff_t __cdecl rd(void *ctx, void *buf, size_t size) {
  mem *m = ctx;
  if (size > m->n - m->at) size = m->n - m->at;
  memcpy(buf, m->p + m->at, size); m->at += size;
  return size;
}

static int __cdecl wr(void *ctx, const void *buf, size_t size) {
  mem *m = ctx;
  if (size > m->n - m->at) return -1;
  memcpy(m->p + m->at, buf, size); m->at += size;
  return 0;
}

static unsigned char *whole(const char *name, size_t *size) {
  FILE *f = fopen(name, "rb");
  if (!f) { fprintf(stderr, "%s: not opened\n", name); exit(BROKEN); }
  fseek(f, 0, SEEK_END); *size = ftell(f); rewind(f);
  unsigned char *b = malloc(*size + 1);
  if (!b || fread(b, 1, *size, f) != *size) exit(BROKEN);
  fclose(f);
  return b;
}

static void load(const char *dll) {
  HMODULE h = LoadLibraryA(dll);
  if (!h) { fprintf(stderr, "%s: not loaded, error %lu\n", dll, GetLastError()); exit(BROKEN); }
  pea_compress = (void *)GetProcAddress(h, "pea_compress_level");
  pea_decompress = (void *)GetProcAddress(h, "pea_decompress");
  pea_free = (void *)GetProcAddress(h, "pea_free");
  pea_encode = (void *)GetProcAddress(h, "pea_filter_encode_level");
  pea_decode = (void *)GetProcAddress(h, "pea_filter_decode");
  if (!pea_compress || !pea_decompress || !pea_free || !pea_encode || !pea_decode) exit(BROKEN);
}

/* 0, or the library's error; the first two's buffer is the caller's to free */
static int call(int op, void **out, size_t *size) {
  if (op == COMPRESS) return pea_compress(in, inSize, out, size, threads, level);
  if (op == DECOMPRESS) return pea_decompress(st, stSize, out, size, 0, threads);
  mem r = { op == FILTER ? in : sf, op == FILTER ? inSize : sfSize, 0 }, w = { room, roomSize, 0 };
  int e = op == FILTER ? pea_encode(rd, &r, wr, &w, threads, level) : pea_decode(rd, &r, wr, &w, threads);
  *out = room; *size = w.at;
  return e;
}

/* without the limit. The filter may keep an executable as it is when there
   is no memory to code it: its stream only has to give the file back */
static int right(int op, const void *out, size_t size) {
  if (op == COMPRESS) return size == stSize && !memcmp(out, st, size);
  if (op != FILTER) return size == inSize && !memcmp(out, in, size);
  mem r = { (unsigned char *)out, size, 0 }, w = { malloc(inSize + 1), inSize, 0 };
  int e = pea_decode(rd, &r, wr, &w, threads);
  int ok = !e && w.at == inSize && !memcmp(w.p, in, inSize);
  free(w.p);
  return ok;
}

/* room for kb more than the process has now; below 0, no limit */
static void limit(HANDLE job, long kb) {
  static JOBOBJECT_EXTENDED_LIMIT_INFORMATION l;
  l.BasicLimitInformation.LimitFlags = kb < 0 ? 0 : JOB_OBJECT_LIMIT_PROCESS_MEMORY;
  if (kb >= 0) {
    PROCESS_MEMORY_COUNTERS m;
    GetProcessMemoryInfo(GetCurrentProcess(), &m, sizeof m);
    l.ProcessMemoryLimit = m.PagefileUsage + (size_t)kb * 1024;
  }
  if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &l, sizeof l)) ExitProcess(BROKEN);
}

static int child(const char *dll, int op, long kb) {
  void *out = NULL; size_t size = 0;
  HANDLE job = CreateJobObjectA(NULL, NULL);
  if (!AssignProcessToJobObject(job, GetCurrentProcess())) return BROKEN;
  load(dll);
  limit(job, kb);
  int r = call(op, &out, &size);
  limit(job, -1);
  if (!HeapValidate(GetProcessHeap(), 0, NULL)) return HEAP;
  int code = r ? FAILED + (r < 50 ? r : 50) : right(op, out, size) ? OK : WRONG;
  if (!r && op < FILTER) pea_free(out);
  if (code != WRONG && (call(op, &out, &size) || !right(op, out, size))) return AFTER;
  if (!HeapValidate(GetProcessHeap(), 0, NULL)) return HEAP;
  return code;
}

static int save(const char *name, const void *p, size_t n) {
  FILE *f = fopen(name, "wb");
  return f && fwrite(p, 1, n, f) == n && !fclose(f);
}

/* the call in a process of its own; 0 when Windows gives none */
static int start(PROCESS_INFORMATION *p, char **argv, long kb, int op) {
  char line[2000]; STARTUPINFOA si = { sizeof si };
  snprintf(line, sizeof line, "\"%s\" \"%s\" \"%s\" %d %ld 0 0 %d", argv[0], argv[1], argv[2], threads, kb, op);
  /* out of a job this process may be in: before Windows 8 a process has one */
  return CreateProcessA(NULL, line, NULL, NULL, FALSE, CREATE_BREAKAWAY_FROM_JOB, NULL, NULL, &si, p) ||
         CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, p);
}

static DWORD ended(PROCESS_INFORMATION *p) {
  DWORD code;
  if (WaitForSingleObject(p->hProcess, 60000)) {
    TerminateProcess(p->hProcess, HANG);
    WaitForSingleObject(p->hProcess, 5000);
  }
  GetExitCodeProcess(p->hProcess, &code);
  CloseHandle(p->hProcess); CloseHandle(p->hThread);
  return code;
}

int main(int argc, char **argv) {
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
  if (argc < 7) { fprintf(stderr, "low_memory_win <pea.dll> <file> <threads> <from KB> <to KB> <step KB>\n"); return 2; }
  const char *dll = argv[1], *file = argv[2];
  char name[600], namf[600]; void *out = NULL; size_t size = 0;
  threads = atoi(argv[3]);
  level = getenv("LEVEL") ? atoi(getenv("LEVEL")) : 2;
  snprintf(name, sizeof name, "%s.st", file);
  snprintf(namf, sizeof namf, "%s.sf", file);
  in = whole(file, &inSize);
  roomSize = 2 * inSize + 65536; room = malloc(roomSize); memset(room, 1, roomSize);
  if (argc > 7) {
    st = whole(name, &stSize);
    sf = whole(namf, &sfSize);
    /* not exit: what the library does at the end is not the test */
    TerminateProcess(GetCurrentProcess(), child(dll, atoi(argv[7]), atol(argv[4])));
  }
  load(dll);
  if (call(COMPRESS, &out, &size)) { printf("FAIL: %s is not taken\n", file); return 1; }
  if (!save(name, out, size)) return BROKEN;
  if (call(FILTER, &out, &size) || !save(namf, out, size)) { printf("FAIL: %s, filter\n", file); return 1; }

  long from = atol(argv[4]), to = atol(argv[5]), step = atol(argv[6]);
  int calls = 0, fitted = 0, bad = 0, gaps = 0;
  for (int op = 0; op < OPS; op++) {
    int calls0 = calls, failed0 = 0, shown = 0, not3 = 0; DWORD t0 = GetTickCount();
    for (long kb = from; kb <= to;) {
      PROCESS_INFORMATION p[PAR]; long at[PAR]; int n = 0;
      for (; n < PAR && kb <= to; n++, kb += step) {
        at[n] = kb;
        if (!start(&p[n], argv, kb, op)) {
          printf("FAIL: no process, error %lu\n", GetLastError()); return 1;
        }
      }
      for (int i = 0; i < n; i++) {
        DWORD code = ended(&p[i]);
        for (int again = 0; code == 226 && again < 2 && start(&p[i], argv, at[i], op); again++) {
          gaps++;
          code = ended(&p[i]);
        }
        calls++;
        if (code == OK) { fitted++; continue; }
        failed0++;
        if (code == FAILED + 3) continue;                         /* PEA_E_MEMORY */
        if (code > FAILED && code < HEAP) { not3++; continue; }
        bad++;
        if (shown++ >= 12) continue;
        printf("FAIL: %s, %s, %d threads, %ld KB left: ", file, opName[op], threads, at[i]);
        if (code == HEAP) printf("the heap is damaged\n");
        else if (code == WRONG) printf("wrong bytes\n");
        else if (code == AFTER) printf("the next call, with memory, fails\n");
        else if (code == HANG) printf("not done in 60 s\n");
        else printf("the process ended with %lx\n", code);
      }
    }
    printf("  %s: %d calls, %d without enough memory (%d with another error), %d failures, %.1f s\n",
           opName[op], calls - calls0, failed0, not3, shown, (GetTickCount() - t0) / 1000.0);
    /* a good file must not be called damaged */
    if (not3 && (op == DECOMPRESS || op == UNFILTER)) { bad++; printf("FAIL: %s: not PEA_E_MEMORY\n", opName[op]); }
    /* the filter keeps the file as it is and does not fail */
    if (!failed0 && op != FILTER) { bad++; printf("FAIL: %s: the limits test nothing\n", opName[op]); }
    fflush(stdout);
  }
  printf("low memory: %s, level %d, %d threads: %d calls, %d had enough, %d tried again, %d failures\n",
         file, level, threads, calls, fitted, gaps, bad);
  return bad > 0;
}
