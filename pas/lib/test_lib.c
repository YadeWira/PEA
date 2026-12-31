/* libpea's test, in C against pea.h, the way an archiver uses it (from
   POA's pas/lib/test_lib.c, itself from PPA's and PJA's):

     test_lib FILE...

   Each file through pea_compress and pea_decompress (a file PEA would only
   store must say so, PEA_E_NOT_TAKEN, and nothing else may fail), the
   same bytes on 1 and 2 threads; a damaged .pea refused. What a newer PEA
   would write (a .pea format, a filter version or record) must give
   PEA_E_VERSION. Several threads compressing at once must give the same
   bytes. Executables made here from nothing (a PE32+, a big-endian ELF32,
   a Mach-O 64), so that every platform tests every kind: each found by the
   filter between other bytes, with the extent its headers give, and its
   overlay left outside; their headers damaged 60 ways each, and the
   filter must still give the stream back. Then every file put together
   into one stream with bytes around them (and false signatures), through
   the filter in read sizes of 1 byte to 1 MiB, and back: the same bytes,
   every time. A damaged filter stream must give an error or other bytes,
   never a crash. Prints a line per check that fails and "N checks, M
   failures" at the end. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "pea.h"
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

static int checks, failures;
/* the files the damage tests decode many times over: at most this size */
enum { SMALL = 64 << 10 };
static void check(int ok, const char *what, const char *name) {
  checks++;
  if (!ok) { failures++; printf("  FAIL  %s %s\n", what, name); }
}

typedef struct { const unsigned char *d; size_t n, p, step; } src_t;
typedef struct { unsigned char *d; size_t n, cap; } dst_t;

static ptrdiff_t rd(void *ctx, void *buf, size_t size) {
  src_t *s = ctx;
  size_t k = s->n - s->p;
  if (k > size) k = size;
  if (k > s->step) k = s->step;
  memcpy(buf, s->d + s->p, k);
  s->p += k;
  return (ptrdiff_t)k;
}
static int wr(void *ctx, const void *buf, size_t size) {
  dst_t *d = ctx;
  if (d->n + size > d->cap) {
    d->cap = (d->n + size) * 2 + 4096;
    d->d = realloc(d->d, d->cap);
    if (!d->d) return -1;
  }
  memcpy(d->d + d->n, buf, size);
  d->n += size;
  return 0;
}

static unsigned char *slurp(const char *name, size_t *n) {
  FILE *f = fopen(name, "rb");
  if (!f) return 0;
  fseek(f, 0, SEEK_END);
  long k = ftell(f);
  fseek(f, 0, SEEK_SET);
  unsigned char *d = malloc(k > 0 ? (size_t)k : 1);
  *n = fread(d, 1, (size_t)k, f);
  fclose(f);
  return d;
}

/* a filter stream through the decoder: its result */
static int filter_result(const unsigned char *a, size_t an) {
  src_t ia = {a, an, 0, 4096};
  dst_t o = {0};
  int r = pea_filter_decode(rd, &ia, wr, &o, 1);
  free(o.d);
  return r;
}

/* d through the filter and back: 1 when the same bytes come back; *enc
   (when not null) gets the filter's stream */
static int filter_round(const unsigned char *d, size_t n, size_t step, int threads, dst_t *enc) {
  src_t in = {d, n, 0, step};
  dst_t e = {0}, b = {0};
  int ok = pea_filter_encode(rd, &in, wr, &e, threads) == PEA_OK;
  if (ok) {
    src_t in2 = {e.d, e.n, 0, step};
    ok = pea_filter_decode(rd, &in2, wr, &b, threads) == PEA_OK && b.n == n && (n == 0 || memcmp(b.d, d, n) == 0);
  }
  free(b.d);
  if (enc) *enc = e; else free(e.d);
  return ok;
}

/* the records of a filter stream: how many files, and the raw bytes and the
   size of the first file; -1 when it does not parse */
static int records(const unsigned char *e, size_t n, size_t *raw_before, size_t *first_size) {
  size_t p = 5;
  int files = 0;
  *raw_before = 0; *first_size = 0;
  if (n < 6 || memcmp(e, "PEAF\1", 5) != 0) return -1;
  for (;;) {
    if (p >= n) return -1;
    int t = e[p++];
    if (t == 0xFF) return files;
    uint64_t v[2] = {0, 0};
    for (int k = 0; k < (t == 0 ? 1 : 2); k++) {
      for (int sh = 0;; sh += 7) {
        if (p >= n || sh > 56) return -1;
        v[k] |= (uint64_t)(e[p] & 0x7F) << sh;
        if (!(e[p++] & 0x80)) break;
      }
    }
    if (t == 0) {
      if (!files) *raw_before += (size_t)v[0];
      p += (size_t)v[0];
    } else if (t == 1) {
      if (!files) *first_size = (size_t)v[0];
      files++;
      p += (size_t)v[1];
    } else if (t == 2) {                           /* prepared: its padding too */
      if (!files) *first_size = (size_t)v[0];
      files++;
      if (p >= n || e[p] > 15) return -1;
      p += 1 + (size_t)e[p];
      if ((p & 15) || p > n) return -1;            /* where every one starts */
      p += (size_t)v[1];
    } else return -1;
  }
}

/* what a newer PEA wrote: PEA_E_VERSION, never PEA_E_DATA nor a crash. pea
   is a .pea (pea_compress's): its format byte is byte 4 */
static void versions(const unsigned char *pea, size_t pn) {
  unsigned char *p = malloc(pn);
  void *back = 0;
  size_t bn = 0;
  int bad = 0;
  memcpy(p, pea, pn);
  for (int v = 2; v < 256; v++) {
    p[4] = (unsigned char)v;
    bad += pea_decompress(p, pn, &back, &bn, 0, 1) != PEA_E_VERSION;
    pea_free(back); back = 0;
  }
  check(bad == 0, "a .pea of format 2 to 255: PEA_E_VERSION", "");
  p[4] = 0;
  check(pea_decompress(p, pn, &back, &bn, 0, 1) == PEA_E_DATA, "a .pea of format 0: PEA_E_DATA", "");
  pea_free(back);
  free(p);
  static const unsigned char f2[] = {'P', 'E', 'A', 'F', 2, 0xFF}, f1end[] = {'P', 'E', 'A', 'F', 1, 0xFF},
    f1cut[] = {'P', 'E', 'A', 'F', 1};
  check(filter_result(f2, sizeof f2) == PEA_E_VERSION, "filter version 2: PEA_E_VERSION", "");
  check(filter_result(f1end, sizeof f1end) == PEA_OK, "filter version 1, empty", "");
  check(filter_result(f1cut, sizeof f1cut) == PEA_E_DATA, "filter version 1 cut short: PEA_E_DATA", "");
  bad = 0;
  for (int t = 0x03; t < 0xFF; t++) {
    /* a raw record first, then the unknown one */
    unsigned char s1[] = {'P', 'E', 'A', 'F', 1, 0x00, 0x01, 'x', (unsigned char)t, 0x01, 0x01, 0xFF};
    bad += filter_result(s1, sizeof s1) != PEA_E_VERSION;
  }
  check(bad == 0, "filter records 03 to FE: PEA_E_VERSION", "");
  bad = 0;
  for (int v = 2; v < 256; v++) {
    /* a file of 100 bytes whose .pea (30 bytes, a header alone) is of format v */
    unsigned char s1[5 + 3 + 30 + 1] = {'P', 'E', 'A', 'F', 1, 0x01, 100, 30, 'P', 'E', 'A', 0x1A, (unsigned char)v, 0, 100};
    s1[sizeof s1 - 1] = 0xFF;
    bad += filter_result(s1, sizeof s1) != PEA_E_VERSION;
  }
  check(bad == 0, "a filter record whose .pea is of format 2 to 255: PEA_E_VERSION", "");
  printf("what a newer PEA wrote: PEA_E_VERSION (.pea format, filter version and records)\n");
}

/* the levels: PEA_LEVEL_DEFAULT is pea_compress's and pea_filter_encode's
   bytes, PEA_LEVEL_FAST others that come back, the same on 1 and 4
   threads; any other level refused */
static void levels(const unsigned char *d, size_t n, const void *want, size_t wn, const char *name) {
  void *p = 0, *q = 0, *back = 0;
  size_t pn = 0, qn = 0, bn = 0;
  check(pea_compress_level(d, n, &p, &pn, 1, PEA_LEVEL_DEFAULT) == PEA_OK && pn == wn && !memcmp(p, want, wn),
        "the default level: pea_compress's bytes", name);
  pea_free(p); p = 0;
  int r = pea_compress_level(d, n, &p, &pn, 1, PEA_LEVEL_FAST);
  check(r == PEA_OK || r == PEA_E_NOT_TAKEN, "the fast level", name);
  if (r == PEA_OK) {
    check(pn < n && !(pn == wn && !memcmp(p, want, wn)), "the fast level: smaller, and not the default's bytes", name);
    check(pea_compress_level(d, n, &q, &qn, 4, PEA_LEVEL_FAST) == PEA_OK && qn == pn && !memcmp(p, q, pn),
          "the fast level: the same bytes on 4 threads", name);
    check(pea_decompress(p, pn, &back, &bn, 0, 2) == PEA_OK && bn == n && !memcmp(back, d, n),
          "the fast level: back", name);
    pea_free(back); pea_free(q);
    printf("%s: fast %zu bytes, default %zu\n", name, pn, wn);
  }
  pea_free(p); p = 0; back = 0;
  /* prepared: larger than the file, back, the same on 4 threads */
  check(pea_compress_level(d, n, &p, &pn, 1, PEA_LEVEL_PREPARE) == PEA_OK && pn > wn, "prepared", name);
  q = 0;
  check(pea_compress_level(d, n, &q, &qn, 4, PEA_LEVEL_PREPARE) == PEA_OK && qn == pn && !memcmp(p, q, pn),
        "prepared: the same bytes on 4 threads", name);
  check(pea_decompress(p, pn, &back, &bn, 0, 2) == PEA_OK && bn == n && !memcmp(back, d, n), "prepared: back", name);
  pea_free(back); pea_free(q);
  if (p && n <= SMALL) {                           /* damage: caught by the hash, or refused */
    int taken = 0;
    for (size_t k = 0; k < pn; k += pn / 40 + 1) {
      ((unsigned char *)p)[k] ^= 0x55;
      back = 0;
      taken += pea_decompress(p, pn, &back, &bn, 0, 1) == PEA_OK;
      pea_free(back);
      ((unsigned char *)p)[k] ^= 0x55;
    }
    check(!taken, "prepared, damaged: refused", name);
  }
  pea_free(p);
  static const int bad[] = {-1, -100, 3, 100};
  for (int k = 0; k < 4; k++) {
    src_t in = {d, n, 0, 4096};
    dst_t e = {0};
    p = (void *)1; pn = 1;
    check(pea_compress_level(d, n, &p, &pn, 1, bad[k]) == PEA_E_ARG && !p && !pn, "another level: PEA_E_ARG", name);
    check(pea_filter_encode_level(rd, &in, wr, &e, 1, bad[k]) == PEA_E_ARG && !e.n, "filter, another level: PEA_E_ARG", name);
    free(e.d);
  }
}

/* the filter at the fast level: back, the same on 1 and 4 threads, and the
   default level is pea_filter_encode's stream */
static void filter_levels(const unsigned char *d, size_t n) {
  dst_t e[6] = {{0}}, b = {0};
  static const int th[] = {1, 4, 2, 2, 1, 4},
    lv[] = {PEA_LEVEL_FAST, PEA_LEVEL_FAST, PEA_LEVEL_DEFAULT, -1, PEA_LEVEL_PREPARE, PEA_LEVEL_PREPARE};
  for (int k = 0; k < 6; k++) {
    src_t in = {d, n, 0, 4096};
    int r = lv[k] >= 0 ? pea_filter_encode_level(rd, &in, wr, &e[k], th[k], lv[k]) : pea_filter_encode(rd, &in, wr, &e[k], th[k]);
    check(r == PEA_OK, "filter at a level", "");
  }
  check(e[0].n == e[1].n && !memcmp(e[0].d, e[1].d, e[0].n), "filter, fast: the same stream on 1 and 4 threads", "");
  check(e[2].n == e[3].n && !memcmp(e[2].d, e[3].d, e[2].n), "filter, default level: pea_filter_encode's stream", "");
  src_t in = {e[0].d, e[0].n, 0, 1000};
  check(pea_filter_decode(rd, &in, wr, &b, 3) == PEA_OK && b.n == n && !memcmp(b.d, d, n), "filter, fast: back", "");
  size_t before, first;
  int f1 = records(e[0].d, e[0].n, &before, &first);
  if (f1 > 0) check(e[0].n < n && !(e[0].n == e[2].n && !memcmp(e[0].d, e[2].d, e[0].n)), "filter, fast: smaller, another stream", "");
  check(e[4].n == e[5].n && !memcmp(e[4].d, e[5].d, e[4].n), "filter, prepared: the same stream on 1 and 4 threads", "");
  src_t in2 = {e[4].d, e[4].n, 0, 1000};
  free(b.d); memset(&b, 0, sizeof b);
  check(pea_filter_decode(rd, &in2, wr, &b, 3) == PEA_OK && b.n == n && !memcmp(b.d, d, n), "filter, prepared: back", "");
  int f0 = records(e[4].d, e[4].n, &before, &first);
  check(f0 >= f1, "filter, prepared: every file, and what follows them", "");
  printf("filter: %zu -> %zu bytes fast, %zu default, %zu prepared (%d files)\n", n, e[0].n, e[2].n, e[4].n, f0);
  for (int k = 0; k < 6; k++) free(e[k].d);
  free(b.d);
}

/* ---------- threads ---------- */

typedef struct { const unsigned char *d; size_t n; void *out; size_t on; int r, level; } work_t;

#ifdef _WIN32
static DWORD WINAPI worker(LPVOID arg) {
  work_t *w = arg;
  w->r = pea_compress_level(w->d, w->n, &w->out, &w->on, 1, w->level ? w->level : PEA_LEVEL_DEFAULT);
  return 0;
}
static void run_threads(work_t *w, int n) {
  HANDLE h[16];
  for (int k = 0; k < n; k++) h[k] = CreateThread(NULL, 0, worker, &w[k], 0, NULL);
  for (int k = 0; k < n; k++) { WaitForSingleObject(h[k], INFINITE); CloseHandle(h[k]); }
}
#else
static void *worker(void *arg) {
  work_t *w = arg;
  w->r = pea_compress_level(w->d, w->n, &w->out, &w->on, 1, w->level ? w->level : PEA_LEVEL_DEFAULT);
  return 0;
}
static void run_threads(work_t *w, int n) {
  pthread_t t[16];
  for (int k = 0; k < n; k++) pthread_create(&t[k], NULL, worker, &w[k]);
  for (int k = 0; k < n; k++) pthread_join(t[k], NULL);
}
#endif

/* both levels at once on 8 threads: each keeps to its own */
static void mixed_levels(const unsigned char *d, size_t n, const void *want, size_t wn, const char *name) {
  work_t w[8];
  void *f = 0;
  size_t fn = 0;
  int bad = 0, r = pea_compress_level(d, n, &f, &fn, 1, PEA_LEVEL_FAST);
  memset(w, 0, sizeof w);
  for (int k = 0; k < 8; k++) { w[k].d = d; w[k].n = n; w[k].level = k & 1 ? PEA_LEVEL_FAST : PEA_LEVEL_DEFAULT; }
  run_threads(w, 8);
  for (int k = 0; k < 8; k++) {
    if (k & 1) bad += w[k].r != r || (r == PEA_OK && (w[k].on != fn || memcmp(w[k].out, f, fn)));
    else bad += w[k].r != PEA_OK || w[k].on != wn || memcmp(w[k].out, want, wn);
    pea_free(w[k].out);
  }
  check(bad == 0, "both levels at once on 8 threads: each its own bytes", name);
  pea_free(f);
}

/* the same file from 4 threads at once, 2 rounds, then 8 threads one after
   another: the same bytes as on the main thread, every time */
static void threads_test(const unsigned char *d, size_t n, const void *want, size_t wn, const char *name) {
  work_t w[16];
  memset(w, 0, sizeof w);
  int bad = 0;
  for (int round = 0; round < 2; round++) {
    for (int k = 0; k < 4; k++) { w[k].d = d; w[k].n = n; w[k].out = 0; w[k].on = 0; w[k].r = -1; }
    run_threads(w, 4);
    for (int k = 0; k < 4; k++) {
      bad += w[k].r != PEA_OK || w[k].on != wn || memcmp(w[k].out, want, wn) != 0;
      pea_free(w[k].out);
    }
  }
  check(bad == 0, "4 threads at once: the same bytes", name);
  for (int k = 0; k < 8; k++) {
    w[0].d = d; w[0].n = n; w[0].out = 0; w[0].on = 0; w[0].r = -1;
    run_threads(w, 1);
    bad += w[0].r != PEA_OK || w[0].on != wn || memcmp(w[0].out, want, wn) != 0;
    pea_free(w[0].out);
  }
  check(bad == 0, "8 short-lived threads: the same bytes", name);
  printf("threads (%s): 4 at once, 2 rounds, and 8 one after another: %s\n", name, bad ? "FAILED" : "the same bytes");
}

/* ---------- executables made from nothing ---------- */

static void le16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void le32(unsigned char *p, uint32_t v) { le16(p, v); le16(p + 2, v >> 16); }
static void le64(unsigned char *p, uint64_t v) { le32(p, (uint32_t)v); le32(p + 4, (uint32_t)(v >> 32)); }
static void be16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static void be32(unsigned char *p, uint32_t v) { be16(p, v >> 16); be16(p + 2, v); }

/* code-like bytes: x86 calls and moves with small changes, which the model
   squeezes well */
static void fill_code(unsigned char *p, size_t n, unsigned seed) {
  static const unsigned char ops[] = {0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x89, 0x7D, 0xFC,
                                      0x8B, 0x45, 0xFC, 0xE8, 0x10, 0x00, 0x00, 0x00, 0xC9, 0xC3, 0x90};
  for (size_t k = 0; k < n; k++) {
    p[k] = ops[k % sizeof ops];
    if (k % 97 == 15) { seed = seed * 1103515245u + 12345u; p[k] = (unsigned char)(seed ^ (seed >> 16)); }
  }
}

/* the executable, its size; *extent: the bytes its headers name (the rest,
   an overlay, the filter must leave outside) */
static unsigned char *make_pe(size_t *n, size_t *extent) {
  size_t ext = 0x1500, size = ext + 300;
  unsigned char *p = calloc(size, 1);
  p[0] = 'M'; p[1] = 'Z';
  le32(p + 0x3C, 0x80);
  memcpy(p + 0x80, "PE\0\0", 4);
  le16(p + 0x84, 0x8664);                     /* x86-64 */
  le16(p + 0x86, 1);                          /* one section */
  le16(p + 0x94, 240);                        /* SizeOfOptionalHeader */
  le16(p + 0x96, 0x22);
  unsigned char *o = p + 0x98;
  le16(o, 0x20B);                             /* PE32+ */
  le32(o + 32, 0x1000); le32(o + 36, 0x200);  /* section and file alignment */
  le32(o + 56, 0x3000); le32(o + 60, 0x400);  /* SizeOfImage, SizeOfHeaders */
  le32(o + 108, 16);                          /* NumberOfRvaAndSizes */
  le32(o + 112 + 32, 0x1400); le32(o + 112 + 36, 0x100);   /* certificates */
  unsigned char *s = o + 240;
  memcpy(s, ".text", 5);
  le32(s + 8, 0x1000); le32(s + 12, 0x1000); le32(s + 16, 0x1000); le32(s + 20, 0x400);
  fill_code(p + 0x400, 0x1000, 7);
  for (size_t k = 0x1400; k < 0x1500; k++) p[k] = (unsigned char)(k * 13);
  for (size_t k = ext; k < size; k++) p[k] = (unsigned char)('a' + k % 26);
  *n = size; *extent = ext;
  return p;
}

static unsigned char *make_elf(size_t *n, size_t *extent) {
  size_t ext = 0x1000 + 3 * 40, size = ext + 200;
  unsigned char *p = calloc(size, 1);
  memcpy(p, "\177ELF\1\2\1", 7);              /* 32 bits, big-endian */
  be16(p + 16, 2); be16(p + 18, 8); be32(p + 20, 1);         /* EXEC, MIPS */
  be32(p + 28, 52); be32(p + 32, 0x1000);                    /* e_phoff, e_shoff */
  be16(p + 40, 52); be16(p + 42, 32); be16(p + 44, 1); be16(p + 46, 40); be16(p + 48, 3);
  be32(p + 52, 1); be32(p + 52 + 4, 0); be32(p + 52 + 16, 0x1000);   /* PT_LOAD, the whole of it */
  unsigned char *sh = p + 0x1000;
  be32(sh + 40 + 4, 1); be32(sh + 40 + 16, 0x100); be32(sh + 40 + 20, 0xF00);   /* PROGBITS */
  be32(sh + 80 + 4, 8); be32(sh + 80 + 16, 0x1000); be32(sh + 80 + 20, 0x100000); /* NOBITS: no bytes */
  fill_code(p + 0x100, 0xF00, 11);
  for (size_t k = ext; k < size; k++) p[k] = (unsigned char)('A' + k % 26);
  *n = size; *extent = ext;
  return p;
}

static unsigned char *make_macho(size_t *n, size_t *extent) {
  size_t ext = 0x1200, size = ext + 100;
  unsigned char *p = calloc(size, 1);
  le32(p, 0xFEEDFACFu); le32(p + 4, 0x01000007); le32(p + 8, 3);
  le32(p + 12, 2); le32(p + 16, 2); le32(p + 20, 72 + 16);   /* EXECUTE, 2 commands */
  unsigned char *c = p + 32;
  le32(c, 0x19); le32(c + 4, 72); memcpy(c + 8, "__TEXT", 6);
  le64(c + 32, 0x1000); le64(c + 40, 0); le64(c + 48, 0x1000);
  c += 72;
  le32(c, 0x1D); le32(c + 4, 16); le32(c + 8, 0x1000); le32(c + 12, 0x200);   /* LC_CODE_SIGNATURE */
  fill_code(p + 0x200, 0xE00, 5);
  for (size_t k = 0x1000; k < 0x1200; k++) p[k] = (unsigned char)(k * 7);
  for (size_t k = ext; k < size; k++) p[k] = (unsigned char)('0' + k % 10);
  *n = size; *extent = ext;
  return p;
}

/* one made executable: compressed alone, found by the filter between other
   bytes with its extent, and its headers damaged many ways */
static void made(const char *name, unsigned char *x, size_t n, size_t extent) {
  void *p = 0, *back = 0;
  size_t pn = 0, bn = 0;
  int r = pea_compress(x, extent, &p, &pn, 1);
  check(r == PEA_OK && pn < extent, "pea_compress of a made executable", name);
  if (r == PEA_OK) {
    r = pea_decompress(p, pn, &back, &bn, 0, 1);
    check(r == PEA_OK && bn == extent && memcmp(back, x, extent) == 0, "its .pea back", name);
    pea_free(back);
  }
  pea_free(p);
  /* 500 bytes, the executable and its overlay, 100 bytes */
  size_t tn = 500 + n + 100;
  unsigned char *t = malloc(tn);
  unsigned seed = 99;
  for (size_t k = 0; k < tn; k++) { seed = seed * 1103515245u + 12345u; t[k] = (unsigned char)(seed ^ (seed >> 20)); }
  memcpy(t + 500, x, n);
  dst_t e = {0};
  check(filter_round(t, tn, 1 << 20, 2, &e), "filter round trip around a made executable", name);
  size_t before, first;
  int files = records(e.d, e.n, &before, &first);
  check(files == 1 && before == 500 && first == extent, "the filter takes it with the extent of its headers", name);
  printf("%s: %zu bytes (an overlay of %zu after them): the filter took %d file of %zu after %zu raw bytes\n",
         name, extent, n - extent, files, first, before);
  free(e.d);
  /* damaged headers: a byte of the first 0x200 changed, 60 ways, and the
     executable cut short at 8 places; the stream comes back every time */
  int bad = 0, taken = 0;
  for (int k = 0; k < 60; k++) {
    unsigned char *y = malloc(n);
    memcpy(y, x, n);
    seed = seed * 1103515245u + 12345u;
    y[(seed >> 8) % 0x200] ^= (unsigned char)(1 + (seed >> 24) % 255);
    if (k % 3 == 0) { seed = seed * 1103515245u + 12345u; y[(seed >> 8) % 0x200] = (unsigned char)(seed >> 16); }
    dst_t f = {0};
    bad += !filter_round(y, n, 4096, 1, &f);
    taken += records(f.d, f.n, &before, &first) > 0;
    free(f.d);
    free(y);
  }
  for (size_t cut = 1; cut < n; cut += n / 8 + 1) bad += !filter_round(x, cut, 1000, 1, 0);
  check(bad == 0, "damaged or cut executables: the stream back", name);
  printf("%s, damaged 60 ways and cut at 8 places: %s (%d of the damaged still taken)\n",
         name, bad ? "NOT back" : "back every time", taken);
  free(t);
}

/* an ELF file as UPX leaves it: its mark near the start, and past what the
   headers name packed bytes, its header and 4 bytes. The filter takes all
   of it; without a header that holds, or with another ELF file before it,
   what the headers name */
static void upx_elf(void) {
  size_t xn, ext, before, first;
  unsigned char *x = make_elf(&xn, &ext);
  size_t gap = 5000, whole = ext + gap + 36, n = whole + 300;
  unsigned char *t = malloc(n), *h = t + ext + gap;
  memcpy(t, x, ext);
  memcpy(t + 0x60, "UPX!", 4);
  fill_code(t + ext, gap, 17);
  for (size_t k = whole; k < n; k++) t[k] = (unsigned char)('a' + k % 26);
  memset(h, 0, 36);
  memcpy(h, "UPX!\15\26\16\12", 8);
  for (int k = 8; k < 31; k++) h[k] = (unsigned char)(k * 9);
  unsigned sum = 0;
  for (int k = 4; k < 31; k++) sum += h[k];
  h[31] = (unsigned char)(sum % 251);
  static const size_t steps[] = {1 << 20, 4096, 7, 1};
  dst_t e = {0}, f = {0};
  for (int k = 0; k < 4; k++) {
    dst_t g = {0};
    check(filter_round(t, n, steps[k], 1 + k, &g), "UPX's ELF: back", "");
    check(records(g.d, g.n, &before, &first) == 1 && first == whole, "UPX's ELF: taken with its tail", "");
    if (!k) e = g;
    else { check(g.n == e.n && !memcmp(g.d, e.d, e.n), "UPX's ELF: the same stream whatever the reads", ""); free(g.d); }
  }
  h[31] ^= 1;
  check(filter_round(t, n, 4096, 2, &f) && records(f.d, f.n, &before, &first) == 1 && first == ext, "UPX's ELF: a header that does not hold", "");
  free(f.d); memset(&f, 0, sizeof f);
  h[31] ^= 1;
  memcpy(t + ext + 100, "\177ELF", 4);
  check(filter_round(t, n, 4096, 2, &f) && records(f.d, f.n, &before, &first) == 1 && first == ext, "UPX's ELF: another file before the header", "");
  free(f.d); free(e.d); free(t); free(x);
}

/* an installer: an executable, then d, which holds deflate streams. Prepared,
   both are records; at the other levels d is raw. The same stream whatever
   the reads and the threads, and back; with every cut and some damage, no
   crash and never other bytes taken for good */
static void installer(const unsigned char *d, size_t n) {
  size_t xn, ext, before, first;
  unsigned char *x = make_pe(&xn, &ext), *t = malloc(ext + n);
  memcpy(t, x, ext); memcpy(t + ext, d, n);
  static const size_t steps[] = {1 << 20, 4096, 7, 1};
  dst_t e[4] = {{0}}, m = {0};
  for (int k = 0; k < 4; k++) {
    src_t in = {t, ext + n, 0, steps[k]};
    check(pea_filter_encode_level(rd, &in, wr, &e[k], 1 + k, PEA_LEVEL_PREPARE) == PEA_OK, "installer, prepared", "");
    check(e[k].n == e[0].n && !memcmp(e[k].d, e[0].d, e[0].n), "installer: the same stream whatever the reads", "");
    src_t in2 = {e[k].d, e[k].n, 0, steps[k]};
    dst_t b = {0};
    check(pea_filter_decode(rd, &in2, wr, &b, 1 + k) == PEA_OK && b.n == ext + n && !memcmp(b.d, t, b.n), "installer: back", "");
    free(b.d);
  }
  int files = records(e[0].d, e[0].n, &before, &first);
  check(files == 2 && before == 0 && first == ext, "installer: the executable and what follows it", "");
  check(filter_round(t, ext + n, 4096, 2, &m) && records(m.d, m.n, &before, &first) == 1, "installer, default level: only the executable", "");
  int wrong = 0;
  for (size_t k = 0; k < e[0].n; k += e[0].n / 100 + 1) {
    e[0].d[k] ^= 0x41;
    src_t in = {e[0].d, e[0].n, 0, 1 << 20};
    dst_t b = {0};
    if (pea_filter_decode(rd, &in, wr, &b, 2) == PEA_OK) wrong++;   /* no raw bytes here: all is hashed */
    free(b.d);
    e[0].d[k] ^= 0x41;
  }
  for (size_t cut = 0; cut < e[0].n; cut += e[0].n / 23 + 1) wrong += filter_result(e[0].d, cut) == PEA_OK;
  check(wrong == 0, "installer: damaged or cut, refused", "");
  printf("an installer: %zu bytes, prepared %zu, %d records\n", ext + n, e[0].n, files);
  for (int k = 0; k < 4; k++) free(e[k].d);
  free(m.d); free(t); free(x);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);   /* every line out at once, even if a check hangs */
  printf("%s\n", pea_version());
  unsigned char *all = 0, *sm = 0;
  size_t smn = 0, alln = 0, taken = 0, insum = 0, outsum = 0;
  unsigned seed = 1;
  int versioned = 0, threaded = 0, setup = 0;
  for (int a = 1; a < argc; a++) {
    size_t n;
    unsigned char *d = slurp(argv[a], &n);
    if (!d) { check(0, "read", argv[a]); continue; }
    if (strstr(argv[a], "setup.bin")) { installer(d, n); upx_elf(); setup = 1; }
    void *p = 0, *back = 0;
    size_t pn = 0, bn = 0;
    int r = pea_compress(d, n, &p, &pn, 2);
    check(r == PEA_OK || r == PEA_E_NOT_TAKEN, "compress", argv[a]);
    int took = r == PEA_OK;
    if (took) {
      check(pn < n && pn > 30 && !(((unsigned char *)p)[5] & 1), "a .pea, coded and smaller", argv[a]);
      if (!versioned) { versions(p, pn); versioned = 1; }
      void *p2 = 0;                                /* again, on one thread */
      size_t pn2 = 0;
      check(pea_compress(d, n, &p2, &pn2, 1) == PEA_OK && pn2 == pn && memcmp(p2, p, pn) == 0,
            "the same bytes on 1 thread", argv[a]);
      pea_free(p2);
      if (n < (1u << 20)) levels(d, n, p, pn, argv[a]);
      if (!threaded && n < (1u << 20)) { threads_test(d, n, p, pn, argv[a]); mixed_levels(d, n, p, pn, argv[a]); threaded = 1; }
      taken++; insum += n; outsum += pn;
      r = pea_decompress(p, pn, &back, &bn, 0, 2);
      check(r == PEA_OK && bn == n && memcmp(back, d, n) == 0, "decompress", argv[a]);
      pea_free(back); back = 0;
      r = pea_decompress(p, pn, &back, &bn, n - 1, 1);
      check(r == PEA_E_MEMORY, "decompress, max_size below the original: PEA_E_MEMORY", argv[a]);
      pea_free(back);
      int refused = 0, tries = 0;
      /* damage, on the small files only: each try decodes the whole file */
      for (size_t k = 0; n <= SMALL && k < pn; k += pn / 40 + 1) {   /* flipped bytes: caught */
        unsigned char *e = malloc(pn);
        memcpy(e, p, pn);
        e[k] ^= 0x55;
        back = 0;
        r = pea_decompress(e, pn, &back, &bn, 0, 1);
        refused += r != PEA_OK; tries++;
        pea_free(back);
        free(e);
      }
      check(refused == tries, "damaged .pea refused", argv[a]);
      for (size_t cut = 0; n <= SMALL && cut < pn; cut += pn / 5 + 1) {
        back = 0;
        check(pea_decompress(p, cut, &back, &bn, 0, 1) != PEA_OK, "cut .pea refused", argv[a]);
        pea_free(back);
      }
    }
    printf("%s: %zu bytes, %s\n", argv[a], n, took ? "a smaller .pea" : "not taken");
    pea_free(p);
    /* the stream: some bytes, false signatures, the file */
    size_t junk = (seed = seed * 1103515245u + 12345u) % 3000;
    all = realloc(all, alln + junk + n + 24);
    for (size_t k = 0; k < junk; k++) all[alln++] = (unsigned char)((seed >> (k % 24)) ^ k);
    static const unsigned char fake[24] = {'M', 'Z', 0, 0, 0x7F, 'E', 'L', 'F', 1, 1, 1, 0,
                                           0xCF, 0xFA, 0xED, 0xFE, 'M', 'Z', 'P', 'E', 0, 0, 0, 0};
    memcpy(all + alln, fake, sizeof fake); alln += sizeof fake;
    memcpy(all + alln, d, n); alln += n;
    if (n <= SMALL) {                              /* the small set, for the damage below */
      sm = realloc(sm, smn + junk + n + 24);
      memcpy(sm + smn, all + alln - n - 24 - junk, junk + 24 + n); smn += junk + 24 + n;
    }
    free(d);
  }
  printf("%zu of %d files taken: %zu -> %zu bytes as .pea\n", taken, argc - 1, insum, outsum);
  check(versioned, "a file PEA takes, for the version checks", "");
  check(setup, "setup.bin, for the installer's checks", "");
  check(threaded, "a file PEA takes, for the thread checks", "");
  {                                                /* null pointers: an error, not a crash */
    static const unsigned char some[8] = {'M', 'Z', 0, 0, 0, 0, 0, 0};
    void *p = 0;
    size_t pn = 0;
    check(pea_compress(some, 8, NULL, &pn, 1) == PEA_E_ARG, "compress, null out", "");
    check(pea_compress(some, 8, &p, NULL, 1) == PEA_E_ARG, "compress, null out_size", "");
    check(pea_compress(NULL, 8, &p, &pn, 1) == PEA_E_ARG, "compress, null in", "");
    check(pea_decompress(some, 8, NULL, &pn, 0, 1) == PEA_E_ARG, "decompress, null out", "");
    check(pea_decompress(some, 8, &p, NULL, 0, 1) == PEA_E_ARG, "decompress, null out_size", "");
    check(pea_decompress(some, 8, &p, &pn, 0, 1) == PEA_E_DATA, "decompress, not a .pea", "");
    check(pea_compress(NULL, 0, &p, &pn, 1) == PEA_E_NOT_TAKEN, "compress, nothing: not taken", "");
    check(pea_compress(some, 8, &p, &pn, 1) == PEA_E_NOT_TAKEN, "compress, 8 bytes: not taken", "");
    check(pea_filter_encode(NULL, NULL, NULL, NULL, 1) == PEA_E_ARG, "filter, null functions", "");
    check(pea_filter_decode(NULL, NULL, NULL, NULL, 1) == PEA_E_ARG, "filter decode, null functions", "");
  }
  {                                                /* executables made here */
    size_t n, ext;
    unsigned char *x;
    x = make_pe(&n, &ext); made("a made PE32+", x, n, ext); free(x);
    x = make_elf(&n, &ext); made("a made ELF32 (big-endian)", x, n, ext); free(x);
    x = make_macho(&n, &ext); made("a made Mach-O 64", x, n, ext); free(x);
  }
  filter_levels(all, alln);
  static const size_t steps[] = {1 << 20, 4096, 1000, 7, 1};
  dst_t enc = {0};
  for (unsigned s = 0; s < sizeof steps / sizeof steps[0]; s++) {
    if (steps[s] < 1000 && alln > (8u << 20)) continue;   /* byte by byte only on small sets */
    src_t in = {all, alln, 0, steps[s]};
    dst_t e = {0}, b = {0};
    int r = pea_filter_encode(rd, &in, wr, &e, 4);
    check(r == PEA_OK, "filter encode", "");
    src_t in2 = {e.d, e.n, 0, steps[s]};
    r = pea_filter_decode(rd, &in2, wr, &b, 4);
    check(r == PEA_OK && b.n == alln && memcmp(b.d, all, alln) == 0, "filter round trip", "");
    if (s > 0) check(e.n == enc.n && memcmp(e.d, enc.d, e.n) == 0, "filter: the same stream whatever the reads", "");
    size_t before, first;
    printf("filter, reads of %zu: %zu -> %zu bytes, %d files taken, %s\n", steps[s], alln, e.n,
           records(e.d, e.n, &before, &first), r == PEA_OK && b.n == alln ? "back" : "NOT back");
    if (s == 0) enc = e; else free(e.d);
    free(b.d);
  }
  /* the stream holds an executable (the test's own file) when the caller
     gave one: then it gets smaller */
  {
    size_t before, first;
    int files = records(enc.d, enc.n, &before, &first);
    check(files >= 0, "filter stream parses", "");
    if (files > 0) check(enc.n < alln, "filter: smaller", "");
  }
  /* the same stream on one thread: the same bytes */
  {
    src_t in = {all, alln, 0, 1 << 20};
    dst_t e = {0};
    check(pea_filter_encode(rd, &in, wr, &e, 1) == PEA_OK && e.n == enc.n && memcmp(e.d, enc.d, e.n) == 0,
          "filter: the same stream on 1 thread", "");
    free(e.d);
  }
  free(enc.d);
  /* damaged filter streams, of the small files (each try decodes the whole
     stream): about 100 bytes spread over the stream flipped, one at a
     time, and cut short at a few places */
  check(filter_round(sm, smn, 1 << 20, 2, &enc), "filter round trip of the small files", "");
  free(all);
  all = sm; alln = smn;
  int bad = 0, same = 0;
  for (size_t k = 0; k < enc.n; k += enc.n / 100 + 1) {
    enc.d[k] ^= 0x41;
    src_t in = {enc.d, enc.n, 0, 1 << 20};
    dst_t b = {0};
    int r = pea_filter_decode(rd, &in, wr, &b, 2);
    if (r != PEA_OK) bad++;
    else same += b.n == alln && memcmp(b.d, all, alln) == 0;
    free(b.d);
    enc.d[k] ^= 0x41;
  }
  for (size_t cut = 0; cut < enc.n; cut += enc.n / 7 + 1) {
    src_t in = {enc.d, cut, 0, 1 << 20};
    dst_t b = {0};
    check(pea_filter_decode(rd, &in, wr, &b, 1) != PEA_OK, "cut filter stream refused", "");
    free(b.d);
  }
  printf("damaged filter streams: %d refused, %d decoded the same, the rest other bytes, no crash\n",
         bad, same);
  free(enc.d);
  free(all);
  printf("%d checks, %d failures\n", checks, failures);
  return failures != 0;
}
