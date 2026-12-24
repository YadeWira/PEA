/* The search for deflate streams (RFC 1951) anywhere in a file: an inflate
   that keeps no output. It follows the codes and checks what zlib's
   inflate checks (complete codes, an end-of-block code, no distance past
   the start), which data that is not deflate fails within a few bits
   almost everywhere. A stream it finds is only a candidate: peadefl takes
   it when it can write it again bit for bit.

   No library calls: libpea has no C runtime on Windows.

   SPDX-License-Identifier: MIT */
#include <stddef.h>
#include <stdint.h>

#define FAST 10

typedef struct {
  const uint8_t *a;
  size_t n, p;      /* the bytes, and the next one to read */
  uint64_t b;       /* the bits read ahead */
  unsigned k;       /* how many */
  unsigned over;    /* zero bytes read past the end */
} Bits;

typedef struct {
  uint16_t cnt[16], sym[288];
  uint16_t fast[1 << FAST];   /* symbol * 16 + length, 0: longer than FAST */
} Code;

static inline void fill(Bits *s) {
  while (s->k <= 56) {
    if (s->p < s->n) s->b |= (uint64_t)s->a[s->p] << s->k;
    else s->over++;
    s->p++;
    s->k += 8;
  }
}

static inline unsigned take(Bits *s, unsigned n) {
  unsigned v = (unsigned)(s->b & ((1u << n) - 1));
  s->b >>= n;
  s->k -= n;
  return v;
}

/* the code of n lengths; 0 when zlib's inflate would not take it.
   lens: the code of the code lengths, which must be complete */
static int make(Code *c, const uint8_t *len, unsigned n, int lens) {
  unsigned i, l, off[16], max = 0;
  int left = 1;
  for (i = 0; i < 16; i++) c->cnt[i] = 0;
  for (i = 0; i < n; i++) c->cnt[len[i]]++;
  for (l = 1; l < 16; l++) {
    left = left * 2 - c->cnt[l];
    if (left < 0) return 0;
    if (c->cnt[l]) max = l;
  }
  if (left > 0 && (lens || max > 1)) return 0;
  off[1] = 0;
  for (l = 1; l < 15; l++) off[l + 1] = off[l] + c->cnt[l];
  for (i = 0; i < n; i++) if (len[i]) c->sym[off[len[i]]++] = (uint16_t)i;
  c->cnt[0] = 0;
  return 1;
}

static void speed(Code *c) {
  unsigned i, l, j, code = 0, at = 0, r, b;
  for (i = 0; i < 1u << FAST; i++) c->fast[i] = 0;
  for (l = 1; l <= FAST; l++) {
    for (i = 0; i < c->cnt[l]; i++, code++, at++) {
      for (r = 0, b = 0; b < l; b++) r |= ((code >> b) & 1) << (l - 1 - b);
      for (j = r; j < 1u << FAST; j += 1u << l) c->fast[j] = (uint16_t)(c->sym[at] * 16 + l);
    }
    code <<= 1;
  }
}

/* the next symbol, -1 for bits no code has */
static int slow(Bits *s, const Code *c) {
  int code = 0, first = 0, index = 0;
  unsigned l;
  uint64_t b = s->b;
  for (l = 1; l < 16; l++) {
    code |= (int)(b & 1);
    b >>= 1;
    if (code - c->cnt[l] < first) {
      s->b >>= l;
      s->k -= l;
      return c->sym[index + (code - first)];
    }
    index += c->cnt[l];
    first = (first + c->cnt[l]) << 1;
    code <<= 1;
  }
  return -1;
}

static inline int decode(Bits *s, const Code *c) {
  unsigned e = c->fast[s->b & ((1u << FAST) - 1)];
  if (e) {
    s->b >>= e & 15;
    s->k -= e & 15;
    return (int)(e >> 4);
  }
  return slow(s, c);
}

static const uint16_t LB[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
  35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LX[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DB[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
  257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const uint8_t DX[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
static const uint8_t ORD[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

/* a block's symbols up to its end; 0 when they are not deflate's */
static int symbols(Bits *s, const Code *L, const Code *D, uint64_t *out) {
  uint64_t o = *out, d;
  int y;
  for (;;) {
    fill(s);
    if (s->over > 8) return 0;
    y = decode(s, L);
    if (y < 0 || y > 285) return 0;
    if (y < 256) { o++; continue; }
    if (y == 256) break;
    y -= 257;
    d = LB[y] + take(s, LX[y]);
    /* 57 bits were there: 15 + 5 used, 15 + 13 to go */
    y = decode(s, D);
    if (y < 0 || y > 29) return 0;
    if (DB[y] + (uint64_t)take(s, DX[y]) > o) return 0;
    o += d;
  }
  *out = o;
  return 1;
}

typedef struct { Code L, D, FL, FD; int fixed; } Work;

/* the length of the deflate stream at a[0], at most n bytes; 0: none.
   *plain: the bytes it holds */
static size_t stream(const uint8_t *a, size_t n, uint64_t *plain, Work *w) {
  Bits s;
  uint8_t len[320];
  unsigned last, t, hl, hd, hc, i, v, r;
  uint64_t out = 0;
  int y;
  s.a = a; s.n = n; s.p = 0; s.b = 0; s.k = 0; s.over = 0;
  do {
    fill(&s);
    if (s.over > 8) return 0;
    last = take(&s, 1);
    t = take(&s, 2);
    if (t == 3) return 0;
    if (t == 0) {
      size_t p;
      unsigned l, m;
      take(&s, s.k & 7);
      p = s.p - s.k / 8;
      if (p > n || n - p < 4) return 0;
      l = a[p] | (unsigned)a[p + 1] << 8;
      m = a[p + 2] | (unsigned)a[p + 3] << 8;
      if ((l ^ m) != 0xFFFF || l > n - p - 4) return 0;
      s.p = p + 4 + l; s.b = 0; s.k = 0; s.over = 0;
      out += l;
    } else if (t == 1) {
      if (!w->fixed) {
        for (i = 0; i < 288; i++) len[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        make(&w->FL, len, 288, 0); speed(&w->FL);
        for (i = 0; i < 32; i++) len[i] = 5;
        make(&w->FD, len, 32, 0); speed(&w->FD);
        w->fixed = 1;
      }
      if (!symbols(&s, &w->FL, &w->FD, &out)) return 0;
    } else {
      hl = take(&s, 5) + 257;
      hd = take(&s, 5) + 1;
      hc = take(&s, 4) + 4;
      if (hl > 286 || hd > 30) return 0;
      for (i = 0; i < 19; i++) len[i] = 0;
      for (i = 0; i < hc; i++) {
        if (s.k < 3) fill(&s);
        len[ORD[i]] = (uint8_t)take(&s, 3);
      }
      if (!make(&w->L, len, 19, 1)) return 0;
      i = 0;
      while (i < hl + hd) {
        fill(&s);
        if (s.over > 8) return 0;
        y = slow(&s, &w->L);
        if (y < 0) return 0;
        if (y < 16) { len[i++] = (uint8_t)y; continue; }
        v = 0;
        if (y == 16) {
          if (i == 0) return 0;
          v = len[i - 1];
          r = 3 + take(&s, 2);
        } else if (y == 17) r = 3 + take(&s, 3);
        else r = 11 + take(&s, 7);
        if (i + r > hl + hd) return 0;
        while (r--) len[i++] = (uint8_t)v;
      }
      if (len[256] == 0) return 0;
      if (!make(&w->D, len + hl, hd, 0) || !make(&w->L, len, hl, 0)) return 0;
      speed(&w->L); speed(&w->D);
      if (!symbols(&s, &w->L, &w->D, &out)) return 0;
    }
  } while (!last);
  *plain = out;
  {
    /* the bytes used: those read less the whole ones still held */
    size_t used = s.p - s.k / 8;
    return used <= n ? used : 0;
  }
}

size_t pea_defl_work(void) { return sizeof(Work); }

/* The first deflate stream of a[from..n) of at least min bytes that holds
   more bytes than it takes, by at least 1/32 without a zlib header before
   it (a stored block and a few codes after it are often no stream at all,
   and little gain when they are): 1, with where it starts, its length and the
   bytes it holds; 0: none. work: pea_defl_work() bytes, zeros before the
   first call. */
int pea_defl_next(const uint8_t *a, size_t n, size_t from, size_t min,
                  size_t *start, size_t *length, uint64_t *plain, void *work) {
  size_t i, u;
  int zlib;
  uint64_t p = 0;
  for (i = from; i < n && n - i >= min && n - i >= 5; i++) {
    unsigned b = a[i], t = (b >> 1) & 3;
    /* most places end here: no such block, or a header out of range */
    if (t == 3) continue;
    if (t == 0) {
      unsigned l = a[i + 1] | (unsigned)a[i + 2] << 8, m = a[i + 3] | (unsigned)a[i + 4] << 8;
      if (b >> 3 || (l ^ m) != 0xFFFF || l == 0) continue;
    }
    if (t == 2 && ((b >> 3) > 29 || (a[i + 1] & 31) > 29)) continue;
    zlib = i >= 2 && (a[i - 2] & 15) == 8 && a[i - 2] >> 4 <= 7 && !(a[i - 1] & 32) &&
           ((unsigned)a[i - 2] << 8 | a[i - 1]) % 31 == 0;
    u = stream(a + i, n - i, &p, (Work *)work);
    if (u >= min && u > 0 && p > (zlib ? u : u + u / 32)) {
      *start = i; *length = u; *plain = p;
      return 1;
    }
  }
  return 0;
}
