/* The search for deflate streams (RFC 1951) anywhere in a file: an inflate
   that keeps no output. It follows the codes and checks what zlib's
   inflate checks (complete codes, an end-of-block code, no distance past
   the start), which data that is not deflate fails within a few bits
   almost everywhere. A stream it finds is only a candidate: peadefl takes
   it when it can write it again bit for bit.

   The work is linear in the bytes searched. Bytes that read as deflate for
   long and then fail (a run of one byte can be literals of the fixed code)
   would cost their length again from every offset; so the places a try
   passes are remembered (Seen) with how it ended, and a later try that
   comes to one of them ends there the same way. What that does not catch
   is bounded by an allowance per byte (credit).

   No library calls: libpea has no C runtime on Windows.

   SPDX-License-Identifier: MIT */
#include <stddef.h>
#include <stdint.h>

#define FAST 10

typedef struct {
  const uint8_t *a;
  size_t n, p;      /* the bytes, and the next one to read */
  size_t stop;      /* reading past this ends the try */
  uint64_t b;       /* the bits read ahead */
  unsigned k;       /* how many */
} Bits;

typedef struct {
  uint16_t cnt[16], sym[288];
  uint16_t fast[1 << FAST];   /* symbol * 16 + length, 0: longer than FAST */
} Code;

static inline void fill(Bits *s) {
  while (s->k <= 56) {
    if (s->p < s->n) s->b |= (uint64_t)s->a[s->p] << s->k;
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

/* a place some try passed: a block's start, or a symbol's in a block of
   the fixed code. What follows depends on nothing else but how many bytes
   were out (a distance may not pass the start) */
typedef struct {
  uint64_t key;     /* the bit * 4 + the kind + 1; 0: empty */
  uint64_t plain;   /* the bytes out from here to the end; in a try, before here */
  size_t end;       /* where the stream ends; 0: it failed */
  uint32_t hist;    /* the bytes out before here, at most WINDOW */
  uint32_t next;    /* in a try: the one it passed before, + 1; OPEN set */
} Seen;

#define WINDOW 32768u
#define OPEN 0x80000000u
#define WAYS 4
/* what a try that fails may cost: all of them together, bytes an offset */
#define CREDIT_MAX ((size_t)1 << 30)
#define CREDIT_BYTE 64

typedef struct {
  Code L, D, FL, FD;
  int fixed;
  uint32_t mask;    /* the places in seen, less 1; 0: not set yet */
  uint32_t open;    /* the last place this try passed, + 1 */
  size_t credit;
  Seen seen[1];
} Work;

static uint32_t places(size_t n) {
  uint32_t e = 1024;
  while (e < 1u << 20 && e < n / 128) e *= 2;
  return e;
}

/* the try comes to a place, o bytes out: 1 when how it ends is known
   (*end, and *plain when not 0); 0: go on */
static int pass(Work *w, uint64_t bit, unsigned kind, uint64_t o, size_t *end, uint64_t *plain) {
  uint64_t key = bit * 4 + kind + 1;
  uint32_t h = ((uint32_t)key ^ (uint32_t)(key >> 32) * 0x85EBCA6Bu) * 0x9E3779B1u;
  uint32_t hist = o < WINDOW ? (uint32_t)o : WINDOW, i;
  Seen *s, *to = 0;
  s = w->seen + ((h ^ h >> 15) & w->mask & ~(uint32_t)(WAYS - 1));
  for (i = 0; i < WAYS; i++, s++) {
    if (s->next & OPEN) continue;
    if (s->key == key) {
      if (s->end ? hist >= s->hist : hist <= s->hist) {
        *end = s->end;
        *plain = o + s->plain;
        return 1;
      }
      to = s;
      break;
    }
    /* the one furthest back is of the least use */
    if (!to || s->key < to->key) to = s;
  }
  if (!to) return 0;
  to->key = key; to->plain = o; to->hist = hist;
  to->next = w->open | OPEN;
  w->open = (uint32_t)(to - w->seen) + 1;
  return 0;
}

/* the try ended: what is known now of the places it passed. known 0: it
   was cut short */
static void settle(Work *w, int known, size_t end, uint64_t plain) {
  while (w->open) {
    Seen *s = w->seen + (w->open - 1);
    w->open = s->next & ~OPEN;
    s->next = 0;
    if (known) { s->end = end; s->plain = end ? plain - s->plain : 0; }
    else s->key = 0;
  }
}

#define FAILED 0
#define DONE 1
#define KNOWN 2

/* a block's symbols up to its end; FAILED when they are not deflate's;
   KNOWN when pass knows how the stream ends. last: a block of the fixed
   code, and whether it is the last (-1: another code) */
static int symbols(Bits *s, const Code *L, const Code *D, uint64_t *out,
                   Work *w, int last, size_t from, size_t *end) {
  uint64_t o = *out, d;
  size_t mark = last < 0 ? (size_t)-1 : (s->p - s->k / 8) / 16 * 16 + 16;
  int y;
  for (;;) {
    fill(s);
    if (s->p > s->stop) return FAILED;
    /* the first symbol past every 16 bytes near the start, then past
       every 256: tries that fall into step meet at the same ones */
    if (s->p - 8 >= mark) {
      uint64_t bit = (uint64_t)s->p * 8 - s->k;
      size_t at = (size_t)(bit >> 3);
      if (at >= mark) {
        if (pass(w, bit, (unsigned)last, o, end, out)) return KNOWN;
        mark = at - from < 256 ? at / 16 * 16 + 16 : at / 256 * 256 + 256;
      }
    }
    y = decode(s, L);
    if (y < 0 || y > 285) return FAILED;
    if (y < 256) { o++; continue; }
    if (y == 256) break;
    y -= 257;
    d = LB[y] + take(s, LX[y]);
    /* 57 bits were there: 15 + 5 used, 15 + 13 to go */
    y = decode(s, D);
    if (y < 0 || y > 29) return FAILED;
    if (DB[y] + (uint64_t)take(s, DX[y]) > o) return FAILED;
    o += d;
  }
  *out = o;
  return DONE;
}

/* the end of the deflate stream at a[from], at most n; 0: none. *plain:
   the bytes it holds. b: where the reading got to */
static size_t stream(const uint8_t *a, size_t n, size_t from, uint64_t *plain, Work *w, Bits *b) {
  uint8_t len[320];
  unsigned last, t, hl, hd, hc, i, v, r;
  uint64_t out = 0;
  size_t end = 0;
  int y;
#define s (*b)
  s.a = a; s.n = n; s.p = from; s.b = 0; s.k = 0;
  s.stop = w->credit < n + 8 - from ? from + w->credit : n + 8;
  do {
    fill(&s);
    if (s.p > s.stop) return 0;
    if (out && pass(w, (uint64_t)s.p * 8 - s.k, 2, out, &end, plain)) return end;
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
      s.p = p + 4 + l; s.b = 0; s.k = 0;
      out += l;
    } else if (t == 1) {
      if (!w->fixed) {
        for (i = 0; i < 288; i++) len[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        make(&w->FL, len, 288, 0); speed(&w->FL);
        for (i = 0; i < 32; i++) len[i] = 5;
        make(&w->FD, len, 32, 0); speed(&w->FD);
        w->fixed = 1;
      }
      y = symbols(&s, &w->FL, &w->FD, &out, w, (int)last, from, &end);
      if (y == KNOWN) { *plain = out; return end; }
      if (y == FAILED) return 0;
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
        if (s.p > s.stop) return 0;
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
      if (symbols(&s, &w->L, &w->D, &out, w, -1, from, &end) == FAILED) return 0;
    }
  } while (!last);
  *plain = out;
  {
    /* the bytes used: those read less the whole ones still held */
    size_t used = s.p - s.k / 8;
    return used <= n ? used : 0;
  }
#undef s
}

size_t pea_defl_work(size_t n) { return sizeof(Work) + places(n) * sizeof(Seen); }

/* The first deflate stream of a[from..n) of at least min bytes that holds
   more bytes than it takes, by at least 1/32 without a zlib header before
   it (a stored block and a few codes after it are often no stream at all,
   and little gain when they are): 1, with where it starts, its length and the
   bytes it holds; 0: none. work: pea_defl_work(n) bytes, zeros before the
   first call; the same a and n in all of them. */
int pea_defl_next(const uint8_t *a, size_t n, size_t from, size_t min,
                  size_t *start, size_t *length, uint64_t *plain, void *work) {
  Work *w = (Work *)work;
  Bits s;
  size_t i, u;
  int zlib;
  uint64_t p = 0;
  if (!w->mask) { w->mask = places(n) - 1; w->credit = CREDIT_MAX; }
  for (i = from; i < n && n - i >= min && n - i >= 5; i++) {
    unsigned b = a[i], t = (b >> 1) & 3;
    if (w->credit < CREDIT_MAX) w->credit += CREDIT_BYTE;
    /* most places end here: no such block, or a header out of range */
    if (t == 3) continue;
    if (t == 0) {
      unsigned l = a[i + 1] | (unsigned)a[i + 2] << 8, m = a[i + 3] | (unsigned)a[i + 4] << 8;
      if (b >> 3 || (l ^ m) != 0xFFFF || l == 0) continue;
    }
    if (t == 2 && ((b >> 3) > 29 || (a[i + 1] & 31) > 29)) continue;
    zlib = i >= 2 && (a[i - 2] & 15) == 8 && a[i - 2] >> 4 <= 7 && !(a[i - 1] & 32) &&
           ((unsigned)a[i - 2] << 8 | a[i - 1]) % 31 == 0;
    u = stream(a, n, i, &p, w, &s);
    /* it failed for want of credit, not of sense */
    settle(w, u != 0 || s.p <= s.stop || s.stop == n + 8, u, p);
    if (u) u -= i;
    if (u >= min && u > 0 && p > (zlib ? u : u + u / 32)) {
      *start = i; *length = u; *plain = p;
      return 1;
    }
    w->credit -= s.p - i < w->credit ? s.p - i : w->credit;
  }
  return 0;
}
