/* peacmx - version 3 of PEA's model for the bytes of an executable, and the
 * x86 code filter that goes before it. See doc/CODEC.md.
 *
 * A binary context-mixing coder like peacm's version 2 with, for each of
 * its 32 hashed contexts, two predictions: a fast-adapting probability, and
 * what followed the last three bits seen there, learned per context. Three
 * mixers, whose outputs a fourth weighs, and three APM stages follow.
 * peax86's instruction parser is here too, for 64-bit and for 32-bit code.
 *
 * Integer arithmetic only, with the same results from the SSE2, the NEON
 * and the plain C paths: a stream is the same bytes everywhere. No library
 * is called and nothing is allocated: the caller gives the memory.
 *
 * SPDX-License-Identifier: MIT */
#include <stddef.h>
#include <stdint.h>
#if defined(__SSE2__) && !defined(PEA_CMX_PLAIN)
#include <emmintrin.h>
#define V_SSE2 1
#elif defined(__aarch64__) && !defined(PEA_CMX_PLAIN)
#include <arm_neon.h>
#define V_NEON 1
#endif
#if defined(__i386__)
/* called from code that keeps the stack at 4 bytes */
#define ENTRY __attribute__((force_align_arg_pointer))
#else
#define ENTRY
#endif
typedef uint8_t u8; typedef uint16_t u16; typedef int16_t i16; typedef uint32_t u32; typedef uint64_t u64;
#define INL static inline __attribute__((always_inline))

INL u32 H(u32 a, u32 b) {
  u32 r = (b * 0x85EBCA77u) ^ (a + 0x9E3779B1u);
  r ^= r >> 15;
  r *= 0xC2B2AE3Du;
  return r ^ (r >> 13);
}

/* ------------------------------------------------- the instruction parser */

enum { K_OP, K_PREFIX, K_OP0F, K_OP3, K_VEX, K_MODRM, K_SIB, K_DISP, K_IMM, K_COUNT };
typedef struct {
  int kind;                 /* K_*: what the next byte is */
  int op;                   /* the opcode, its map in bits 8-9 */
  int modrm, rem, pfx, imm, vl, vm, pos;
  int m32;                  /* 32-bit code */
  int fstart;               /* the next byte is the first of a disp or imm */
  u32 cur;                  /* hash of the instruction's bytes so far, without disp and imm */
  u32 fld;                  /* the disp's or imm's bytes so far */
  u32 s1, s2, s3, s4, s5;   /* opcode and ModRM of the instructions before */
} x86_t;

#define FM 1
#define I8 2
#define I16 4
#define IZ 6
#define I168 8
#define IMO 10
#define IV 12
#define I32 14
/* one-byte opcodes: bit 0 ModRM, bits 1-3 the immediate's kind */
static const u8 M1[256] = {
#define ALU FM, FM, FM, FM, I8, IZ, 0, 0
  ALU, ALU, ALU, ALU, ALU, ALU, ALU, ALU,
#undef ALU
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  0, 0, 0, FM, 0, 0, 0, 0, IZ, FM | IZ, I8, FM | I8, 0, 0, 0, 0,
  I8, I8, I8, I8, I8, I8, I8, I8, I8, I8, I8, I8, I8, I8, I8, I8,
  FM | I8, FM | IZ, FM | I8, FM | I8, FM, FM, FM, FM, FM, FM, FM, FM, FM, FM, FM, FM,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  IMO, IMO, IMO, IMO, 0, 0, 0, 0, I8, IZ, 0, 0, 0, 0, 0, 0,
  I8, I8, I8, I8, I8, I8, I8, I8, IV, IV, IV, IV, IV, IV, IV, IV,
  FM | I8, FM | I8, I16, 0, 0, 0, FM | I8, FM | IZ, I168, 0, I16, 0, 0, I8, 0, 0,
  FM, FM, FM, FM, I8, I8, 0, 0, FM, FM, FM, FM, FM, FM, FM, FM,
  I8, I8, I8, I8, I8, I8, I8, I8, I32, I32, 0, I8, 0, 0, 0, 0,
  0, 0, 0, 0, 0, 0, FM, FM, 0, 0, 0, 0, 0, 0, FM, FM };

/* the same for the opcodes after 0F */
static int map2(int b) {
  if (b >= 0x80 && b < 0x90) return I32;
  if ((b >= 5 && b <= 12) || b == 14 || (b >= 0x30 && b <= 0x37) || b == 0x77 || (b >= 0xA0 && b <= 0xA2)
      || (b >= 0xA8 && b <= 0xAA) || (b >= 0xC8 && b <= 0xCF)) return 0;
  if (b == 0x0F || (b >= 0x70 && b <= 0x73) || b == 0xA4 || b == 0xAC || b == 0xBA || b == 0xC2
      || (b >= 0xC4 && b <= 0xC6)) return FM | I8;
  return FM;
}

static void x_init(x86_t *s, int m32) {
  s->kind = K_OP;
  s->op = s->modrm = s->rem = s->pfx = s->imm = s->vl = s->vm = s->pos = s->fstart = 0;
  s->cur = s->fld = s->s1 = s->s2 = s->s3 = s->s4 = s->s5 = 0;
  s->m32 = m32;
}

INL void x_end(x86_t *s) {
  s->s5 = s->s4; s->s4 = s->s3; s->s3 = s->s2; s->s2 = s->s1;
  s->s1 = (u32)(s->op & 0x3FF) | (u32)s->modrm << 10;
  s->cur = s->fld = 0;
  s->kind = K_OP;
  s->pfx = s->modrm = s->imm = s->rem = s->pos = 0;
}

INL void x_imm(x86_t *s) {
  if (s->imm > 0) { s->kind = K_IMM; s->rem = s->imm; s->fstart = 1; s->fld = 0; }
  else x_end(s);
}

INL void x_opc(x86_t *s, int f) {
  int v = 0;
  switch (f >> 1) {
    case 1: v = 1; break;
    case 2: v = 2; break;
    case 3: v = (s->pfx & 1) ? 2 : 4; break;
    case 4: v = 3; break;
    case 5: v = (s->m32 || (s->pfx & 8)) ? 4 : 8; break;
    case 6: v = (s->pfx & 2) ? 8 : (s->pfx & 1) ? 2 : 4; break;
    case 7: v = 4; break;
  }
  s->imm = v;
  if (f & FM) s->kind = K_MODRM; else x_imm(s);
}

INL void x_disp(x86_t *s, int n) {
  s->rem = n;
  if (n) { s->kind = K_DISP; s->fstart = 1; s->fld = 0; } else x_imm(s);
}

/* the parser takes one byte. Any bytes will do: on data it reads nonsense */
static void x_step(x86_t *s, int b) {
  int f, md;
  if (s->kind >= K_DISP) { s->fstart = 0; s->fld = (s->fld << 8 | (u32)b) + 1; }
  else s->cur = H(s->cur + 1, (u32)b);
  if (++s->pos > 15) { s->op = -1; x_end(s); return; }     /* no instruction is longer */
  switch (s->kind) {
    case K_OP: case K_PREFIX:
      if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65 || b == 0xF0) s->kind = K_PREFIX;
      else if (b == 0x66) { s->pfx |= 1; s->kind = K_PREFIX; }
      else if (b == 0x67) { s->pfx |= 8; s->kind = K_PREFIX; }
      else if (b == 0xF2 || b == 0xF3) { s->pfx |= 4; s->kind = K_PREFIX; }
      else if (!s->m32 && (b & 0xF0) == 0x40) { if (b & 8) s->pfx |= 2; s->kind = K_PREFIX; }
      else if (b == 0x0F) s->kind = K_OP0F;
      else if (s->m32 && (b == 0xC4 || b == 0xC5)) { s->op = b; s->kind = K_MODRM; }
      else if (s->m32 && (b == 0x9A || b == 0xEA)) { s->op = b; s->imm = 6; x_imm(s); }
      else if (b == 0xC4) { s->vl = 2; s->vm = -1; s->kind = K_VEX; }
      else if (b == 0xC5) { s->vl = 1; s->vm = 1; s->kind = K_VEX; }
      else if (b == 0xF6 || b == 0xF7) { s->op = b; s->imm = 0; s->kind = K_MODRM; }
      else { s->op = b; x_opc(s, M1[b]); }
      break;
    case K_OP0F:
      if (b == 0x38 || b == 0x3A) { s->op = 0x200 | b; s->kind = K_OP3; }
      else { s->op = 0x100 | b; x_opc(s, map2(b)); }
      break;
    case K_OP3:
      f = s->op == 0x23A ? FM | I8 : FM;
      s->op = (s->op & 0x300) | b;
      x_opc(s, f);
      break;
    case K_VEX:
      if (s->vm < 0) s->vm = b & 3;
      if (s->vl == 1 && (b & 0x80)) s->pfx &= ~2;
      if (--s->vl == 0) {
        if (s->vm == 2) { s->op = 0x200; s->kind = K_OP3; }
        else if (s->vm == 3) { s->op = 0x23A; s->kind = K_OP3; }
        else s->kind = K_OP0F;
      }
      break;
    case K_MODRM:
      s->modrm = b; md = b >> 6;
      if ((s->op == 0xF6 || s->op == 0xF7) && ((b >> 3) & 7) < 2) s->imm = s->op == 0xF6 ? 1 : (s->pfx & 1) ? 2 : 4;
      if (md == 3) x_imm(s);
      else if ((b & 7) == 4) s->kind = K_SIB;
      else x_disp(s, md == 1 ? 1 : (md == 2 || (b & 7) == 5) ? 4 : 0);
      break;
    case K_SIB:
      md = s->modrm >> 6;
      x_disp(s, md == 1 ? 1 : (md == 2 || (md == 0 && (b & 7) == 5)) ? 4 : 0);
      break;
    case K_DISP: if (--s->rem == 0) x_imm(s); break;
    case K_IMM: if (--s->rem == 0) x_end(s); break;
  }
}

/* The code filter over b[0..n), which starts at position base: the 32-bit
 * displacements of CALL, JMP and Jcc and, in 64-bit code, of operands
 * relative to RIP become addresses (displacement + the position after the
 * instruction), high byte first; other 32-bit displacements and immediates
 * only turn high byte first. back undoes it: the parser always reads the
 * original bytes, so both ways meet the same fields. */
ENTRY void pea_x86_filter(u8 *b, size_t n, u32 base, int m32, int back) {
  x86_t X;
  size_t i = 0;
  x_init(&X, m32);
  while (i < n) {
    if (X.kind >= K_DISP && X.fstart && X.rem == 4 && n - i >= 4) {
      u32 add = 0, v;
      u8 o[4];
      int k;
      if (X.kind == K_IMM) {
        if (X.op == 0xE8 || X.op == 0xE9 || (X.op & 0x3F0) == 0x180) add = base + (u32)i + 4;
      } else if (!m32 && (X.modrm & 0xC7) == 5) add = base + (u32)i + 4 + (u32)X.imm;
      if (back) {
        v = ((u32)b[i] << 24 | (u32)b[i + 1] << 16 | (u32)b[i + 2] << 8 | b[i + 3]) - add;
        o[0] = (u8)v; o[1] = (u8)(v >> 8); o[2] = (u8)(v >> 16); o[3] = (u8)(v >> 24);
        for (k = 0; k < 4; k++) { b[i + k] = o[k]; x_step(&X, o[k]); }
      } else {
        for (k = 0; k < 4; k++) o[k] = b[i + k];
        v = ((u32)o[3] << 24 | (u32)o[2] << 16 | (u32)o[1] << 8 | o[0]) + add;
        b[i] = (u8)(v >> 24); b[i + 1] = (u8)(v >> 16); b[i + 2] = (u8)(v >> 8); b[i + 3] = (u8)v;
        for (k = 0; k < 4; k++) x_step(&X, o[k]);
      }
      i += 4;
    } else x_step(&X, b[i++]);
  }
}

/* --------------------------------------------------------------- the model */

#define NC 32                    /* hashed contexts */
#define NI 72                    /* mixer inputs: 2 a context, orders 1 and 0, two matches, bias; to a multiple of 8 */
#define NS 3                     /* mixers */
#define MMBITS 20
#define SLOT0 0x8001             /* probability 1/2, no history */
#define HB_MIN 16
#define HB_MAX 21
#define SET0 (K_COUNT * 256)
#define SET1 (K_COUNT * 1024)
#define SET2 (4 * 8 * 256)
#define SETF (K_COUNT * 4 * 8)

typedef size_t (*refill_t)(void *ctx, const u8 **p);

typedef struct {
  /* first, aligned: what the vector code reads */
  i16 in[NI];
  u16 z[NC], iv[NC];             /* this bit's slots, and the history maps' probabilities */
  i16 w0[SET0 * NI], w1[SET1 * NI], w2[SET2 * NI];
  int wf[SETF * NS];
  u16 ih[NC * 16];               /* what follows each history, by context */
  u16 o1[65536], o0[256];
  u16 mm[2][33][2];
  u16 a1[256 * 33], a2[65536 * 33], a3[65536 * 33];
  i16 str[4096];                 /* 12-bit probability -> ln(p/(1-p)) * 256 */
  u16 sq[4096];                  /* the reverse, 16 bits, from -2048 */
  u32 lastPos[256], lastd[8];
  x86_t X;
  u32 hh[NC];
  u16 *bk[NC];
  u16 *th;                       /* NC tables of 2^hb slots, in buckets of 16 */
  int hb, arch;
  size_t n, i;                   /* size of the data, position */
  u32 *mt[2]; int mshift;        /* match tables: where a hash was last, 2^(32 - mshift) places */
  u32 c4, c8, word, pword;
  size_t mp[2]; int ml[2];
  int rl, rcand, rcnt;
  u32 x1, x2, x;
  /* decoder's input */
  const u8 *ip, *iend; refill_t refill; void *ctx; int eof;
  /* encoder's output */
  u8 *op;
} cmx;

static int hbits(size_t n) {
  int hb = HB_MIN;
  while (hb < HB_MAX && ((u64)1 << hb) < (u64)n * 2) hb++;
  return hb;
}

/* the match tables' size follows the data too: a small file starts fast */
static int mbits(size_t n) {
  int b = hbits(n) - 1;
  return b < MMBITS ? b : MMBITS;
}

/* bytes of memory for the model of n bytes of data */
ENTRY size_t pea_cmx_size(size_t n) {
  return sizeof(cmx) + (((size_t)NC * 2) << hbits(n)) + ((size_t)8 << mbits(n)) + 128;
}

INL int cl(int d) { return d < -2047 ? -2047 : d > 2047 ? 2047 : d; }

/* mem: pea_cmx_size(n) bytes. arch: 0 x86-64, 1 x86, 2 ARM64 (as
 * peafilter writes it). Gives back the model, for the calls below. */
ENTRY void *pea_cmx_init(void *mem, size_t n, int arch) {
  cmx *m = (cmx *)(((uintptr_t)mem + 63) & ~(uintptr_t)63);
  u8 *q = (u8 *)m;
  size_t i, t;
  int k, x, pi;
  u64 e;
  for (i = 0; i < sizeof(cmx); i++) q[i] = 0;
  m->th = (u16 *)(((uintptr_t)(m + 1) + 63) & ~(uintptr_t)63);
  m->hb = hbits(n); m->n = n; m->arch = arch;
  t = (size_t)NC << m->hb;
  for (i = 0; i < t; i++) m->th[i] = SLOT0;
  m->mt[0] = (u32 *)(m->th + t);
  t = (size_t)1 << mbits(n);
  m->mt[1] = m->mt[0] + t;
  m->mshift = 32 - mbits(n);
  for (i = 0; i < 2 * t; i++) m->mt[0][i] = 0;
  /* e^(-x/256) in 40 bits, step by step: e^(-1/256) = 0xFF007FD5.../2^32 */
  e = (u64)1 << 40;
  for (x = 0; x < 2048; x++) {
    u64 den = ((u64)1 << 40) + e, r = 0;                       /* 1/(1+e^-x), 16 bits */
    u32 p = 0;
    for (k = 56; k >= 0; k--) {                                /* 2^56 / den, by hand: no library */
      r = r << 1 | (k == 56);
      p <<= 1;
      if (r >= den) { r -= den; p |= 1; }
    }
    m->sq[2048 + (x < 2047 ? x : 2047)] = (u16)(p > 65535 ? 65535 : p);
    m->sq[2048 - x] = (u16)(65536 - p > 65535 ? 65535 : 65536 - p);
    e = (e >> 20) * 0xFF007FD5u >> 12;
  }
  m->sq[0] = m->sq[1];
  pi = 0;
  for (x = -2047; x <= 2047; x++) {
    int v = m->sq[x + 2048] >> 4;
    while (pi <= v) m->str[pi++] = (i16)x;
  }
  while (pi < 4096) m->str[pi++] = 2047;
  for (i = 0; i < SET0 * NI; i++) m->w0[i] = 819;             /* 0.05 of 2^14 */
  for (i = 0; i < SET1 * NI; i++) m->w1[i] = 819;
  for (i = 0; i < SET2 * NI; i++) m->w2[i] = 819;
  for (i = 0; i < SETF * NS; i++) m->wf[i] = 16384 / NS;
  for (k = 0; k < NC * 16; k++) {
    int o = 1, z = 1, h = k & 15;
    for (; h > 1; h >>= 1) if (h & 1) o += 2; else z += 2;
    m->ih[k] = (u16)(65535 * o / (o + z));
  }
  for (i = 0; i < 65536; i++) m->o1[i] = 32768;
  for (i = 0; i < 256; i++) m->o0[i] = 32768;
  for (k = 0; k < 33; k++) m->mm[0][k][0] = m->mm[0][k][1] = m->mm[1][k][0] = m->mm[1][k][1] = 32768;
  for (i = 0; i < 65536; i++)
    for (k = 0; k < 33; k++) {
      u16 v = m->sq[cl((k - 16) * 128) + 2048];
      m->a2[i * 33 + k] = m->a3[i * 33 + k] = v;
      if (i < 256) m->a1[i * 33 + k] = v;
    }
  x_init(&m->X, arch == 1);
  m->rl = 4;
  m->x2 = 0xFFFFFFFFu;
  return m;
}

/* dot product of the inputs and a weight set, in 14 bits of fraction */
INL int dot(const i16 *in, const i16 *w) {
#if V_SSE2
  __m128i a = _mm_setzero_si128();
  int j;
  for (j = 0; j < NI; j += 8)
    a = _mm_add_epi32(a, _mm_madd_epi16(_mm_load_si128((const __m128i *)(in + j)), _mm_load_si128((const __m128i *)(w + j))));
  a = _mm_add_epi32(a, _mm_shuffle_epi32(a, 0x4E));
  a = _mm_add_epi32(a, _mm_shuffle_epi32(a, 0xB1));
  return _mm_cvtsi128_si32(a) >> 14;
#elif V_NEON
  int32x4_t a = vdupq_n_s32(0);
  int j;
  for (j = 0; j < NI; j += 8) {
    int16x8_t x = vld1q_s16(in + j), y = vld1q_s16(w + j);
    a = vmlal_s16(a, vget_low_s16(x), vget_low_s16(y));
    a = vmlal_high_s16(a, x, y);
  }
  return vaddvq_s32(a) >> 14;
#else
  u32 a = 0;
  int j;
  for (j = 0; j < NI; j++) a += (u32)((int)in[j] * w[j]);
  return (int)a >> 14;
#endif
}

/* w += in * e, rounded, saturated */
INL void train(const i16 *in, i16 *w, int e) {
  int j;
#if V_SSE2
  __m128i ve = _mm_set1_epi16((i16)e), one = _mm_set1_epi16(1);
  for (j = 0; j < NI; j += 8) {
    __m128i x = _mm_slli_epi16(_mm_load_si128((const __m128i *)(in + j)), 1);
    x = _mm_srai_epi16(_mm_add_epi16(_mm_mulhi_epi16(x, ve), one), 1);
    _mm_store_si128((__m128i *)(w + j), _mm_adds_epi16(_mm_load_si128((const __m128i *)(w + j)), x));
  }
#elif V_NEON
  int16x4_t ve = vdup_n_s16((i16)e);
  int16x8_t one = vdupq_n_s16(1);
  for (j = 0; j < NI; j += 8) {
    int16x8_t x = vshlq_n_s16(vld1q_s16(in + j), 1);
    x = vcombine_s16(vshrn_n_s32(vmull_s16(vget_low_s16(x), ve), 16), vshrn_n_s32(vmull_s16(vget_high_s16(x), ve), 16));
    x = vshrq_n_s16(vaddq_s16(x, one), 1);
    vst1q_s16(w + j, vqaddq_s16(vld1q_s16(w + j), x));
  }
#else
  for (j = 0; j < NI; j++) {
    int v = w[j] + (((((int)in[j] * 2 * e) >> 16) + 1) >> 1);
    w[j] = (i16)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
  }
#endif
}

/* the slots z (12 bits of probability, 4 of history) and the history maps
 * iv after bit y: by 0.67, 0.4, 0.29 and then 1/6 of the error, and 1/64 */
#define R0 43690
#define R1 26214
#define R2 18724
#define R3 10922
INL void learn(u16 *z, u16 *iv, int y) {
  int j;
#if V_SSE2
  const __m128i m15 = _mm_set1_epi16(15), m8 = _mm_set1_epi16(8), m7 = _mm_set1_epi16(7);
  const __m128i vy = _mm_set1_epi16((i16)y), inv = _mm_set1_epi16((i16)-y);   /* y: count from the top */
  for (j = 0; j < NC; j += 8) {
    __m128i s = _mm_load_si128((__m128i *)(z + j)), h = _mm_and_si128(s, m15), p, r, g, h2;
    p = _mm_xor_si128(_mm_or_si128(_mm_andnot_si128(m15, s), m8), inv);
    r = _mm_set1_epi16((i16)R0);
    r = _mm_xor_si128(r, _mm_and_si128(_mm_cmpgt_epi16(h, _mm_set1_epi16(1)), _mm_set1_epi16((i16)(R0 ^ R1))));
    r = _mm_xor_si128(r, _mm_and_si128(_mm_cmpgt_epi16(h, _mm_set1_epi16(3)), _mm_set1_epi16((i16)(R1 ^ R2))));
    g = _mm_cmpgt_epi16(h, m7);
    r = _mm_xor_si128(r, _mm_and_si128(g, _mm_set1_epi16((i16)(R2 ^ R3))));
    p = _mm_xor_si128(_mm_sub_epi16(p, _mm_mulhi_epu16(p, r)), inv);
    h2 = _mm_or_si128(_mm_add_epi16(h, h), vy);
    h2 = _mm_or_si128(_mm_andnot_si128(g, h2), _mm_and_si128(g, _mm_or_si128(_mm_and_si128(h2, m7), m8)));
    _mm_store_si128((__m128i *)(z + j), _mm_or_si128(_mm_andnot_si128(m15, p), h2));
    p = _mm_xor_si128(_mm_load_si128((__m128i *)(iv + j)), inv);
    _mm_store_si128((__m128i *)(iv + j), _mm_xor_si128(_mm_sub_epi16(p, _mm_srli_epi16(p, 6)), inv));
  }
#else
  static const u16 R[16] = { R0, R0, R1, R1, R2, R2, R2, R2, R3, R3, R3, R3, R3, R3, R3, R3 };
  u32 inv = y ? 65535 : 0;
  for (j = 0; j < NC; j++) {
    u32 s = z[j], h = s & 15, p = ((s & 0xFFF0) | 8) ^ inv;
    p = (p - (p * R[h] >> 16)) ^ inv;
    h = h > 7 ? ((h << 1 | (u32)y) & 7) | 8 : h << 1 | (u32)y;
    z[j] = (u16)((p & 0xFFF0) | h);
    p = iv[j] ^ inv;
    iv[j] = (u16)((p - (p >> 6)) ^ inv);
  }
#endif
}

INL int min(int a, int b) { return a < b ? a : b; }

/* the context hashes for the byte at m->i; h: the bytes before it */
static void contexts(cmx *m, const u8 *h, int kind, u32 op) {
  u32 *hh = m->hh, c4 = m->c4, c8 = m->c8;
  size_t i = m->i;
  u32 at = (u32)i & 3;
  int rl = m->rl;
  const x86_t *X = &m->X;
#define B(d) (i >= (size_t)(d) ? (u32)h[i - (size_t)(d)] : 0u)
  u32 b4 = c4 >> 24, b8 = c8 >> 24, br = B(rl);
  if (m->arch == 2) {
    /* the instruction so far, and the three before */
    u32 k, a, b, c12 = B(9) | B(10) << 8 | B(11) << 16 | B(12) << 24, c;
    if (at == 0) { k = 0; a = c4; b = c8; c = c12; }
    else {
      int l = 8 * (int)at, r = 32 - l;
      k = c4 << r; a = c4 >> l | c8 << r; b = c8 >> l | c12 << r; c = c12 >> l;
    }
#define OPC 0xFFE00000u
    hh[3] = H(H(51, k), at);
    hh[5] = H(H(52, k), (a & OPC) | at);
    hh[6] = H(H(53, a), at);
    hh[12] = H(H(54, (a & OPC) | (b & OPC) >> 11), k ^ at);
    hh[14] = H(H(55, (a & OPC) | (b & OPC) >> 11), H(k ^ at, c & OPC));
    hh[15] = H(H(56, a), H(k, at));
    hh[16] = H(H(H(57, a), b), H(k, at));
    hh[18] = H(H(58, a & 31), H(k, at));                       /* the register written before */
    hh[21] = H(H(59, (a & 31) | (b & 31) << 5), H(k, at));
    hh[22] = H(H(60, k & OPC), (c4 & 255) << 2 | at);
    hh[23] = H(H(61, b), H(k & OPC, at));
    hh[20] = H(H(62, (a >> 5 & 31) | (a & 31) << 5), H(k, at));
  } else {
    u32 pp = (X->s1 & 0x3FF) | (X->s2 & 0x3FF) << 10, k3 = (X->s3 & 0x3FF);
    hh[3] = H(H(80, m->word), m->pword);
    hh[5] = H((u32)kind | op << 4 | 0x80000000u, pp);
    hh[6] = H((u32)kind | op << 4 | (u32)X->pos << 14 | 0x40000000u, c4 & 255);
    hh[12] = H(H(38, pp), (u32)kind | op << 4 | (c4 & 255) << 16);
    hh[14] = H(H(60, X->cur), (u32)kind | (u32)X->rem << 4);
    hh[15] = H(H(H(61, X->cur), X->s1), (u32)kind);
    hh[16] = H(H(H(H(62, X->cur), X->s1), X->s2), (u32)kind);
    hh[18] = H(H(H(64, X->cur), X->s1 ^ X->s2 * 3), X->s3);
    hh[20] = H(H(65, X->fld), (u32)kind << 4 | (u32)X->rem);
    hh[21] = H(H(66, X->s1 & 0x3FF), (X->s2 & 0x3FF) | k3 << 10 | (u32)kind << 20) ^ H(67, X->cur);
    hh[22] = H(H(68, m->lastd[X->modrm & 7]), (u32)kind | (u32)(X->modrm & 0xC7) << 4 | (u32)X->rem << 12);
    hh[23] = H(H(H(69, pp | k3 << 20), (X->s4 & 0x3FF) | (X->s5 & 0x3FF) << 10), X->cur + (u32)kind);
  }
  hh[0] = H(1, c4 & 0xFFFF);
  hh[1] = H(2, c4 & 0xFFFFFF);
  hh[2] = H(3, c4);
  hh[4] = H(5, c4 & 0xFFFF00);
  hh[7] = H(33, c4 & 0xE0E0E0);
  hh[8] = H(40, (c4 & 0xFF000000u) | (c8 >> 8 & 0xFF0000) | at);
  hh[9] = H(34, at << 24 | (c4 & 0xFF000000u) | (c8 & 0xFF0000));
  hh[10] = H(H(31, c4), c8);
  hh[11] = H(43, c4 & 0xF0F0F0F0u);
  hh[13] = H(42, c4 & 0xFF000000u);
  hh[17] = H(H(81, b4 | b8 << 8 | B(12) << 16), at);
  hh[19] = H(H(4, c4), c8 & 0xFFFF);
  hh[24] = H(H(70, m->word), c4 & 255);
  hh[25] = H(H(82, b8 | B(16) << 8 | ((u32)i & 7) << 16), (c4 & 255) >> 4);
  hh[26] = H(H(72, c4 & 0xFFFF), c8 >> 16 | ((u32)i & 7) << 16);
  hh[27] = H(H(83, (c4 >> 8 & 255) | b4 << 8 | (c8 >> 8 & 255) << 16), 0);
  hh[28] = H(H(84, br | B(2 * rl) << 8), (u32)rl << 8);
  hh[29] = H(H(85, b4 << 8 | (c4 & 255) | (c4 >> 8 & 255) << 16), at);
  hh[30] = m->ml[0] > 0 ? H(H(86, h[m->mp[0]] | (u32)min(m->ml[0], 15) << 8), c4 & 255) : H(87, c4 & 0xFFFF);
  hh[31] = H(H(88, br | (c4 & 255) << 8), (u32)rl);
#undef B
}

/* each context's bucket for this nibble: two places to look, side by side
 * in a cache line; the one with less history gives way */
INL void buckets(cmx *m, u32 c0) {
  u32 mask = ((1u << m->hb) - 1) >> 4, g[NC];
  int j, l;
  for (j = 0; j < NC; j++) {
    u32 z = c0 == 1 ? m->hh[j] : H(m->hh[j], c0);
    g[j] = z;
    m->bk[j] = m->th + ((size_t)j << m->hb) + ((size_t)(z & mask) << 4);
    __builtin_prefetch(m->bk[j]);
  }
  for (j = 0; j < NC; j++) {
    u16 q = (u16)(g[j] >> 16 | 1), *b = m->bk[j];
    if (b[0] != q) {
      u16 *o = m->th + ((size_t)(b - m->th) ^ 16);
      if (o[0] == q) b = o;
      else {
        if ((o[1] & 15) < (b[1] & 15)) b = o;
        b[0] = q;
        for (l = 1; l < 16; l++) b[l] = SLOT0;
      }
      m->bk[j] = b;
    }
  }
}

INL int norm_dec(cmx *m) {
  if (m->ip == m->iend) {
    const u8 *p = 0;
    size_t k = m->eof ? 0 : m->refill(m->ctx, &p);
    if (k == 0) { m->eof++; return 0; }     /* ip and iend stay the same: at the end */
    m->ip = p; m->iend = p + k;
  }
  return *m->ip++;
}

/* codes the byte at m->i. h: the data; dec: read the bits from the stream
 * and give the byte back, h holding only the ones before */
INL int code_byte(cmx *m, const u8 *h, int dec) {
  size_t i = m->i;
  int byte = dec ? 0 : h[i], bit, j, k;
  u32 c0 = 1, c1 = m->c4 & 255, op;
  int kind, s1;
  x86_t *X = &m->X;
  i16 *in = m->in;
  u32 ch;
  if (m->arch == 2) {
    u32 at = (u32)i & 3;
    kind = (int)at;
    op = (at == 0 ? m->c4 : m->c4 << (32 - 8 * at)) >> 22;
    ch = H(op, at);
  } else { kind = X->kind; op = (u32)X->op & 0x3FF; ch = H(X->cur, (u32)kind); }
  ch = ch * 0x9E3779B1u >> 16;
  s1 = kind * 1024 + (int)op;
  contexts(m, h, kind, op);
  for (bit = 0; bit < 8; bit++) {
    int jx, y, d[NS], p[NS], st, sc, lo, wg, P, ms, eb[2] = { 0, 0 };
    i16 *w[NS];
    int *wf;
    u16 *p1, *p0, *pm[2] = { 0, 0 }, *a1, *a2, *a3;
    u32 g, xm;
    if (bit == 0 || bit == 4) buckets(m, c0);
    jx = bit < 4 ? (int)c0 : (int)((c0 & ((1u << (bit - 4)) - 1)) | 1u << (bit - 4));
    for (j = 0; j < NC; j++) {
      u32 z = m->bk[j][jx], v;
      m->z[j] = (u16)z;
      in[j] = m->str[z >> 4];
      v = m->ih[j * 16 + (int)(z & 15)];
      m->iv[j] = (u16)v;
      in[NC + j] = m->str[v >> 4];
    }
    p1 = &m->o1[(c0 | c1 << 8) & 0xFFFF];
    p0 = &m->o0[c0];
    in[2 * NC] = m->str[*p1 >> 4];
    in[2 * NC + 1] = m->str[*p0 >> 4];
    ms = 0;
    for (k = 0; k < 2; k++) {
      int L = m->ml[k];
      in[2 * NC + 2 + k] = 0;
      if (L > 0) {
        int lb = L < 16 ? L : L < 32 ? 16 + (L - 16) / 4 : L < 64 ? 20 + (L - 32) / 8 : L < 512 ? 24 + (L >> 6) : 32;
        eb[k] = h[m->mp[k]] >> (7 - bit) & 1;
        pm[k] = &m->mm[k][lb][eb[k]];
        in[2 * NC + 2 + k] = m->str[*pm[k] >> 4];
        if (k == 0) ms = 1 + (L >= 16) + (L >= 32);
      }
    }
    in[2 * NC + 4] = 256;
    w[0] = m->w0 + (size_t)(kind * 256 + (int)c0) * NI;
    w[1] = m->w1 + (size_t)s1 * NI;
    w[2] = m->w2 + (size_t)((ms * 8 + bit) << 8 | (int)c1) * NI;
    wf = m->wf + ((kind * 4 + ms) * 8 + bit) * NS;
    st = 0;
    for (k = 0; k < NS; k++) {
      d[k] = cl(dot(in, w[k]));
      p[k] = m->sq[d[k] + 2048];
      st += d[k] * wf[k];
    }
    st = cl(st >> 14);
    sc = m->sq[st + 2048];
    lo = (st + 2048) >> 7; wg = (st + 2048) & 127;
    a1 = m->a1 + c0 * 33 + lo;
    a2 = m->a2 + (size_t)((c0 | c1 << 8) & 0xFFFF) * 33 + lo;
    a3 = m->a3 + (size_t)((ch ^ c0 * 0x3D4D) & 0xFFFF) * 33 + lo;
    P = (sc + ((a1[0] * (128 - wg) + a1[1] * wg) >> 7) + ((a2[0] * (128 - wg) + a2[1] * wg) >> 7)
            + ((a3[0] * (128 - wg) + a3[1] * wg) >> 7)) >> 2;
    if (wg >= 64) { a1++; a2++; a3++; }
    if (P < 32) P = 32; else if (P > 65503) P = 65503;
    /* the coder */
    xm = m->x1 + (u32)((u64)(m->x2 - m->x1) * (u32)P >> 16);
    if (dec) y = m->x <= xm; else y = byte >> (7 - bit) & 1;
    if (y) m->x2 = xm; else m->x1 = xm + 1;
    while (((m->x1 ^ m->x2) >> 24) == 0) {
      if (dec) m->x = m->x << 8 | (u32)norm_dec(m); else *m->op++ = (u8)(m->x2 >> 24);
      m->x1 <<= 8;
      m->x2 = m->x2 << 8 | 255;
    }
    /* learn */
    learn(m->z, m->iv, y);
    for (j = 0; j < NC; j++) {
      u16 *b = &m->bk[j][jx];
      m->ih[j * 16 + (*b & 15)] = m->iv[j];
      *b = m->z[j];
    }
    g = y ? 65535 : 0;
#define TO(q, s) *(q) = (u16)(*(q) + (((int)g - *(q)) >> (s)))
    TO(p1, 5); TO(p0, 5);
    for (k = 0; k < 2; k++) if (pm[k]) { TO(pm[k], 6); if (eb[k] != y) m->ml[k] = 0; }
    { int e = ((int)g - sc) >> 4; for (k = 0; k < NS; k++) wf[k] += (d[k] * e * 2 + 32768) >> 16; }
    for (k = 0; k < NS; k++) {
      int e = ((int)g - p[k]) >> 2;
      if (e > 250 || e < -250) train(in, w[k], e);     /* a good guess teaches nothing */
    }
    TO(a1, 6); TO(a2, 6); TO(a3, 6);
#undef TO
    c0 = c0 << 1 | (u32)y;
  }
  return (int)(c0 & 255);
}

/* after the byte at m->i (now in h): state for the next */
static void advance(cmx *m, const u8 *h, int byte) {
  size_t i = m->i;
  x86_t *X = &m->X;
  int k;
  u32 lc = (u32)byte | 32;
  m->c8 = m->c8 << 8 | m->c4 >> 24;
  m->c4 = m->c4 << 8 | (u32)byte;
  if (m->arch != 2) {
    int k0 = X->kind, r0 = X->modrm & 7;
    u32 f0 = X->fld;
    x_step(X, byte);
    if (k0 == K_DISP && X->kind != K_DISP) m->lastd[r0] = (f0 << 8 | (u32)byte) + 1;
  }
  /* text: the word so far, and the one before */
  if ((lc >= 'a' && lc <= 'z') || byte >= 128) m->word = H(m->word, lc);
  else { if (m->word) m->pword = m->word; m->word = 0; }
  /* records: the distance at which a byte came back three times running */
  {
    size_t r = i + 1 - m->lastPos[byte];
    if (r > 1 && r < 256 && i >= 2 * r && h[i - r] == byte && h[i - 2 * r] == byte) {
      if ((int)r == m->rcand) { if (++m->rcnt > 3) m->rl = (int)r; }
      else { m->rcand = (int)r; m->rcnt = 0; }
    }
    m->lastPos[byte] = (u32)(i + 1);
  }
  /* matches: of 6 bytes or more, and of 16 or more */
  for (k = 0; k < 2; k++) {
    int mn = k ? 16 : 6;
    if (m->ml[k] > 0) { m->ml[k]++; m->mp[k]++; }
    if (i + 1 >= (size_t)mn) {
      u32 q;
      if (k == 0) q = H(m->c4, m->c8 & 0xFFFF) >> m->mshift;
      else {
#define RD(p) ((u32)(p)[0] | (u32)(p)[1] << 8 | (u32)(p)[2] << 16 | (u32)(p)[3] << 24)
        const u8 *e = h + i - 15;
        q = (H(H(RD(e), RD(e + 4)), RD(e + 8)) ^ H(77, m->c4)) >> m->mshift;
      }
      if (m->ml[k] == 0) {
        size_t cd = m->mt[k][q];
        if (cd) {
          int l = 0;
          while (l < 400 && cd > (size_t)l && h[cd - 1 - (size_t)l] == h[i - (size_t)l]) l++;
          if (l >= mn) { m->ml[k] = l; m->mp[k] = cd; }
        }
      }
      m->mt[k][q] = (u32)(i + 1);
    }
  }
  m->i = i + 1;
}

/* the next cnt bytes of h (the whole data, from its start) into out, which
 * has room for cnt * 12 + 16 bytes; how many were written. last: the
 * stream's end too */
ENTRY size_t pea_cmx_encode(void *mm, const u8 *h, size_t cnt, int last, u8 *out) {
  cmx *m = (cmx *)mm;
  m->op = out;
  while (cnt--) { code_byte(m, h, 0); advance(m, h, h[m->i]); }
  if (last) {
    *m->op++ = (u8)(m->x1 >> 24);
    *m->op++ = 255; *m->op++ = 255; *m->op++ = 255;
  }
  return (size_t)(m->op - out);
}

/* the stream's start: refill gives its next piece (0 bytes at the end;
 * past it the stream reads as zeros) */
ENTRY void pea_cmx_open(void *mm, refill_t refill, void *ctx) {
  cmx *m = (cmx *)mm;
  int k;
  m->refill = refill; m->ctx = ctx;
  for (k = 0; k < 4; k++) m->x = m->x << 8 | (u32)norm_dec(m);
}

/* decodes the whole data into h; with check set, h already holds them and
 * is only compared: 0 at the first byte that is not the same. 0 too for a
 * stream that ends well before the data do */
ENTRY int pea_cmx_decode(void *mm, u8 *h, int check) {
  cmx *m = (cmx *)mm;
  while (m->i < m->n) {
    int b;
    /* a whole stream is read at most to its end: this one is damaged */
    if (m->eof > 8) return 0;
    b = code_byte(m, h, 1);
    if (check) { if (h[m->i] != b) return 0; } else h[m->i] = (u8)b;
    advance(m, h, b);
  }
  return 1;
}
