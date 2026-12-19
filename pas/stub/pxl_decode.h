/* PXL1's decoder (pas/peapxl.pas has the format and the encoder), for the
   loader of PEA's runnable mode: no library calls, never reads or writes
   outside its buffers. Returns 0 when the stream gives exactly out_len
   bytes and ends there, -1 otherwise.

   SPDX-License-Identifier: MIT */
#ifndef PXL_DECODE_H
#define PXL_DECODE_H

#include <stddef.h>
#include <stdint.h>

static inline void pxl_copy8(uint8_t *d, const uint8_t *s)
{
    uint64_t v;
    __builtin_memcpy(&v, s, 8);
    __builtin_memcpy(d, &v, 8);
}

static int pxl_decode(const uint8_t *c, size_t clen, uint8_t *dst, size_t out_len)
{
    size_t ip = 0, op = 0, rep = 0;
    while (op < out_len) {
        if (ip >= clen) return -1;
        unsigned t = c[ip++];
        size_t nl = t >> 4;
        if (nl == 15) {
            unsigned x;
            do {
                if (ip >= clen) return -1;
                x = c[ip++];
                nl += x;
                if (nl > out_len) return -1;
            } while (x == 255);
        }
        if (nl > out_len - op || nl > clen - ip) return -1;
        if (nl <= 16 && op + 16 <= out_len && ip + 16 <= clen) {
            pxl_copy8(dst + op, c + ip);
            pxl_copy8(dst + op + 8, c + ip + 8);
        } else {
            for (size_t q = 0; q < nl; q++) dst[op + q] = c[ip + q];
        }
        ip += nl; op += nl;
        if (op == out_len) break;
        /* the offset */
        if (ip >= clen) return -1;
        size_t off;
        if (c[ip] == 0) {
            ip++;
            if (rep == 0) return -1;
            off = rep;
        } else {
            uint64_t v = 0;
            int sh = 0;
            unsigned b;
            do {
                if (ip >= clen || sh > 28) return -1;
                b = c[ip++];
                v |= (uint64_t)(b & 127) << sh;
                sh += 7;
            } while (b & 128);
            if (v == 0 || v > op) return -1;
            off = (size_t)v;
        }
        rep = off;
        size_t ml = t & 15;
        if (ml == 15) {
            unsigned x;
            do {
                if (ip >= clen) return -1;
                x = c[ip++];
                ml += x;
                if (ml > out_len) return -1;
            } while (x == 255);
        }
        ml += 4;
        if (ml > out_len - op) return -1;
        uint8_t *d = dst + op;
        const uint8_t *s = d - off;
        if (off >= 8 && op + ml + 8 <= out_len) {
            for (size_t q = 0; q < ml; q += 8) pxl_copy8(d + q, s + q);
        } else {
            for (size_t q = 0; q < ml; q++) d[q] = s[q];
        }
        op += ml;
    }
    return ip == clen ? 0 : -1;
}

/* peacm's E8E9Decode over b[0..len): the same steps in the same order (a
   change at i can make i + 1 .. i + 3 an E8 or E9 that is then decoded);
   8 bytes at a time are skipped while none of them is E8 or E9. */
static void pxl_e8e9_decode(uint8_t *b, size_t len)
{
    if (len < 5) return;
    size_t i = 0, end = len - 4;
    while (i < end) {
        if (i + 8 <= end) {
            uint64_t x;
            __builtin_memcpy(&x, b + i, 8);
            uint64_t z = (x & 0xFEFEFEFEFEFEFEFEull) ^ 0xE8E8E8E8E8E8E8E8ull;
            if (((z - 0x0101010101010101ull) & ~z & 0x8080808080808080ull) == 0) { i += 8; continue; }
        }
        if ((b[i] & 0xFE) == 0xE8 && (((unsigned)b[i + 4] + 1) & 0xFE) == 0) {
            uint32_t a = ((uint32_t)b[i + 1] | ((uint32_t)b[i + 2] << 8) | ((uint32_t)b[i + 3] << 16)) - (uint32_t)i;
            b[i + 1] = (uint8_t)a;
            b[i + 2] = (uint8_t)(a >> 8);
            b[i + 3] = (uint8_t)(a >> 16);
        }
        i++;
    }
}

#endif
