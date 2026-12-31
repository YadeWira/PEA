/* A small ARM64 program for the tests: calls (BL), addresses of data
 * (ADRP) and tables. Built with
 *   aarch64-linux-gnu-gcc -O2 -s -o a64.elf a64.c
 * and, for the x86 filters and models,
 *   gcc -O2 -Wl,-s -Wl,-z,noseparate-code -o x64.elf a64.c
 *   i686-w64-mingw32-gcc -O2 -s -o x86.exe a64.c
 * SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *words[] = { "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta" };
static unsigned table[64];

#define F(n) __attribute__((noinline)) static unsigned f##n(unsigned x) \
    { table[(x + n) & 63] += x * (n + 3); return printf("%s %u\n", words[(x + n) & 7], table[x & 63]) + x; }
F(1) F(2) F(3) F(4) F(5) F(6) F(7) F(8) F(9) F(10) F(11) F(12) F(13) F(14) F(15) F(16)

static unsigned (*const all[])(unsigned) = { f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16 };

int main(int argc, char **argv)
{
    unsigned x = argc > 1 ? (unsigned)strtoul(argv[1], 0, 10) : 7;
    for (size_t i = 0; i < sizeof all / sizeof *all; i++)
        x = all[i](x);
    return (int)(x + strlen(words[x & 7])) & 1;
}
