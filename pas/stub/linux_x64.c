/* The loader of PEA's runnable mode, Linux x86-64: the program PEA puts
   in front of a packed executable. It finds the trailer at the end of its
   own file (/proc/self/exe), decodes the original program (PXL1, then
   E8/E9 undone) straight into an anonymous memory file (memfd), and runs
   that with the same arguments and environment (execveat): no file is
   written to disk, and the original's bytes are the ones that run.

   No C library: a static, position-independent program of a few KiB.
   On any failure it says why on stderr and exits with 127.

   Trailer (the last 64 bytes of the packed file, little-endian):
     0  8  magic "PEAEXE" 0x1A 0x01
     8  8  the original's size
     16 8  the payload's size
     24 8  the payload's offset in the file
     32 4  flags: bit 0, E8/E9 over the whole original
     36 4  method: 1 = PXL1
     40 16 the original's BLAKE3-128 (for pea x; the loader does not check it)
     56 8  zero

   SPDX-License-Identifier: MIT */
#include <stddef.h>
#include <stdint.h>
#include "pxl_decode.h"

#define SYS_write 1
#define SYS_open 2
#define SYS_close 3
#define SYS_fstat 5
#define SYS_mmap 9
#define SYS_munmap 11
#define SYS_exit_group 231
#define SYS_ftruncate 77
#define SYS_memfd_create 319
#define SYS_execveat 322

static long sc1(long n, long a) {
    long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a) : "rcx", "r11", "memory"); return r;
}
static long sc2(long n, long a, long b) {
    long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b) : "rcx", "r11", "memory"); return r;
}
static long sc3(long n, long a, long b, long c) {
    long r; __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r;
}
static long sc5(long n, long a, long b, long c, long d, long e) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    return r;
}
static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    long r;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

__attribute__((noreturn)) static void fail(const char *what)
{
    static const char pre[] = "pea loader: ";
    sc3(SYS_write, 2, (long)pre, sizeof pre - 1);
    sc3(SYS_write, 2, (long)what, (long)slen(what));
    sc3(SYS_write, 2, (long)"\n", 1);
    sc1(SYS_exit_group, 127);
    __builtin_unreachable();
}

static uint64_t le64(const uint8_t *p) { uint64_t v; __builtin_memcpy(&v, p, 8); return v; }
static uint32_t le32(const uint8_t *p) { uint32_t v; __builtin_memcpy(&v, p, 4); return v; }

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_POPULATE 0x8000
#define MFD_CLOEXEC 1
#define MFD_EXEC 0x10
#define AT_EMPTY_PATH 0x1000
#define TRAILER 64

struct kstat { uint64_t dev, ino, nlink; uint32_t mode, uid, gid, pad0; uint64_t rdev; int64_t size, blksize, blocks; uint64_t t[6]; int64_t unused[3]; };

__attribute__((noreturn, used)) void pea_main(long *sp)
{
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;

    long fd = sc2(SYS_open, (long)"/proc/self/exe", 0);
    if (fd < 0) fail("cannot open /proc/self/exe");
    struct kstat st;
    if (sc2(SYS_fstat, fd, (long)&st) < 0) fail("cannot stat itself");
    uint64_t fsize = (uint64_t)st.size;
    if (fsize < TRAILER) fail("no trailer");
    long m = sc6(SYS_mmap, 0, (long)fsize, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);
    if (m < 0 && m > -4096) fail("cannot map itself");
    const uint8_t *f = (const uint8_t *)m;
    sc1(SYS_close, fd);
    const uint8_t *t = f + fsize - TRAILER;
    static const uint8_t magic[8] = { 'P', 'E', 'A', 'E', 'X', 'E', 0x1A, 0x01 };
    for (int i = 0; i < 8; i++) if (t[i] != magic[i]) fail("not a PEA-packed program (bad trailer)");
    uint64_t osize = le64(t + 8), psize = le64(t + 16), poff = le64(t + 24);
    uint32_t flags = le32(t + 32), method = le32(t + 36);
    if (method != 1) fail("an unknown method");
    if (poff > fsize - TRAILER || psize > fsize - TRAILER - poff || osize == 0) fail("a damaged trailer");

    /* the memory file, named after the program */
    const char *name = argc > 0 && argv[0] ? argv[0] : "pea";
    for (const char *p = name; *p; p++) if (*p == '/' && p[1]) name = p + 1;
    long mfd = sc2(SYS_memfd_create, (long)name, MFD_CLOEXEC | MFD_EXEC);
    if (mfd == -22) mfd = sc2(SYS_memfd_create, (long)name, MFD_CLOEXEC);   /* EINVAL: a kernel without MFD_EXEC */
    if (mfd < 0) fail("cannot create a memory file (memfd_create)");
    if (sc2(SYS_ftruncate, mfd, (long)osize) < 0) fail("not enough memory for the program");
    long o = sc6(SYS_mmap, 0, (long)osize, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, mfd, 0);
    if (o < 0 && o > -4096) fail("cannot map the memory file");
    uint8_t *out = (uint8_t *)o;
    if (pxl_decode(f + poff, (size_t)psize, out, (size_t)osize) != 0) fail("the packed program is damaged");
    if (flags & 1) pxl_e8e9_decode(out, (size_t)osize);
    sc2(SYS_munmap, o, (long)osize);
    sc2(SYS_munmap, m, (long)fsize);

    long r = sc5(SYS_execveat, mfd, (long)"", (long)argv, (long)envp, AT_EMPTY_PATH);
    (void)r;
    fail("cannot run the program from memory (execveat)");
}

__asm__(
    ".text\n"
    ".global _start\n"
    "_start:\n"
    "  xor %rbp, %rbp\n"
    "  mov %rsp, %rdi\n"
    "  and $-16, %rsp\n"
    "  call pea_main\n"
    "  hlt\n");
