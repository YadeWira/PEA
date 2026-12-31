/* libpea's filter (pea.h: pea_filter_encode and pea_filter_decode, through
   pealib.pas): the executables inside a stream of any bytes, recompressed
   by PEA; every other byte passed through as it was, for the archiver's
   own compressor. From POA's poafilter.c (itself from PPA's ppafilter.c
   and PJA's pjafilter.c), with executables in place of Ogg files.

   The filter's stream (doc/LIBRARY.md):

     "PEAF" 01                     magic and version
     records, each a tag byte:
       00 n bytes                  n raw bytes (n a LEB128 number, >= 1)
       01 size n stream            a file of `size` bytes, as a .pea of n
                                   bytes (peaformat's PeaEncode)
       02 size n pad 0... stream   the same, prepared: nothing coded; pad (0
                                   to 15) zero bytes put it at a multiple
                                   of 16
       FF                          the end
     03 to FE are left for records of later releases: a decoder that meets
     one stops with PEA_E_VERSION, as it does at a version past its own.

   The encoder finds an executable by its header (exe_extent: PE, ELF,
   thin Mach-O) and reads from the header alone where the file ends: the
   last byte its headers name (sections, segments, tables, signature).
   Every read is bounds-checked and every count capped; a header that does
   not hold together, or that names bytes past MAX_FILE or past the end of
   the input, is not a file, and the search goes on at the next byte. Bytes
   after a file that no header names (an overlay, an installer's archive)
   stay outside it: they go through as bytes, and the search goes on in
   them. Preparing (level 0), what follows an executable is also tried as a
   whole, for the streams in it (after_file). A file that PEA does not take, that does not come back byte for
   byte (the job verifies) or that does not get smaller
   (when it is coded) stays raw.

   Like the codec, this file calls no library: the host (pealib.pas) gives
   it memory and PEA's codec through peafilter_host. No 64-bit division
   either (a 32-bit build would call libgcc's __udivdi3). */
#include <stddef.h>
#include <stdint.h>

#define PEA_OK 0
#define PEA_E_DATA 2
#define PEA_E_MEMORY 3
#define PEA_E_READ 4
#define PEA_E_WRITE 5
#define PEA_E_ARG 6
#define PEA_E_VERSION 7

#if defined(_WIN32) && !defined(_WIN64)
#define PEA_CALL __cdecl
#else
#define PEA_CALL
#endif

typedef ptrdiff_t (PEA_CALL *pea_read_fn)(void *ctx, void *buf, size_t size);
typedef int (PEA_CALL *pea_write_fn)(void *ctx, const void *buf, size_t size);

/* what pealib.pas gives: memory, and a pool of threads that runs PEA's
   codec on one file at a time each. A job is submitted, runs when a thread
   is free, and is waited for, in any order. Then ok is set and, when ok,
   out (from alloc) and out_size: encoding, the file's .pea (ok = 0 when
   PEA does not take it); decoding, the file, which must be `expected`
   bytes. threads: accepted for the family's interface (a file is coded on
   one thread). */
typedef struct {
  const uint8_t *in;
  size_t size, expected;
  uint8_t *out;
  size_t out_size;
  int ok, threads;
  volatile int done;  /* set by the pool */
  /* decoding, not ok: why, when it is not damage (PEA_E_DATA): 1, the
     file's .pea is of a later format (PEA_E_VERSION); 2, there was no
     memory for it (PEA_E_MEMORY) */
  int cause;
  int other;           /* preparing: not an executable, but the bytes after one */
} job_t;
typedef struct {
  void *(*alloc)(size_t size);
  void (*release)(void *p);
  void *(*pool_open)(int threads, int encode);  /* encode: 0 decoding, else 1 + the level (pea.h's PEA_LEVEL_*) */
  void (*pool_submit)(void *pool, job_t *job);
  void (*pool_wait)(void *pool, job_t *job);
  void (*pool_close)(void *pool);
} host_t;

static host_t H;

void peafilter_host(const host_t *h) { H = *h; }

enum {
  MAX_FILE = 256 << 20,         /* the largest file recompressed; past it, raw */
  MIN_FILE = 256,               /* a smaller one would not get smaller */
  WINDOW = 1 << 20,             /* the encoder's first buffer */
  RAW_RUN = 1 << 18,            /* the longest raw record */
  AHEAD_BYTES = 64 << 20,       /* the files' bytes in the pool at most */
  IOBUF = 1 << 16,              /* the decoder's read buffer */
  MAX_PREPARED = 256 << 20,     /* the longest prepared .pea; past it, the file stays raw */
  UPX_HEAD = 1024,              /* where a packed ELF file has UPX's mark */
  UPX_TAIL = 4 << 20,           /* and how far past its headers' end UPX's header is looked for */
  AFTER_MAX = 64 << 20,         /* preparing: the bytes looked at after an executable, at most */
  AFTER_MIN = 256,              /* and at least */
  PREPARED_ALIGN = 16,          /* where a prepared .pea starts in the stream: peacodec's DATA_ALIGN */
  TAG_RAW = 0x00, TAG_FILE = 0x01, TAG_PREPARED = 0x02, TAG_END = 0xFF
};
static const uint8_t MAGIC[5] = {'P', 'E', 'A', 'F', 1};

static void copy(uint8_t *d, const uint8_t *s, size_t n) {
  while (n--) *d++ = *s++;
}
static void move_down(uint8_t *d, const uint8_t *s, size_t n) {  /* d < s */
  while (n--) *d++ = *s++;
}

/* ---------- where an executable ends ---------- */

enum { EXT_NOT = 0, EXT_MORE = -1 };
enum { K_PE = 1, K_ELF = 2, K_MACHO = 3 };

/* p[0..4): the kind of executable whose header may start there, or -1 */
static int signature(const uint8_t *p) {
  if (p[0] == 'M' && p[1] == 'Z') return K_PE;
  if (p[0] == 0x7F && p[1] == 'E' && p[2] == 'L' && p[3] == 'F') return K_ELF;
  if (p[0] == 0xCE && p[1] == 0xFA && p[2] == 0xED && (p[3] == 0xFE)) return K_MACHO;
  if (p[0] == 0xCF && p[1] == 0xFA && p[2] == 0xED && (p[3] == 0xFE)) return K_MACHO;
  if (p[0] == 0xFE && p[1] == 0xED && p[2] == 0xFA && (p[3] == 0xCE || p[3] == 0xCF)) return K_MACHO;
  return -1;
}

/* A header reader over p[0..n): every read checked. A read past n sets
   `more` (the bytes may still come); a read past MAX_FILE sets `bad` (they
   would be past what the filter takes). A read that fails gives 0. */
typedef struct {
  const uint8_t *p;
  size_t n;
  int be;           /* big-endian fields (ELF EI_DATA 2, Mach-O FE ED FA CE) */
  int more, bad;
} hr_t;

static int avail(hr_t *r, uint64_t off, uint64_t len) {
  if (off > MAX_FILE || len > MAX_FILE || off + len > MAX_FILE) { r->bad = 1; return 0; }
  if (off + len > r->n) { r->more = 1; return 0; }
  return 1;
}
static uint32_t u8at(hr_t *r, uint64_t off) {
  return avail(r, off, 1) ? r->p[off] : 0;
}
static uint32_t u16at(hr_t *r, uint64_t off) {
  if (!avail(r, off, 2)) return 0;
  const uint8_t *q = r->p + off;
  return r->be ? (uint32_t)q[0] << 8 | q[1] : (uint32_t)q[1] << 8 | q[0];
}
static uint32_t u32at(hr_t *r, uint64_t off) {
  if (!avail(r, off, 4)) return 0;
  const uint8_t *q = r->p + off;
  return r->be ? (uint32_t)q[0] << 24 | (uint32_t)q[1] << 16 | (uint32_t)q[2] << 8 | q[3]
               : (uint32_t)q[3] << 24 | (uint32_t)q[2] << 16 | (uint32_t)q[1] << 8 | q[0];
}
static uint64_t u64at(hr_t *r, uint64_t off) {
  uint64_t a = u32at(r, off), b = u32at(r, off + 4);
  return r->be ? a << 32 | b : b << 32 | a;
}

/* the end of a part at off of len bytes, kept in *end when larger; a part
   past MAX_FILE: bad */
static void reach(hr_t *r, uint64_t *end, uint64_t off, uint64_t len) {
  if (off > MAX_FILE || len > MAX_FILE || off + len > MAX_FILE) { r->bad = 1; return; }
  if (off + len > *end) *end = off + len;
}

/* PE: "MZ", e_lfanew at 3C to "PE\0\0", the COFF header, an optional
   header of PE32 (10B) or PE32+ (20B). The end: the largest of the headers
   (SizeOfHeaders, the section table) and of each section's raw data
   (PointerToRawData + SizeOfRawData); the certificate table (data
   directory 4, whose address is a file offset), which signing appends
   after the sections; the debug data that sits right after the sections
   (data directory 6's entries: old MSVC's MISC and CodeView records); and
   the COFF symbol table with its string table when it starts right after
   them (MinGW's unstripped files). Anything
   after that (an overlay: an installer's archive, a self-extractor's data)
   no header names: it stays outside. */
static uint64_t pe_end(hr_t *r) {
  uint64_t end = 0;
  if (u16at(r, 0) != 0x5A4D) return 0;
  uint64_t lfa = u32at(r, 0x3C);
  if (r->more || lfa < 0x40 || lfa > 0x10000) return 0;
  if (u32at(r, lfa) != 0x00004550) return 0;           /* "PE\0\0" */
  uint32_t nsec = u16at(r, lfa + 6);
  uint64_t symptr = u32at(r, lfa + 12), nsym = u32at(r, lfa + 16);
  uint32_t optsz = u16at(r, lfa + 20);
  uint64_t opt = lfa + 24;
  uint32_t magic = u16at(r, opt);
  if (r->more || r->bad) return 0;
  uint32_t ddoff;
  if (magic == 0x10B) ddoff = 96;
  else if (magic == 0x20B) ddoff = 112;
  else return 0;
  if (nsec < 1 || nsec > 96 || optsz < ddoff) return 0;
  uint32_t nrva = u32at(r, opt + ddoff - 4);
  uint32_t falign = u32at(r, opt + 36);
  uint64_t hdrs = u32at(r, opt + 60);
  if (r->more || r->bad) return 0;
  if (nrva > 16) nrva = 16;                             /* the loader reads 16 at most */
  if ((uint64_t)ddoff + 8u * nrva > optsz) return 0;
  if (falign == 0 || falign > 0x10000 || (falign & (falign - 1))) return 0;
  uint64_t sec = opt + optsz;
  reach(r, &end, 0, sec + 40u * nsec);
  reach(r, &end, 0, hdrs);
  for (uint32_t k = 0; k < nsec && !r->more && !r->bad; k++) {
    uint64_t s = sec + 40u * k;
    uint64_t size = u32at(r, s + 16), ptr = u32at(r, s + 20);
    if (size) reach(r, &end, ptr, size);
  }
  if (r->more || r->bad) return 0;
  uint64_t secend = end;
  /* the debug directory (data directory 6, at an address in a section):
     the data of its entries that sits after the sections (old MSVC's
     MISC and CodeView records), each starting at most 4 KiB after what
     came before; an entry elsewhere, or a directory that does not map to
     a section's bytes, adds nothing */
  if (nrva > 6) {
    uint64_t rva = u32at(r, opt + ddoff + 48), size = u32at(r, opt + ddoff + 52), at = 0;
    if (r->more || r->bad) return 0;
    if (rva && size && size <= 64u * 28u) {
      for (uint32_t k = 0; k < nsec && !at; k++) {
        uint64_t s = sec + 40u * k;
        uint64_t va = u32at(r, s + 12), rs = u32at(r, s + 16), rp = u32at(r, s + 20);
        if (rs && rva >= va && rva + size <= va + rs) at = rp + (rva - va);
      }
      for (uint64_t e = 0; at && e + 28 <= size && !r->more && !r->bad; e += 28) {
        uint64_t dsize = u32at(r, at + e + 16), dptr = u32at(r, at + e + 24);
        if (dsize && dptr >= secend && dptr <= end + 4096) reach(r, &end, dptr, dsize);
      }
      if (r->more || r->bad) return 0;
    }
  }
  uint64_t debugend = end;
  if (nrva > 4) {
    uint64_t at = u32at(r, opt + ddoff + 32), size = u32at(r, opt + ddoff + 36);
    if (at && size) {
      if (at < hdrs) return 0;
      reach(r, &end, at, size);
    }
  }
  /* the symbols: 18 bytes each, then the string table, its size first */
  if (symptr && nsym && symptr >= secend && symptr <= debugend + 4096 && nsym <= (1u << 22)) {
    uint64_t strtab = symptr + 18u * nsym;
    uint64_t strsize = u32at(r, strtab);
    if (r->more || r->bad) return 0;
    if (strsize < 4) strsize = 0;
    if (strsize <= (64u << 20)) reach(r, &end, strtab, strsize);
  }
  return r->more || r->bad ? 0 : end;
}

/* ELF, 32 or 64 bits, either byte order: e_ident (class 1 or 2, data 1 or
   2, version 1, the padding zero), e_type 1 to 4, e_version 1, e_ehsize and
   the table entry sizes as the class has them. The end: the largest of the
   ELF header, the program header table and each segment's file bytes
   (p_offset + p_filesz), the section header table and each section's bytes
   but those of SHT_NOBITS (sh_offset + sh_size). */
static uint64_t elf_end(hr_t *r) {
  uint64_t end = 0;
  uint32_t cls = u8at(r, 4), data = u8at(r, 5), ver = u8at(r, 6);
  if ((cls != 1 && cls != 2) || (data != 1 && data != 2) || ver != 1) return 0;
  for (int k = 9; k < 16; k++) if (u8at(r, (uint64_t)k)) return 0;
  if (r->more) return 0;
  r->be = data == 2;
  int is64 = cls == 2;
  uint32_t type = u16at(r, 16);
  uint32_t machine = u16at(r, 18);
  uint32_t eversion = u32at(r, 20);
  uint64_t phoff, shoff;
  uint32_t ehsize, phent, phnum, shent, shnum;
  if (is64) {
    phoff = u64at(r, 32); shoff = u64at(r, 40);
    ehsize = u16at(r, 52); phent = u16at(r, 54); phnum = u16at(r, 56); shent = u16at(r, 58); shnum = u16at(r, 60);
  } else {
    phoff = u32at(r, 28); shoff = u32at(r, 32);
    ehsize = u16at(r, 40); phent = u16at(r, 42); phnum = u16at(r, 44); shent = u16at(r, 46); shnum = u16at(r, 48);
  }
  if (r->more) return 0;
  if (type < 1 || type > 4 || machine == 0 || eversion != 1) return 0;
  if (ehsize != (is64 ? 64u : 52u)) return 0;
  if (phnum && phent != (is64 ? 56u : 32u)) return 0;
  if (shnum && shent != (is64 ? 64u : 40u)) return 0;
  /* PN_XNUM, or more sections than e_shnum holds (the count in section
     0): not taken */
  if (phnum >= 0xFFFF || phnum > 4096) return 0;
  if (shnum == 0 && shoff != 0) return 0;
  if (shnum >= 0xFF00) return 0;
  if (!phnum && !shnum) return 0;
  if ((phnum && phoff < ehsize) || (shnum && shoff < ehsize)) return 0;
  reach(r, &end, 0, ehsize);
  if (phnum) reach(r, &end, phoff, (uint64_t)phent * phnum);
  if (shnum) reach(r, &end, shoff, (uint64_t)shent * shnum);
  if (r->bad) return 0;
  for (uint32_t k = 0; k < phnum && !r->more && !r->bad; k++) {
    uint64_t h = phoff + (uint64_t)phent * k, off, size;
    if (is64) { off = u64at(r, h + 8); size = u64at(r, h + 32); }
    else { off = u32at(r, h + 4); size = u32at(r, h + 16); }
    if (size && !r->more) reach(r, &end, off, size);
  }
  for (uint32_t k = 0; k < shnum && !r->more && !r->bad; k++) {
    uint64_t h = shoff + (uint64_t)shent * k, off, size;
    uint32_t stype = u32at(r, h + 4);
    if (is64) { off = u64at(r, h + 24); size = u64at(r, h + 32); }
    else { off = u32at(r, h + 16); size = u32at(r, h + 20); }
    if (stype != 0 && stype != 8 && size && !r->more) reach(r, &end, off, size);   /* not NULL, not NOBITS */
  }
  return r->more || r->bad ? 0 : end;
}

/* Mach-O, one architecture (not fat), 32 or 64 bits, either byte order:
   filetype 1 to 12, the load commands (each at least 8 bytes, a multiple
   of 4, inside sizeofcmds). The end: the largest of the header with its
   load commands, each segment's file bytes (LC_SEGMENT, LC_SEGMENT_64:
   fileoff + filesize), the symbol and string tables (LC_SYMTAB) and the
   data of the linkedit commands (LC_CODE_SIGNATURE and its kind: dataoff +
   datasize). */
static uint64_t macho_end(hr_t *r) {
  uint64_t end = 0;
  uint8_t b0 = r->p[0];
  r->be = b0 == 0xFE;
  uint32_t magic = u32at(r, 0);
  int is64 = magic == 0xFEEDFACFu;
  if (!is64 && magic != 0xFEEDFACEu) return 0;
  uint64_t hdr = is64 ? 32 : 28;
  uint32_t filetype = u32at(r, 12), ncmds = u32at(r, 16);
  uint64_t sizeofcmds = u32at(r, 20);
  if (r->more) return 0;
  if (filetype < 1 || filetype > 12 || ncmds < 1 || ncmds > 4096 || sizeofcmds > (16u << 20)) return 0;
  if (sizeofcmds < 8u * ncmds) return 0;
  uint64_t cmdend = hdr + sizeofcmds, off = hdr;
  reach(r, &end, 0, cmdend);
  int segs = 0;
  for (uint32_t k = 0; k < ncmds && !r->more && !r->bad; k++) {
    uint32_t cmd = u32at(r, off), cs = u32at(r, off + 4);
    if (r->more) break;
    if (cs < 8 || (cs & 3) || off + cs > cmdend) return 0;
    switch (cmd) {
      case 0x01:                                         /* LC_SEGMENT */
        if (cs < 56) return 0;
        reach(r, &end, u32at(r, off + 32), u32at(r, off + 36));
        segs++;
        break;
      case 0x19:                                         /* LC_SEGMENT_64 */
        if (cs < 72) return 0;
        reach(r, &end, u64at(r, off + 40), u64at(r, off + 48));
        segs++;
        break;
      case 0x02: {                                       /* LC_SYMTAB */
        if (cs < 24) return 0;
        uint64_t symoff = u32at(r, off + 8), nsyms = u32at(r, off + 12);
        uint64_t stroff = u32at(r, off + 16), strsize = u32at(r, off + 20);
        if (nsyms > (1u << 24)) { r->bad = 1; break; }
        if (nsyms) reach(r, &end, symoff, nsyms * (is64 ? 16u : 12u));
        if (strsize) reach(r, &end, stroff, strsize);
        break;
      }
      /* LC_CODE_SIGNATURE, LC_SEGMENT_SPLIT_INFO, LC_FUNCTION_STARTS,
         LC_DATA_IN_CODE, LC_DYLIB_CODE_SIGN_DRS, LC_LINKER_OPTIMIZATION_HINT,
         LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS */
      case 0x1D: case 0x1E: case 0x26: case 0x29: case 0x2B: case 0x2E:
      case 0x80000033u: case 0x80000034u: {
        if (cs < 16) return 0;
        uint64_t doff = u32at(r, off + 8), dsize = u32at(r, off + 12);
        if (dsize) reach(r, &end, doff, dsize);
        break;
      }
      default: break;
    }
    off += cs;
  }
  if (!segs) return 0;
  return r->more || r->bad ? 0 : end;
}

/* The extent of the executable of kind `kind` that may start at p[0], with
   n bytes there (eof: no more will come): its length, EXT_NOT, or EXT_MORE
   when n bytes are not enough to tell. x keeps the end once the headers
   gave it, so that a long file's headers are read once. */
typedef struct { int kind; uint64_t end, tail; } ext_t;
static void ext_start(ext_t *x, int kind) { x->kind = kind; x->end = 0; x->tail = 0; }

static int upx_mark(const uint8_t *p) { return p[0] == 'U' && p[1] == 'P' && p[2] == 'X' && p[3] == '!'; }

/* UPX's header at p[0..36): its mark, a version and a format it has, and
   its checksum */
static int upx_header(const uint8_t *p) {
  uint32_t sum = 0;
  if (!upx_mark(p) || p[4] < 10 || p[4] > 20 || p[5] < 4) return 0;
  for (int k = 4; k < 31; k++) sum += p[k];
  return sum % 251 == p[31];
}

/* An ELF file UPX packed goes on past what its headers name: packed bytes
   that are not loaded, then UPX's header and 4 bytes. Without them no
   stream in it is found. When the mark is in the first UPX_HEAD bytes, the
   header is looked for from the end up to UPX_TAIL bytes on, or to where
   another ELF file starts; not there, the end stays. 0 when the n bytes
   are not enough to tell. */
static int upx_tail(const uint8_t *p, size_t n, int eof, ext_t *x) {
  if (!x->tail) {
    size_t head = x->end < UPX_HEAD ? (size_t)x->end : UPX_HEAD, k = 0;
    if (n < head) return eof;
    while (k + 4 <= head && !upx_mark(p + k)) k++;
    if (k + 4 > head) { x->kind = 0; return 1; }
    x->tail = x->end;
  }
  for (; x->tail < x->end + UPX_TAIL; x->tail++) {
    if (x->tail + 36 > n) {
      if (!eof) return 0;
      break;
    }
    const uint8_t *q = p + x->tail;
    if (q[0] == 0x7F && q[1] == 'E' && q[2] == 'L' && q[3] == 'F') break;
    if (upx_header(q)) {
      if (x->tail + 36 <= MAX_FILE) x->end = x->tail + 36;
      break;
    }
  }
  x->kind = 0;                                      /* told: not again */
  return 1;
}

static ptrdiff_t exe_extent(const uint8_t *p, size_t n, int eof, ext_t *x) {
  if (!x->end) {
    hr_t r;
    r.p = p; r.n = n; r.be = 0; r.more = 0; r.bad = 0;
    uint64_t end = 0;
    if (n >= 4) {
      if (x->kind == K_PE) end = pe_end(&r);
      else if (x->kind == K_ELF) end = elf_end(&r);
      else if (x->kind == K_MACHO) end = macho_end(&r);
    } else r.more = 1;
    if (r.bad) return EXT_NOT;
    if (r.more) return eof ? EXT_NOT : EXT_MORE;
    if (end < MIN_FILE || end > MAX_FILE) return EXT_NOT;
    x->end = end;
  }
  if (x->kind == K_ELF && x->end <= n && !upx_tail(p, n, eof, x)) return EXT_MORE;
  if (x->end <= n) return (ptrdiff_t)x->end;
  return eof ? EXT_NOT : EXT_MORE;
}

/* ---------- writing ---------- */

typedef struct {
  pea_write_fn write;
  void *ctx;
  int err;
  size_t at;                   /* bytes written, modulo the word: only its low bits are used */
} out_t;

static void put(out_t *o, const void *b, size_t n) {
  if (o->err || !n) return;
  if (o->write(o->ctx, b, n) != 0) o->err = PEA_E_WRITE;
  o->at += n;
}
static void put_num(out_t *o, uint64_t v) {
  uint8_t b[10];
  int k = 0;
  do { b[k] = (uint8_t)(v & 0x7F); v >>= 7; if (v) b[k] |= 0x80; k++; } while (v);
  put(o, b, (size_t)k);
}
static void put_raw(out_t *o, const uint8_t *b, size_t n) {
  if (!n) return;
  uint8_t t = TAG_RAW;
  put(o, &t, 1); put_num(o, n); put(o, b, n);
}

/* ---------- the encoder ---------- */

/* Files go to the pool as they are found, up to 8 per thread (or
   AHEAD_BYTES) ahead of the oldest, which is written as soon as it is done,
   with the raw bytes before it; so reading, compressing and writing
   overlap. What is written does not depend on any of this (nor on how the
   bytes were read): raw bytes go out in records of RAW_RUN bytes counted
   from the end of the last file written, the rest of a run just before the
   next file. */

typedef struct {
  pea_read_fn read;
  void *ctx;
  uint8_t *buf;
  size_t cap, have;
  int eof, err;
  /* buf[rs..): not written yet; files in the pool, oldest first: a ring of
     np from first, their place in buf in at[] */
  size_t rs;
  job_t *files;
  size_t *at;
  int first, np, maxp;
  size_t pbytes;
  void *pool;
  int threads, level;
  /* preparing: buf[after..] follows an executable and may be its archive (an
     installer's), to be tried as a whole up to the next executable or
     AFTER_MAX; -1 when there is none */
  ptrdiff_t after;
} in_t;

/* more bytes. When the buffer is full, what is before rs (written already)
   makes room, and every position kept moves with it (*x, the files); if it
   is still full, the buffer doubles. */
static void fill(in_t *s, size_t *x) {
  if (s->have == s->cap && s->rs) {
    size_t d = s->rs;
    move_down(s->buf, s->buf + d, s->have - d);
    s->have -= d; *x -= d; s->rs = 0;
    if (s->after >= 0) s->after -= (ptrdiff_t)d;     /* never before rs */
    for (int k = 0; k < s->np; k++) s->at[(s->first + k) % s->maxp] -= d;
  }
  if (s->have == s->cap) {
    size_t c = s->cap * 2;
    uint8_t *b = H.alloc(c);
    if (!b) { s->err = PEA_E_MEMORY; return; }
    copy(b, s->buf, s->have);
    H.release(s->buf);
    s->buf = b; s->cap = c;
  }
  ptrdiff_t got = s->read(s->ctx, s->buf + s->have, s->cap - s->have);
  if (got < 0) s->err = PEA_E_READ;
  else if (got == 0) s->eof = 1;
  else s->have += (size_t)got;
}

/* raw bytes up to `to`: whole RAW_RUN records only, unless `all` */
static void raw_upto(in_t *s, out_t *o, size_t to, int all) {
  while (to - s->rs >= RAW_RUN) { put_raw(o, s->buf + s->rs, RAW_RUN); s->rs += RAW_RUN; }
  if (all) { put_raw(o, s->buf + s->rs, to - s->rs); s->rs = to; }
}

/* the file buf[c..c+len) to the pool, as a copy (the buffer moves) */
static void submit(in_t *s, size_t c, size_t len, int other) {
  int k = (s->first + s->np) % s->maxp;
  job_t *f = &s->files[k];
  uint8_t *in = H.alloc(len);
  if (!in) { s->err = PEA_E_MEMORY; return; }
  copy(in, s->buf + c, len);
  f->in = in; f->size = len; f->expected = 0; f->out = 0; f->out_size = 0; f->ok = 0; f->done = 0; f->cause = 0; f->other = other;
  /* a file alone gets the threads; more files share them (the codec uses one) */
  f->threads = s->threads / (s->np + 1);
  if (f->threads < 1) f->threads = 1;
  s->at[k] = c;
  s->np++; s->pbytes += len;
  H.pool_submit(s->pool, f);
}

/* an error already: what is left is only waited for */
static int failed(const in_t *s, const out_t *o) {
  return s->err || o->err;
}

/* a file of size bytes PEA took and made smaller, in a record the decoder
   takes (size <= MAX_FILE, 0 < n < size) */
static int smaller(const job_t *f, size_t size, int level) {
  if (level == 0) return f->ok && f->out_size && f->out_size <= MAX_PREPARED && size <= MAX_FILE;
  return f->ok && f->out_size && f->out_size + 12 < size && size <= MAX_FILE;
}

/* the oldest file in the pool, waited for and written with the raw bytes
   before it; one PEA did not take, or that did not get smaller, stays in
   the raw run around it */
static void retire(in_t *s, out_t *o) {
  int k = s->first;
  job_t *f = &s->files[k];
  size_t size = f->size;
  H.pool_wait(s->pool, f);
  if (smaller(f, size, s->level) && !failed(s, o)) {
    raw_upto(s, o, s->at[k], 1);
    uint8_t t = s->level ? TAG_FILE : TAG_PREPARED;
    put(o, &t, 1); put_num(o, size); put_num(o, f->out_size);
    if (!s->level) {
      static const uint8_t zero[PREPARED_ALIGN] = {0};
      uint8_t pad = (uint8_t)((0 - (o->at + 1)) & (PREPARED_ALIGN - 1));
      put(o, &pad, 1); put(o, zero, pad);
    }
    put(o, f->out, f->out_size);
    s->rs = s->at[k] + size;
  }
  if (f->out) H.release(f->out);
  if (f->in) H.release((void *)f->in);
  s->first = (s->first + 1) % s->maxp;
  s->np--; s->pbytes -= f->size;
}

/* a place in the pool for len bytes more */
static void make_room(in_t *s, out_t *o, size_t len) {
  /* what is done already waits here for the oldest: a prepared .pea may be
     several times its file, so those count by their own size. When they are
     written does not change what is */
  while (s->np && !s->level) {
    size_t held = 0;
    for (int k = 0; k < s->np; k++) {
      job_t *f = &s->files[(s->first + k) % s->maxp];
      if (!f->done) continue;
      H.pool_wait(s->pool, f);                    /* returns at once; its out is ours now */
      held += f->out_size;
    }
    if (held <= AHEAD_BYTES) break;
    retire(s, o);
  }
  while (s->np && (s->np == s->maxp || s->pbytes + len > AHEAD_BYTES)) retire(s, o);
}

/* what follows the last executable, up to `to`, goes to the pool: installers
   keep their files there, deflated. No streams in it: raw as always */
static void after_file(in_t *s, out_t *o, size_t to) {
  size_t c = (size_t)s->after;
  if (s->after < 0) return;
  s->after = -1;
  if (to - c < AFTER_MIN) return;
  make_room(s, o, to - c);
  submit(s, c, to - c, 1);
}

int peafilter_encode(pea_read_fn read, void *read_ctx, pea_write_fn write, void *write_ctx, int threads, int level) {
  if (!read || !write || !H.alloc || level < 0 || level > 2) return PEA_E_ARG;
  if (threads < 1) threads = 1;
  in_t s = {0};
  s.read = read; s.ctx = read_ctx; s.cap = WINDOW;
  s.maxp = 8 * threads; s.threads = threads; s.level = level; s.after = -1;
  out_t o = {write, write_ctx, 0, 0};
  s.buf = H.alloc(s.cap);
  s.files = H.alloc(sizeof(job_t) * (size_t)s.maxp);
  s.at = H.alloc(sizeof(size_t) * (size_t)s.maxp);
  s.pool = H.pool_open(threads, 1 + level);
  if (!s.buf || !s.files || !s.at || !s.pool) s.err = PEA_E_MEMORY;
  put(&o, MAGIC, sizeof MAGIC);
  size_t pos = 0;                                 /* where the search goes on */
  while (!failed(&s, &o)) {
    size_t c = pos;
    int kind = -1;
    while (c + 4 <= s.have && (kind = signature(s.buf + c)) < 0) c++;
    if (s.after >= 0 && c - (size_t)s.after >= AFTER_MAX) after_file(&s, &o, (size_t)s.after + AFTER_MAX);
    if (!s.np) raw_upto(&s, &o, s.after >= 0 ? (size_t)s.after : c, 0);
    if (c + 4 > s.have) {                         /* no file starts in what is here */
      if (s.eof) {
        size_t end = s.have;                      /* c stopped 3 bytes before */
        if (s.after >= 0 && end - (size_t)s.after > AFTER_MAX) end = (size_t)s.after + AFTER_MAX;
        after_file(&s, &o, end);
        while (s.np) retire(&s, &o);
        raw_upto(&s, &o, s.have, 1);
        break;
      }
      pos = c;
      /* files in the pool while raw bytes pile up behind them: write them,
         so that the buffer does not grow with the raw bytes */
      if (s.np && s.have - s.rs >= AHEAD_BYTES) while (s.np) retire(&s, &o);
      fill(&s, &pos);
      continue;
    }
    ptrdiff_t len;
    ext_t x;
    ext_start(&x, kind);
    for (;;) {
      len = exe_extent(s.buf + c, s.have - c, s.eof, &x);
      if (len != EXT_MORE || s.eof || s.err || s.have - c > MAX_FILE) break;
      fill(&s, &c);
    }
    if (s.err) break;
    if (len <= 0) { pos = c + 1; continue; }
    after_file(&s, &o, c);
    make_room(&s, &o, (size_t)len);
    submit(&s, c, (size_t)len, 0);
    pos = c + (size_t)len;
    if (!level) s.after = (ptrdiff_t)pos;
  }
  /* on an error, the files still in the pool are waited for and dropped */
  while (s.np) {
    job_t *f = &s.files[s.first];
    H.pool_wait(s.pool, f);
    if (f->out) H.release(f->out);
    if (f->in) H.release((void *)f->in);
    s.first = (s.first + 1) % s.maxp; s.np--;
  }
  if (!failed(&s, &o)) { uint8_t t = TAG_END; put(&o, &t, 1); }
  if (s.pool) H.pool_close(s.pool);
  if (s.buf) H.release(s.buf);
  if (s.files) H.release(s.files);
  if (s.at) H.release(s.at);
  return s.err ? s.err : o.err;
}

/* ---------- the decoder ---------- */

typedef struct {
  pea_read_fn read;
  void *ctx;
  uint8_t *buf;
  size_t p, n;
  int err;
} rd_t;

static size_t rd(rd_t *r, uint8_t *d, size_t want) {
  size_t got = 0;
  while (got < want && !r->err) {
    if (r->p == r->n) {
      ptrdiff_t k = r->read(r->ctx, r->buf, IOBUF);
      if (k < 0) { r->err = PEA_E_READ; break; }
      if (k == 0) break;
      r->p = 0; r->n = (size_t)k;
    }
    size_t k = r->n - r->p;
    if (k > want - got) k = want - got;
    copy(d + got, r->buf + r->p, k);
    r->p += k; got += k;
  }
  return got;
}
static int rd_byte(rd_t *r) {
  if (r->p == r->n) {
    if (r->err) return -1;
    ptrdiff_t k = r->read(r->ctx, r->buf, IOBUF);
    if (k < 0) r->err = PEA_E_READ;
    if (k <= 0) return -1;
    r->p = 0; r->n = (size_t)k;
  }
  return r->buf[r->p++];
}
static int rd_num(rd_t *r, uint64_t *v) {
  *v = 0;
  for (int sh = 0; sh < 64; sh += 7) {
    int b = rd_byte(r);
    if (b < 0) return 0;
    *v |= (uint64_t)(b & 0x7F) << sh;
    if (!(b & 0x80)) return 1;
  }
  return 0;
}

/* The decoder works the same way: each file's stream goes to the pool as
   it is read, raw records wait in memory behind the files before them, and
   the oldest item is written as soon as it can be: up to 8 files per
   thread (or AHEAD_BYTES) ahead. */
typedef struct {
  int file;          /* 1: job holds a file in the pool; 0: raw bytes in job.in */
  job_t job;
  size_t held;       /* what it counts for in the queue's bytes */
} item_t;
typedef struct {
  item_t *items;     /* a ring of n from first */
  int first, n, max, files, maxf;
  size_t bytes;
  void *pool;
} queue_t;

static void drop(queue_t *q, item_t *it) {
  if (it->file) {
    H.pool_wait(q->pool, &it->job);
    if (it->job.out) H.release(it->job.out);
    q->files--;
  }
  if (it->job.in) H.release((void *)it->job.in);
  q->bytes -= it->held;
  q->first = (q->first + 1) % q->max; q->n--;
}

/* the oldest item written; PEA_E_DATA when its file did not come back
   (PEA_E_VERSION when a later PEA wrote its .pea) */
static int retire_item(queue_t *q, out_t *o) {
  item_t *it = &q->items[q->first];
  int res = PEA_OK;
  if (!it->file) put(o, it->job.in, it->job.size);
  else {
    H.pool_wait(q->pool, &it->job);
    if (!it->job.ok) res = it->job.cause == 1 ? PEA_E_VERSION : it->job.cause == 2 ? PEA_E_MEMORY : PEA_E_DATA;
    else if (it->job.out_size != it->job.expected) res = PEA_E_DATA;
    else put(o, it->job.out, it->job.out_size);
  }
  drop(q, it);
  return res;
}

int peafilter_decode(pea_read_fn read, void *read_ctx, pea_write_fn write, void *write_ctx, int threads) {
  if (!read || !write || !H.alloc) return PEA_E_ARG;
  if (threads < 1) threads = 1;
  rd_t r = {read, read_ctx, 0, 0, 0, 0};
  out_t o = {write, write_ctx, 0, 0};
  queue_t q = {0};
  q.maxf = 8 * threads; q.max = 2 * q.maxf + 2;
  r.buf = H.alloc(IOBUF);
  q.items = H.alloc(sizeof(item_t) * (size_t)q.max);
  q.pool = H.pool_open(threads, 0);
  int res = PEA_E_DATA;
  if (!r.buf || !q.items || !q.pool) { res = PEA_E_MEMORY; goto done; }
  /* the magic, then the version: one past this release's is a later PEA's
     (PEA_E_VERSION) */
  {
    for (size_t k = 0; k + 1 < sizeof MAGIC; k++) if (rd_byte(&r) != MAGIC[k]) goto done;
    int v = rd_byte(&r);
    if (v > MAGIC[4]) { res = PEA_E_VERSION; goto done; }
    if (v != MAGIC[4]) goto done;
  }
  for (;;) {
    int t = rd_byte(&r);
    uint64_t n, size;
    if (t == TAG_END) {
      res = PEA_OK;
      while (q.n && res == PEA_OK && !o.err) res = retire_item(&q, &o);
      break;
    }
    /* room for one more item */
    int bad = 0;
    while (q.n && (q.n >= q.max - 1 || q.files >= q.maxf || q.bytes >= AHEAD_BYTES)) {
      int rr = retire_item(&q, &o);
      if (rr != PEA_OK) { res = rr; bad = 1; break; }
    }
    if (bad || o.err) break;
    item_t *it = &q.items[(q.first + q.n) % q.max];
    if (t == TAG_RAW) {
      if (!rd_num(&r, &n) || !n || n > RAW_RUN) break;
      uint8_t *b = H.alloc((size_t)n);
      if (!b) { res = PEA_E_MEMORY; break; }
      it->file = 0; it->job.in = b; it->job.size = (size_t)n; it->job.out = 0;
      q.n++; it->held = (size_t)n; q.bytes += it->held;
      if (rd(&r, b, (size_t)n) != n) break;
    } else if (t == TAG_FILE || t == TAG_PREPARED) {
      if (!rd_num(&r, &size) || !rd_num(&r, &n) || !size || size > MAX_FILE || !n) break;
      if (t == TAG_FILE ? n >= size : n > MAX_PREPARED) break;
      if (t == TAG_PREPARED) {
        int pad = rd_byte(&r);
        if (pad < 0 || pad >= PREPARED_ALIGN) break;
        while (pad && rd_byte(&r) == 0) pad--;
        if (pad) break;
      }
      uint8_t *st = H.alloc((size_t)n);
      if (!st) { res = PEA_E_MEMORY; break; }
      it->file = 0; it->job.in = st; it->job.size = (size_t)n; it->job.expected = (size_t)size;
      it->job.out = 0; it->job.out_size = 0; it->job.ok = 0; it->job.done = 0; it->job.cause = 0;
      q.n++; it->held = (size_t)n; q.bytes += it->held;
      if (rd(&r, st, (size_t)n) != n) break;
      if (size > n) { q.bytes += (size_t)(size - n); it->held = (size_t)size; }
      it->file = 1; q.files++;
      it->job.threads = threads / q.files; if (it->job.threads < 1) it->job.threads = 1;
      H.pool_submit(q.pool, &it->job);
    } else {
      /* 03 to FE: a record of a later PEA; anything else (the end of the
         input) a data error */
      if (t > TAG_PREPARED && t < TAG_END) res = PEA_E_VERSION;
      break;
    }
  }
done:
  if (q.items) while (q.n) drop(&q, &q.items[q.first]);
  if (q.pool) H.pool_close(q.pool);
  if (q.items) H.release(q.items);
  if (r.buf) H.release(r.buf);
  if (r.err) return r.err;
  if (o.err) return o.err;
  return res;
}
