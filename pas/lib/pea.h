/* libpea: PEA as a library, for archivers and other programs.

   PEA recompresses executables losslessly (PE, ELF, Mach-O, with or
   without UPX): the original comes back byte for byte. The library is one
   shared object (pea.so, pea.dll, pea.dylib) with a C interface, shaped as
   POA's libpoa (and PPA's libppa, PJA's libpja); every function may be
   called from several threads at once.

   Two ways to use it:

   - One file in memory: pea_compress() writes a .pea (the same format as
     the `pea` command, with the original's size and BLAKE3 hash), and
     pea_decompress() gives the original back. The `pea` command takes any
     file, and stores as it is what its model does not make smaller (the
     .pea's "stored" flag); the library does not: a file PEA would store,
     or whose .pea would not be smaller, comes back as PEA_E_NOT_TAKEN,
     and the caller stores it its own way.

   - A filter over a stream of any bytes, for an archiver that puts many
     files in one stream (a solid block): pea_filter_encode() finds the
     executables inside (PE, ELF, Mach-O), recompresses each one that comes
     back byte for byte and gets smaller, and passes every other byte
     through untouched, so the archiver's own compressor (LZMA2, zstd...)
     still sees them. pea_filter_decode() gives the stream back. The
     filter's format is in doc/LIBRARY.md.

   Every buffer the library returns is freed with pea_free(), never with
   free().

   PEA's formats are not frozen before 0.9.0: what a published release
   wrote is read by every later one; a .pea or a filter stream a later
   release wrote may not open in an earlier one. It says so with
   PEA_E_VERSION when the .pea's format number or a record of the stream is
   past its own, and with PEA_E_DATA when only the way the data is coded is
   new (PEA_LEVEL_FAST's for 0.4.1, a .pea of PEA_LEVEL_PREPARE for 0.5.0). */
#ifndef PEA_H
#define PEA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && !defined(_WIN64)
#define PEA_CALL __cdecl
#else
#define PEA_CALL
#endif

enum {
  PEA_OK = 0,
  PEA_E_NOT_TAKEN = 1,  /* pea_compress: PEA would store the file as it is
                           (its model does not make it smaller), or the .pea
                           would not be smaller, or the file is empty or
                           over 2 GiB: store it as is */
  PEA_E_DATA = 2,       /* the input is damaged or not PEA's */
  PEA_E_MEMORY = 3,     /* out of memory, or over a size limit */
  PEA_E_READ = 4,       /* the filter's read callback failed */
  PEA_E_WRITE = 5,      /* the filter's write callback failed */
  PEA_E_ARG = 6,        /* a null pointer or a bad argument */
  PEA_E_VERSION = 7     /* written by a newer PEA: a .pea format, a filter
                           version or record this release does not know;
                           also damage that lands on one of those bytes,
                           which cannot be told apart */
};

/* Error codes may be added; a caller treats one it does not know as an
   error, as it treats PEA_E_DATA. */

/* "pea 0.0.1" */
const char *PEA_CALL pea_version(void);

/* A file -> a .pea, verified by decoding it back. Any file is tried (an
   executable gains most); PEA_E_NOT_TAKEN when PEA would only store it.
   threads: accepted (1 to 64) for the family's interface; a file is coded
   on one thread. On PEA_OK, *out holds *out_size bytes (fewer than
   in_size), to free with pea_free(). */
int PEA_CALL pea_compress(const void *in, size_t in_size, void **out, size_t *out_size, int threads);

/* The levels: PEA_LEVEL_PREPARE leaves the coding to the caller's own
   compressor (LZMA2, zstd...): the .pea holds the file's data as it is, its
   UPX and deflate streams unpacked and its code and tables transformed, so
   it may be larger than the file, and it is for compressing next, never to
   keep. PEA_LEVEL_FAST and PEA_LEVEL_DEFAULT are the command's -m1 and -m2.
   PEA_LEVEL_FAST codes with LZMA in
   the model's place: much sooner, above all to extract, and larger;
   PEA_LEVEL_DEFAULT, the model, is what pea_compress and pea_filter_encode
   do. Extracting takes no level; 0.4.1 and earlier do not read what
   PEA_LEVEL_FAST wrote, nor 0.5.0 what PEA_LEVEL_PREPARE did. */
enum { PEA_LEVEL_PREPARE = 0, PEA_LEVEL_FAST = 1, PEA_LEVEL_DEFAULT = 2 };

/* pea_compress at a level; another level: PEA_E_ARG */
int PEA_CALL pea_compress_level(const void *in, size_t in_size, void **out, size_t *out_size, int threads,
                                int level);

/* A .pea -> the original, checked against its size and hash. Also a .pea
   the `pea` command stored (flag "stored"). max_size caps the original's
   size (0: no cap but the library's own, 2^31; above the cap:
   PEA_E_MEMORY, before decoding). PEA_E_VERSION: a newer PEA wrote it. */
int PEA_CALL pea_decompress(const void *in, size_t in_size, void **out, size_t *out_size,
                            size_t max_size, int threads);

void PEA_CALL pea_free(void *p);

/* The filter's callbacks. read: up to size bytes into buf; returns how
   many (0 at the end), or -1 on an error. write: all size bytes; returns 0,
   or -1 on an error. */
typedef ptrdiff_t (PEA_CALL *pea_read_fn)(void *ctx, void *buf, size_t size);
typedef int (PEA_CALL *pea_write_fn)(void *ctx, const void *buf, size_t size);

/* Every byte read -> the filter's stream, written. threads (1 to 64): how
   many executables are coded at once. */
int PEA_CALL pea_filter_encode(pea_read_fn read, void *read_ctx, pea_write_fn write, void *write_ctx,
                               int threads);
/* pea_filter_encode at a level (above); another level: PEA_E_ARG */
int PEA_CALL pea_filter_encode_level(pea_read_fn read, void *read_ctx, pea_write_fn write, void *write_ctx,
                                     int threads, int level);
/* The filter's stream, read -> the original bytes, written. PEA_E_VERSION:
   a newer PEA wrote it (a filter version or a record it does not know, or a
   file's .pea of a later format); what came before it may have
   been written already. */
int PEA_CALL pea_filter_decode(pea_read_fn read, void *read_ctx, pea_write_fn write, void *write_ctx,
                               int threads);

#ifdef __cplusplus
}
#endif
#endif
