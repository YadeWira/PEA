# libpea: PEA as a library and a 7-Zip plugin

`libpea` is one shared object (`pea.so`, `pea.dll`, `pea.dylib`) that does
two jobs, as POA's `libpoa`, PPA's `libppa` and PJA's `libpja` do (its
shape, and their code where the format does not differ):

- a **C library** (`pas/lib/pea.h`) for any program: one file in memory to
  a `.pea` and back, and a **filter** over a stream of any bytes, which
  finds the executables inside it;
- a **codec plugin for 7-Zip and 7-Zip-zstd**, the method `PEA1`, which is
  that filter.

PEA's formats are not frozen before 0.9.0: a `.pea`, a filter stream or a
7-Zip archive a later release wrote may not open in an earlier one. It
then says `PEA_E_VERSION` (7-Zip's "Unsupported Method") for a format
number or a record past its own, or `PEA_E_DATA` ("Data Error") when only
the way a `.pea`'s data is coded is new.

It is built from `pas/lib/`: `pealib.pas` (the library, its exports and
PEA's codec), `peafilter.c` (the filter), `pea7z.c` (7-Zip's interfaces).
The C calls no library (the DLL has no C runtime) and does no 64-bit
division (a 32-bit build would need libgcc's `__udivdi3`); CI checks it
with `nm`.

```sh
pas/lib/build.sh build/lib                                   # Linux: pea.so
CC=x86_64-w64-mingw32-gcc FPC="fpc -Twin64 -Px86_64" pas/lib/build.sh build/w64   # pea.dll
FPC=/path/to/fpc-i386/fpc CC="gcc -m32" pas/lib/build.sh build/lib32           # 32-bit pea.so
```

## The C interface

`pea.h` has it all; in short:

| function | what it does |
|---|---|
| `pea_version()` | `"pea 0.0.1"` |
| `pea_compress(in, size, &out, &out_size, threads)` | a file -> a `.pea` (the same format as the `pea` command), verified by decoding it back. `PEA_E_NOT_TAKEN` when PEA would only store it (below): the caller stores it its own way |
| `pea_compress_level(in, size, &out, &out_size, threads, level)` | the same at a level (since 0.6.0): `PEA_LEVEL_PREPARE` (0, nothing coded: the file's data opened and transformed for the caller's own compressor, often larger than the file; never `PEA_E_NOT_TAKEN` for its size), `PEA_LEVEL_FAST` (1, the command's `-m1`: LZMA in the model's place, larger and much sooner, above all to extract) or `PEA_LEVEL_DEFAULT` (2, what `pea_compress` does). Another level: `PEA_E_ARG` |
| `pea_decompress(in, size, &out, &out_size, max_size, threads)` | a `.pea` -> the original, checked against its size and BLAKE3-128. `max_size` caps the original (0: the library's own cap, 2 GiB) |
| `pea_filter_encode(read, ctx, write, ctx, threads)` | the filter (below) over a stream given by callbacks |
| `pea_filter_encode_level(read, ctx, write, ctx, threads, level)` | the filter at a level, as `pea_compress_level` (since 0.6.0) |
| `pea_filter_decode(...)` | its stream back |
| `pea_free(p)` | frees what the library returned (never `free()`) |

Errors: `PEA_E_DATA` (damaged, or not PEA's), `PEA_E_MEMORY` (out of memory
or over a cap), `PEA_E_READ`/`PEA_E_WRITE` (a callback failed),
`PEA_E_ARG` (a null pointer, or a level that is not one), `PEA_E_VERSION` (a newer PEA wrote it). Every
function may be called from several threads at once, each with its level; no exception leaves
the library.

### What `PEA_E_NOT_TAKEN` means

The `pea` command takes any file: what its model does not make smaller it
stores as it is, in a `.pea` with the "stored" flag (30 bytes of header
more than the file). A library caller has its own way to store a file, so
`pea_compress` does not hand out such a `.pea`: it returns
`PEA_E_NOT_TAKEN` when

- PEA would store the file (the flag), or the `.pea` would not be smaller
  than the file;
- the file is empty, or larger than 2 GiB (`pea_decompress`'s cap, so
  that every `.pea` it gives opens again);
- (a bug) the `.pea` does not decode back to the same bytes, or the codec
  failed on the file.

Any file may be given: an executable gains most, but code and text in
other files often get smaller too. `PEA_OK` means a coded `.pea`, smaller
than the file, already checked byte for byte. `pea_decompress` opens any
`.pea`, stored ones too.

## The filter

An archiver that puts many files into one stream (7-Zip's solid blocks)
cannot hand PEA one file at a time. The filter takes the stream as it is,
finds the executables inside it, recompresses each one (verified: it must
come back byte for byte, and get smaller), and passes **every other byte
through untouched**, so that the archiver's own compressor still sees
them:

```
solid block ──► PEA filter ──► [ raw bytes | executable as .pea | raw bytes | ... ] ──► LZMA2 ──► archive
```

### How it finds an executable, and where it ends

By its header, and from the header alone where it ends: the last byte its
headers name. Every read is bounds-checked and every count capped; a
header that does not hold together, or that names bytes past 256 MiB or
past the end of the input, is not an executable, and the search goes on at
the next byte. Anything the filter is unsure of goes through as bytes.

- **PE** (`MZ`): `e_lfanew` (at 3C) from 40h to 64 KiB, pointing to
  `PE\0\0`; 1 to 96 sections; an optional header of PE32 (10Bh) or PE32+
  (20Bh) large enough for its data directories; a FileAlignment that is a
  power of two up to 64 KiB. The end is the largest of: SizeOfHeaders, the
  end of the section table, each section's PointerToRawData +
  SizeOfRawData; the certificate table (data directory 4, whose address is
  a file offset: signing appends it after the sections); the debug data
  that sits after the sections (the entries of data directory 6, old
  MSVC's MISC and CodeView records, each within 4 KiB of what came before;
  the directory must map to a section's bytes, or it adds nothing); and
  the COFF symbol table with its string table when it starts within 4 KiB
  after those (MinGW's unstripped files). DOS-only `MZ` files, NE and LE are
  not taken.
- **ELF** (`7F 'ELF'`): 32 or 64 bits, little- or big-endian; version 1,
  the padding of `e_ident` zero, `e_type` 1 to 4, `e_machine` not 0,
  `e_ehsize` and the table entry sizes as the class has them, at most 4096
  program headers and fewer than FF00h sections (the extended counts are
  not read: not taken). The end is the largest of: the ELF header, the
  program header table, each segment's `p_offset + p_filesz`, the section
  header table, each section's `sh_offset + sh_size` (not `SHT_NOBITS`,
  not `SHT_NULL`). A file UPX packed goes on past that: when `UPX!` is in
  its first 1024 bytes, the end is that of UPX's own header (36 bytes, its
  checksum right) if one starts in the 4 MiB that follow, before any other
  `7F 'ELF'`. Since 0.6.0: before, the filter did not find its streams.
- **Mach-O**, one architecture (`FEEDFACE`, `FEEDFACF`, either byte
  order): `filetype` 1 to 12, 1 to 4096 load commands in `sizeofcmds` (at
  most 16 MiB), each at least 8 bytes and a multiple of 4, at least one
  segment. The end is the largest of: the header with its load commands,
  each segment's `fileoff + filesize` (`LC_SEGMENT`, `LC_SEGMENT_64`), the
  symbol and string tables (`LC_SYMTAB`), and the data of the linkedit
  commands (`LC_CODE_SIGNATURE`, `LC_FUNCTION_STARTS`, `LC_DATA_IN_CODE`,
  `LC_DYLD_EXPORTS_TRIE`, `LC_DYLD_CHAINED_FIXUPS` and their kind). Fat
  (universal) files are not taken as a whole (`CAFEBABE` is also Java's
  class files): the search finds each architecture inside them.

Bytes after the end that no header names (an overlay: an installer's
archive, a self-extractor's data, an AppImage's file system) cannot be
told apart from the next file: they stay outside the executable, go
through as bytes, and the search goes on in them, so an executable inside
an overlay is found too. Executables smaller than 256 bytes are not tried.
An executable PEA does not take, that does not come back, or that does not
get smaller stays among the raw bytes.

### The stream

```
"PEAF" 01                 magic and version
records, each a tag byte:
  00 n bytes              n raw bytes (n a LEB128 number, 1 to 256 KiB)
  01 size n stream        a file of `size` bytes as a .pea of n bytes
                          (0 < n < size <= 256 MiB)
  02 size n pad 0... stream
                          (since 0.6.0) a prepared one: `size` bytes as a
                          .pea of n bytes with nothing coded (size <= 256
                          MiB, 0 < n <= 256 MiB), after a byte pad (0 to
                          15) and that many zero bytes, which put the .pea
                          at a multiple of 16 in the stream
  FF                      the end
```

Tags 03 to FE are left for records of later releases: a decoder that meets
one stops with `PEA_E_VERSION`, as it does at a filter version past its
own or at a `.pea` of a later format. Raw bytes go out in records of
256 KiB counted from the end of the last file written, so the stream is
the same however the input was read, and whatever the threads. The raw
bytes carry no check of their own (the archive's CRC covers them); each
file's `.pea` carries its size and BLAKE3-128.

### Prepared: the archiver compresses

At `PEA_LEVEL_PREPARE` (`PEA1:x0` in 7-Zip) the filter codes nothing. Each
executable goes out in a record 02: its UPX and deflate streams unpacked,
its calls and tables transformed, and the archiver's own compressor takes
it from there, so that it still sees what similar programs share.

What follows an executable, up to the next one (or 64 MiB), is tried too:
installers keep their files there, deflated. When PEA finds streams in it
that it can write again, it is a record 02 of its own, with every other
byte of it as it was; when not, it is raw bytes as at the other levels. The
filter cannot tell an overlay from the next file of the archive, so the
deflate streams of a file that comes right after an executable are opened
as well. Everything is decoded back and compared before it is written.

The contents of its UPX and deflate streams are at most 8 times the
executable (or what follows it) and 4 MiB more, and a prepared `.pea` 256 MiB; the streams past that
stay packed. Each is held whole while it is made and read back, two or
three times over: a large installer may take some hundreds of MB, packing
and extracting, where the other levels take about 150 MB a file. When
there is no memory for one, packing, it goes out as raw bytes.

### Threads

Executables go to a pool of threads as the filter finds them, up to eight
per thread (or 64 MiB) ahead of the oldest, which is written as soon as it
is done: reading, compressing and writing overlap, and extracting works
the same way. A file is coded on one thread; PEA's codec keeps its state
in records, and its global tables are only read after start, so several
files are coded at once. None of this changes the stream.

The pool uses the RTL's threads (`BeginThread`), not `TThread`: on Unix,
`TThread.WaitFor` called from the main thread waits in steps of 100 ms
(`CheckSynchronize(100)`), which made every filter call (libpoa's too)
100 ms longer.

## The 7-Zip plugin

Put the library in the `Codecs` folder next to 7-Zip: `7z.exe` on Windows
(7-Zip or 7-Zip-zstd), `7z` and `7z.so` on Linux. The library's build must
be 7-Zip's: the x64 `pea.dll` for 64-bit 7-Zip, the x86 one for 32-bit
7-Zip. `7z i` lists the method:

```
 1  ED     37F90 PEA1
```

```sh
7z a -mf=off -m0=PEA1 -m1=LZMA2 tools.7z tools/       # 7-Zip
7z a -mf=off -m0=PEA1 -m1=zstd  tools.7z tools/       # 7-Zip-zstd
7z x tools.7z
```

`-mf=off` matters: without it 7-Zip, seeing executables, puts its own
BCJ2 (or BCJ) filter in front of PEA1, and PEA1 gets x86 code already
transformed, with no executable left to find (the archive is still right,
only PEA1 does nothing).

7-Zip's level picks PEA's (since 0.6.0): 0 prepares only (above), 1 to 3
is the fast level, 4 to 9, or none, the default. `-mx` sets the whole
chain's; to set PEA1's alone, name it in the method:

```sh
7z a -mx=9 -mf=off -m0=PEA1:x0 -m1=LZMA2 tools.7z tools/   # PEA1 prepares, LZMA2 at 9
7z a -mx=9 -mf=off -m0=PEA1:x1 -m1=LZMA2 tools.7z tools/   # PEA1 fast
```

**For a set of programs `PEA1:x0` is the one to use**: the smallest
archives of the three on x86 programs, smaller than 7-Zip's own on every
set below, and the quickest of the three to extract (the table below). PEA1 has to be followed by a compressor there.
7-Zip keeps LZMA2's dictionary to the size of the files it was given
(`-m1=LZMA2:d=256m` does not change that), and the installers' contents
are larger once opened: of a few installers alike it misses some of what
they share.

PEA1 also takes its threads there (`PEA1:mt2`); any other option of a method
(`d64m`, say) is accepted and means nothing to it. Extracting takes no level. A plugin of PEA 0.4.1 or earlier does not read an
archive written at the fast level ("Data Error"), nor one of 0.5.0 or
earlier a prepared one ("Unsupported Method"). One of 0.6.0 or earlier does
not read what 0.7.0 writes for x86 programs at any level, nor for any
executable at the default one ("Data Error"); 0.7.0 reads the archives of
all of them.

Measured on 31/12/2026 with PEA 0.7.0 (the last two sets: 0.6.0) and 7-Zip 25.01 on Linux
(`-mx=9 -mmt4`, solid, LZMA2 after PEA1), every archive extracted and
compared. The first three sets are the executables under 4 MiB of PEA's
benchmark sets, the last two those sets whole:

| set | 7-Zip alone (its BCJ2) | `PEA1:x0` | `PEA1:x1` | `PEA1` |
|---|---|---|---|---|
| 36 Linux x86-64 programs, 33,183,464 bytes | 5,855,075 | **5,755,241** | 8,955,490 | 6,778,132 |
| 38 Linux ARM64 programs, 13,067,928 bytes | 2,412,806 | 2,316,721 | 2,615,550 | **2,114,760** |
| 70 Windows programs, 35,732,033 bytes | 10,201,344 | **9,035,957** | 11,456,840 | 10,119,057 |
| 96 Windows files with installers, 305,123,456 bytes | 237,114,127 | **224,981,097** | | |
| 66 UPX-packed programs, 230,859,371 bytes | 221,660,990 | **165,657,592** | | |

Seconds of processor time, packing / extracting (no turbo, a busy machine
and not all measured at once: rough):

| set | 7-Zip alone | `PEA1:x0` | `PEA1:x1` | `PEA1` |
|---|---|---|---|---|
| Linux x86-64 | 26 / 0.6 | 32 / 1.3 | 37 / 2.5 | 376 / 189 |
| Linux ARM64 | 9 / 0.2 | 8 / 0.4 | 11 / 0.8 | 127 / 59 |
| Windows | 18 / 0.7 | 71 / 2.2 | 60 / 2.1 | 269 / 112 |
| Windows with installers | 86 / 5 | 443 / 39 | | |
| UPX-packed | 62 / 3 | 1870 / 707 | | |

Installers and UPX-packed programs take much longer: their streams have to
be made again, packing (to check them) and extracting. On the installers 7z
took 4.4 GB of memory packing against 2.3 GB alone, and 1.0 GB extracting
against 0.4 GB; on the UPX-packed ones 4.0 GB packing and 1.7 GB
extracting.

The filter itself, in PEA 0.0.x, on a like set one after another with text between
them, took every Linux file whole (33.2 MB to 8.6 MB of `.pea`), and 38 of
the 75 Windows files whole or in part (the 37 others: NE, LX and DOS `MZ`
files, which it does not take, two broken PEs and an HTML file); every stream
came back byte for byte, and the 32-bit library wrote the same filter
stream as the 64-bit one. PEA beats xz file by file (`less`: 79,270
bytes against 89,900 for `xz --x86 -9e`), but in a solid archive LZMA2
also finds what similar executables share (four MinGW binutils, the
Akonadi agents), which a coded `.pea` hides and a prepared one does not.

A stream a newer PEA wrote comes out of the plugin as "Unsupported Method"
for the block's files, and damaged data as "Data Error". **The archive
needs the plugin to be extracted**, in every 7-Zip that opens it. It works
with 7-Zip on Windows and with 7-Zip 23 or later on Linux (macOS: in theory, not tested); p7zip
(the old port, `7z` 16.02) builds its interfaces differently and does not
load it. When 7-Zip says nothing about threads (extracting), the plugin
uses the processors, up to 8 (2 in a 32-bit build: a file's model takes up
to about 150 MB).

The method ID, `03 7F 90`, is in the slot 7-Zip's `DOC/Methods.txt` keeps
for an experimental method; the family shares that slot by decades (PJA
`03 7F 0x`, PPA `1x`, PMPA `2x`, PRA `3x`, PAIA `4x`, POA `5x`, PDA `6x`,
PLZO `7x`, PZA `8x`, PEA `9x`), so that every plugin can sit in the same
`Codecs` folder. The name carries the format: `PEA1` is the filter's
version 1 holding `.pea` format 1. While PEA's formats are not frozen, a
change that an earlier plugin could take for something else takes the next
name and ID (`PEA2`, `03 7F 91`), and the plugin keeps reading the earlier
ones; a new kind of record, which an earlier plugin refuses, does not. PEA will move to an ID of its own with 1.0.0 and stay able to read
these.

On Windows the library takes its memory from the process heap
(`pas/peaheap.pas`, from PJA's `pjaheap.pas` by way of POA and PPA), not
FreePascal's own: FreePascal 3.2.2's heap, in a DLL, deletes its lock when
the thread that loaded the DLL ends, and 7-Zip's file manager loads its
codecs from such a short-lived thread. Each block has 16 bytes to spare after it, for
FreePascal's reads a few bytes past the end of an array.

A call that runs out of memory returns `PEA_E_MEMORY` and the next one,
with memory again, works (`pas/peareserve.pas`, from PJA). Up to 0.4.0 it
did not always: on Linux it could end the program that had loaded the
library, and on Windows it called a good `.pea` damaged and could write
past the end of a block in the process heap. The library keeps a small
reserve for its exceptions, which need memory themselves, and before each
call and each thread it looks whether there is room for one. So a call may
now refuse with a few MB left where it would just have fitted, and a
program that takes the last memory at that same moment can still get in
between.

How it is made: 7-Zip's interfaces are C++ classes with only virtual
methods, which is a table of function pointers at the start of the object,
so `pea7z.c` builds them in plain C (`__stdcall` on 32-bit Windows). The
library exports `GetNumberOfMethods`, `GetMethodProperty`,
`CreateDecoder`, `CreateEncoder`, `CreateObject` and `GetModuleProp`.
CI builds the library on Linux and Windows (five platforms), runs `test_lib`, and on Linux
x64 (and Windows x64, with the 7-Zip installed there) writes archives of
the samples and an executable through a real 7-Zip, at several levels, and
extracts them.

## The test

`pas/lib/test_lib.c FILE...` (run by `.github/test.sh` with the samples,
the test's own executable, and `/bin/ls` on Linux): each file through
`pea_compress` and `pea_decompress`, damaged and cut `.pea` files refused,
what a newer PEA would write refused with `PEA_E_VERSION`, four threads
compressing at once, both levels at once on eight; executables made from nothing (a PE32+, a big-endian
ELF32, a Mach-O 64, so that every platform tests every kind), each found
by the filter between other bytes with the extent its headers give and
its overlay left outside, then with its headers damaged 60 ways and cut
short, the stream back every time; every file in one stream with false
signatures between them, through the filter in reads of 1 byte to 1 MiB,
the same stream every time and back; damaged filter streams: an error or
other bytes, never a crash.
