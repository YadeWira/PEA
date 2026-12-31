# The `.pea` format

Format 1. **Not frozen**: it may change until a 0.9.x release freezes it
(see [STABILITY.md](STABILITY.md) once it exists); every `.pea` a release
wrote is read by every later release. All numbers are little endian.

## Header

| offset | size | field |
|---|---|---|
| 0 | 4 | magic `P` `E` `A` `1A` |
| 4 | 1 | format: 1 |
| 5 | 1 | flags: bit 0 = stored; the other bits are 0 |
| 6 | 8 | the original's size |
| 14 | 16 | BLAKE3-128 of the original (the first 16 bytes of its BLAKE3 hash) |
| 30 | | payload |

**Stored** (flag bit 0 set): the payload is the original as it is. PEA
stores a file when coding it would not make it smaller.

**Coded** (flag bit 0 clear): the payload below. A reader decodes it, then
checks that the result has the size and the BLAKE3-128 of the header; a
file that does not is damaged, and nothing is written.

## Coded payload

The original is cut into segments that follow each other: bytes for the
model, bytes kept as they are (already compressed data, which the model
would only slow down), and UPX streams and deflate streams, which the
payload holds unpacked together with the recipe that packs them again.

`varint` is an unsigned LEB128 number (7 bits a byte, low first, bit 7 set
on every byte but the last; at most 9 bytes).

```
varint  segment count
per segment:
  byte    kind: 0 = bytes through the model, 1 = a UPX stream,
          2 = bytes kept as they are, 3 = a deflate stream,
          4 = no bytes: a region whose bytes are swapped in pairs
  kind 0, 2:
    varint  length
  kind 1:
    byte    UPX method: 2..10 = NRV2B/2D/2E (2, 5, 8: 32-bit bit buffer;
            3, 6, 9: 8-bit; 4, 7, 10: 16-bit), 14 = LZMA
    byte    level, 1..10
    byte    props: for LZMA pb*45 + lp*9 + lc; for NRV 0
    byte    flags: bit 0 = UPX filtered the stream (no E8/E9 over it)
    varint  packed length (the stream's bytes in the original), > 0
    varint  unpacked length, > 0
  kind 3 (since 0.4.0):
    byte    flags: bit 0 = no E8/E9 over it
    varint  the stream's length in the original, > 0
    varint  unpacked length, > 0, at most 64 times the stream's; at
            most 512 MiB over all kind 3 segments
    varint  recipe length, > 0
    the recipe
  kind 4 (since 0.4.0):
    varint  gap: from the end of the region before (the first: from the
            file's start)
    varint  length, even, > 0
byte    model: 1 = one stream, 2 = in blocks; 3 and 4 (since 0.5.0) =
        the same two with LZMA in the model's place; 0 (since 0.6.0; only
        with the 64) = none, the data as it is; + 64 when the model is its
        version 2; + 32 (only with the 64) when it is the ARM64
        variant; + 16 (since 0.7.0; only with the 64, and 1 or 2) when it
        is version 3, + 8 (only with the 16, without the 32) for 32-bit
        x86 code; + 128 when the data is filtered
varint  data length: the sum of the segments' lengths (kind 0) and
        unpacked lengths (kinds 1 and 3)
if filtered (below):
        varint  filter count, > 0
        per filter: varint gap, varint length (> 0), byte W, byte S, byte R
then:   each kind 2 segment's bytes, in order
model 2 or 4: varint  block size, 2^20 .. 2^30, below the data length
         per block: varint its stream's length
model 0: byte  padding, 0..15, then that many zero bytes
the rest: the data, coded by the model (2 and 4: each block's stream,
          in order; 0: the data itself, exactly its length)
```

**Model versions.** Without the 64 the streams are the model's version 1
(0.0.1 and 0.1.0 wrote it); with it, version 2, which has more contexts
([CODEC.md](CODEC.md)). With the 64 and the 16 (since 0.7.0) it is version
3, which has a variant for x86-64 code (and anything that is none of the
others), one for 32-bit x86 (the 8) and one for ARM64 (the 32). A reader
decodes all; the writer writes version 3, for the machine the file's
headers say (an `MZ` that is no PE: 32-bit x86). Earlier versions refuse
these files ("an unknown model"). With the 32 (since 0.3.0) it is an ARM64 variant:
the writer uses it, and no E8/E9, for a file whose headers say it holds
ARM64 code only and whose code sections it found. With the blocks of model
2, its block size is a multiple of 4.

**Models 3 and 4** (since 0.5.0; `pea a -m1`) are models 1 and 2 with
each stream coded by LZMA instead of the model. The 64 is always there;
the 32 means what it does with the model (ARM64 code, no E8/E9), and the
filters and E8/E9 are the same. A stream is raw LZMA1, as the LZMA SDK's
encoder writes it after its header, with no header and no end marker:
lc = 3, pb = 2, and lp = 0, or 1 with the 32. Its length is known (what is
left, or the block table's) and so is what it gives; the dictionary is
the whole block. Earlier versions refuse these files ("an unknown model").

**Model 0** (since 0.6.0) codes nothing: the data after the filters and
E8/E9, for another compressor to take next (libpea's `PEA_LEVEL_PREPARE`,
the 7-Zip plugin's `PEA1:x0`). Such a `.pea` is often larger than the
original; the `pea` command reads it and does not write it. The padding is
what puts the data at a multiple of 16 from the `.pea`'s first byte (a
reader takes any). For bytes that are no executable the writer makes every
stretch between the streams a kind 2 segment, so that E8/E9 leaves them
alone. Earlier versions refuse these files ("an unknown model").

**Model 2** (since 0.1.0). The data, after E8/E9, is cut into blocks of
the block size (the last one what is left), and each is coded by the
model on its own, from an empty state: a reader can decode them at the
same time. The writer uses model 2 when the data is longer than 8 MiB,
with as few blocks as 8 MiB allows, all of the same size but the last;
model 1 otherwise, which is what 0.0.1 wrote. The block size is in the
stream, so a reader takes any size in range.

**Kind 2.** The writer looks at the bytes outside UPX's streams in blocks
of 64 KiB, counted from each run's start. A block of at least 4 KiB
whose byte frequencies are about as flat as random bytes' and that has
almost no repeated 4-byte strings is kept as it is (installer payloads,
embedded archives, compressed resources). The test is in
`LooksCompressed` (`pas/peacodec.pas`); a reader does not repeat it.

**The data** is each kind 0, 1 or 3 segment's bytes in order: a kind 0
segment's bytes, a kind 1 or 3 segment's unpacked bytes (kind 2 segments are
not part of it). Before coding, E8/E9 (below) goes over
each run of consecutive segments whose flag bit 0 is clear (kind 0
segments count as clear), with positions counted from the start of the
run. The regions of the x86 code filters (W = 5 and 6, below) are not
part of any run: each piece of a run between them is a run of its own. With the model byte's 32 there is no E8/E9. The filters, when there are any, go over the data before E8/E9. The
model codes the result ([CODEC.md](CODEC.md)).

**Filters** (after 0.1.0) turn the tables of an executable into small,
repeating numbers. Each one covers a region of the data: it starts `gap`
bytes after the end of the one before (the first: after the data's start)
and is `length` bytes long, inside the data. Forward: if W is not 0 (it
is 1, 2, 4 or 8, and S is 1..255), each W-byte little-endian number of the
region, from the last to the S-th, has the number S before it subtracted,
modulo 2^(8W); W = 0 has S = 0. Then, if R is not 0 (2..255), the region's
whole R-byte records are written by columns: every record's byte 0, then
every record's byte 1, and so on. Bytes past the last whole number or
record stay. W = 3 (S = R = 0; since 0.3.0) is ARM64 code: the region is
taken as little-endian 4-byte instructions from its start (bytes past the
last whole one stay). Forward, with `p` the instruction's offset in the
data: in a BL (top 6 bits 100101) the 26-bit target becomes the target
plus `p / 4`, modulo 2^26; in an ADRP (`w and 9F000000 = 90000000`) the
21-bit page number (bits 29-30 low, bits 5-23 high) becomes itself plus
`p / 4096`, modulo 2^21; then every instruction, changed or not, is
written from its highest byte to its lowest.

W = 5 and W = 6 (S = R = 0; since 0.7.0) are x86-64 and 32-bit x86 code.
The parser of `pas/peacmx.c` (`x_step`; what it does with any byte is part
of this format) follows the region's original bytes from its start, as if
an instruction began there. Where a 4-byte displacement or immediate
starts, with 4 bytes left in the region, its little-endian number has
added, modulo 2^32: for the immediate of E8, E9 and 0F 80..8F, the
position (in the data) of the byte after it; for the displacement of a
ModRM with mod = 0 and rm = 5, with W = 5, the position of the byte after
the instruction (the displacement's end plus the immediate's length); for
any other, nothing. Changed or not, it is written highest byte first.
Earlier versions refuse a file with these filters ("an unknown filter").

A reader undoes E8/E9 first, then each filter (columns to
records, then the sums from the start). It reads no executable: the list
says everything. The writer takes the regions from the original's ELF
section headers (relocations, symbol tables, `.eh_frame_hdr`, `.got`,
`.got.plt`, `.init_array`) or PE's `.reloc`, and ARM64 code from the
executable sections of an ARM64 ELF, PE or Mach-O (universal ones too),
and x86 code from the executable sections of an ELF and the code sections
of a PE (as much of each as is there; a table, only whole), when they lie in bytes of a kind 0 segment, and the same tables
and x86 code (not ARM64's) of an executable that is a kind 3 segment's unpacked bytes (`pas/peafilter.pas`).

**Kind 3** (since 0.4.0). A raw deflate stream (RFC 1951), or a zlib one
with its 2-byte header and, when it is right, its Adler-32. The recipe is
the one PPA's deflate engine writes ([PREFLATE.md](../vendor/ppa/PREFLATE.md)):
a version byte (3 or 4), then `RecipeBytes`: zlib's parameters, with its
flushes if any; miniz's or libdeflate's; or, for any other encoder, a
predictor's parameters and the corrections to it. Rebuilding gives exactly
the stream's length, or the `.pea` is damaged. The writer looks for streams
of at least 512 bytes at every offset outside UPX's, takes those a recipe
of at most 1/8 of the stream writes again bit for bit, and leaves as bytes
those whose contents look compressed already (`pas/peacodec.pas`,
`pas/peadefl.pas`). It leaves E8/E9 on for contents that start as an
executable (`MZ` or `7F ELF`).

**Kind 4** (since 0.4.0). It takes no place among the segments: it names a
region of the original, and once every other segment is rebuilt, each pair
of bytes in it is swapped. The segments hold the region with its bytes
swapped back, where its deflate streams can be read: Installer VISE writes
its archive so. The writer looks for such regions only in a file that has
the bytes `ESIV` (`pas/peaswap.pas`), and writes them before the other
segments; a reader takes them anywhere in the list. All lie inside the
file.

**Rebuilding a UPX stream.** The packed bytes of a kind 1 segment are:

- NRV (methods 2..10): UCL 1.03's `ucl_nrv2b/2d/2e_99_compress` at that
  level, with that bit buffer width, and the largest offset UPX uses for
  the level (8191 for levels 1..3, 32767 for level 4, no limit above:
  UPX's `max_offset`), on the unpacked bytes;
- LZMA (method 14): UPX's 2-byte header, `((lc + lp) << 3) | pb` then
  `(lp << 4) | lc`, followed by the LZMA SDK 4.43 encoder's raw output
  (`CEncoder::Code`, BT4 match finder, no end marker) with lc, lp, pb from
  props and the dictionary size, algorithm and fast bytes UPX's
  `prepare_result` gives that level (dictionary capped at the unpacked
  length).

The result must be exactly the packed length; anything else is a damaged
`.pea`.

## E8/E9

With positions counted from the run's start and `n` its length: for `i`
from `n - 5` down to 0, if the byte at `i` is E8 or E9 and the byte at
`i + 4` is 00 or FF, the three bytes at `i + 1` (a 24-bit little-endian
number) become that number plus `i`, modulo 2^24. Decoding goes from 0 up
to `n - 5` and subtracts. Only the three low bytes of a displacement change.

## Limits

A reader refuses (as damaged) a segment count above the payload's size,
a segment kind, method, level, props or flags value not listed above, a
filter past the data or with a W, S or R not listed above, a
declared size or data length beyond what the original's declared size
allows, and a payload that ends early. `x` and `t` also refuse a declared
original above `--max-output` (256 MiB by default) before decoding.

## The runnable form (`.pex`, `pea exe`), since 0.1.0

`pea exe` writes a program that is still a program. Linux x86-64 only for
now. The file is the loader, then the payload, then a 64-byte trailer:

```
[ loader (an ELF x86-64 executable) | payload | 64-byte trailer ]
```

The loader is `pas/stub/linux_x64.c`, built by `scripts/mkstub.sh` and
embedded in the `pea` binary (`pas/peastub.inc`), so any build of `pea`
writes the same loader. It reads the trailer at the end of itself
(`/proc/self/exe`), decodes the payload into a memory file (`memfd_create`)
and runs it (`execveat`), with no file on the disk.

The payload is the whole original: E8/E9 (the same transform as a `.pea`'s)
over it, then **PXL1**, a byte-oriented LZ made to decode fast:

- a token byte: the high nibble is a literal count, the low nibble is a
  match length minus 4; a nibble of 15 means the count goes on in
  following bytes, each adding its value, a 255 meaning "and more";
- that many literal bytes;
- then, unless the output is already complete, a match: its offset as
  LEB128 (7 bits a byte, low first, the high bit meaning "more"; never 0),
  or a single 0 byte for "the last offset used" (a repeat); its length is
  the low nibble (with its continuation bytes) plus 4.

The stream ends when the original's declared size is reached, right after
a token's literals; the last token has no match. Every byte of the
payload must be used.

The trailer, little-endian:

| offset | size | field |
|---|---|---|
| 0 | 8 | magic `50 45 41 45 58 45 1A 01` (`PEAEXE\x1A\x01`) |
| 8 | 8 | the original's size |
| 16 | 8 | the payload's size |
| 24 | 8 | the payload's offset from the file's start |
| 32 | 4 | flags (bit 0: E8/E9 was applied) |
| 36 | 4 | method (1: PXL1) |
| 40 | 16 | the original's BLAKE3-128 |
| 56 | 8 | zero |

`pea x` and `pea t` recognise a `.pex` by this trailer, decode the payload,
undo E8/E9 and check the size and BLAKE3-128: the original comes back byte
for byte. A reader refuses (never faults on) an unknown method, a flags
value with other bits set, a payload whose place does not fit the file, an
empty declared original, one above `--max-output`, or bytes whose hash
differs.
