# How PEA codes a file

`pea a` turns a file into a `.pea` in four steps; [FORMAT.md](FORMAT.md)
has the layout, and the unit headers have the details.

1. **Find UPX's streams** (`peaupx`): every stream UPX left in the file
   that PEA can rebuild byte for byte, and its recipe. Then deflate's
   (`peadefl`), everywhere else.
2. **Cut the file into segments**: bytes as they are, and the streams
   replaced by their unpacked bytes (`peacodec`).
3. **Transform and model** the data: the filters for tables and code
   (`peafilter`, `peacmx.c`), E8/E9 over what neither they nor UPX
   filtered, then the context-mixing model (`peacmx.c`), or LZMA
   (`pealzma`) with `-m1`.
4. **Verify**: decode the `.pea` in memory and compare it with the input
   before anything is written; a file the model does not make smaller is
   stored as it is.

## 1. The streams

### UPX's

A stream is found two ways, so that no one UPX version's layout has to be
known:

- from a **PackHeader** (`UPX!`, versions 1..20, its checksum when it has
  one): the stream is the `c_len` bytes whose Adler-32 is the header's
  `c_adler`, found by a rolling Adler-32 over the file;
- from a **`b_info` record** (ELF, Mach-O: unpacked size, packed size,
  method, filter, filter parameter, then the packed bytes): any 12 bytes
  that read as one and are followed by bytes that decode to exactly the
  unpacked size.

A stream is **taken** only if it decodes, the decoder uses exactly its
bytes, and PEA's encoder at some UPX level gives back exactly those bytes:

| method | encoder | levels tried |
|---|---|---|
| NRV2B, NRV2D, NRV2E (8, 16 and 32-bit bit buffers) | `peanrv`: UCL 1.03's compressors, byte for byte, with UPX's largest offset per level | the last header's level first, then 10 down to 1 |
| LZMA | `pealzma`: the LZMA SDK 4.43 encoder that UPX vendors, with UPX's parameters per level | the same; levels with the same parameters only once |

The search stops at the first byte that differs, so a level that does not
fit costs little. Builds of UPX with UCL (Linux distributions, CI
pipelines) give NRV streams PEA rebuilds; the official UPX releases use a
closed NRV library (NRV 0.84) whose streams PEA does not rebuild: they
stay as bytes (doc/RESEARCH.md says why recording that compressor's
choices does not pay). LZMA streams are rebuilt from both.

### Deflate's

Installers and resources hold deflate streams (zlib's, or bare ones with no
mark at all). The search (`peadeflscan.c`) reads every offset as deflate,
keeping no output: most offsets fail within a few bits, and a stream that
reads to its end, is at least 512 bytes long and holds more than it takes
is a candidate. PPA's deflate engine (`vendor/ppa`, over `peadefl`) then
looks for a recipe that writes the same bits: zlib's parameters, zlib's
with flushes, miniz's, libdeflate's, or, for any other encoder, a predictor
and its corrections. A stream is taken when its recipe gives it back and is
at most 1/8 of its size.

Neighbouring streams usually come from one encoder with one setting, so the
recipe of one is tried first on the next. To keep the `.pea` the same with
any number of threads, the streams are cut into fixed batches (64 streams
or 2 MiB of contents), each starting afresh.

Installer VISE keeps its deflate streams with every pair of bytes swapped;
`peaswap` finds those regions and swaps them back first.

## 2. Segments

Every byte of the file is in exactly one segment, in order. A UPX stream
segment keeps its recipe: method, level, LZMA properties, and whether UPX
filtered the data (UPX's CT/CTO x86 filters already make call targets
absolute; the data are kept as UPX left them).

## 3. The model

**Tables.** Before anything else, the tables of an ELF (relocations,
symbols, the unwind index, the GOT) and a PE's base relocations are turned
into differences and, where they are records, written by columns
(`peafilter`; [FORMAT.md](FORMAT.md) has the exact rule). Addresses that
only grow become small, repeating numbers: on 40 Linux programs the `.pea`
is 4.4% smaller, mostly from the relocations; on Windows code 0.1%.

**E8/E9.** In x86 code, a CALL (E8) or JMP (E9) is followed by a
displacement relative to the next instruction. Adding the position turns
it into the target's address, which repeats wherever the same function is
called. PEA does it on the 24 low bits when the top byte is 00 or FF (a
near target), and not over streams UPX already filtered.

**`peax86`** follows the instructions byte by byte with a small state
machine (64-bit mode): prefixes (66, 67, F2, F3, REX, segment), the
opcode maps (one-byte, 0F, 0F 38, 0F 3A, VEX), ModRM, SIB, displacement
and immediate sizes. It knows, for the next byte, which part of an
instruction it is, the current opcode and ModRM and the two opcodes
before. (Version 3 has its own copy, in `peacmx.c`, which also knows
32-bit code: there 40-4F are instructions, not prefixes, A0-A3 take 4
bytes, C4 and C5 are LES and LDS.) On data it parses nonsense, and the mixer learns to weigh it less
there. It needs only be the same on both sides, as it reads only bytes
already coded.

**ARM64** instructions are 4 bytes with the opcode in the last one, so the
model would predict the operands before knowing the instruction. The
ARM64 code filter (`peafilter`) writes each instruction from the highest
byte down, and makes the targets of BL and the pages of ADRP absolute, so
that calls to one function and uses of one address look alike. The model
then has a variant for it: contexts by the instruction so far, the one
before and the opcodes of the two before, in place of the x86 ones, and
mixer weights chosen by the byte's place in the instruction. On 40 Linux
ARM64 programs it saves 18% over version 2 without it.

**The x86 code filter** (since 0.7.0; `peacmx.c`, `pea_x86_filter`) takes
E8/E9's place over the code sections the headers name. It follows the
instructions, so that it changes only what is a 32-bit field: the targets
of calls, jumps and conditional jumps become addresses and, in 64-bit
code, so do the operands relative to RIP, by which programs reach their
data; and every such field is written highest byte first, the part that
repeats before the part that changes. Alone it makes the Linux set's
`.pea` about 3% smaller, and `-m1`'s about 4%; Windows' 32-bit code, 1%.

**Version 3** (`peacmx.c`; since 0.7.0) is what is written. It is a model
of the same kind as version 2, below, with:

- **24 hashed contexts** instead of 14: the instruction so far (opcode,
  ModRM, SIB) alone and with one and two instructions before it;
  the opcodes of the five before; the bytes of the field so far; the last
  displacement used with the same base register; for data, the bytes
  above in tables of 4- and 8-byte fields, the record length seen last,
  the word so far in text, the byte the match model expects;
- **two predictions from each**: a 12-bit probability that adapts by 2/3,
  2/5, 2/7 and then 1/6 of the error, and, from the last three bits seen
  in that context, what followed such a history, learned per context. Both
  fit 16 bits a counter, in buckets of 32 bytes; a context looks in two
  neighbouring buckets, and the one with less history gives way;
- **two match models** (of 6 and of 16 bytes or more);
- **three mixers** (by instruction part and partial byte, by part and
  opcode, by match length, bit and byte before), and a small one that
  weighs the three, by part, match and bit;
- **three APM stages**: version 2's two, and one by the instruction so far;
- probabilities of 16 bits in the coder.

For 32-bit x86 the parser works in 32-bit mode; for ARM64, ten contexts
are of the 4-byte instruction and the three before it. It is in C, with
SSE2, NEON and plain paths that give the same bytes. An AVX2 path was
measured and left out: 2% faster, since the time goes in reading and
writing the tables, not in the sums. Eight more contexts made files 0.6%
smaller and took a quarter more time and memory.

**`peacm`** (versions 1 and 2, which only open older files) codes the data one bit at a time with a binary arithmetic
coder (32-bit, carryless, 12-bit probabilities). Each bit's probability
comes from (version 2, of 0.2.0 to 0.6.0; version 1, of 0.0.1 and 0.1.0):

| input | context |
|---|---|
| order 0, order 1 | direct tables |
| orders 2, 3, 4, 8 | hashed (version 1: order 6, not 8) |
| sparse contexts | bytes 2-3 back; byte 4 back (version 1: bytes 2-3, and 2 and 4) |
| record contexts | four, by the position modulo 4 and the bytes one and two 4- or 8-byte fields back, and by the high bits of the last bytes (version 2) |
| x86 1 | the part of the instruction, opcode, bytes left in the field, and ModRM for SIB, displacement and immediate bytes |
| x86 2 | the part and opcode, with the two opcodes before |
| x86 3 | the part, opcode and position in the instruction, with the byte before |
| x86 4 | the two opcodes before, the part, the opcode and the byte before (version 2) |
| match model | the longest earlier occurrence of the last 6 bytes, and the bit that followed it, by match length |

The hashed contexts live in buckets of 16 counters with a checksum, one
bucket per nibble, one 64-byte cache line each. Each counter is a 22-bit
probability with a 10-bit count: it adapts fast while young, then at a
limit set per input (the hashed ones fastest: executables change a lot
from one part to the next). The tables have 2^16 to 2^21 counters each
(version 1: up to 2^22),
by the size of the data (both sides know it), so a small file needs
little memory.

Two mixers (single-layer networks over the stretched probabilities, one
with a weight set per partial byte and instruction part, the other per
instruction part and opcode; in version 1, per byte before and bit) are
averaged, and two
APM stages (on the partial byte, and on it with the byte before) refine
the result. All of it is integer arithmetic, so a `.pea` is the same bytes
on every platform, compiler and build; CI checks this on five platforms.

### `-m1`: LZMA in the model's place

The model predicts every bit both ways, so extracting costs what
compressing does. With `-m1` everything before it stays (UPX's and
deflate's streams undone, tables, E8/E9, the x86 and ARM64 code filters) and LZMA codes
the result: larger files, extracted many times faster. The match finder
and the optimal parse are `pealzma`'s, the one that rebuilds UPX's LZMA
streams, with 32 fast bytes. Two others were tried on the same data: a
smaller context-mixing model (12 contexts) gave most of the size back
but was only about 2.4 times faster than the full one, both ways; and
LZMA's matches coded with mixed x86 contexts saved 5% over LZMA on Linux
programs and extracted over 20 times slower than it.

A file full of UPX or deflate streams gains less: they are rebuilt when
extracting, whatever coded their contents.

## 4. Verify, then write

`a` decodes the payload (rebuilding every UPX stream from its unpacked
bytes), compares the result with the input, and only then writes the
`.pea` through a temporary that takes the output's name once it is on the
disk ([CLI.md](CLI.md)). If the coded payload is not smaller than the
file, the file is stored as it is behind the 30-byte header.

## Measured

| file | size | xz -9e | xz with the x86 filter | zpaq -m5 | PEA |
|---|---|---|---|---|---|
| bash (ELF x86-64) | 1,298,416 | 523,712 | 491,036 | 435,817 | 325,944 |
| a bash packed with UPX `--best` (UCL build) | 585,284 | 577,112 | 577,156 | 571,785 | 357,502 |
| UPX 3.96's own win32 executable (LZMA, filter 0x49) | 411,648 | 409,444 | 409,440 | 409,970 | 305,289 |

PEA 0.7.0, December 2026. The wiki's Benchmarks page has the sets and the comparisons with other
tools.
