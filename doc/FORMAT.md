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
would only slow down), and UPX streams, which the payload holds unpacked
together with the recipe that packs them again.

`varint` is an unsigned LEB128 number (7 bits a byte, low first, bit 7 set
on every byte but the last; at most 9 bytes).

```
varint  segment count
per segment:
  byte    kind: 0 = bytes through the model, 1 = a UPX stream,
          2 = bytes kept as they are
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
byte    model: 1 = one stream, 2 = in blocks
varint  data length: the sum of the segments' lengths (kind 0) and
        unpacked lengths (kind 1)
then:   each kind 2 segment's bytes, in order
model 2: varint  block size, 2^20 .. 2^30, below the data length
         per block: varint its stream's length
the rest: the data, coded by the model (model 2: each block's stream,
          in order)
```

**Model 2** (since 0.0.2). The data, after E8/E9, is cut into blocks of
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

**The data** is each kind 0 or 1 segment's bytes in order: a kind 0
segment's bytes, a kind 1 segment's unpacked bytes (kind 2 segments are
not part of it). Before coding, E8/E9 (below) goes over
each run of consecutive segments whose flag bit 0 is clear (kind 0
segments count as clear), with positions counted from the start of the
run. The model codes the result ([CODEC.md](CODEC.md)).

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
declared size or data length beyond what the original's declared size
allows, and a payload that ends early. `x` and `t` also refuse a declared
original above `--max-output` (256 MiB by default) before decoding.
