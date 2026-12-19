# PEA research notes

PEA (packEXE Algorithm) recompresses executables in general; when one was packed with UPX,
it unpacks the compressed blocks, stores the real code and data with a
stronger model, and rebuilds the packed file byte for byte on extraction.
If a block cannot be rebuilt exactly, it goes through as bytes.

These notes record what the first experiments found (2026-12-18). The
experiment programs live outside the repo because they link UCL, which
is GPL; PEA itself will carry its own clean implementation.

## What a UPX file looks like

- Every packed file has a `PackHeader`: the magic `UPX!`, version, format,
  method, level, `u_len`, `c_len`, Adler-32 of both sides, the filter id
  and its parameter (`filter_cto`). The compression level (1..10) is
  stored in the header.
- PE (win32/pe, win64/pe): the main compressed stream starts right after
  the 32-byte header. Small extra streams (loader, imports, resources)
  follow later in the file.
- ELF and Mach-O: a sequence of `b_info` records (`sz_unc`, `sz_cpr`,
  method, filter id, filter parameter), each followed by its compressed
  bytes, ended by `sz_unc = 0`.
- Methods: NRV2B, NRV2D, NRV2E (each with 8-, 16- and 32-bit bit
  buffers), LZMA. Recent UPX adds zstd and MISA77 for amd64/arm64 only.
- Before compression UPX runs a filter on code (CT/CTO: E8/E9 call and
  jump addresses made absolute). The filter id is stored, so the filter
  can be undone to give the model the real code.

## Experiment 1: can the compressed bytes be rebuilt?

Each block was decompressed and compressed again, then compared.

| Packed with | Method | Result |
|---|---|---|
| UPX built from source (UCL 1.03), ELF and PE, levels 1-10 | NRV2B/2D/2E | 100% exact, with the level from the header |
| UPX 3.96 and 5.0.2 official binaries | LZMA | main stream identical to the source build: exact with the public LZMA SDK encoder |
| UPX 3.94-5.0.2 official binaries | NRV2B/2E | **not exact** with any UCL level |

The official release binaries are linked against **NRV 0.84**, a closed
library by the UPX authors (`upx --version` lists it). NRV uses the same
bit formats as UCL, but a better parser: on a 1.5 MB PE, NRV2E level 9
gives 522,674 bytes against 564,725 for UCL level 10, and only about 49%
of its matches are the same as UCL's.

Linux distributions build UPX from source with UCL, so their output
rebuilds exactly. Windows users usually take the official binaries, so
most packed PE files in the wild carry NRV streams.

## What it is worth

Unpacking first and then compressing is clearly better than compressing
the packed file (xz -9e as a stand-in for the real model):

| File | UPX packed | xz of packed | xz of unpacked |
|---|---|---|---|
| bash (ELF x64, `--best`) | 585,284 | 577,120 | 523,720 |
| ls (ELF x64, NRV2E -9) | 70,440 | 69,032 | 60,548 |

That is 10-12% with a generic compressor; an executable model (undo the
filter, then model x86 code) should do much better.

## What was done, and what was dropped

1. **UCL path, done:** `peanrv` rebuilds NRV2B/2D/2E streams byte for
   byte with UCL 1.03 (distro and CI builds of UPX).
2. **LZMA path, done:** `pealzma`, the LZMA SDK 4.43 encoder that UPX
   vendors, with UPX's parameters per level; it rebuilds the official
   builds' LZMA streams too.
3. **Filters:** UPX's x86 filters (CT/CTO) already make call targets
   absolute. Undoing them does not help the model (UPX 3.96's own win32
   executable, filter 0x49: as UPX left it, without E8/E9, 368,415 bytes;
   unfiltered with E8/E9, 372,249), so a filtered stream is kept as UPX
   left it and E8/E9 skips it.
4. **NRV 0.84 (official builds), dropped.** Recording the parse the
   closed compressor chose, given the plain bytes, with an adaptive model
   (literal or match given the longest match found; length against it;
   offset as an index among the nearer candidates) costs 17.6% of the
   stream on a 1.5 MB win32 PE (92 KB of 522 KB); an optimal-parse
   predictor was not better (14%). The model gains only about 10% on the
   plain bytes over NRV itself (470 KB against 522 KB), so even a near
   perfect predictor would win at most a few percent of these streams,
   under 1% of the sample set. These streams go through as bytes.
5. **Model:** `peacm` with `peax86` (see the unit headers).

## Samples

- Own set: test programs packed with UPX 3.94, 3.96, 4.0.2, 4.2.4, 5.0.2
  (official binaries) and with a source build (UCL), at several levels
  and methods.
- Samples from outside: requested from FFS (UPX-packed programs from
  outside, no malware).
