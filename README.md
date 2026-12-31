# PEA

**packEXE Algorithm**: lossless recompression of **executables** (PE,
ELF, Mach-O), UPX-packed or not, in FreePascal, with the library's
interface in C; no libraries. A new codec and format: it models machine
code, and when UPX packed a file it undoes UPX's compression and rebuilds
it byte for byte on extraction.

| Component | Status |
|---|---|
| CI | [![CI][ciBadge]][ciLink] |
| Latest release | [![Release][relBadge]][relLink] |

```sh
pea a app.exe            # -> app.exe.pea, about 84% smaller (Linux programs)
pea x app.exe.pea        # -> app.exe, the same file byte for byte
pea a -m1 app.exe        # a larger .pea, made about 12 times faster and extracted far faster
pea exe app              # -> app.pex, a smaller program that still runs (Linux x86-64)
pea x app.pex            # -> app, the original byte for byte
```

Two modes: `a` gives a `.pea`, the smallest form, to store or send; `exe`
gives a `.pex`, a program that decompresses itself into memory and runs,
like UPX but faster to start and always reversible byte for byte.

The original comes back **byte for byte**, and nothing is written under an
output's name unless it verified: compressing decompresses the result and
compares it with the input before writing, and extracting checks the size
and the BLAKE3 hash stored in the `.pea`.

The format may still change until a 0.9.x release freezes it; every
`.pea` a release wrote will keep opening.

PEA belongs to a family of recompressors that share that rule: the original
comes back byte for byte, and nothing is written unless it verified.

| Sibling | Formats | Successor of |
|---|---|---|
| [PJA](https://github.com/YadeWira/PJA) | JPEG, JPEG-LS and JPEG 2000 | [packJPG](https://github.com/YadeWira/packJPG) |
| [PMPA](https://github.com/YadeWira/PMPA) | MPEG audio (MP1, MP2, MP3) | [packMP3](https://github.com/YadeWira/packMP3), [packMP2](https://github.com/YadeWira/packMP2) |
| [PRA](https://github.com/YadeWira/PRA) | raster images (PNM, BMP, TIFF, PSD, HDR, ...) | [packPNM](https://github.com/packjpg/packPNM) |
| [PPA](https://github.com/YadeWira/PPA) | the PNG family (PNG, APNG, MNG, JNG) | [packPNG](https://github.com/YadeWira/packPNG) |
| [PAIA](https://github.com/YadeWira/PAIA) | animated images (GIF, WebP, FLI/FLC, ANI, ...) | (new) |
| [POA](https://github.com/YadeWira/POA) | Ogg (Vorbis, Opus, FLAC, Speex, Theora) | (new) |
| [PDA](https://github.com/YadeWira/PDA) | documents (PDF, Office, OpenDocument, EPUB, CHM, ...) | (new) |
| [PZA](https://github.com/YadeWira/PZA) | deflate streams: zip, gzip, zlib | packZIP |
| **PEA** | executables (PE, ELF, Mach-O), UPX-packed or not | (new) |
| [PTA](https://github.com/YadeWira/PTA) | GPU block-compressed textures (BC1 to BC7) | (new) |
| [PM4A](https://github.com/YadeWira/PM4A) | M4A/MP4 audio (ALAC; AAC planned) | (new) |

| Cousin | What it does | Why a cousin |
|---|---|---|
| [PLZO](https://github.com/YadeWira/plzo) | LZO: a compressor (LZO1X) and a recompressor of LZO streams (lzop, kernels and initramfs, squashfs, ...) | a clean-room LZO, byte for byte with LZO 2.10; not a pack* successor |

## What it handles

- **Executables and libraries**: Windows PE (`.exe`, `.dll`, `.sys`, ...),
  ELF (Linux, BSD), Mach-O. The model follows x86, x86-64 and (since 0.3.0)
  ARM64 instructions, and turns the targets of calls and jumps (and, in
  64-bit code, the addresses of data) absolute.
- **UPX-packed files, NRV2B/2D/2E**, as UPX builds from source pack them
  (Linux distributions, GoReleaser and other CI): unpacked, modeled, and
  packed again byte for byte on extraction.
- **UPX-packed files, LZMA**, official releases included.
- **Deflate streams** inside any file (installers, zlib resources), since
  0.4.0: unpacked, modeled, and written again bit for bit, whichever
  encoder made them; Installer VISE's too, which it keeps byte-swapped.
- **Other compressed parts** that look random (LZMA or CAB installer
  payloads, images) are kept as they are.

The NRV streams of official UPX releases (a closed compressor) go through
as bytes, and so does anything else PEA does not take; `pea info` says
what it found ([details][wHandles]).

## Install

From the [latest release][relLink]: Linux (x86-64, x86, arm64; glibc 2.34
or later) or Windows (x64, and x86 on XP and later, checked in VMs); a `.pea`
made on one opens on any other ([installing][wInstall], [platforms][wPlat]).
macOS (Apple silicon) support is theoretical: not tested on a Mac, and a
release may come without its files. To build it yourself, see [Building](#building).

```sh
pea a -o packed/ bin/*          # compress many
pea x packed/*.pea -o restored/ # and back
pea info app.exe                # what PEA sees in a file
```

The command's manual is [doc/CLI.md](doc/CLI.md).

## Against other compressors

Each set's files compressed one at a time, every output extracted and
compared; the whole output against the input. One thread per file
(details on the [benchmarks][wComp] page). PEA 0.7.0,
December 2026 (`-m1` on the UPX set: 0.5.0).

| set | files | size | zstd -19 | xz -9e | xz -9e, x86 filter | 7-Zip -mx9 | zpaq -m5 | PEA `-m1` | PEA |
|---|---|---|---|---|---|---|---|---|---|
| Linux programs and libraries (ELF) | 40 | 59.2 MB | 26.74% | 24.56% | 23.14% | 22.44% | 21.15% | 21.92% | **16.13%** |
| Linux ARM64 programs and libraries | 40 | 22.5 MB | 26.09% | 22.46% | 20.83% (ARM64 filter) | 21.16% | 20.21% | 20.08% | **15.97%** |
| Windows programs, code (PE) | 76 | 97.5 MB | 56.38% | 55.07% | 54.38% | 55.03% | 51.84% | 48.49% | **41.81%** |
| Windows programs, all (installers too) | 96 | 305.1 MB | 84.05% | 83.60% | 83.37% | 83.59% | 81.86% | 76.80% | **70.79%** |
| UPX-packed programs from outside | 66 | 230.9 MB | 99.04% | 99.09% | 99.09% | 99.09% | 98.76% | 93.44% | **76.75%** |

Speed on the Linux set: seconds of processor time for the 40 files, one
thread a file (Xeon E5-2697A v4 without turbo, on a busy machine, the
three measured together with PEA 0.5.0; 0.7.0's model takes about the
same; PEA's compressing includes verifying):

| | xz -9e | PEA `-m1` | PEA |
|---|---|---|---|
| compress | **33 s** | 36 s | 447 s |
| decompress | **0.8 s** | 2.7 s | 208 s |

`-m1` puts LZMA in the model's place and keeps the rest: smaller than xz
on every set here. A file with UPX or deflate streams in it gains less
speed, above all when extracting: the streams are rebuilt either way.

On Linux programs PEA is the smallest, 30% below xz with its x86 filter
and 24% below zpaq -m5; on Windows code it is 23% below xz with its x86
filter and 19% below zpaq -m5; on Linux ARM64 programs it is 23% below xz
with its ARM64 filter and 21% below zpaq -m5; on UPX-packed programs it is the only one
that saves anything to speak of, because it undoes UPX first. With the
installers in, it is 14% below zpaq -m5: since 0.4.0 it undoes their
deflate too (those take longer, for there is more to model). A large file is coded in blocks on several threads, which costs
a little against one block. The default mode is also slow, both
ways (it decompresses everything again to verify): about 0.1-0.4 MB/s a
thread. `-m1` is for when that matters more than the size.

### The runnable mode against UPX

`pea exe` against UPX 5.0.2 on the same 40 Linux programs; every packed
program run and its output compared with the original's. Start-up: one
10 MB program (`perf --version`), the mean of 50 runs.

| | size | start-up | `-d` / `x` back byte for byte |
|---|---|---|---|
| original | 100% | 18 ms | |
| UPX `--best` | 27.62% | 64 ms | not guaranteed |
| UPX `--best --lzma` | 23.27% | 170 ms | not guaranteed |
| **PEA `exe`** | 33.24% | **44 ms** | **always** (checked by BLAKE3) |

The `.pex` gives up some size for start-up speed: its decoder is made to
run fast, and it is the same for every program. Where size matters, the
`.pea` is the form to use (16.13% on this set).

## Safe by design

The original comes back byte for byte, or nothing is written. Measured on
PEA itself, with a 71 KB UPX-packed program ([how][wSafe]):

| | PEA |
|---|---|
| 2,000 single-bit flips in a `.pea`: a wrong file given back without an error | **0** (1,999 refused, 1 came back right) |
| 554 truncations of a `.pea`: accepted, or an output left | **0** |
| stores a hash of the original | **yes** (BLAKE3-128) |
| checks its output before writing it, by default | **yes** |
| 300 fuzzed executables: taken but not coming back | **0** |
| disk full: a truncated file under the output's name | **no** (an old file is kept) |
| writes through a symbolic link at the output's name | **no** (refused without `-f`; with `-f` the link is replaced, its target untouched) |
| killed while writing (10 times): a partial file under the output's name | **no** |

It is design, not luck: a stored hash and size, a decode-and-compare before
writing, a temporary that takes the output's name only when it is complete
and on the disk (and is deleted on Ctrl-C), and a clean refusal of anything
it does not understand. What it does not do: repair a damaged `.pea` (keep
backups, or use an archiver with recovery records) or authenticate it (the
hash catches accidents, not tampering).

## Against archivers

7-Zip 25.01 with PEA's plugin preparing the files (`-mx=9 -mf=off
-m0=PEA1:x0 -m1=LZMA2`, solid) against 7-Zip alone (`-mx=9`, LZMA2 with
its own BCJ2), every file extracted and compared:

| set | 7-Zip + PEA | 7-Zip |
|---|---|---|
| 70 Windows programs, 35.7 MB | **25.29%** | 28.55% |
| 96 Windows files with installers, 305.1 MB | **73.73%** | 77.71% |
| 66 UPX-packed programs, 230.9 MB | **71.76%** | 96.02% |
| 38 Linux ARM64 programs, 13.1 MB | **17.73%** | 18.46% |
| 36 Linux x86-64 programs, 33.2 MB | **17.34%** | 17.64% |

Since 0.6.0; measured with 0.7.0, the installers and the UPX-packed ones
with 0.6.0. PEA opens each executable (UPX, deflate, calls, tables) and
leaves the coding to LZMA2, which still finds what similar programs share.
It costs time where there are streams to make again: the installers took 5
times 7-Zip's processor time to pack and 8 times to extract, the UPX-packed
ones 30 and over 200 times ([details][wLib]). For single files the `.pea` is
smaller (the table above). No zpaq-std plugin yet.

## In 7-Zip and zpaq-std

**7-Zip**: put `libpea`'s `pea.dll` (or `pea.so`; x64 for 64-bit 7-Zip,
x86 for 32-bit) in the `Codecs` folder next to 7-Zip, and

```sh
7z a -mx=9 -mf=off -m0=PEA1:x0 -m1=LZMA2 programs.7z programs/
```

(in 7-Zip's window: **Parameters** `0=PEA1:x0 1=LZMA2 f=off`). `-mf=off`
matters: without it 7-Zip puts its own BCJ2 first and PEA never sees an
executable. PEA goes first in the chain as a filter: it finds the PE, ELF
and Mach-O files of the solid block by their headers, opens each one that
comes back byte for byte, and passes every other byte on. `x0` prepares
for LZMA2; `x1` codes with PEA's fast mode and `PEA1` alone with its model
([details][wLib]).

**[zpaq-std](https://github.com/YadeWira/zpaq-std)**: not yet; PEA's model
has no ZPAQL decoder ([details][wPlugin]).

## Reporting a bug

```sh
pea report app.exe -o report.txt   # what happened, on which machine
```

It writes a plain-text report (PEA's build, the system, the command line,
and the file's size, hash and structure: format, machine, UPX's headers
and streams; no bytes of the file, no strings from it, no folder names)
and prints a link that opens a [new issue][issues] with it filled in.
`--with-file` puts a copy of the file beside it, to attach if you choose
to ([details][wBugs], [doc/CLI.md](doc/CLI.md)).

## More

The [wiki][wiki] has the rest: [benchmarks][wComp], [what PEA
handles][wHandles], [the library and 7-Zip plugin][wLib], [building and
testing][wBuild], [how it works][wHow], the [source layout][wLayout],
[FreePascal pitfalls][wFpc] and the [release history][wRel]. The codec's
notes are in [doc/CODEC.md](doc/CODEC.md), the file format in
[doc/FORMAT.md](doc/FORMAT.md), what was tried and dropped in
[doc/RESEARCH.md](doc/RESEARCH.md).

## Building

FreePascal 3.2 and a C compiler (gcc or clang; `CC` picks it):

```sh
./build.sh                 # build/pea and the test programs
sh .github/test.sh         # every test CI runs, the library's included
build/pea selftest
```

## License

MIT, see `LICENSE`. PEA's LZMA coder is a port of Igor Pavlov's LZMA SDK
4.43 (public domain); see `NOTICE` for that and other credits.

[ciBadge]: https://github.com/YadeWira/PEA/actions/workflows/ci.yml/badge.svg
[ciLink]: https://github.com/YadeWira/PEA/actions/workflows/ci.yml
[relBadge]: https://img.shields.io/github/v/release/YadeWira/PEA?include_prereleases
[relLink]: https://github.com/YadeWira/PEA/releases/latest
[issues]: https://github.com/YadeWira/PEA/issues/new
[wiki]: https://github.com/YadeWira/PEA/wiki
[wHandles]: https://github.com/YadeWira/PEA/wiki/What-PEA-handles
[wComp]: https://github.com/YadeWira/PEA/wiki/Benchmarks
[wSafe]: https://github.com/YadeWira/PEA/wiki/Safety-and-robustness
[wBugs]: https://github.com/YadeWira/PEA/wiki/Reporting-bugs
[wPlugin]: https://github.com/YadeWira/PEA/wiki/The-zpaq-std-plugin
[wLib]: https://github.com/YadeWira/PEA/wiki/Library-and-7-Zip
[wInstall]: https://github.com/YadeWira/PEA/wiki/Installing
[wPlat]: https://github.com/YadeWira/PEA/wiki/Platforms
[wBuild]: https://github.com/YadeWira/PEA/wiki/Building
[wHow]: https://github.com/YadeWira/PEA/wiki/How-it-works
[wLayout]: https://github.com/YadeWira/PEA/wiki/Source-layout
[wFpc]: https://github.com/YadeWira/PEA/wiki/FreePascal-pitfalls
[wRel]: https://github.com/YadeWira/PEA/wiki/Releases
