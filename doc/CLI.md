# The `pea` command

```
pea a [options] FILE...     compress:  app.exe -> app.exe.pea
pea x [options] FILE...     extract:   app.exe.pea -> app.exe (and app.pex -> app)
pea exe [options] FILE...   pack a program into one that still runs: app -> app.pex
pea list FILE...            what each .pea holds: original size, stored size, hash
pea t FILE...               test each .pea: extract and verify in memory, write nothing
pea info FILE...            the structure of each file, and what PEA does with it
pea report [FILE]           a bug report (no file contents) and a link to open an issue
pea bench FILE...           how fast this machine runs a, a --no-verify and x on them
pea selftest                the samples inside the binary
pea --version, pea -V       the build and the system
```

The command follows the pack-algorithm family's (PJA's `doc/CLI.md` is the
model); this page says what PEA does and where it differs.

**Names.** A `.pea` does not store the original's extension: `a` appends
`.pea` to the whole name (`app.exe` -> `app.exe.pea`) and `x` removes it
(`app.exe.pea` -> `app.exe`). A name that does not end in `.pea` gets
`.out` when extracted. `exe` appends `.pex` (`app` -> `app.pex`); `x` takes
a `.pex` off the same way.

**Any file.** `a` takes any file. Executables are what the model is made
for, but anything goes through it; a file whose coded form would not be
smaller is stored as it is: the `.pea` is then the file and a 30-byte
header. A file packed by UPX has its streams unpacked first when PEA can
rebuild them byte for byte (UCL's NRV2B/2D/2E and the LZMA SDK's, as UPX
uses them); the others stay as their bytes.

**The two modes.** `a` makes a `.pea`: the smallest form, which `x` turns
back into the file. `exe` makes a `.pex`: a program that still runs, packed,
for when you want to keep running it rather than store it. The `.pea` is
smaller; the `.pex` is a program. Both come back byte for byte (`x` restores
a `.pex` too, by its trailer). See `doc/FORMAT.md` for the `.pex` layout.

**`pea exe`** packs a Linux x86-64 program (an ELF executable, `ET_EXEC` or
a PIE) into one that decompresses itself into memory and runs, with no
temporary file on the disk. It does not need to beat `a` or UPX on size: a
`.pex` carries a small loader, so it is larger than the `.pea`, but it
starts faster than a UPX-packed program and `pea x` gives the original back
byte for byte, which UPX's `-d` does not guarantee. The packed program is
checked at pack time (decoded and compared) before it is written. A program
that reads its own path sees a `/memfd:...` path, not the file's: it runs
from memory. A `.pex` runs on Linux 3.19 or later (`memfd_create` and
`execveat`), with no library of its own: the loader needs nothing but the
kernel. Other platforms are not packed yet.

| switch | what it does |
|---|---|
| `-o PATH` | output name with one input; a directory if it exists or ends in `/` |
| `--output-dir=DIR` | output directory |
| `-f`, `--force` | replace an existing output, only with something that verified; never the input itself (also under another name: a link), which is refused |
| `-th N`, `--threads=N` | threads; by default the processors, up to 8. They work on several files at once, and a file whose data for the model is above 8 MiB is coded in blocks of 8 MiB on the threads no other file is using. The `.pea` is the same with any N. Each file's lines come out in the order of the inputs |
| `-m1`, `-m2` | `a`, `bench`: `-m1` codes with LZMA in the model's place: faster, above all to extract, and larger ([CODEC.md](CODEC.md)); `-m2`, the default, is the model. `x` and `t` read both |
| `--max-output=SIZE` | `x`, `t`: refuse a declared original above SIZE (`256M` by default, `K`/`M`/`G`, `0` = no limit), before decoding. It bounds the output, not the memory: a made-up `.pea` may declare UPX streams that unpack to 64 times that, so for files from strangers set the process a memory limit as well |
| `--keep-corrupt` | `x`: an output that does not verify stays as `NAME.corrupt` |
| `--no-verify` | `a`: do not decompress the stream to check it before writing (faster; a codec bug would then only show when extracting, where the hash catches it). The `.pea` is the same byte for byte |
| `--no-sync` | do not wait for each output to reach the disk before it takes its name; after a power cut an output may be empty or missing |
| `--clean-temps` | `a`, `x`, `exe`: delete the temporaries an interrupted run left in the directories this run writes to: only PEA's (`.pea-tmp-PID-N`), only regular files, only older than an hour, never one whose process is still running |
| `-n`, `--dry-run` | do everything but write |
| `-q`, `--quiet` | only errors |
| `--stats` | `a`, `x`, `t`, `exe`: where each file's time went (read, encode, verify, decode, hash, write) |
| `--json` | `a`, `x`, `t`, `exe`, `info`, `list`: one JSON object a line for each file, in the order of the inputs, then `{"summary": ...}` |
| `--cpu=PATH` | accepted for the family's scripts: PEA has one path, `plain`; any other is refused (exit 2) |
| `-o REPORT` | `report`: the file the report goes to (never over an existing one) |
| `--with-file` | `report`: also copy FILE beside the report as `pea-report-NAME`, to attach if you choose to (without FILE: exit 2) |
| `-r N` | `bench`: runs of each measure, the best counts (3 by default) |
| `--` | everything after it is a file |

All warnings and errors go to stderr.

| exit status | when |
|---|---|
| 0 | every file went through (`t`: every `.pea` verified; `selftest`: every check passed) |
| 1 | a file failed: it is not a `.pea` (`x`, `t`, `list`), it is damaged, it could not be read or written; `selftest`: a check failed |
| 2 | usage error: an unknown command or option, a value out of range, an option for another command, `--cpu` with a path not here |
| 3 | a bug in PEA: an exception that is not about the file or the system. The run ends with `This is a bug in PEA. Please run: pea report FILE and open an issue at https://github.com/YadeWira/PEA/issues` |
| 130, 143, 129, 141 | ended by SIGINT, SIGTERM, SIGHUP or SIGPIPE, after deleting the temporaries it was writing |

## Checking and reporting

- **`pea t`**: what `x` does, without writing: the header, the declared
  size against `--max-output`, decoding, then the size and the BLAKE3-128.
  `NAME: OK` for each one that verifies, `pea: NAME: ...` on stderr for
  each that does not (exit 1).
- **`pea info`**: for an executable, its format (PE, ELF, Mach-O),
  machine and bits, the UPX headers in it and the UPX streams PEA rebuilds;
  for any file, what `a` does with it: taken (its size before and after)
  or stored.
  For a `.pea`, its header (format, flags, original size, BLAKE3-128) and
  whether it extracts and verifies. File contents are never printed.
- **`pea report`**: PEA's version and build, the system, the command line
  (paths cut to their names), and for FILE its size, BLAKE3-128, structure
  and what `a` does with it. No file contents. Then a link that opens a GitHub issue with the report in
  it. `--with-file` copies the file beside the report: it goes nowhere
  unless you attach it.
- **`pea bench`**: for each file, the best of N runs of `a`, `a --no-verify`
  and `x`, in milliseconds and MB/s of the original, and the write alone.
  Nothing is written beside the inputs.
- **`pea selftest`**: the binary carries samples (`pas/peaselftest.inc`,
  written by `tools/gen_selftest.py` from `tests/samples`) and the
  BLAKE3-128 of the `.pea` each one has to give: each is compressed,
  compared with it and extracted back.
- **`pea --version`**: version, commit (from `PEA_COMMIT` at build time;
  `build.sh` takes it from git), build date, FPC, target, system, processor,
  `cpu_path: plain`, processors, default threads, `.pea` format.

## Nothing written that did not verify

- `a` writes the `.pea` only after it has decompressed its own stream and
  compared it with the input (unless `--no-verify`). Each UPX stream it
  keeps unpacked was already rebuilt byte for byte from them and its
  recipe before it was taken; one that is not stays as it is.
- `x` validates the header, refuses a declared size above `--max-output`
  before decoding, decodes with that size as the cap, checks the size and
  the BLAKE3-128, and only then writes.
- Writing goes to a temporary in the same directory (`.pea-tmp-PID-N`),
  flushed to the disk (unless `--no-sync`) and renamed to the output only
  once it is complete; on Unix the directory is flushed after. Without `-f`
  the name is taken only if it is still free. A run cut short never leaves a
  partial file under the output's name; a temporary left by `kill -9` or a
  power cut is named by the next run that writes there, and deleted only
  with `--clean-temps`.
