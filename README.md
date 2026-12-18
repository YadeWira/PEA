# PEA

**PEA** (packEXE Algorithm) is a lossless recompressor for executables:
`pea a app.exe` gives `app.exe.pea`, and `pea x` gives back the very same
bytes.

It takes executables in general (PE, ELF, Mach-O) and models what they are
made of: machine code, with its call and jump addresses, tables, resources
and strings. When a file was packed with UPX, PEA first undoes UPX's
compression, so the model sees the real code, and on extraction it
rebuilds the packed file byte for byte, UPX stub and all.

Whatever PEA cannot rebuild exactly goes through as bytes: the original
always comes back.

## Two modes

1. **`.pea` files** (the main one): the best ratio, for storing and
   sending executables.
2. **Packed executables** (later): like UPX, the result still runs, but
   it packs and starts faster, and `pea` unpacks it back to the very
   original bytes.

## Status

Early work (0.0.x). Today every file is stored as it is: the codec is
being built. Done so far: the command and the `.pea` container, and the
NRV2B/2D/2E coder that rebuilds UPX's streams byte for byte (when UPX was
built from source with UCL, as Linux distributions do). What was measured
is in [doc/RESEARCH.md](doc/RESEARCH.md).

MIT License; see LICENSE and NOTICE.
