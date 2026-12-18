# PEA

**PEA** (packEXE Algorithm) compresses executables losslessly: `pea a app.exe`
gives `app.exe.pea`, and `pea x` gives back the very same bytes.

It takes two kinds of input:

- **UPX-packed executables** (PE, ELF, Mach-O), the main target. UPX's
  compression is undone, the real code and data are kept under a stronger
  model, and on extraction the packed file is rebuilt byte for byte, UPX
  stub and all.
- **Plain executables**, not packed. There is nothing to undo, so they go
  straight to the model for code.

Whatever PEA cannot rebuild exactly goes through as bytes: the original
always comes back.

Later, a second mode will pack an executable that still runs, like UPX,
but faster, and unpacks back to the very original bytes.

## Status

Early work (0.0.x). Today every file is stored as it is: the codec is
being built. Done so far: the command and the `.pea` container, and the
NRV2B/2D/2E coder that rebuilds UPX's streams byte for byte (when UPX was
built from source with UCL, as Linux distributions do). What was measured
is in [doc/RESEARCH.md](doc/RESEARCH.md).

MIT License; see LICENSE and NOTICE.
