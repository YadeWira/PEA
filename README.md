# PEA

**PEA** (packEXE Algorithm) recompresses executables packed with UPX,
losslessly: it unpacks their compressed streams, keeps the real code and
data under a stronger model, and rebuilds the packed file byte for byte.
A second mode, later, packs an executable that still runs, like UPX, but
unpacks back to the very original bytes.

Status: early work. The base layer (command, container, checks) is in
place and stores every file as it is; the UPX codec comes next. What was
measured so far is in [doc/RESEARCH.md](doc/RESEARCH.md).

MIT License; see LICENSE and NOTICE.
