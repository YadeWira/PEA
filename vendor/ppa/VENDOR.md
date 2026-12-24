# PPA 0.7.3: the deflate engine, vendored

PPA (https://github.com/YadeWira/PPA), tag `v0.7.3`, commit `7f4d371`:
only the deflate engine (doc/PREFLATE.md of PPA, here as `PREFLATE.md`),
copied as it is, not renamed, so that PPA's fixes come over as a clean
diff. MIT (`LICENSE`); `NOTICE` has the third-party notes (zlib,
miniz, libdeflate, zopfli, preflate's ideas).

- `pas/`: ppapreflate and what it uses (ppadeflate, ppazlib, ppacorr,
  ppaminiz, ppalibdeflate, ppazopfli, ppacrc, ppaarith, ppathreads,
  ppajoin), `ppa.inc`, their C (`ppadeflatec.c ppazlibc.c ppacorrc.c
  ppaminizc.c ppaldfc.c ppazopc.c ppamemc.c`) and PPA's `build_c.sh`
  (PEA builds these objects with the same flags, from `pas/build_c.sh`).
- `vendor/libdeflate`, `vendor/zopfli`: as PPA vendors them.
- `tests/recipes`: the recipes' golden vectors.

Not taken: ppadeflctx (what is behind libppa's `ppa_deflate_*`) uses
ppacodec and so the whole PNG codec; PEA does its own over ppapreflate (pas/peadefl.pas, from PZA).

Nothing here is edited. To update: copy the same files from a newer tag
and change this file.
