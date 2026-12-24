#!/bin/bash
# Builds pea (release: -O3) and the tests (-O1 with every check on) into
# build/ (or $1).
#   ./build.sh            -> build/pea, build/tests/*
#   FPC="fpc -Pi386" ./build.sh build32
# pea --version shows the commit from PEA_COMMIT, taken from git when it is
# not set (a build outside git says "commit:" and nothing).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export PEA_COMMIT=${PEA_COMMIT:-$(git -C "$HERE" describe --always --dirty --abbrev=7 2> /dev/null || true)}
OUT=${1:-build}
FPC=${FPC:-fpc}
# FPC gets paths relative to the repository: on Windows (Git Bash) an
# absolute /d/a/... path would reach it mangled. OUT is relative to it too.
cd "$HERE"
HERE=.
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=.exe ;; *) EXE= ;; esac
mkdir -p "$OUT/rel" "$OUT/tests/u"
# the C part (the search for deflate streams and vendor/ppa's deflate
# engine; CC: the platform's C compiler, "gcc -m32" for 32-bit x86). A
# compiler given by its full path (MSYS2's MinGW-w64 gcc on Windows) needs
# its own folder on PATH.
case ${CC:-} in /*) PATH=$(dirname "$CC"):$PATH; export PATH ;; esac
sh pas/build_c.sh "$OUT/c" || { echo "the C part did not build (CC=${CC:-cc})"; exit 1; }
# its objects call no library: on Linux nm must find no undefined symbol
# another of them does not define
if [ "$(uname -s)" = Linux ] && command -v nm > /dev/null; then
  nm --defined-only "$OUT"/c/*.o | awk 'NF == 3 { print $3 }' | sort -u > "$OUT/c.defined"
  if nm -u "$OUT"/c/*.o | awk 'NF == 2 { print $2 }' | sort -u | comm -23 - "$OUT/c.defined" | grep .; then
    echo "FAIL: the C objects need a library"; exit 1
  fi
fi
V="-Fuvendor/ppa/pas -Fivendor/ppa/pas -Fo$OUT/c"
# -B: the program is rebuilt every time, so that it takes the commit and the date
$FPC -B -O3 -dPEA_FAST -dPPA_FAST $V -Fu"$HERE/pas" -FU"$OUT/rel" -o"$OUT/pea$EXE" "$HERE/pas/pea.pas" > "$OUT/fpc.log" 2>&1 \
  || { cat "$OUT/fpc.log"; exit 1; }
cp "$OUT/fpc.log" "$OUT/fpc-pea.log"
for t in test_blake3 test_format test_nrv test_lzma test_blocks test_exe test_filter test_deflate; do
  $FPC -O1 $V -Fu"$HERE/pas" -Fi"$HERE/pas" -FU"$OUT/tests/u" -o"$OUT/tests/$t$EXE" "$HERE/pas/tests/$t.pas" > "$OUT/fpc.log" 2>&1 \
    || { cat "$OUT/fpc.log"; exit 1; }
done
echo "built $OUT/pea and $OUT/tests"
