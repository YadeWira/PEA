#!/bin/sh
# What CI runs on every platform: build (FPC from $FPC), the unit tests,
# the command line's checks, the selftest, the round trip of every sample,
# and hash.txt: the SHA-256 of every sample's .pea, which must be the same
# everywhere, and libpea (pas/lib: its C test, and 7-Zip with the plugin
# where there is one). (Adapted from POA's .github/test.sh.)
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
./build.sh build/ci
OUT=$HERE/build/ci
T=$OUT/tests
# the tests at the same time (each its own files), then each one's last
# line; its own exit code, which a pipe to tail would lose
rm -rf "$OUT/log"; mkdir -p "$OUT/log"
start() { n=$1; shift; ( r=0; "$@" > "$OUT/log/$n.txt" 2>&1 || r=$?; echo $r > "$OUT/log/$n.rc" ) & }
check() {
  for n in "$@"; do
    r=$(cat "$OUT/log/$n.rc")
    [ "$r" = 0 ] || { cat "$OUT/log/$n.txt"; echo "FAIL: $n (exit $r)"; exit 1; }
    tail -1 "$OUT/log/$n.txt"
  done
}
start blake3 "$T/test_blake3" pas/tests/kat.txt
start format "$T/test_format"
start filter "$T/test_filter"
start exe "$T/test_exe"
start nrv "$T/test_nrv" pas/tests/nrv_golden.txt tests/samples
start lzma "$T/test_lzma" pas/tests/lzma_golden.txt tests/samples
start deflate "$T/test_deflate" tests/samples vendor/ppa/tests/recipes
start cli env PEA="$OUT/pea" pas/tests/cli.sh
start selftest "$OUT/pea" selftest
wait
check blake3 format filter exe nrv lzma deflate cli selftest
# the round trip of every sample, and the .pea of each, hashed
D=$OUT/peas
rm -rf "$D"; mkdir -p "$D/x"
for f in tests/samples/*; do
  n=$(basename "$f")
  "$OUT/pea" a -q --no-sync "$f" -o "$D/$n.pea"
  "$OUT/pea" x -q --no-sync "$D/$n.pea" -o "$D/x/$n"
  cmp -s "$f" "$D/x/$n" || { echo "FAIL: $n does not come back"; exit 1; }
done
echo "every sample back"
# the same with -m1, and an ARM64 program (its .pea hashed as well)
for f in tests/samples/* tests/arch/a64.elf; do
  n=$(basename "$f")
  "$OUT/pea" a -m1 -q --no-sync "$f" -o "$D/$n.m1.pea"
  "$OUT/pea" x -q --no-sync "$D/$n.m1.pea" -o "$D/x/$n.m1"
  cmp -s "$f" "$D/x/$n.m1" || { echo "FAIL: $n does not come back from -m1"; exit 1; }
done
echo "every sample back from -m1"
# a deflate stream right after a UPX one whose last bytes look like a zlib
# header; and a long run of a byte that is a literal of deflate's fixed
# code, whose search once took the square of its length
"$OUT/pea" a -q --no-sync tests/arch/upx-deflate.bin -o "$D/ud.pea"
"$OUT/pea" x -q --no-sync "$D/ud.pea" -o "$D/x/ud"
cmp -s tests/arch/upx-deflate.bin "$D/x/ud" || { echo "FAIL: a deflate stream after a UPX one"; exit 1; }
head -c 3000000 /dev/zero | tr '\0' '*' > "$D/run"
"$OUT/pea" a -q --no-sync "$D/run" -o "$D/run.pea"
"$OUT/pea" x -q --no-sync "$D/run.pea" -o "$D/x/run"
cmp -s "$D/run" "$D/x/run" || { echo "FAIL: a run of one byte"; exit 1; }
echo "streams side by side and long runs come back"
# the .pea files earlier releases wrote keep opening
for p in tests/compat/*.0.1.0.pea; do
  n=$(basename "$p"); n=${n%.0.1.0.pea}
  "$OUT/pea" x -q -f --no-sync "$p" -o "$D/x/old-$n"
  cmp -s "tests/samples/$n" "$D/x/old-$n" || { echo "FAIL: $p does not open as it did"; exit 1; }
done
"$OUT/pea" x -q -f --no-sync tests/compat/a64.elf.0.3.0.pea -o "$D/x/old-a64.elf"
cmp -s tests/arch/a64.elf "$D/x/old-a64.elf" || { echo "FAIL: the 0.3.0 ARM64 file does not open as it did"; exit 1; }
for n in setup.bin vise.bin; do
  "$OUT/pea" x -q -f --no-sync "tests/compat/$n.0.4.0.pea" -o "$D/x/old-$n"
  cmp -s "tests/samples/$n" "$D/x/old-$n" || { echo "FAIL: $n.0.4.0.pea does not open as it did"; exit 1; }
done
for f in tests/samples/setup.bin tests/samples/code.bin tests/arch/a64.elf; do
  n=$(basename "$f")
  "$OUT/pea" x -q -f --no-sync "tests/compat/$n.m1.0.5.0.pea" -o "$D/x/old-$n.m1"
  cmp -s "$f" "$D/x/old-$n.m1" || { echo "FAIL: $n.m1.0.5.0.pea does not open as it did"; exit 1; }
done
"$OUT/pea" x -q -f --no-sync tests/compat/setup.bin.m0.0.6.0.pea -o "$D/x/old-setup.m0"
cmp -s tests/samples/setup.bin "$D/x/old-setup.m0" || { echo "FAIL: the prepared 0.6.0 file does not open as it did"; exit 1; }
"$OUT/pea" info tests/compat/setup.bin.m0.0.6.0.pea | grep -q 'prepared:' || { echo "FAIL: info does not tell a prepared file"; exit 1; }
echo "earlier releases' files open"
# the output is never the input itself, -f or not, by its name or a link
I="$D/own"; rm -rf "$I"; mkdir -p "$I"
cp tests/samples/code.bin "$I/in"
"$OUT/pea" a -q --no-sync "$I/in" -o "$I/in.pea"; cp "$I/in.pea" "$I/in.pea.was"
refused() {
  if "$OUT/pea" "$@" > "$I/log" 2>&1; then echo "FAIL: pea $* wrote over its input"; exit 1; fi
  grep -q 'is the input itself' "$I/log" || { cat "$I/log"; echo "FAIL: pea $*"; exit 1; }
  cmp -s tests/samples/code.bin "$I/in" && cmp -s "$I/in.pea.was" "$I/in.pea" || { echo "FAIL: pea $* changed its input"; exit 1; }
}
refused a -f -q "$I/in" -o "$I/in"
refused a -q "$I/in" -o "$I/./in"
refused x -f -q "$I/in.pea" -o "$I/in.pea"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) ;;
  *) ln "$I/in" "$I/hard"; ln -s in "$I/soft"
     refused a -f -q "$I/in" -o "$I/hard"
     refused a -f -q "$I/in" -o "$I/soft"
     refused a -f -q "$I/soft" -o "$I/in" ;;
esac
echo "the input is never the output"
# ARM64 (tests/arch/a64.c): its own model and code filter; the .pea goes
# into $D, so every platform must write the same bytes
"$OUT/pea" a -q --no-sync tests/arch/a64.elf -o "$D/a64.elf.pea"
"$OUT/pea" x -q --no-sync "$D/a64.elf.pea" -o "$D/x/a64.elf"
cmp -s tests/arch/a64.elf "$D/x/a64.elf" || { echo "FAIL: the ARM64 program does not come back"; exit 1; }
echo "an ARM64 program comes back"
# the same program for x86-64 (ELF) and 32-bit x86 (PE): their code filters
# and models, with -m1 too; and as 0.6.0 packed them
for n in x64.elf x86.exe; do
  "$OUT/pea" a -q --no-sync "tests/arch/$n" -o "$D/$n.pea"
  "$OUT/pea" a -m1 -q --no-sync "tests/arch/$n" -o "$D/$n.m1.pea"
  for p in "$D/$n.pea" "$D/$n.m1.pea" "tests/compat/$n.0.6.0.pea"; do
    "$OUT/pea" x -q -f --no-sync "$p" -o "$D/x/$n"
    cmp -s "tests/arch/$n" "$D/x/$n" || { echo "FAIL: $p does not come back"; exit 1; }
  done
done
echo "x86 programs come back"
# the model in blocks: its payload goes into hash.txt with the samples'
start blocks "$T/test_blocks" "$D/blocks.payload"; wait; check blocks
# the runnable mode (pea exe): on Linux x86-64, pack a real program (the
# test binary itself), run it, and check pea x gives it back byte for byte.
# Elsewhere only test_exe runs (the loader is this platform's, so a .pex
# runs only on Linux x86-64).
if [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] && ! { [ -n "${CC:-}" ] && case "$CC ${FPC:-}" in *-m32*|*i386*) true ;; *) false ;; esac; }; then
  E="$OUT/exe"; rm -rf "$E"; mkdir -p "$E"
  cp "$T/test_blake3" "$E/prog"
  OUT_BEFORE=$("$E/prog" pas/tests/kat.txt | tail -1)
  "$OUT/pea" exe -q --no-sync "$E/prog" -o "$E/prog.pex"
  [ -x "$E/prog.pex" ] || { echo "FAIL: pea exe output is not executable"; exit 1; }
  OUT_AFTER=$("$E/prog.pex" pas/tests/kat.txt | tail -1)
  [ "$OUT_BEFORE" = "$OUT_AFTER" ] || { echo "FAIL: the packed program runs differently"; exit 1; }
  "$OUT/pea" x -q --no-sync "$E/prog.pex" -o "$E/back"
  cmp -s "$E/prog" "$E/back" || { echo "FAIL: pea x does not restore the packed program"; exit 1; }
  echo "pea exe: a packed program runs and restores exactly"
fi
echo "== libpea"
# a C compiler given by its full path (MSYS2's MinGW-w64 gcc on Windows)
# needs its own folder on PATH for its DLLs and its cc1/as; without it, it
# fails without a word (from PJA's test.sh)
case ${CC:-} in /*) PATH=$(dirname "$CC"):$PATH; export PATH ;; esac
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=.exe ;; *) EXE= ;; esac
FPC=${FPC:-fpc}
sh pas/lib/build.sh "$OUT/lib" > "$OUT/lib.log" 2>&1 || { cat "$OUT/lib.log"; echo "FAIL: libpea did not build"; exit 1; }
LIBF=$(tail -1 "$OUT/lib.log")
# its C objects call no library either (the DLL has no C runtime)
# (the objects' own symbols aside: pea7z.o calls peafilter.o)
# (the 32-bit PIC objects name the GOT, which the linker makes: not a library)
if [ "$(uname -s)" = Linux ] && command -v nm > /dev/null; then
  nm "$OUT"/lib/c/*.o | awk '$2 ~ /^[TDBR]$/ {print $3}' | sort -u > "$OUT/lib/defined.txt"
  nm -u "$OUT"/lib/c/*.o | awk 'NF {print $NF}' | grep -v ':$' | grep -vx '_GLOBAL_OFFSET_TABLE_' | sort -u | comm -23 - "$OUT/lib/defined.txt" > "$OUT/lib/undefined.txt"
  if [ -s "$OUT/lib/undefined.txt" ]; then cat "$OUT/lib/undefined.txt"; echo "FAIL: libpea's C objects need a library"; exit 1; fi
fi
# the test finds the library by its rpath alone (no DYLD_LIBRARY_PATH: on
# macOS the install name a program records is @rpath/pea.dylib, not the
# path the library was built at)
RP=; case "$(uname -s)" in Linux) RP="-pthread -Wl,-rpath,$(dirname "$LIBF")" ;; Darwin) RP="-Wl,-rpath,$(dirname "$LIBF")" ;; esac
if [ "$(uname -s)" = Darwin ]; then
  ID=$(otool -D "$LIBF" | tail -1)
  [ "$ID" = "@rpath/pea.dylib" ] || { echo "FAIL: libpea's install name is $ID"; exit 1; }
fi
# shellcheck disable=SC2086
${CC:-cc} -O2 -Ipas/lib pas/lib/test_lib.c -o "$OUT/lib/test_lib$EXE" "$LIBF" $RP
# the samples, and an executable of this platform: the test's own (PE on
# Windows, Mach-O on macOS, ELF elsewhere), and on Linux /bin/ls too
LIBSET="tests/samples/code.bin tests/samples/plain.txt tests/samples/setup.bin $OUT/lib/test_lib$EXE"
if [ "$(uname -s)" = Linux ] && [ -f /bin/ls ]; then LIBSET="$LIBSET /bin/ls"; fi
# shellcheck disable=SC2086
"$OUT/lib/test_lib$EXE" $LIBSET > "$OUT/lib/test.txt" \
  || { cat "$OUT/lib/test.txt"; echo "FAIL: libpea's test"; exit 1; }
tail -3 "$OUT/lib/test.txt"
# the library with little memory left: an error, never the end of the
# process that loaded it (peareserve)
rm -rf "$OUT/lowmem"; mkdir -p "$OUT/lowmem/0" "$OUT/lowmem/1" "$OUT/lowmem/2"
# test_lib is an executable, which the filter takes; setup.bin is not one
for l in 0 1 2; do cp tests/samples/setup.bin "$OUT/lowmem/$l/"; cp "$OUT/lib/test_lib$EXE" "$OUT/lowmem/$l/prog.bin"; done
case "$(uname -s) ${CC:-} $FPC" in
  MINGW*|MSYS*|CYGWIN*)
    ${CC:-cc} -O1 -static pas/tests/low_memory_win.c -o "$OUT/lowmem/low_memory.exe" -lpsapi
    lowmem() { LEVEL=$1 "$OUT/lowmem/low_memory.exe" "$LIBF" "$OUT/lowmem/$1/$2.bin" 4 0 30000 $3; } ;;
  Linux*-m32*|Linux*i386*)
    echo "little memory: a 32-bit library, not tried (Python here is 64-bit)"
    lowmem() { :; } ;;
  Linux*)
    lowmem() { LEVEL=$1 python3 pas/tests/check_low_memory.py "$LIBF" 0 60000 $(($3 * 2)) "$OUT/lowmem/$1/$2.bin"; } ;;
  *) lowmem() { :; } ;;
esac
for l in 2 1 0; do                                # every level of the library
  for f in "setup 1000" "prog 2000"; do
    lowmem $l $f > "$OUT/lowmem/log" 2>&1 || { cat "$OUT/lowmem/log"; echo "FAIL: libpea with little memory, level $l, $f"; exit 1; }
    tail -1 "$OUT/lowmem/log"
  done
  P="$OUT/lowmem/$l/prog.bin"
  # taken: smaller, or at level 0 larger by more than the marks of raw bytes
  if [ $l = 0 ]; then set -- "$P" "$P.sf" -30; else set -- "$P.sf" "$P" 0; fi
  [ ! -f "$P.sf" ] || [ "$(($(wc -c < "$1")))" -lt "$(($(wc -c < "$2") + $3))" ] || { echo "FAIL: the filter did not take prog.bin: nothing tested"; exit 1; }
done
# 7-Zip 23 or later (not p7zip, whose IUnknown differs): a copy with the
# plugin in its Codecs folder (the same word size as the library), an
# archive written and extracted. Linux: 7-Zip's package; Windows: the
# 7-Zip installed (64-bit on the runners), and for a 32-bit library a
# 32-bit 7-Zip in SEVEN32 if one is given
case "$LIBF" in
  *.dll) SEVEN="/c/Program Files/7-Zip"; SLIB=7z.dll
    [ -f "$SEVEN/$SLIB" ] || { S=$(command -v 7z 2> /dev/null) && SEVEN=$(dirname "$S"); } || SEVEN= ;;
  *.so) SEVEN=/usr/lib/7zip; SLIB=7z.so ;;
  *) SEVEN=; SLIB= ;;
esac
case "${CC:-} $FPC" in *-m32*|*i386*) SEVEN=${SEVEN32:-} ;; esac
if [ -z "$SEVEN" ] || [ ! -f "$SEVEN/$SLIB" ] || [ ! -f "$SEVEN/7z$EXE" ]; then
  echo "7-Zip: none of the library's word size here, not tried"
else
  Z="$OUT/7z"; rm -rf "$Z" "$OUT/7in" "$OUT/7x" "$OUT/a.7z"; mkdir -p "$Z/Codecs" "$OUT/7in" "$OUT/7x"
  cp "$SEVEN/7z$EXE" "$SEVEN/$SLIB" "$Z/"
  cp "$LIBF" "$Z/Codecs/"
  cp tests/samples/* README.md "$OUT/lib/test_lib$EXE" "$OUT/7in/"
  "$Z/7z$EXE" i | grep -q '37F90 PEA1' || { echo "FAIL: 7-Zip does not list PEA1 (37F90)"; exit 1; }
  # a fresh folder and -y: 7-Zip asks before replacing a file, and waits for
  # an answer that never comes; a hang is a failure anyway (timeout where
  # there is one)
  TO=; command -v timeout > /dev/null && TO="timeout 600"
  # -mf=off: otherwise 7-Zip puts its own BCJ2 before PEA1 on executables,
  # and PEA1 sees no executable
  (cd "$OUT/7in" && $TO "../7z/7z$EXE" a -bso0 -bsp0 -mf=off -m0=PEA1 -m1=LZMA2 ../a.7z .) || { echo "FAIL: 7z a (exit $?)"; exit 1; }
  "$Z/7z$EXE" l -slt "$OUT/a.7z" | grep -q '^Method = .*PEA1' || { echo "FAIL: the archive's method is not PEA1"; exit 1; }
  $TO "$Z/7z$EXE" x -y -bso0 -bsp0 -o"$OUT/7x" "$OUT/a.7z" || { echo "FAIL: 7z x (exit $?)"; exit 1; }
  for f in "$OUT"/7in/*; do
    cmp -s "$f" "$OUT/7x/$(basename "$f")" || { echo "FAIL: 7-Zip: $(basename "$f") does not come back"; exit 1; }
  done
  # 7-Zip's level (-mx, or PEA1's own with -m0=PEA1:x1, first or not): 0,
  # prepared only; up to 3, PEA's fast one; from 4 on, and with none, the default. Copy after it,
  # so that the sizes are PEA1's alone
  level() {                                       # level <prepared|fast|default> <7-Zip's options>...
    want=$1; shift
    rm -rf "$OUT/7l" "$OUT/l.7z"
    (cd "$OUT/7in" && $TO "../7z/7z$EXE" a -bso0 -bsp0 -mf=off "$@" -m1=Copy ../l.7z .) || { echo "FAIL: 7z a $* (exit $?)"; exit 1; }
    $TO "$Z/7z$EXE" x -y -bso0 -bsp0 -o"$OUT/7l" "$OUT/l.7z" || { echo "FAIL: 7z x, $* (exit $?)"; exit 1; }
    for f in "$OUT"/7in/*; do
      cmp -s "$f" "$OUT/7l/$(basename "$f")" || { echo "FAIL: 7-Zip, $*: $(basename "$f") does not come back"; exit 1; }
    done
    # the packed stream's own size: the headers' differs with the options
    n=$("$Z/7z$EXE" l -slt "$OUT/l.7z" | tr -d '\r' | sed -n 's/^Packed Size = \([0-9][0-9]*\)$/\1/p' | head -1)
    eval "had=\${S_$want:-$n}; S_$want=$n"
    [ "$had" = "$n" ] || { echo "FAIL: 7-Zip, $*: $n bytes, not the $want level's $had"; exit 1; }
  }
  level default -m0=PEA1
  level fast -m0=PEA1:x1
  level fast -m0=PEA1:x3
  level fast -m0=PEA1:mt2:x1
  level fast -mx=1 -m0=PEA1:mt2
  level default -m0=PEA1:x4
  level default -mx=9 -m0=PEA1:mt2
  level prepared -m0=PEA1:x0
  level prepared -mx=9 -m0=PEA1:mt2:x0
  [ "$S_fast" -gt "$S_default" ] && [ "$S_prepared" -gt "$S_fast" ] || { echo "FAIL: 7-Zip's levels: prepared $S_prepared, fast $S_fast, default $S_default"; exit 1; }
  echo "7-Zip's levels: every file back, prepared $S_prepared bytes, fast $S_fast, default $S_default"
  echo "7-Zip with the PEA1 plugin: every file back, $(wc -c < "$OUT/a.7z" | tr -d ' ') bytes"
fi
python3 -c '
import hashlib, os, sys
d = sys.argv[1]
for n in sorted(os.listdir(d)):
    p = os.path.join(d, n)
    if os.path.isfile(p):
        print(hashlib.sha256(open(p, "rb").read()).hexdigest(), n)
' "$D" > hash.txt
echo "hash.txt: $(wc -l < hash.txt) streams"
