#!/bin/sh
# Builds the loader of PEA's runnable mode (pas/stub/linux_x64.c) and
# writes it into pas/peastub.inc, which the pea command embeds: the stub
# is part of the source, so that pea builds anywhere (a Windows pea packs
# a Linux program) without a Linux C toolchain. Run it after a change to
# the loader, on Linux x86-64 with gcc, and commit both.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT=${TMPDIR:-/tmp}/pea-stub.$$
${CC:-gcc} -O2 -static -nostdlib -fno-stack-protector -fno-builtin -fPIE -static-pie \
  -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-z,norelro -Wl,-z,noseparate-code -s \
  -o "$OUT" "$HERE/pas/stub/linux_x64.c"
# no relocations: the loader runs before anything could apply them
if readelf -r "$OUT" | grep -q 'R_X86_64'; then echo "the loader has relocations" >&2; rm -f "$OUT"; exit 1; fi
python3 - "$OUT" "$HERE/pas/peastub.inc" <<'PY'
import sys
b = open(sys.argv[1], 'rb').read()
lines = []
for i in range(0, len(b), 16):
    lines.append('    ' + ', '.join('$%02X' % x for x in b[i:i + 16]))
src = ('{ The loader of the runnable mode for Linux x86-64: pas/stub/linux_x64.c,\n'
       '  built by scripts/mkstub.sh. Do not edit. }\n'
       'const\n'
       '  STUB_LINUX_X64: array[0..%d] of Byte = (\n%s);\n') % (len(b) - 1, ',\n'.join(lines))
open(sys.argv[2], 'w').write(src)
print('pas/peastub.inc: %d bytes' % len(b))
PY
rm -f "$OUT"
