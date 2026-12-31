#!/bin/bash
# The command line: exit codes, naming, refusals, --json, t, list, info,
# selftest, report, -n, --clean-temps. Exit 1 at the first failure.
set -u
HERE=$(cd "$(dirname "$0")/../.." && pwd)
PEA=${PEA:-$HERE/build/pea}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W"
n=0
ok()   { n=$((n + 1)); echo "ok   $1"; }
fail() { echo "FAIL $1"; exit 1; }
rc()   { "$@" > out.txt 2> err.txt; echo $?; }
expect() { local want=$1 what=$2; shift 2; local got; got=$(rc "$@"); [ "$got" = "$want" ] && ok "$what (exit $want)" || { cat err.txt; fail "$what: exit $got, want $want"; }; }

cp "$HERE/tests/samples/code.bin" a.exe
cp "$HERE/tests/samples/plain.txt" b.txt
: > c.bin

expect 0 "a two files"             "$PEA" a a.exe b.txt
[ -f a.exe.pea ] && [ -f b.txt.pea ] && ok "outputs named FILE.pea" || fail "outputs"
expect 1 "a refuses an existing output" "$PEA" a a.exe
expect 0 "a -f replaces it"        "$PEA" a -f a.exe
expect 0 "a takes an empty file"    "$PEA" a c.bin
expect 2 "unknown command"         "$PEA" zz a.exe
expect 2 "unknown option"          "$PEA" a --zz a.exe
expect 2 "--cpu=avx2 refused"      "$PEA" a --cpu=avx2 a.exe
expect 0 "a -m1"                   "$PEA" a -m1 -o fast.pea a.exe
expect 0 "t of a -m1 .pea"         "$PEA" t fast.pea
expect 2 "-m3 refused"             "$PEA" a -m3 a.exe
expect 2 "-m1 is not for x"        "$PEA" x -m1 fast.pea
expect 0 "t"                       "$PEA" t a.exe.pea b.txt.pea
expect 0 "list"                    "$PEA" list a.exe.pea
expect 0 "info on a file and its .pea"    "$PEA" info a.exe a.exe.pea
expect 0 "x -o"                    "$PEA" x a.exe.pea -o back.exe
cmp -s a.exe back.exe && ok "x gives the original" || fail "x output differs"
expect 1 "x refuses an existing output" "$PEA" x a.exe.pea -o back.exe
head -c 300 a.exe.pea > bad.pea
expect 1 "x of a truncated .pea"   "$PEA" x bad.pea -o bad.exe
[ ! -e bad.exe ] && ok "nothing written for it" || fail "bad.exe written"
expect 1 "t of a truncated .pea"   "$PEA" t bad.pea
"$PEA" t --json a.exe.pea b.txt.pea > j.txt && python3 -c 'import json,sys; [json.loads(l) for l in open("j.txt")]' \
  && ok "--json lines parse" || fail "--json"
expect 0 "-n writes nothing"       "$PEA" a -n -o dry.pea a.exe
[ ! -e dry.pea ] && ok "no dry.pea" || fail "dry run wrote"
expect 0 "selftest"                "$PEA" selftest
expect 0 "report without a file"   "$PEA" report
expect 2 "report --with-file without a file" "$PEA" report --with-file
touch .pea-tmp-99999-1
python3 -c 'import os,time; t=time.time()-7200; os.utime(".pea-tmp-99999-1",(t,t))'
expect 0 "--clean-temps"           "$PEA" a -f --clean-temps a.exe
[ ! -e .pea-tmp-99999-1 ] && ok "old temporary deleted" || fail "temporary left"
expect 0 "--version"               "$PEA" --version
echo "$n checks passed"
