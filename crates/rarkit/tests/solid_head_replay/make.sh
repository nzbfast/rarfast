#!/bin/bash
# Makes the archives beside this script with the reference `rar` (7.23 for
# macOS, arm64, 11 Nov 2026). Run from this directory; it needs `rar` and
# `awk` on the PATH and writes nothing else.
#
# a.txt and b.txt are the same 200,000 bytes of text, so b.txt is packed
# almost wholly as matches into a.txt. s.bin is stored (-msbin), 60,000
# bytes. Every archive is RAR 5, solid, level 3, a 256 KiB dictionary.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
awk 'BEGIN {
  srand(11); s = 11
  while (n < 200000) {
    s = (s * 1103515245 + 12345) % 2147483648
    line = sprintf("%06d a line of the head, word %d of %d\n", s % 1000000, s % 977, s % 61)
    n += length(line); printf "%s", line
  }
}' | head -c 200000 > "$work/a.txt"
cp "$work/a.txt" "$work/b.txt"
awk 'BEGIN {
  s = 7
  for (i = 0; i < 60000; i++) { s = (s * 1103515245 + 12345) % 2147483648; printf "%c", 65 + s % 26 }
}' > "$work/s.bin"
awk 'BEGIN {
  srand(5); s = 5
  while (n < 100000) {
    s = (s * 1103515245 + 12345) % 2147483648
    line = sprintf("%06d another head entirely, item %d\n", s % 1000000, s % 499)
    n += length(line); printf "%s", line
  }
}' | head -c 100000 > "$work/e.txt"
here=$(pwd)
rm -f "$here"/*.rar
cd "$work"
common=(-ma5 -m3 -s -md256k -msbin -ds -qo- -ep -idq -tsm- -tsc- -tsa-)
touch -t 202611110000 a.txt b.txt s.bin e.txt
rar a "${common[@]}" "$here/plain.rar" a.txt b.txt
rar a "${common[@]}" -pSecret "$here/enc.rar" a.txt b.txt
# a.txt whole in the first volume, s.bin split across the first two,
# b.txt in the second: the chain crosses a volume inside a stored member.
rar a "${common[@]}" -v50000b "$here/vol.rar" a.txt s.bin b.txt
rar a "${common[@]}" -pSecret -v50000b "$here/venc.rar" a.txt s.bin b.txt
# a.txt ends the first volume and b.txt begins the second: the chain
# crosses a volume between two members.
rar a "${common[@]}" -v35480b "$here/cross.rar" a.txt b.txt
rar a "${common[@]}" -pSecret -v35580b "$here/crossenc.rar" a.txt b.txt
# a.txt split across the first two volumes (the suspected case).
rar a "${common[@]}" -v20000b "$here/vsplit.rar" a.txt b.txt
rar a "${common[@]}" -pSecret -v20000b "$here/vsplitenc.rar" a.txt b.txt
# The head of a second chain, encrypted under another password, for a
# test to splice between plain.rar's two members.
rar a "${common[@]}" -pOther "$here/head2.rar" e.txt
