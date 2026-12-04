#!/bin/sh
# How the two archives beside this file were made, on 9 Nov 2026, with the
# reference rar 7.23 for macOS (arm64). File times make each run's bytes
# its own, so SHA256SUMS names the ones kept here.
#
# Six text files of about 62 KB drawn from one body of words, each with
# 300 words changed, so every member after the first is packed as matches
# into the members before it and cannot be decoded without them.
set -eu
work=$(mktemp -d)
here=$(cd "$(dirname "$0")" && pwd)
python3 - "$work" <<'PY'
import os, random, sys
root = sys.argv[1]
random.seed(7)
words = ["".join(random.choice("abcdefghijklmnop") for _ in range(random.randint(3, 9)))
         for _ in range(400)]
base = " ".join(random.choice(words) for _ in range(9000))
for n in range(6):
    r = random.Random(n)
    t = list(base.split())
    for _ in range(300):
        t[r.randrange(len(t))] = r.choice(words)
    open(os.path.join(root, "part%d.txt" % n), "w").write(" ".join(t))
PY
cd "$work"
rar a -m3 -s -md128k -ma5 -qo- -idq "$here/s5-md128k.rar" part0.txt part1.txt part2.txt part3.txt part4.txt part5.txt
rar a -m3 -s -md1m -ma5 -qo- -idq "$here/s5-md1m.rar" part0.txt part1.txt part2.txt part3.txt part4.txt part5.txt
