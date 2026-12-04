#!/bin/sh
# The donor for tests/comment_crypt_compressed.rs: one member named CMT,
# compressed (-m5) and enciphered (-p, headers in the clear), whose 13
# bytes are a comment's text and its final zero. The test turns its file
# header into a service header, which is a comment whose packed stream
# (32 bytes, two cipher blocks) is longer than its text.
# Made with rar 7.23 for macOS; run from this directory.
set -eu
tmp=$(mktemp -d)
printf 'hello world!\000' > "$tmp/CMT"
rm -f donor.rar
(cd "$tmp" && rar a -m5 -psecret -qo- -idq -tsm- -tsc- -tsa- donor.rar CMT)
mv "$tmp/donor.rar" donor.rar
rm -rf "$tmp"
shasum -a 256 donor.rar > SHA256SUMS
