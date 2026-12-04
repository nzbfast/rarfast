# An -hp archive with its encryption header or first bytes destroyed (19 Nov 2026)

The bases and answers behind SPEC-L 3.5.5 O1c (the bound of 48) and O6
rule 5, bug sweep item REC-2. `../hp-sector0-probe.py --build DIR --big`
has genuine rar 7.23 write nine `-hp -rr` bases (a second run gives
other bytes, salt and initialisation vectors being random, and the same
layout); the three under 230 KiB are kept here (`s6k-rr5.rar`,
`s6k-rr150.rar`, `s200k-rr3.rar`, password `rec-two`) and `cases.tsv`
lists the SHA-256 of all nine and of every arm. `--judge DIR --program
LABEL=rar --big` runs `rar r -y` on each arm with the password and with
`-p-` (252 runs); `--fit DIR --big` runs no program and wrote `fit.tsv`.
The probe's docstring names the bases, the arms and the columns.
Nothing the program printed is kept beyond the counts in the table.

The program: rar 7.23 for macOS on arm64, Homebrew's copy (SHA-256
`fd6c7db73c659a28`, first 16). x86-64 Linux was not run. `unrar` has no
repair command; `unrar t` was run by hand on the files `rar r` wrote, as
SPEC-L says.
