# rarfast 1.0.0

rarfast is a new, fast archiver for the RAR format, written in Rust: it
creates, lists, tests, extracts and repairs RAR archives and takes the
same commands as `rar` and `unrar`. It is not a product of RARLAB.

1.0.0 follows 0.9.0, the first public release. It fixes what reviews of
the code found before this release, among them three that can lose
data in 0.9.0 (see "Fixed"), and makes extraction, BLAKE2sp hashing and
compression faster; apart from the fixes listed below, commands and
switches behave as in 0.9.0. Every issue those reviews found is fixed
in this release. Test an archive you create (`rarfast t`, and `unrar t`
if you have it) before deleting the originals.

On this release's code:

- 3,841 automated tests passed, 0 failed, on macOS (Apple silicon),
  and 984 more, 0 failed, in a check that the library's tests read no
  file outside the library's own folder; 3,842 passed, 0 failed, and
  979 more in that check, on Linux x86-64;
- built from the public source alone, as cargo builds it by default,
  3,518 tests passed, 0 failed, on macOS and 3,519 on Linux;
- the Windows release build passed a 36-check first-use test on a
  second Windows machine that did not build it (create, test and
  extract at two levels, with and without passwords, and a volume set,
  each output checked byte for byte).

## Downloads

| System | File |
|---|---:|
| Windows 11, x86-64 (Windows 10 has not been tested) | `rarfast-1.0.0-windows-x86_64.zip` |
| macOS 11 (Big Sur) or newer, Apple silicon only | `rarfast-1.0.0-macos-arm64.zip` |
| Linux, x86-64, glibc 2.34 or newer (Ubuntu 22.04, Debian 12, RHEL 9, Fedora 35 or newer) | `rarfast-1.0.0-linux-x86_64.tar.gz` |

SHA-256 of each download (the same lines are in `SHA256SUMS`):

    b19cfcc2d8c3de133c632b10f3b78a2ee1efa063bd71d3010554a5181c11c2b9  rarfast-1.0.0-macos-arm64.zip
    60880776ac034b1150fbab79ffc118083ed5be552984e6511afee6583365bf23  rarfast-1.0.0-windows-x86_64.zip
    1536f42fb1d71495bab74e31a636eb031f2233d1b3b2cb7536465cf53b443433  rarfast-1.0.0-linux-x86_64.tar.gz

Each download holds the program, a README, the known issues, the licence
texts and a `SHA256SUMS` of the files inside it. `rarfast --version`
names the source each program was built from, the same commit on all
three: `rarfast 1.0.0 (83bc60878069, aarch64 macos)` and the
same for `x86_64 linux` and `x86_64 windows`.

## Source

The source is published with this release, under MIT OR Apache-2.0, in
this repository: https://github.com/nzbfast/rarfast.

## Before you run it

- **Windows:** the program is not code signed yet. Unblock the zip
  before unpacking (Properties, Unblock) and expect a SmartScreen prompt
  on first run (More info, Run anyway). Extracting archives of very many
  files is slower than with unrar or 7-Zip while Defender checks
  rarfast's output (the known issues give the figures).
- **macOS:** the program is not notarized. Run
  `xattr -d com.apple.quarantine rarfast` once after unpacking, BEFORE
  the first run. If macOS has already blocked a copy, unpack the archive
  again and run the line first.
- **Linux:** the build needs glibc 2.34 or newer. It does not start on
  older systems (Ubuntu 20.04, Debian 11, RHEL 8) or on musl systems
  such as Alpine; the README gives what those print.

The README inside each download has the details, and `KNOWN-ISSUES.md`
lists what we already know about, with the commands and switches this
release refuses. The one to know first, as in 0.9.0: rarfast creates new
archives and does not yet add files to an archive that already exists.

## What changed since 0.9.0

### Fixed

- **An exclusion list could fail to protect a file.** A list file given
  to `-x@` (or a list of names given with `@`) was read differently from
  rar on the commands that write, move and delete: a list that starts
  with a UTF-8 or UTF-16 byte order mark, a quoted name, a trailing
  `// comment`, line ends of CR alone, or a name that starts with a
  space. So `m` or `d` with such a list could move or delete the very
  file the list named, and exit 0. Every command now reads list files as
  rar does, and a list that holds no name selects nothing (exit 10,
  "No files", nothing written or deleted).
- **Deleting sources through a folder link.** With `-df`, `-dw` or `m`,
  when a name given (a mask such as `../tree/*.txt`, or a path through
  the link) passed through a link to a folder outside the folder
  rarfast was run in, 0.9.0 could delete or wipe the files behind the
  link and exit 0. rarfast now never deletes or wipes through such a
  link. Separately, `m` no longer reports `Done` or deletes anything
  when writing the archive to the drive failed.
- **An encrypted create could run for ever.** `a -p<password>` or
  `-hp<password>` with one thread (`-mt1`, or a machine or container
  with a single CPU) on files of 4 MiB or more could spin at 100% CPU
  and never finish. It now finishes as any other create does.
- **Switches written in capitals.** On a reading or extracting command,
  a switch written in capitals or mixed case is read as rar reads it;
  before, several such switches were dropped without a word, among
  them the overwrite and link switches. `-hp<password>` now works on
  reading commands as it does in unrar (before, it was refused when
  rarfast ran under the name `unrar`, and under its own name it could
  drop switches beside it, such as `-ol-`, `-ver` and a list file).
- **`d`, `rn`, `cw` and the other edits.** `d` and `rn` now select with
  every selecting switch rar takes, and keep to `-k`, `-rr`, `-z`, `-tk`
  and `-tl` given beside them; `rn` matches a name with its version
  number. `cw` keeps to `-o-`, `-o+`, `-or` and the prompt, and replaces
  a link at its output path rather than writing through it. A rename of
  a RAR 4 member whose header marks it as carrying no data could garble
  its name, time and attributes while `unrar t` still passed the
  archive; it no longer does.
- **Encrypted volumes.** With a password and `-v<size>`, a volume could
  come out a few dozen bytes larger than the size asked for, and a
  solid member could start a later volume in a way that volume could
  not be tested on its own. Both are fixed.
- **Wrong passwords on small RAR 4 `-hp` archives** are reported as a
  wrong password; before, about 1 in 30 was reported as an unexpected
  end of archive (exit 1).
- **Recovery.** A RAR 5 `-hp` archive with a recovery record is
  repaired when its encryption header or its first sector is damaged.
  Through the library, a RAR 3 or RAR 4 recovery record is found by
  searching when a header in front of it is damaged.
- **Volume names past `.r99`** in the old naming scheme (`.rar`, `.r00`,
  `.r01` and on) go on as rar names them.
- **Memory limits on older formats.** Extracting RAR 3, 2.0, 1.5 and 1.3
  archives now keeps to the memory limit you name with `-mm` (and to
  the library's memory policy), as RAR 5 extraction already did; and a
  hand-made RAR 5 archive can no longer make a parallel extraction take
  memory far past its limit.
- **Empty RAR 3 members** that still carry a few packed bytes are read
  by every route; `t` under some memory limits refused them.
- **Library: reading.** `Archive::open` honours cancellation and fails
  when the source errors while the comment is read; an encrypted
  compressed archive comment is read; a RAR 4 symbolic link with an
  empty target is refused; `SplitCheck::Strict` checks the middle
  fragments of a member split over three volumes or more; a member
  whose size fields overflow is refused instead of writing past its
  size; and the extraction callbacks (`volume_done`, `released`,
  `Sink::close`) come in the documented order on every route, with a
  caller's error stopping the walk.
- **Creating at `-md128k` or `-md256k`.** At levels `-m2` to `-m5`,
  rarfast could write a RAR 5 archive that `unrar t` reports as a
  checksum error while `rarfast t` passed it: a filter could reach
  past the member's dictionary. A filter is now bounded by the
  dictionary. The default dictionary, `-md512k` and above, `-m0` and
  `-m1` were not affected. If you made archives at those two sizes with
  an earlier build, test them with `unrar t`.
- **A RAR 3 volume set cut short inside a compressed member** (a later
  volume missing): before this release, a release build could report
  that member OK with about 254 bytes at its end made up. It is now
  reported as an error.
- **Two hand-edited shapes of solid RAR 5 archive** are read, as unrar
  reads them: a solid member that declares a different dictionary from
  the one before it, and members marked solid in an archive whose main
  header has no solid flag. Before this release both were reported as
  checksum errors.
- **A bare `-p` or `-hp` on a command that creates or edits an archive
  is refused.** In 0.9.0, `rarfast a -p` or `m -p` (a password to be
  asked for) wrote an archive WITHOUT encryption and exited 0, and with
  `-df` or `m` it then deleted the source files. rarfast does not ask
  for a password yet, so it now refuses a bare `-p` or `-hp` on every
  command that creates or edits, before it writes or deletes anything,
  and exits 7. Give the password with the switch, as `-p<password>`. If
  you used a bare `-p` with 0.9.0, the archive it wrote is not
  encrypted.
- **A hard link member whose output is its own target's file** (for
  example after `e`, which drops the folders, when a file and its hard
  link have the same name) keeps the file. In 0.9.0 the file already
  reported OK was deleted and the destination was left empty. unrar
  7.23 loses the file in the same case.
- **A bare `-hp` after a password** on the same line, as in
  `-psecret -hp`, runs with that password and encrypts the headers, as
  rar does. A bare `-hp` with no password before it is refused.
- **`a` and `m` with no file argument** take every file in the current
  folder (the mask `*`), as rar does. In 0.9.0 they archived nothing and
  exited 10.
- **Sources that are not regular files.** A link that points at
  nothing, met while walking a folder, now gives exit 6 as rar does
  (0.9.0 gave 10). A FIFO, a socket or a device file is never stored
  and never deleted by `-df` or `m`; 0.9.0 stored it as an empty file,
  reported it OK and then deleted it.
- **A bare `-ag` on a reading command** (`l`, `t`, `x` and the others)
  opens the archive name with today's date stamp added, as unrar does,
  and exits 10 when there is none. In 0.9.0 the switch was ignored.
- **A RAR 5 member shorter than its dictionary** that carries a long
  filter is read. In 0.9.0 such a member could be refused where unrar
  reads it.
- **Archive comments.** The comment of a RAR 1.5 to 4.x archive is now
  the first one met before the members, and is reported only when its
  checksum is right; 0.9.0 took the last one, even one after the
  members, and did not check it. Through the library, an archive comment
  is now decoded inside the caller's memory budget; in 0.9.0 a small
  hand-made archive could make the open ask for 256 MiB that the budget
  never saw.
- **Repair and recovery volumes.** Inline repair never applies a RAR 4
  recovery record that belongs to an archive stored inside the file;
  before this release the library could apply such a record to the outer file and
  report success. Making RAR 5 recovery volumes keeps to a named memory
  ceiling and counts what it holds. Rebuilding from RAR 5 recovery
  volumes uses a copy of a volume that verifies, wherever it is listed;
  before, a damaged copy listed first could fail a set that could be
  recovered.
- **Edits.** An archive with a header that failed its checksum is not
  edited (lock, comment, delete and rename refuse it): through the
  library, it could be written back under a fresh checksum, so the
  damage could no longer be seen. A rewrite of a RAR 4 volume keeps the
  source's numbering flag instead of always setting it. Every edit now
  takes time in proportion to the number of members; before, a lock
  of an archive of 80,000 members took over a minute.
- **Writing.** A RAR 5 member name longer than 65,536 bytes is refused
  before anything is written; before, the writer could finish an
  archive whose header no reader accepts. Through the library: an
  archive with a quick-open record, a password (without header
  encryption) and a directory member is written with the right
  quick-open offsets, where before both rarfast and unrar reported a
  corrupt header in it; a payload reader that reports an interrupted
  read is asked again instead of ending the write; and a RAR 4 member
  whose reader ends short is reported as an error, the same on every
  route, where one route stopped on an internal check.
- **Library: extraction reports.** When a source ends inside a member
  that is not split across volumes, the error now names that member;
  before, `extract` gave an empty name where `extract_parallel` named
  it. The documentation of `ExtractReport::bytes` now says that it also
  counts members decoded only to carry a solid chain to a later one.
- **Library: memory bounds.** The member-table budget
  (`max_member_table`, and the default budget of `l`, `t` and `x`) now
  counts service records, BLAKE2sp digests, link records, version
  records and the other per-header tables; before, an archive of very
  many service headers was measured at about four times the stated
  budget. Encrypted RAR 5 headers are held to the caller's
  `max_header`, not to a fixed 2 MiB. A stored member written from a
  reader that gives no CRC32, where its header cannot be patched in
  place, is read twice and never held whole in memory.
- **`u` and quick-open switches.** `u` with no file argument on a new
  archive archives the folder, as rar does (before, exit 10 and no
  archive). `-qo+` now indexes every member, directories included, and
  `-qo-` on `k`, `rn`, `ch`, `d` and `c` removes an archive's quick-open
  record, both as rar does.
- **Library: reading.** `detect` answers as soon as a complete
  signature has arrived, so a source that delivers just the signature
  is not asked for more bytes. Extracting from archives already opened
  with `Archive::open` reuses their parsed headers instead of reading
  them again.
- **Library: writing and repair.** `Payload::Reader` payloads are read
  strictly in archive order at every level, as documented (at `-m5`,
  solid, a later reader could be read from first). A volume set with a
  recovery request that fits in one volume is written as one archive
  with no recovery volume, as rar does. `recovery::repair_inline` keeps
  to the caller's memory ceiling on a healthy archive and reports its
  peak working memory.
- **Building.** `rarkit-cli` built without default features no longer
  pulls in the engine's parallel features.
- **A file dated before 1970** is archived with its modification time,
  and extraction restores it. In 0.9.0 such a file was stored with no
  time at all.
- **`-ep1` on Windows.** With a source typed with `\`, as in
  `a -r -ep1 C:\t\corpus\*`, rarfast kept the folders above the mask
  in each name; it now stores `bin\a.dll` as rar does. A share
  (`\\server\share`) or `\\?\` prefix is cut as a drive is. `-ep2` and
  `-ep3` now work on Windows and store the names rar 7.23 stores.
- **A RAR 5 file header with a version number of 2^32 - 1 or more** no
  longer makes rarfast refuse the whole archive; it is read as unrar
  reads it.
- **A member that fails part way** (damaged, or cut short) now delivers
  the same bytes before the error whatever the number of threads, and
  through the library `MemberOutcome::bytes` counts exactly the bytes
  the output received.

### Faster

- Extracting RAR 5 archives is faster: literals are decoded several at
  a time on Apple silicon and on x86-64 processors with AVX2, and the
  decoder's table lookups and copies take fewer steps.
- Extracting several large members writes each one out on its own
  thread while the next is decoded, and a single large stored member
  is read in larger blocks.
- Extracting RAR 3 archives is faster.
- BLAKE2sp hashing (`-htb`) is faster on Apple silicon, and on Intel
  processors that have AVX2 and not AVX-512; a small stored member is
  hashed in one pass before its header is written.
- Compression finds its matches faster, most on Apple silicon.

The speed tables of the 0.9.0 release notes were measured on 0.9.0 and
have not been measured again for 1.0.0.

## Known issues

`KNOWN-ISSUES.md` lists every known issue, most of them carried from
0.9.0. None of the issues found by the reviews of 9 Nov to 1 Dec 2026
is left open.

## Reporting bugs

Please open an issue at https://github.com/nzbfast/rarfast/issues, with
the output of `rarfast --version`, your system, the exact command and
what happened. A report of an archive that fails its test, or an
extracted file that differs from the original, is the most valuable
thing you can send.
