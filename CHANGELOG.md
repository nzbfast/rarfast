# Changelog

## 1.0.0

The first stable release. See `docs/release-1.0.0/RELEASE-NOTES.md`
and `docs/release-1.0.0/KNOWN-ISSUES.md`.

- Fixed: list files (`@list`, `-x@list`) are read as rar reads them on
  every command: a byte order mark, quoted names, `//` comments, CR line
  ends and leading spaces. In 0.9.0 `m` or `d` could move or delete a
  file an exclusion list named. A list with no name selects nothing.
- Fixed: `u` with no file argument creates the archive from the folder;
  `-qo+` indexes every member and `-qo-` on edits removes quick-open
  records, as rar does.
- Fixed (library): `detect` needs no bytes past a complete signature;
  extracting from opened archives reuses their headers; `Payload::Reader`
  payloads are read in archive order at every level; a recovery set that
  fits in one volume writes no recovery volume; `repair_inline` keeps to
  its memory ceiling and reports its peak.
- Fixed: `-df`, `-dw` and `m` never delete or wipe files through a
  link to a folder outside the folder rarfast runs in (0.9.0 could);
  `m` deletes nothing when writing the archive failed.
- Fixed: an encrypted create with one thread (`-mt1`, or a single CPU)
  on files of 4 MiB or more no longer spins for ever.
- Fixed: switches written in capitals on reading commands are read as
  rar reads them; `-hp<password>` works on reading commands.
- Fixed: `d` and `rn` honour every selecting switch and `-k`, `-rr`,
  `-z`, `-tk`, `-tl`; `rn` matches versioned names; `cw` keeps to the
  overwrite switches and replaces a link rather than writing through
  it; a RAR 4 rename of a member marked as carrying no data keeps its
  header intact.
- Fixed: encrypted volumes keep to `-v<size>`; wrong passwords on
  small RAR 4 `-hp` archives are reported as such; RAR 5 `-hp`
  recovery survives a damaged encryption header or first sector; old
  style volume names go on past `.r99`; RAR 3 and older extraction
  keeps to `-mm`.
- Fixed (library): cancellation in `Archive::open`, encrypted
  compressed comments, strict split checks on middle fragments,
  extraction callbacks in the documented order, and the memory bound
  of the RAR 5 parallel symbol pass.
- Faster: RAR 5 extraction (literal batches on Apple silicon and AVX2),
  several large members written out on their own threads, RAR 3
  extraction, and match finding when compressing.

- Fixed: a bare `-p` or `-hp` on a command that creates or edits an
  archive is refused before anything is written (exit 7). In 0.9.0 a
  bare `-p` on `a` or `m` wrote an unencrypted archive and, with `-df`
  or `m`, deleted the sources.
- Fixed: a hard link member whose output is its own target's file
  keeps the file.
- Fixed: a bare `-hp` after a password on the same line runs with
  that password, as rar does.
- Fixed: `a` and `m` with no file argument take `*`, as rar does.
- Fixed: a link that points at nothing gives exit 6; a FIFO, socket or
  device file is never stored, and never deleted by `-df` or `m`.
- Fixed: a bare `-ag` on a reading command opens the stamped name.
- Fixed: a RAR 5 member shorter than its dictionary that carries a
  long filter is read.
- Fixed: a RAR 1.5 to 4.x archive comment is the first met before the
  members, and its checksum is checked; the library decodes a comment
  inside the caller's memory budget.
- Fixed: inline repair never applies a RAR 4 recovery record that
  belongs to an archive stored inside the file; RAR 5 recovery volumes
  are made inside a named memory ceiling, and rebuilt from a copy that
  verifies, in any order.
- Fixed: an archive with a header that failed its checksum is not
  edited; a RAR 4 volume rewrite keeps the numbering flag; edits take
  time in proportion to the member count.
- Fixed: a RAR 5 member name over 65,536 bytes is refused before
  writing. Library: quick-open offsets are right with a password and a
  directory member; an interrupted payload read is retried; a RAR 4
  member whose reader ends short is an error on every route.
- Fixed (library): a source that ends inside an unsplit member names
  that member in the error; `ExtractReport::bytes` documents that it
  counts members decoded only to carry a solid chain.
- Fixed: archives created at `-md128k` or `-md256k` (levels `-m2` to
  `-m5`) pass `unrar t`; a filter is bounded by the dictionary.
- Fixed: a RAR 3 volume set cut short inside a compressed member
  reports that member as an error, never as OK with made-up bytes.
- Fixed: a solid RAR 5 member that changes the dictionary, and members
  marked solid without the archive's solid flag, are read as unrar
  reads them.
- Fixed (library): the member-table budget counts every per-header
  table; encrypted RAR 5 headers are held to `max_header`; a stored
  member from a reader with no CRC32 is read twice, never held whole.
- Faster BLAKE2sp hashing on Apple silicon and on Intel processors with
  AVX2 and without AVX-512, and faster match finding on Apple silicon.
- Fixed: a file dated before 1970 is archived with its modification
  time and restored with it.
- Fixed: on Windows, `-ep1` with a mask typed with `\` cuts the mask's
  folder; a share or `\\?\` prefix is cut as a drive is; `-ep2` and
  `-ep3` are honoured.
- Fixed: a RAR 5 file header with a version number of 2^32 - 1 or more
  is read, never refused. A member that fails part way delivers the
  same bytes at every thread count, and `MemberOutcome::bytes` counts
  exactly what the output received.

## 0.9.0 (beta)

The first public release. See `docs/release-0.9.0/RELEASE-NOTES.md`
and `docs/release-0.9.0/KNOWN-ISSUES.md`.
