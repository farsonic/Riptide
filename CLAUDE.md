# Riptide — notes for Claude

TCP/IP stack for AmigaOS 3.x (68020+) and the classic Mac OS. Design and
conventions: docs/DESIGN.md; user documentation: docs/AMIGA.md, docs/MAC.md. Setting up a machine
(toolchains, packaging, AmigaOS 3.1.4 + RTG emulators): docs/DEVELOPMENT.md.
Host tests: `make -s build/host/tests/<name>` (tests/t_*.c), all of them
with `make check`.

## Upstream review

When asked to check upstream (Linux, RFCs, IANA) or to bring Riptide up
to date:

1. Start from `docs/UPSTREAM.md` (how to review, the standards table, the
   review log with what was already judged) and `tools/upstreams.tsv`.
   Run `tools/check-upstreams.sh` to see which sources have something new.
2. Review only what is newer than recorded; skip items in the log's
   "not relevant" and "already in" lists. Anything added must matter to
   an Amiga/Mac host stack and not be obsolete. Confirm in `src/core`
   before saying something exists or is missing.
3. Bug fixes in existing algorithms first, each its own commit with a
   focused host test.
4. At the end update both files: the reviewed versions/RFC number/dates in
   `tools/upstreams.tsv`, the standards table, and a new log entry
   (reviewed up to, taken in with commits, not relevant with one line
   each, open items with effort).
