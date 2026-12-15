# Radicale interop round-trip

`radicale_roundtrip.py` proves the vdir byte format is shared
between alldav and Radicale 3.9.3 in both directions, on one
storage directory:

1. Radicale creates a calendar and two events.
2. alldav (vdir mode) calendar-query finds both; GET returns the
   stored member bytes verbatim.
3. alldav PUTs a third event.
4. Radicale calendar-query finds all three, including the
   alldav-written one.

Run it with:

    python3 tests/interop/radicale_roundtrip.py

Requirements: `build/alldavd-standalone` and
`build/radicale-venv` (see `docs/benchmarks.md` for how the venv
was created). Radicale runs embedded under threaded wsgiref
because its launcher needs `socketpair()`, which this sandbox
blocks. The check is semantic where the servers legitimately
differ (see findings); it is byte-exact only where verbatim
storage is the contract.

## Findings (2026-12-15)

1. **BUG FIXED in alldav**: the vdir sync sequence was written
   into `.Radicale.props` as a JSON number
   (`"alldav-seq": 1`). Radicale's meta loader requires every
   value to be a string and rejects the whole props file
   otherwise, which made Radicale return 500 on any collection
   alldav had written to. The sequence is now stored as a JSON
   string; readers parse tolerantly, so legacy numeric files
   still load. This was the only cross-server breakage.

2. **Radicale canonicalises iCalendar on store and on serve**
   (property order normalised, e.g. DTSTART/DTEND emitted before
   DTSTAMP; storage layout under
   `collection-root/{uid}/{collection}/` with `.Radicale.cache`
   sidecars). alldav stores and serves member bytes verbatim.
   Byte identity therefore holds exactly in the alldav-reads
   direction (GET == stored file) and semantically in the
   Radicale-reads direction (same UID/SUMMARY, canonical order).

3. **Layout agreement**: `collection-root/{uid}/.Radicale.props`,
   per-collection `.Radicale.props` with `tag`, member files by
   href name, and history under `.Radicale.cache/history/` are
   all honoured by both servers. alldav-private state
   (`.alldav.d/locks.db`, journal/incarnation keys in props) is
   ignored by Radicale once values are strings.
