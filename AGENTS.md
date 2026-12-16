# alldav agent notes

## Writing rules (banned characters)

These two characters must never appear in anything written to this
repository (code, comments, docs, commit messages):

- Em-dash (U+2014). Use a hyphen-minus (`-`) instead. Numeric ranges
  also use hyphen-minus, never an en-dash (U+2013).
- Section sign (U+00A7). Write `Sec. N` instead, for example
  `Sec. 6`, `Sec. 5.1`, or `RFC 4791 Sec. 9.2`.

This applies to all tracked text files, including DESIGN.md,
README.md, docs/, headers, and commit messages. Note that the banned
characters cannot be written literally inside this file without
breaking the rule, so they are named by codepoint above.

Before committing, verify no tracked text file contains either
character:

    python3 - <<'PY'
    import subprocess
    for f in subprocess.check_output(['git', 'ls-files'], text=True).splitlines():
        t = open(f, encoding='utf-8', errors='ignore').read()
        for name, ch in [('em-dash', '\u2014'), ('section-sign', '\u00a7'), ('en-dash', '\u2013')]:
            if ch in t:
                print(f, name, t.count(ch))
    PY

Generation note: the script above is illustrative; when running it
from a shell heredoc, use the escapes as written so this file stays
clean.

## Docs sync gate

`TODO.md`, `docs/`, `README.md`, and `DESIGN.md` carry status claims
that drift (a shipped feature still listed as missing, coverage
numbers disagreeing between files, a stage added to `gate.sh` but not
to the docs). The `docs-sync` gate stage (`scripts/check_docs.py`)
fails on drift:

- banned characters (see Writing rules above) in tracked text files;
- gate stage lists agreeing across `scripts/gate.sh` (header list and
  `run_stage` calls), `docs/gates.md`, and DESIGN.md Sec. 14;
- the overall-coverage measurement agreeing between `TODO.md` and
  `docs/gates.md`;
- no open (unstruck) TODO.md bullet claiming a feature is missing
  when its implementing symbol exists (`STALE_RULES` in the script -
  add a row when a TODO item names a not-yet-written feature);
- no numeric tester-deviation count or shipped-work-as-remaining
  claims in `README.md`.

When you finish a TODO item or re-measure coverage, update every file
that carries the claim in the same commit. Run
`python3 scripts/check_docs.py` before committing docs changes.

## Build and gates

- clang build (default/dev tree): `cmake -S . -B build -DCMAKE_C_COMPILER=clang -DALLDAV_USE_H2O=ON && cmake --build build -j4`
- gcc build: the gate's second `-Werror` diagnostics pass (`build-gcc` stage); gcc is no longer the default, ctest, or coverage compiler
- clang gate: `-DCMAKE_C_COMPILER=clang -DALLDAV_WERROR=ON` must build clean.
- ASan/LSan gate: `build-asan` with `-DALLDAV_SANITIZE=ON`, run `ctest` with `ASAN_OPTIONS=detect_leaks=1`; must be leak-free.
- Format: clang-format (see `.clang-format`; LLVM style, indent 4, column limit 100) must be clean on touched C files.
- cppcheck: `--enable=warning,performance,portability` on touched files must be clean.
- docs-sync: `python3 scripts/check_docs.py` must pass (TODO/docs/README agreement).

## Tests

- Unit tests via ctest (util, lock, xml, vdir, adical, nextcloud, dav).
- Litmus suites on both adapters must stay at 100 percent:
  basic 16/16, http 4/4, props 33/33, copymove 13/13, locks 40/40.
- CalDAV tester lives in a git-ignored venv under `build/`; see
  `docs/deps.md` for the runbook.

## Coding conventions

- C17, strict warnings (`-Wall -Wextra -Wpedantic -Wshadow -Wconversion`).
- No em-dashes or section signs anywhere (see above).
- Commit messages: Conventional Commits (`type(scope): summary`).
