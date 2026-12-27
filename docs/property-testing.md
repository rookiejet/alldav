# Property-based testing: fit review and proposal

Status: phases 1-3 landed 2026-12-21 (descriptor-stability in
the `framing` stage; Hypothesis framing pilot and filesystem
state model in the `property` stage). C-level candidates landed
2026-12-27 as seeded-PRNG property tests in the unit harnesses
(see the C-level section below; Hegel re-evaluated and deferred).
Written 2026-12-21 after the framing truncation incident (see
the `framing` gate stage).

## Why this review exists

Two defects shipped in late 2026 that the existing suites did not
catch, and a third was found by the new randomized framing phase:

1. The h2o adapter silently truncated streamed PUT bodies larger
   than one read chunk (a 161494-byte database was stored as 16384
   bytes). The litmus `largefile` suite covers a 2 GiB PUT but runs
   only under `--extended`; every default-gate body was smaller
   than one socket read.
2. The h2o file-response generator leaked one descriptor per GET
   (the descriptor was moved out of the response and never closed).
   Nothing in the gate counts open descriptors, and the leak only
   bites after roughly ten thousand GETs.
3. A buffer-refill edge in the standalone chunked decoder dropped
   connections at exact buffer boundaries (found by the seeded
   randomized framing phase within minutes of its first run).

Common shape: the property that would have caught each one is a
simple universal statement ("a 2xx PUT stores exactly the bytes
sent, for every size and every fragmentation"; "descriptor count
is unchanged after N requests"), but the suites pinned fixed
examples near the happy path instead. Crash-oracle fuzzing cannot
see any of the three: each failure is a wrong outcome under a
success status, not a crash.

## Candidate properties, ranked by expected value

HTTP surface (both adapters, Python harness in
`tests/interop/`):

- **Framing invariance** (done in seeded form): for all bodies,
  sizes, framings (Content-Length, Expect, chunked with drawn
  chunk sizes, raw write fragmentation), PUT then GET returns the
  sent bytes. The seeded randomized phase in
  `tests/interop/framing_matrix.py` is exactly this property with
  a hand-rolled PRNG. Full property-based generation would add
  shrinking (a failing draw reduces to a minimal size/fragment
  pattern) and an example database across runs.
- **Descriptor stability**: after k requests of each shape, the
  server process holds no more descriptors than after warmup.
  Cheap to state, would have caught defect 2 on day one. Needs a
  Linux-specific `/proc` probe or an `lsof`-free approximation
  (count via `ls /proc` in the harness; skip on FreeBSD, where a
  `kqueue`-less equivalent is awkward, or use `procstat`).
- **Method/state model properties**: a small state machine over
  MKCOL/PUT/GET/DELETE/MOVE/COPY/LOCK/UNLOCK against a model
  filesystem, checking status classes and final tree contents.
  This is the largest new surface: it tests the core dispatch,
  store routing, and lock semantics together, in the Hypothesys
  `stateful` style. Higher setup cost, higher discovery value.

Core/store level (C unit harness):

- **Path normalization round-trips**: for all generated paths,
  normalize is idempotent and never escapes the root.
- **XML write/read round-trips**: generated property sets survive
  serialize/parse; generated ill-formed inputs never crash (the
  existing libFuzzer harness covers crashes; the round-trip half
  is the untested direction).
- **Store routing**: combined-store route decisions on generated
  paths agree with a simple reference predicate (the reserved-name
  collision work makes this one timely).

## Tooling options considered

### Hand-rolled seeded random (current framing phase)

What we have now: a `random.Random(seed)` stream drives sizes,
framings, chunk draws, and write fragmentation; failures print
seed and parameters and reproduce exactly. Cost: zero new
dependencies, already in the gate, deterministic in CI. Limits:
no shrinking (a failure hands you a 288564-byte case), no
cross-run memory (each run is the same draws), and generator
design is manual. For a single narrow property this is honestly
sufficient, and it found a real bug on its first run.

### Hypothesis (Python)

The mature option for the Python harnesses. Draw-based
generation, shrinking, example database, and a stateful-testing
API all exist today; nc-matrix and the framing matrix are already
Python. Costs: a new dev dependency in the gate environment
(pinned, vendored into the tester venv pattern), and properties
live next to the HTTP harness rather than in the C tree. FreeBSD
CI would need the package available from ports or pip in the
test venv; that is a packaging question, not a blocker.

### Hegel (hegeldev/hegel)

The Hypothesis authors' universal engine: one Rust engine
(`libhegel`) behind a C ABI, with frontends for Python, Rust,
**C++ (CMake/FetchContent)**, Go, TypeScript, Java, C#, and
OCaml. For this codebase that is attractive in a specific way:
the same engine could drive properties at the HTTP level (Python
frontend) and, later, in the C test tree through the C ABI or the
C++ frontend, without maintaining two shrinkers. Hegel is
explicitly designed for larger, stateful, inline-draw tests,
which matches the filesystem-model property above better than
Hypothesis's classic style.

Risks, stated plainly: Hegel is beta software at 0.x with a
breaking C ABI and fast-moving releases (the docs say so).
Adopting it in the gate today means coupling CI to a moving
target, plus a Rust-built engine binary fetched or vendored for
Linux and FreeBSD. The maturity of Hypothesis is the
counterweight: it has a decade of shrinker edge cases behind it.

## Recommendation

Phased, cheapest value first:

1. **Now (done):** seeded randomized differential phases in the
   existing Python harnesses, per property, inside the default
   gate. Framing landed 2026-12-21. Descriptor-stability landed
   with it 2026-12-21: after warmup, churn cycles of GET,
   PROPFIND, PUT and one-shot raw connections must not grow the
   server process tree's open-descriptor count (Linux `/proc`
   probe; the phase records a skip where `/proc` is absent -
   the FreeBSD gate job, which also skips the stage's server
   fixtures). The oracle is strict (no growth after settling),
   with the baseline taken in the same pooled-connection state
   the cycles run in, so per-connection pools the server keeps
   are counted before growth is judged. Verified on both
   adapters (h2o steady at 19 descriptors across cycles).
2. **Next (done 2026-12-21):** one Hypothesis pilot on the framing
   property: the hand-rolled draws re-expressed as `@given`
   strategies for size, chunking, and write fragmentation, same
   oracle, in the gate as the `property` stage
   (`tests/property/framing_property.py`, server fixture in
   `tests/property/server_fixture.py`). The pilot draws 60
   cases per adapter from a fixed seed with the example
   database disabled (deterministic, tree-clean; hypothesis
   6.177.1 pinned in the tester venv - see `docs/deps.md`).
   First run: 120 drawn cases green on both adapters in about
   12 s, no new defect beyond what the seeded phase already
   covers, and byte-identical output across repeated runs.
   Success criteria restated honestly: the drawn cases pass on
   budget and the dependency is priced (one pinned wheel in the
   existing venv; the stage self-reports SKIP, loudly, on hosts
   without it, and the seeded phase covers the same oracle
   there). Shrinking is unexercised until a drawn case fails;
   the fixed seed keeps any future failure reproducible.
   The FreeBSD job skips the stage (no tester venv there; see
   `.github/workflows/gate.yml`).
3. **Later (state model done 2026-12-21):** the filesystem
   state-model property landed as a Hypothesis `stateful`
   machine (`tests/property/state_model_property.py`, same
   `property` stage): drawn MKCOL/PUT/GET/DELETE/COPY/MOVE/
   LOCK/UNLOCK sequences against a model filesystem, status
   class asserted per step, final tree (GET per file, PROPFIND
   Depth:1 per collection) checked after every sequence -
   25 sequences x <=40 steps per adapter from the fixed seed,
   generation phase only in the gate (shrink via
   `PROP_PHASES=generate,shrink,explicit` locally; shrink
   replays are many server restarts and were the flaky part
   during development). First green runs found and fixed a
   real defect: COPY/MOVE onto an ancestor destination deleted
   the destination subtree before copying, destroying the
   source mid-operation (`dav.c` refuses ancestor destinations
   with 403 up front). The C-level round-trip properties
   remain open. Re-evaluate Hegel then as planned.
   Per-user variant done 2026-12-25 (same stage, same file):
   `PerUserMachine` runs two principals (alice, bob) over
   `per_user_files` delegates with an independent model tree
   each. Drawn plain-path PUT/GET/MKCOL/DELETE/MOVE/COPY are
   model-predicted per principal (delegate isolation: the same
   path string is unrelated state per tree); cross-user
   `files/{other}/...` PUT/GET/DELETE/PROPFIND must be refused
   and must never leak or mutate the victim's bytes; a SEARCH
   scoping rule asserts each caller's rows stay inside their
   own tree. Locks are excluded (the lock table is
   store-global; cross-principal lock semantics are a separate
   oracle question). Fixture support: `Server(users=...,
   per_user=True)` in `server_fixture.py` (env stub on
   standalone, minted app passwords on h2o), opt-out via
   `PROP_PER_USER=0`.

What not to do: adopt Hegel (or anything) as gate infrastructure
before step 2 prices the simpler option. The framing incident
argues for breadth of properties, not for a particular engine.

## C-level properties (landed 2026-12-27)

The core/store candidates above landed in the C unit harnesses
as seeded-PRNG properties (fixed-seed LCG, deterministic across
runs and platforms, zero new dependencies; a failing draw prints
the seed state). Hegel was re-evaluated at landing and deferred:
it is still beta at 0.x with a breaking C ABI, adopting it means
a new build dependency in both CI jobs, and its shared-corpus
benefit does not fit our split (the Python property stage is
HTTP-level framing/state-model; these are pure-function C
invariants over disjoint input spaces). Revisit yearly.

What landed, by surface:

- **Path normalization** (`tests/unit/test_util.c`): the
  pre-existing idempotence-only property was strengthened with an
  independent reference model (split on '/', kept-segment stack,
  ".." clamped pop) compared byte-for-byte, output-cleanliness
  invariants (no empty/dotdot segments, no '//', no '\\' or
  controls, valid UTF-8, absoluteness preserved), and a
  subsequence check (kept output segments are exactly the input's
  kept segments in order; normalization removes, never invents
  or reorders). Companion properties cover the byte-oriented
  siblings: `ad_utf8_valid` and `ad_segment_valid` against
  reference decoders/predicates over arbitrary drawn bytes,
  `ad_uri_decode` success invariants (valid UTF-8 output, right
  length, '+' never lost, honest capacity refusals) plus a
  percent-encode/decode round-trip over drawn strings, and
  `ad_path_basename` tail-segment agreement.
- **XML write/read round-trips** (`tests/unit/test_xml.c`):
  generated document trees (elements with attributes and
  interleaved text runs, drawn from the escapable alphabet)
  serialised with the writer and parsed back, compared in
  lockstep against the model including namespace resolution
  against the declared xmlns map and the parser's text
  accumulation rule. Arbitrary drawn documents and
  mutated-valid documents must yield a defined result, and any
  accepted tree must carry valid UTF-8 throughout and survive
  re-serialise/re-parse to an identical shape.
- **Combined-store routing agreement** (`tests/unit/test_dav.c`):
  generated paths over a fixture carrying two provisioned
  principals and an fs tree with a colliding bare principal
  directory; route decisions (fs / vdir / prefix container,
  including the alias-head ownership rule and the
  reserved-namespace write refusal) are checked against a
  reference predicate restated from the documented rules, with
  backend existence probed directly on each delegate's disk
  tree so a routing disagreement cannot hide behind a matching
  status code. Public path identity (the rewrite is the
  identity on every routed hit) is asserted throughout.

The existing libFuzzer harness (`tests/fuzz/`) continues to
cover the crash-oracle direction; these properties cover the
wrong-outcome-under-success direction the crash oracle cannot
see.
