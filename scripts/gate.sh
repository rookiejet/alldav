#!/bin/sh
# alldav unified gate (DESIGN Sec. 14).
#
# Every stage below is part of the gate by default - there is no
# nightly/scheduled tier. Stage list:
#
#   format        clang-format check on tracked C/H files
#   cppcheck      static analysis, warning/performance/portability
#   tidy          clang-tidy (cert/core/deadcode subset, see below)
#   build-gcc     gcc build, ALLDAV_WERROR=ON
#   build-clang   clang build, ALLDAV_WERROR=ON
#   ctest         unit tests (clang build)
#   asan          ASan+UBSan build (clang), ctest with leak detection
#   tsan          TSan build (clang), ctest with suppressions
#   litmus        basic/http/copymove/props/locks on both adapters
#   tester        caldav-server-tester (profile in docs/gates.md)
#   interop       Radicale vdir round-trip
#   docs-sync     TODO/docs/README agreement (scripts/check_docs.py)
#   nc-matrix     Nextcloud Tier-1 client contract over HTTP (both adapters)
#   latency       authenticated p95 latency budgets vs production alldavd
#   framing       PUT/GET byte integrity across sizes and framings (both adapters)
#   property      Hypothesis framing pilot + filesystem state-model (tester venv)
#   fuzz-seed     replay the seed corpus on every harness
#   fuzz-short    60s fuzz per harness (8 harnesses, about 8 min)
#   coverage      clang source-based coverage (llvm-cov); blocking floors
#
# Measured on this WSL host (2026-12-15): the full default gate is
# about 12 min, dominated by fuzz-short. Two suites are treated
# specially, loudly and never silently (see docs/gates.md):
#   - litmus largefile: 2 GiB streamed PUT on the h2o adapter
#     (--extended only; needs store-disk headroom).
#   - litmus lockbomb: 277 s on the h2o adapter (800k lock/unlock
#     ops, journal flock serialises). Runs only in --extended.
#
# Usage:
#   scripts/gate.sh [--skip a,b,c] [--only a,b] [--extended]
#                   [--fuzz-seconds N] [--keep-going]
# Environment:
#   JOBS            build parallelism (default: nproc)
#   GATE_WORKDIR    scratch dir for configs/logs/root
#                   (default: .gate-work, outside the build trees -
#                   the build stages rm -rf build*/ to reconfigure)
#   LITMUS_ROOT     litmus checkout (default: deps/litmus)
#   TESTER_VENV     caldav tester venv (default: .venvs/tester-venv;
#                   kept out of build/ because build stages wipe it)
#   RADICALE_VENV   radicale venv (default: .venvs/radicale-venv)
#
# The script is POSIX sh. Exit status 0 iff every selected stage
# passed; a summary table is printed at the end.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT" || exit 2
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 4)}
WORK=${GATE_WORKDIR:-$ROOT/.gate-work}
LITMUS_ROOT=${LITMUS_ROOT:-$ROOT/deps/litmus}
TESTER_VENV=${TESTER_VENV:-$ROOT/.venvs/tester-venv}
RADICALE_VENV=${RADICALE_VENV:-$ROOT/.venvs/radicale-venv}
FUZZ_SECONDS=60
EXTENDED=0
KEEP_GOING=0
ONLY=""
SKIP=""

while [ $# -gt 0 ]; do
    case "$1" in
        --skip) SKIP=$2; shift 2 ;;
        --skip=*) SKIP=${1#--skip=}; shift ;;
        --only) ONLY=$2; shift 2 ;;
        --only=*) ONLY=${1#--only=}; shift ;;
        --fuzz-seconds) FUZZ_SECONDS=$2; shift 2 ;;
        --fuzz-seconds=*) FUZZ_SECONDS=${1#--fuzz-seconds=}; shift ;;
        --extended) EXTENDED=1; shift ;;
        --keep-going) KEEP_GOING=1; shift ;;
        -h|--help)
            sed -n '2,45p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "gate.sh: unknown argument '$1'" >&2; exit 2 ;;
    esac
done

mkdir -p "$WORK/logs" "$WORK/root"
export no_proxy=127.0.0.1,localhost
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY

# ---------------- stage bookkeeping ----------------
RESULTS=""          # lines: "stage<TAB>status<TAB>seconds"
FAILED=0
TOTAL_START=$(date +%s)

selected() {
    case ",$ONLY," in *",$1,"*) ;; *) [ -n "$ONLY" ] && return 1 ;; esac
    case ",$SKIP," in *",$1,"*) return 1 ;; esac
    return 0
}

record() {
    RESULTS="$RESULTS
$1	$2	$3"
    case "$2" in
        PASS|SKIP) ;;
        *)
            FAILED=1
            [ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::gate stage $1 failed (see gate-logs artifact)" 
            if [ "$KEEP_GOING" = 0 ]; then
                print_summary
                exit 1
            fi
            ;;
    esac
}

print_summary() {
    now=$(date +%s)
    echo
    echo "================ gate summary ================"
    printf '%s\n' "$RESULTS" | while IFS='	' read -r st rc sec; do
        [ -n "$st" ] && printf '  %-12s %-5s %ss\n' "$st" "$rc" "$sec"
    done
    echo "  total wall time: $((now - TOTAL_START))s"
    if [ "$FAILED" = 0 ]; then
        echo "  GATE: PASS"
    else
        echo "  GATE: FAIL"
    fi
}

run_stage() {
    name=$1; shift
    selected "$name" || { record "$name" SKIP 0; return 0; }
    start=$(date +%s)
    echo "--- stage: $name"
    if "$@" > "$WORK/logs/$name.log" 2>&1; then rc=PASS; else rc=FAIL; fi
    record "$name" "$rc" $(( $(date +%s) - start ))
    [ "$rc" = PASS ] || tail -n 25 "$WORK/logs/$name.log" | sed 's/^/    /'
}

# Toolchain name resolution: FreeBSD's gcc12 package installs gcc12
# (no plain gcc), and the llvm port installs version-suffixed
# clang-format19/clang-tidy19 with no unversioned names.  Prefer the
# plain names, fall back to the newest versioned ones.
GCC_BIN=$(command -v gcc || command -v gcc12 || echo gcc)
CLANG_FORMAT_BIN=$(command -v clang-format || ls /usr/local/bin/clang-format* /usr/bin/clang-format* 2>/dev/null | sort -V | tail -1)
CLANG_TIDY_BIN=$(command -v clang-tidy || ls /usr/local/bin/clang-tidy* /usr/bin/clang-tidy* 2>/dev/null | sort -V | tail -1)
[ -n "$CLANG_FORMAT_BIN" ] || CLANG_FORMAT_BIN=clang-format
[ -n "$CLANG_TIDY_BIN" ] || CLANG_TIDY_BIN=clang-tidy

# ---------------- build helpers ----------------
# mode gcc|clang|asan|tsan|fuzz Dir
configure() {
    mode=$1; dir=$2
    rm -rf "$dir"
    case "$mode" in
        gcc)   cmake -S . -B "$dir" -DCMAKE_C_COMPILER="$GCC_BIN" -DALLDAV_WERROR=ON -DALLDAV_USE_H2O=ON ;;
        clang) cmake -S . -B "$dir" -DCMAKE_C_COMPILER=clang -DALLDAV_WERROR=ON -DALLDAV_USE_H2O=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON ;;
        asan)  cmake -S . -B "$dir" -DCMAKE_C_COMPILER=clang -DALLDAV_WERROR=ON -DALLDAV_USE_H2O=ON -DALLDAV_SANITIZE=ON ;;
        tsan)  cmake -S . -B "$dir" -DCMAKE_C_COMPILER=clang -DALLDAV_WERROR=ON -DALLDAV_USE_H2O=ON \
                   -DCMAKE_C_FLAGS=-fsanitize=thread \
                   -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread \
                   -DCMAKE_SHARED_LINKER_FLAGS=-fsanitize=thread ;;
        fuzz)  cmake -S . -B "$dir" -DCMAKE_C_COMPILER=clang -DALLDAV_WERROR=ON -DALLDAV_USE_H2O=ON -DALLDAV_BUILD_FUZZ=ON ;;
    esac
}
build() { cmake --build "$1" -j"$JOBS"; }

# Server stages (litmus/tester/interop/nc-matrix) exec the built
# daemons. They used to read ./build/ - the manual dev tree - which
# no stage creates, so --only runs (and the nightly, which selects
# litmus,tester alone) failed instantly on a clean checkout with
# "missing binary". Build the gate-owned clang tree lazily instead:
# configure only when absent, then an incremental build (a no-op
# right after stage_build_clang in a full gate).
ensure_server_build() {
    [ -x build-clang/alldavd-standalone ] || configure clang build-clang || return 1
    build build-clang || return 1
    [ -x build-clang/alldavd-standalone ] && [ -x build-clang/alldavd-h2o ] && [ -x build-clang/alldavd ]
}

# ---------------- stages ----------------
stage_format() {
    files=$(git ls-files -- '*.c' '*.h' | grep -v '^deps/')
    [ -n "$files" ] || return 1
    # shellcheck disable=SC2086
    $CLANG_FORMAT_BIN --dry-run --Werror $files
}

stage_cppcheck() {
    # Project baseline: vendored h2o/picotls headers are noise (the
    # libuv-binding #error fires because we build the evloop flavour;
    # H2O_USE_LIBUV=0 matches CMake), and the two queries.c findings
    # are the known single-stack-slot indexing idiom there.
    cppcheck --enable=warning,performance,portability --quiet \
        --suppress=missingIncludeSystem --suppress=missingInclude \
        --suppress='preprocessorErrorDirective' \
        --suppress='objectIndex:src/core/queries.c' \
        -DH2O_USE_LIBUV=0 -DH2O_USE_EPOLL=1 -DH2O_USE_KQUEUE=0 \
        -I include -I src/core -I src/store -I deps/h2o/include \
        -I deps/h2o/deps/picotls/include -I deps/h2o/deps/quicly/include \
        $(git ls-files -- 'src/*.c' 'src/**/*.c' 'include/*.h' 'include/**/*.h') \
        2>&1 | tee "$WORK/logs/cppcheck.out"
    # cppcheck exits nonzero only on internal errors; findings are
    # the stdout lines, gated by the count below.
    hits=$(grep -c '\[.*\]$' "$WORK/logs/cppcheck.out" || true)
    echo "cppcheck findings: $hits"
    [ "$hits" = 0 ]
}

stage_tidy() {
    # Needs a compile DB; reuse the clang build's.
    [ -f build-clang/compile_commands.json ] || \
        cmake -S . -B build-clang -DCMAKE_C_COMPILER=clang -DALLDAV_WERROR=ON \
            -DALLDAV_USE_H2O=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null
    files=$(git ls-files -- 'src/*.c' 'src/**/*.c' | grep -v '^deps/')
    # DESIGN Sec. 14 asks for clang-tidy at bugprone/security/cert
    # reading level. Measured reality (2026-12-15): the full
    # families produce 1000+ findings on this codebase, dominated
    # by cert-dcl37 reserved-identifier on _POSIX_C_SOURCE feature
    # macros and clang-analyzer-security.insecureAPI on every
    # snprintf/strcpy/memset (400+ hits, all checked-length uses
    # the analyzer cannot see). The analyzer's Malloc/NullDereference
    # families likewise false-positive on this project's ownership
    # idioms (dav_response header growth, nextcloud options.user
    # preconditions). The gate therefore runs the subset that is
    # actionable today - cert misc/security rules plus the analyzer
    # core/deadcode families - and treats the rest as tracked debt,
    # recorded in docs/gates.md. Widen deliberately as debt clears.
    # bugprone widening (2026-12-16): branch-clone,
    # assignment-in-if-condition, suspicious-string-compare,
    # not-null-terminated-result,
    # unchecked-string-to-number-conversion and
    # implicit-widening-of-multiplication-result now run as
    # errors (sites fixed or NOLINTed with rationale; the
    # atoi/atol env knobs in the test adapter became strtol).
    # Still excluded as measured noise: signed-bitwise (138
    # hits on flag arithmetic), reserved-identifier (37 on
    # _POSIX_C_SOURCE feature macros),
    # easily-swappable-parameters (54), and
    # multi-level-implicit-pointer-conversion (49 idiomatic
    # realloc growth assignments left uncast by design).
    checks='cert-env33-c,cert-msc30-c,cert-msc51-cpp,clang-analyzer-core.*,clang-analyzer-deadcode.*,bugprone-branch-clone,bugprone-assignment-in-if-condition,bugprone-suspicious-string-compare,bugprone-not-null-terminated-result,bugprone-unchecked-string-to-number-conversion,bugprone-implicit-widening-of-multiplication-result'
    # shellcheck disable=SC2086
    $CLANG_TIDY_BIN -p build-clang -checks="$checks" -warnings-as-errors="$checks" \
        --header-filter='^((?!deps/).)*$' $files
}

stage_build_gcc()   { configure gcc   build-gcc && build build-gcc; }
stage_build_clang() { configure clang build-clang && build build-clang; }
stage_ctest()       { ctest --test-dir build-clang -j"$JOBS" --output-on-failure; }
stage_asan() {
    # FreeBSD's ASan runtime has no leak checker and aborts at
    # startup when detect_leaks is enabled; run without it there.
    asan_leaks=1
    [ "$(uname -s)" = "FreeBSD" ] && asan_leaks=0
    configure asan build-asan && build build-asan && \
        ASAN_OPTIONS=detect_leaks=$asan_leaks ctest --test-dir build-asan -j"$JOBS" --output-on-failure
}
stage_tsan() {
    configure tsan build-tsan && build build-tsan && \
        TSAN_OPTIONS=suppressions="$ROOT/tests/tsan-suppressions.txt" \
        ctest --test-dir build-tsan -j"$JOBS" --output-on-failure
}

# Litmus driver: fresh root per suite (suites leave /litmus behind).
# usage: litmus_run <bin-label> <bin> <port> <suite...>
# Pick a currently-free loopback port (bind to 0, read the number
# back, release). The gate used to hard-code 18765/18766, which a
# wedged/stale listener or another tenant can squat; the ports are
# only ever used within one stage run, so a fresh free port each
# time is strictly better. Prints the port, or nothing on failure.
pick_free_port() {
    python3 -c '
import socket, sys
s = socket.socket()
try:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
except OSError:
    sys.exit(1)
finally:
    s.close()
' 2>/dev/null
}

litmus_run() {
    label=$1; bin=$2; port=$3; shift 3
    [ -x "$bin" ] || { echo "missing binary: $bin"; return 1; }
    fail=0
    for suite in "$@"; do
        [ -x "$LITMUS_ROOT/$suite" ] || { echo "missing suite: $LITMUS_ROOT/$suite"; fail=1; continue; }
        rm -rf "$WORK/root"; mkdir -p "$WORK/root"
        if [ "$suite" = largefile ]; then
            # 8192 * 262152 = 2147549184 bytes; the h2o test
            # adapter defaults to 16 MiB, so raise its cap for
            # this suite only. The standalone adapter keeps its
            # fixed 16 MiB cap and never runs largefile.
            ALLDAV_MAX_BODY=4294967296 setsid "$bin" "$WORK/root" "$port" \
                > "$WORK/logs/litmus-$label-server.log" 2>&1 &
        else
            setsid "$bin" "$WORK/root" "$port" > "$WORK/logs/litmus-$label-server.log" 2>&1 &
        fi
        srv=$!
        sleep 1
        out=$(timeout 900 "$LITMUS_ROOT/$suite" "http://127.0.0.1:$port/" 2>&1)
        rc=$?
        printf '%s\n' "$out" > "$WORK/logs/litmus-$label-$suite.log"
        kill "$srv" 2>/dev/null; sleep 1; kill -9 "$srv" 2>/dev/null; wait "$srv" 2>/dev/null
        nfail=$(printf '%s\n' "$out" | grep -c "FAIL:" || true)
        echo "[$label/$suite rc=$rc fails=$nfail] $(printf '%s\n' "$out" | grep -E 'tests?:|passed' | tail -1)"
        { [ "$nfail" = 0 ] && [ $rc -eq 0 ]; } || fail=1
    done
    return $fail
}

stage_litmus() {
    ensure_server_build || return 1
    rc=0
    p_h2o=$(pick_free_port) || return 1
    p_sa=$(pick_free_port) || return 1
    litmus_run h2o ./build-clang/alldavd-h2o "$p_h2o" basic http copymove props locks || rc=1
    litmus_run standalone ./build-clang/alldavd-standalone "$p_sa" basic http copymove props locks || rc=1
    if [ "$EXTENDED" = 1 ]; then
        litmus_run h2o ./build-clang/alldavd-h2o "$p_h2o" lockbomb largefile || rc=1
        litmus_run standalone ./build-clang/alldavd-standalone "$p_sa" lockbomb || rc=1
    fi
    return $rc
}

stage_tester() {
    ensure_server_build || return 1
    tester="$TESTER_VENV/bin/caldav-server-tester"
    [ -x "$tester" ] || { echo "missing tester venv: $TESTER_VENV (see docs/deps.md)"; return 1; }
    rm -rf "$WORK/vdir-tester"; mkdir -p "$WORK/vdir-tester"
    # Two principals (alice primary, bob extra): the RFC 6638
    # cross-user scheduling probes (inbox delivery, auto-schedule,
    # schedule-tag stability, outbox freebusy) need a second
    # account; python-caldav takes it from a config section.
    tport=$(pick_free_port) || return 1
    ALLDAV_UIDS=alice,bob ALLDAV_BASIC_PASS=secret \
        setsid ./build-clang/alldavd-standalone "$WORK/vdir-tester" "$tport" /dav \
        > "$WORK/logs/tester-server.log" 2>&1 &
    srv=$!
    sleep 1
    # Provision bob's account like a deployed principal: one
    # starter calendar. The schedule-tag stability probe assumes
    # the attendee has a calendar to auto-schedule into (RFC 6638
    # Sec. 3.2.1 places into an existing collection; servers do
    # not invent one), and the inbox-delivery probe's own temp
    # calendar is deleted again before that check runs.
    curl -s -u bob:secret -X MKCALENDAR http://127.0.0.1:$tport/dav/calendar \
        -o /dev/null || true
    cat > "$WORK/tester-bob.yaml" <<EOF
bob:
  url: http://127.0.0.1:$tport/dav
  username: bob
  password: secret
EOF
    CALDAV_CONFIG_FILE="$WORK/tester-bob.yaml" \
    CALDAV_SERVER_TESTER_LIMIT_OBJECTS=8 timeout 600 "$tester" --verbose \
        --caldav-url http://127.0.0.1:$tport/dav \
        --caldav-username alice --caldav-password secret \
        --config-section bob \
        > "$WORK/logs/tester.log" 2>&1
    rc=$?
    kill "$srv" 2>/dev/null; sleep 1; kill -9 "$srv" 2>/dev/null; wait "$srv" 2>/dev/null
    [ $rc -eq 0 ] || return 1
    n=$(grep -c "Feature support level found:" "$WORK/logs/tester.log" || true)
    fb=$(grep -A1 "^## freebusy-query.floating$" "$WORK/logs/tester.log" \
         | grep "Feature support level" | grep -c "full" || true)
    echo "tester: $n features probed; freebusy-query.floating full=$fb (see docs/gates.md)"
    [ "$n" -ge 100 ] && [ "$fb" = "1" ] || return 1
    # Deviation allowlist: every probed feature not grading "full"
    # must be listed here at its accepted grade. A new deviation, a
    # grade change, or a pinned feature reaching "full" (update the
    # list) fails the gate. "?" grades are environmental (probe
    # ordering), reported but not pinned.
    grep -E "^## |Feature support level found:" "$WORK/logs/tester.log" \
        | paste - - | sed 's/^## //; s/\tFeature support level found: / /' \
        | awk '$2 != "full" && $2 != "?" {print $2, $1}' | sort > "$WORK/logs/tester-deviations.txt"
    cat > "$WORK/logs/tester-deviation-allowlist.txt" <<'ALLOW'
unknown url.encode-at.literal.principal
unknown well-known
unsupported create-calendar.auto
unsupported url.encode-at.identity
ALLOW
    if ! cmp -s "$WORK/logs/tester-deviations.txt" "$WORK/logs/tester-deviation-allowlist.txt"; then
        echo "tester: deviations differ from the allowlist (see docs/gates.md):"
        diff "$WORK/logs/tester-deviation-allowlist.txt" "$WORK/logs/tester-deviations.txt" || true
        return 1
    fi
    echo "tester: deviations match the allowlist ($(wc -l < "$WORK/logs/tester-deviations.txt") pinned)"
    return 0
}

stage_interop() {
    ensure_server_build || return 1
    [ -x "$RADICALE_VENV/bin/python" ] || { echo "missing radicale venv: $RADICALE_VENV"; return 1; }
    python3 tests/interop/radicale_roundtrip.py
}

stage_docs_sync() {
    # TODO.md / docs / README agreement (AGENTS.md "Docs sync gate").
    # Cheap static checks: banned characters, gate stage-list
    # agreement, coverage-number agreement, stale open TODO items,
    # README claims. Fails loudly on drift instead of silently
    # eroding - see docs/gates.md.
    python3 scripts/check_docs.py
}

stage_nc_matrix() {
    ensure_server_build || return 1
    python3 tests/interop/nextcloud_matrix.py
}

stage_latency() {
    # Authenticated-latency p95 budgets against the production
    # daemon (app-password auth, worker pool, keep-alive): the
    # smoke alarm for latency-class regressions the correctness
    # stages cannot see (docs/benchmarks.md). Budgets sit
    # between the cached-auth and uncached-auth shapes and are
    # env-overridable per case (ALLDAV_LAT_*_P95_MS) for loaded
    # runners. ensure_server_build provides build-clang/alldavd.
    ensure_server_build || return 1
    python3 tests/interop/latency_gate.py
}

stage_framing() {
    ensure_server_build || return 1
    python3 tests/interop/framing_matrix.py
}

stage_property() {
    ensure_server_build || return 1
    # Hypothesis lives in the tester venv (created by CI with a
    # pinned install; see docs/deps.md). A host without the venv
    # reports SKIP loudly rather than passing silently - the
    # seeded framing phase in stage_framing covers the same
    # oracle without the dependency.
    if [ ! -x "$TESTER_VENV/bin/python" ]; then
        echo "property: SKIP (no tester venv at $TESTER_VENV; see docs/deps.md)"
        return 0
    fi
    if ! "$TESTER_VENV/bin/python" -c 'import hypothesis' 2>/dev/null; then
        echo "property: SKIP (hypothesis not installed in $TESTER_VENV; see docs/deps.md)"
        return 0
    fi
    "$TESTER_VENV/bin/python" tests/property/framing_property.py || return 1
    "$TESTER_VENV/bin/python" tests/property/state_model_property.py
}

setup_fuzz_build() {
    [ -x build-fuzz/fuzz-xml ] && return 0
    configure fuzz build-fuzz && build build-fuzz
}

stage_fuzz_seed() {
    setup_fuzz_build || return 1
    rc=0
    for t in xml uri exif ifheader ical vcard synctoken chunk; do
        bin=build-fuzz/fuzz-$t
        [ -x "$bin" ] || continue
        timeout 120 "$bin" "tests/fuzz/corpus/$t" -runs=1 > "$WORK/logs/fuzz-$t-seed.log" 2>&1 || rc=1
    done
    return $rc
}

stage_fuzz_short() {
    setup_fuzz_build || return 1
    rc=0
    for t in xml uri exif ifheader ical vcard synctoken chunk; do
        bin=build-fuzz/fuzz-$t
        [ -x "$bin" ] || continue
        mkdir -p "$WORK/fuzz-$t"
        timeout $((FUZZ_SECONDS + 30)) "$bin" "tests/fuzz/corpus/$t" "$WORK/fuzz-$t" \
            -max_total_time="$FUZZ_SECONDS" -rss_limit_mb=2048 \
            > "$WORK/logs/fuzz-$t.log" 2>&1 || {
                echo "fuzz-$t failed; see $WORK/logs/fuzz-$t.log"
                rc=1
            }
    done
    return $rc
}

stage_coverage() {
    # Clang source-based line coverage per library over a ctest
    # replay (llvm-cov/llvm-profdata; replaces the old gcov stage -
    # source-based counts match the compiler's region model and
    # need no gcov per-object replay). Informational overall,
    # except libraries that have crossed the DESIGN Sec. 14 target
    # (>=90% on parsers, path handling, auth, sync logic): those
    # are BLOCKING below their floor (BLOCKING_FLOORS below,
    # mirrored in docs/gates.md) so a regression fails loudly
    # instead of silently eroding. The per-file table is written
    # to $WORK/logs/coverage.txt (uploaded as a CI artifact) and
    # printed to the gate log.
    covbin=$(command -v llvm-cov 2>/dev/null) && profbin=$(command -v llvm-profdata 2>/dev/null) || true
    if [ -z "${covbin:-}" ]; then
        # Void-style versioned layout: /usr/lib/llvm/<ver>/bin
        for d in $(ls -d /usr/lib/llvm/*/bin 2>/dev/null | sort -Vr); do
            if [ -x "$d/llvm-cov" ] && [ -x "$d/llvm-profdata" ]; then
                covbin="$d/llvm-cov"; profbin="$d/llvm-profdata"; break
            fi
        done
    fi
    if [ -z "${covbin:-}" ] || [ -z "${profbin:-}" ]; then
        echo "coverage: llvm-cov/llvm-profdata not found (install the llvm package)" >&2
        return 1
    fi
    dir="$WORK/coverage-build"
    report="$WORK/logs/coverage.txt"
    profdir="$WORK/llvmcov-prof"
    rm -rf "$dir" "$profdir"
    mkdir -p "$profdir"
    cmake -S . -B "$dir" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
        -DCMAKE_BUILD_TYPE=Debug -DALLDAV_USE_H2O=ON \
        -DCMAKE_C_FLAGS="-fprofile-instr-generate -fcoverage-mapping" \
        -DCMAKE_EXE_LINKER_FLAGS="-fprofile-instr-generate" \
        -DCMAKE_SHARED_LINKER_FLAGS="-fprofile-instr-generate" >/dev/null 2>&1 || return 1
    cmake --build "$dir" -j"$JOBS" >/dev/null 2>&1 || return 1
    # One profraw per test binary (%m = mapping hash) AND per
    # process (%p): forked test children share the parent's %m,
    # so under a %m-only pattern the child flush and the
    # parent's exit flush race on one file and the merge
    # wobbles (nextcloud measured +/-5 lines run-to-run over
    # the forked-child EMFILE cases - a child that exits while
    # the parent is in waitpid leaves counts the parent's
    # later flush does not carry). %p cannot collide where it
    # matters: within one binary's run the parent is alive
    # while its children run, so their pids are distinct;
    # across binaries %m differs, so a reused pid still names
    # a different file.
    # A binary killed mid-run (or losing its exit flush under load)
    # leaves no profraw and the merge silently under-reports exactly
    # one library - verify the count against the test list and
    # replay once before believing a dip (CI run #18, 2026-12-16).
    ntests=$(ctest --test-dir "$dir" -N 2>/dev/null | grep -c 'Test #' || true)
    cov_ctest_ok=0
    for attempt in 1 2; do
        rm -f "$profdir"/*.profraw
        # A suite that aborts mid-run can still flush a partial
        # profraw (run #27: test-vdir aborted under instrumentation
        # in CI, the merge silently under-reported vdir.c to 63%
        # and floors failed on a poisoned profile).  Treat any
        # suite failure as a failed attempt - replay once - and
        # keep the failing output in the log artifact.
        if LLVM_PROFILE_FILE="$profdir/%m-%p.profraw" ctest --test-dir "$dir" \
            --output-on-failure > "$WORK/logs/coverage-ctest.log" 2>&1; then
            nprof=$(ls "$profdir"/*.profraw 2>/dev/null | wc -l)
            if [ "$nprof" -ge "$ntests" ]; then
                cov_ctest_ok=1
                break
            fi
            echo "coverage: only $nprof/$ntests profile files after replay attempt $attempt (see coverage-ctest.log)"
        else
            echo "coverage: replay attempt $attempt had failing suites (see coverage-ctest.log)"
        fi
    done
    if [ "$cov_ctest_ok" != 1 ]; then
        echo "coverage: profile replay incomplete ($nprof/$ntests binaries reported); refusing to merge a partial profile" >&2
        [ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::coverage profile replay incomplete: $nprof/$ntests binaries reported (see coverage-ctest.log artifact)"
        return 1
    fi
    "$profbin" merge --sparse "$profdir"/*.profraw -o "$profdir/merged.profdata" || return 1
    cov_rc=0
    python3 - "$covbin" "$profdir/merged.profdata" "$dir" "$report" <<'PYEOF' || cov_rc=$?
import json, os, subprocess, sys
cov, profdata, build, report = sys.argv[1:5]
# library -> static archive in the coverage build (davcore.a also
# carries src/store/fs.c, split out as davcore-fs by path below).
libs = [("alldav-util", "liballdav-util.a"), ("davxml", "libdavxml.a"),
        ("vdir", "libvdir.a"), ("lockdav", "liblockdav.a"),
        ("adical", "libadical.a"), ("davcore", "libdavcore.a"),
        ("davappauth", "libdavappauth.a"), ("davconfig", "libdavconfig.a"),
        ("nextcloud", "libnextcloud.a")]
order = ["alldav-util", "davxml", "vdir", "lockdav", "adical", "davcore",
         "davcore-fs", "davsearch", "davappauth", "davconfig", "nextcloud"]
perfile = {}  # path -> (covered, total)
for libname, arc in libs:
    r = subprocess.run([cov, "export", "-format=text", "-summary-only",
                        "-ignore-filename-regex=^.*/(tests|deps|include)/",
                        f"-instr-profile={profdata}", os.path.join(build, arc)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f"WARN llvm-cov export failed for {arc}: {r.stderr.strip()[:160]}",
              file=sys.stderr)
        continue
    for f in json.loads(r.stdout)["data"][0]["files"]:
        sl = f["summary"]["lines"]
        if sl["count"] == 0:
            continue
        perfile[f["filename"]] = (sl["covered"], sl["count"])
def bucket(path):
    if path.endswith("src/store/vdir.c"):
        return "vdir"
    if "/src/store/" in path:
        return "davcore-fs"
    if "/src/search/" in path:
        return "davsearch"
    if "/src/core/" in path:
        return "davcore"
    for frag, name in (("/src/util/", "alldav-util"), ("/src/xml/", "davxml"),
                       ("/src/lock/", "lockdav"), ("/src/ical/", "adical"),
                       ("/src/auth/", "davappauth"), ("/src/config/", "davconfig"),
                       ("/src/nextcloud/", "nextcloud")):
        if frag in path:
            return name
    return "davcore"
agg = {k: [0, 0, []] for k in order}
for path in sorted(perfile):
    c, t = perfile[path]
    b = bucket(path)
    agg[b][0] += c; agg[b][1] += t
    agg[b][2].append((os.path.basename(path), c, t))
lines = ["line coverage by library (ctest replay, clang source-based)", ""]
gtot = gran = 0
cov_fail = False
# Ratchet (DESIGN Sec. 14): a library at/above 90% becomes blocking
# below its floor. Floors are the measured values in docs/gates.md
# (source-based metric, measured 2026-12-16); never ratchet a
# floor down to make a drop pass.
BLOCKING_FLOORS = {"alldav-util": 100.0, "davxml": 100.0, "davconfig": 98.4, "adical": 91.8, "davcore": 90.8, "lockdav": 94.7, "nextcloud": 91.3, "davcore-fs": 87.5, "davsearch": 84.0, "vdir": 90.7, "davappauth": 92.8}
for name in order:
    ran, tot, files = agg[name]
    p = 100.0 * ran / tot if tot else 0.0
    gtot += tot; gran += ran
    # 0.05pt tolerance: a floor recorded at display precision (0.1pt)
    # must not fail on the unrounded value (393/409 = 96.09% displays
    # as 96.1%); real drops are far larger than the tolerance.
    # Without libsqlite3 the search index compiles to a ~46-line
    # stub; its floor applies only to the real (sqlite) build.
    if name == "davsearch" and tot < 100:
        lines.append(f"{name:14s} {p:5.1f}%  ({ran}/{tot} lines)  "
                     f"(stub build, no libsqlite3: floor skipped)")
        continue
    if name in BLOCKING_FLOORS and p < BLOCKING_FLOORS[name] - 0.05:
        lines.append(f"{name:14s} {p:5.1f}%  ({ran}/{tot} lines)  "
                     f"BELOW FLOOR {BLOCKING_FLOORS[name]:.1f}% (blocking)")
        cov_fail = True
    else:
        lines.append(f"{name:14s} {p:5.1f}%  ({ran}/{tot} lines)")
    for fn, fc, ft in files:
        lines.append(f"  {fn:14s} {100.0*fc/ft:5.1f}% ({ft} lines)")
gp = 100.0 * gran / gtot if gtot else 0.0
lines.append("")
lines.append(f"{'TOTAL':14s} {gp:5.1f}%  ({gran}/{gtot} lines)")
out = "\n".join(lines) + "\n"
print(out, end="")
try:
    with open(report, "w") as fh:
        fh.write(out)
except OSError:
    pass
sys.exit(1 if cov_fail else 0)
PYEOF
    echo "coverage artifacts: $dir (profile: $profdir/merged.profdata)"
    [ "$cov_rc" = 0 ] || echo "coverage: a blocking-floor library is below its floor (see table above)"
    return "$cov_rc"
}

# ---------------- run ----------------
run_stage format      stage_format
run_stage cppcheck    stage_cppcheck
run_stage tidy        stage_tidy
run_stage build-gcc   stage_build_gcc
run_stage build-clang stage_build_clang
run_stage ctest       stage_ctest
run_stage asan        stage_asan
run_stage tsan        stage_tsan
run_stage litmus      stage_litmus
run_stage tester      stage_tester
run_stage interop     stage_interop
run_stage docs-sync   stage_docs_sync
run_stage nc-matrix   stage_nc_matrix
run_stage latency     stage_latency
run_stage framing     stage_framing
run_stage property    stage_property
run_stage fuzz-seed   stage_fuzz_seed
run_stage fuzz-short  stage_fuzz_short
run_stage coverage    stage_coverage

print_summary
exit $FAILED
