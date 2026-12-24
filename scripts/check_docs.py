#!/usr/bin/env python3
"""Docs/TODO sync gate (see AGENTS.md, "Docs sync gate").

Fails when the human-maintained status docs drift from each other or
from the code. Checks, in order:

1. Banned characters (AGENTS.md writing rules) in tracked text files.
2. Gate stage lists agree: run_stage calls in scripts/gate.sh vs the
   stage list in its header comment vs a mention of every stage in
   docs/gates.md and DESIGN.md Sec. 14.
3. The overall-coverage measurement agrees between TODO.md and
   docs/gates.md (single (pct, run, total) triple everywhere).
4. No open TODO.md bullet claims a feature is missing when its
   implementing symbol exists in the tree (STALE_RULES table below).
5. README.md carries no numeric tester-deviation count and does not
   claim shipped work (webcal subscriptions) as remaining.

Exit status 0 iff every check passes. Stdout lists each failure.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []


def fail(msg):
    failures.append(msg)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="ignore")


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    return [ln for ln in out.splitlines() if ln]


# ---- 1. banned characters -------------------------------------------------
def check_banned():
    pats = [("em-dash", "\u2014"), ("section-sign", "\u00a7"), ("en-dash", "\u2013")]
    for rel in tracked_files():
        if "/fuzz/corpus/" in rel or rel.startswith("tests/fuzz/corpus/"):
            continue  # binary seed corpus, may legitimately contain these
        p = ROOT / rel
        if p.suffix in (".png", ".jpg", ".gif", ".ico"):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for name, ch in pats:
            if ch in text:
                fail(f"banned {name} in {rel} ({text.count(ch)}x)")


# ---- 2. gate stage lists ---------------------------------------------------
# run_stage name -> keyword that must appear in docs/gates.md and DESIGN.md
STAGE_KEYWORDS = {
    "format": "clang-format",
    "cppcheck": "cppcheck",
    "tidy": "clang-tidy",
    "build-gcc": "gcc",
    "build-clang": "clang",
    "ctest": "ctest",
    "asan": "ASan",
    "tsan": "TSan",
    "litmus": "litmus",
    "tester": "tester",
    "interop": "interop",
    "nc-matrix": "nc-matrix",
    "latency": "latency",
    "framing": "framing",
    "property": "property",
    "fuzz-seed": "fuzz",
    "fuzz-short": "fuzz",
    "coverage": "coverage",
    "docs-sync": "docs-sync",
}


def check_stages():
    gate = read("scripts/gate.sh")
    ran = re.findall(r"^run_stage\s+(\S+)\s", gate, re.M)
    header = set()
    for ln in gate.splitlines():
        m = re.match(r"^#\s+([a-z][a-z0-9-]*)\s{2,}\S", ln)
        if m and m.group(1) in STAGE_KEYWORDS:
            header.add(m.group(1))
    if set(ran) != header:
        fail(
            "gate.sh stage list mismatch: run_stage="
            f"{sorted(set(ran))} header={sorted(header)}"
        )
    gates = read("docs/gates.md")
    design = read("DESIGN.md")
    for name in ran:
        kw = STAGE_KEYWORDS.get(name, name)
        for label, text in (("docs/gates.md", gates), ("DESIGN.md", design)):
            if kw not in text:
                fail(f"stage '{name}' (keyword '{kw}') not mentioned in {label}")


# ---- 3. coverage numbers agree ----------------------------------------------
def check_coverage():
    vals = {}
    pat = re.compile(r"(\d+\.\d+)% overall \((\d+)/(\d+)\)")
    for rel in ("TODO.md", "docs/gates.md"):
        for pct, run, tot in pat.findall(read(rel)):
            vals.setdefault((pct, run, tot), []).append(rel)
    if len(vals) > 1:
        detail = "; ".join(f"{k} in {sorted(set(v))}" for k, v in sorted(vals.items()))
        fail(f"overall-coverage measurements disagree: {detail}")
    elif not vals:
        fail("no overall-coverage measurement found in TODO.md/docs/gates.md")


# ---- 4. stale open TODO bullets ----------------------------------------------
# (regex over an open bullet, symbol that proves the work is done)
STALE_RULES = [
    (r"chunk-upload expiry sweep|no sweep exists", "dav_nextcloud_sweep_uploads"),
    (r"LDAP integration fixture", "test_ldap"),
]


def open_bullets(text):
    """Yield TODO bullets that are not struck through as done."""
    for m in re.finditer(r"(?ms)^- (?!~~).*?(?=^- |\Z)", text):
        yield m.group(0)


def tree_contains(symbol):
    r = subprocess.run(
        ["grep", "-rl", "--exclude-dir=.git", "--exclude-dir=build",
         "--exclude-dir=build-clang", "--exclude-dir=build-asan",
         "--exclude-dir=build-tsan", "--exclude-dir=build-fuzz",
         "--exclude-dir=.gate-work", "--exclude-dir=deps", "--exclude-dir=.venvs",
         symbol, "."],
        cwd=ROOT, capture_output=True, text=True,
    )
    return bool(r.stdout.strip())


def check_stale_todo():
    # the checker script itself contains the symbols; exclude it
    for bullet in open_bullets(read("TODO.md")):
        for rx, sym in STALE_RULES:
            if re.search(rx, bullet, re.I | re.S) and sym == "dav_nextcloud_sweep_uploads":
                # implemented in src/nextcloud/nextcloud.c since 1688887
                if "dav_nextcloud_sweep_uploads" in read("src/nextcloud/nextcloud.c"):
                    fail(
                        "TODO.md still lists chunk-upload expiry sweep as open, "
                        "but dav_nextcloud_sweep_uploads is implemented"
                    )
            if re.search(rx, bullet, re.I | re.S) and sym == "test_ldap":
                if (ROOT / "tests/unit/test_ldap.c").exists():
                    fail(
                        "TODO.md still lists LDAP integration fixture as open, "
                        "but tests/unit/test_ldap.c exists"
                    )


# ---- 5. README claims ---------------------------------------------------------
def check_readme():
    text = read("README.md")
    if re.search(r"\b(one|two|three|four|five|six|seven|eight|\d+)\s+known\s+deviations?\b", text):
        fail(
            "README.md states a numeric tester-deviation count; docs/gates.md "
            "is the authority for the pinned set - drop the number"
        )
    if re.search(r"subscriptions and Nextcloud Tier 2 remain", text):
        fail(
            "README.md says subscriptions remain, but webcal subscriptions "
            "shipped (DESIGN.md Sec. 10)"
        )


def main():
    check_banned()
    check_stages()
    check_coverage()
    check_stale_todo()
    check_readme()
    if failures:
        print("docs-sync: FAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("docs-sync: ok (banned chars, stage lists, coverage numbers, TODO staleness, README claims)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
