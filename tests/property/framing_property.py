#!/usr/bin/env python3
"""Hypothesis pilot: framing invariance as a drawn property.

The property is the one the seeded randomized phase of
tests/interop/framing_matrix.py checks: a 2xx PUT stores exactly
the bytes sent, for every size, framing, chunked step, and raw
write fragmentation. This pilot re-expresses it with Hypothesis
draws (shrinking, example database disabled for determinism in
the gate: @seed fixes the stream, database=None keeps runs
reproducible and the tree clean) on both adapters.

Candidate assessment (docs/property-testing.md step 2): the run
succeeds if the drawn cases pass on budget in the gate and the
FreeBSD job stays green with the dependency pinned in the test
venv. Shrinking is exercised only on failure (Hypothesis shrinks
a failing example before reporting), so keep the seed and the
reported minimal example when a failure is found.

Env overrides: PROP_MAX_EXAMPLES (default 60), PROP_SEED
(default 20261221), PROP_ADAPTERS (comma list, default both).
Run under the tester venv python (hypothesis lives there):
  .venvs/tester-venv/bin/python tests/property/framing_property.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hypothesis import given, seed, settings  # noqa: E402
import hypothesis.strategies as st  # noqa: E402

from server_fixture import Server  # noqa: E402

SEED = int(os.environ.get("PROP_SEED", "20261221"))
MAX_EXAMPLES = int(os.environ.get("PROP_MAX_EXAMPLES", "60"))
ADAPTERS = [a.strip() for a in
            os.environ.get("PROP_ADAPTERS", "standalone,h2o").split(",") if a.strip()]

# picohttpparser rejects chunked bodies whose framing overhead
# reaches 100 KiB while decoded data is under 25% of bytes read;
# at a 1-byte step the overhead is 5:1, so cap dribble draws to
# where decoded data stays legitimate client territory (the same
# bound the seeded framing phase documents).
DRIBBLE_CAP = 16000


def payload(n):
    out = bytearray()
    block = bytes(range(256))
    while len(out) < n:
        out += block
    return bytes(out[:n])


def sizes():
    # Boundary-biased: small sizes around the 16 KiB read chunk
    # dominate (drawn, not pinned), with a tail to 300000.
    return st.one_of(
        st.integers(0, 20000),
        st.integers(20001, 70000),
        st.integers(70001, 300000),
    )


def case():
    return st.tuples(
        sizes(),
        st.sampled_from(["cl", "expect", "chunked", "chunked-rand", "raw"]),
        st.sampled_from([1, 3, 17, 257, 4096, 16384, 65536]),
        st.lists(st.sampled_from([1, 2, 7, 64, 999, 4093, 16381, 65535]),
                 max_size=48),
        st.sampled_from([0.0, 0.0, 0.001, 0.02]),
    )


def run_case(srv, n, mode, chunk_step, write_sizes, pause):
    if mode == "chunked-rand" and chunk_step == 1 and n > DRIBBLE_CAP:
        n = DRIBBLE_CAP
    body = payload(n)
    if mode in ("cl", "expect"):
        st_put, _ = srv.request("PUT", srv.path, body, framing=mode)
    elif mode == "chunked":
        st_put, _ = srv.request("PUT", srv.path, body, framing="chunked")
    elif mode == "chunked-rand":
        c = srv._get_conn()
        c.putrequest("PUT", srv.path)
        c.putheader("Transfer-Encoding", "chunked")
        c.endheaders()
        for i in range(0, n, chunk_step):
            ch = body[i:i + chunk_step]
            c.send(b"%X\r\n" % len(ch) + ch + b"\r\n")
        c.send(b"0\r\n\r\n")
        resp = c.getresponse()
        resp.read()
        st_put = resp.status
    else:  # raw
        resp = srv.raw_put(srv.path, body, write_sizes, pause)
        st_put = 201 if b" 201 " in resp else (204 if b" 204 " in resp else -1)
    st_get, got = srv.request("GET", srv.path)
    assert st_put in (201, 204) and st_get == 200 and got == body, (
        f"mode={mode} len={n} chunk_step={chunk_step} "
        f"writes={len(write_sizes)} pause={pause} "
        f"PUT {st_put} GET {st_get} stored {len(got)}")


def check_adapter(name):
    print(f"adapter: {name} (seed={SEED} max_examples={MAX_EXAMPLES})")

    @given(case())
    @seed(SEED)
    @settings(max_examples=MAX_EXAMPLES, database=None, deadline=None,
             derandomize=False)
    def prop(c):
        n, mode, chunk_step, write_sizes, pause = c
        run_case(srv, n, mode, chunk_step, write_sizes, pause)

    with Server(name) as srv:
        if not srv.ok:
            print(f"  [FAIL] {name} starts", file=sys.stderr)
            return 1
        try:
            prop()
        except Exception:
            srv.keep = True
            raise
    print(f"  [ok] {name} framing property ({MAX_EXAMPLES} drawn cases)")
    return 0


def main():
    rc = 0
    for name in ADAPTERS:
        try:
            rc |= check_adapter(name)
        except Exception as e:
            print(f"  [FAIL] {name} framing property: {e}",
                  file=sys.stderr)
            rc = 1
    if rc:
        print("FRAMING PROPERTY FAILED")
        return 1
    print("FRAMING PROPERTY OK: stored bytes match sent bytes "
          "on drawn cases, both adapters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
