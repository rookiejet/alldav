#!/usr/bin/env python3
"""Hypothesis state-model property: filesystem state machine.

A small model filesystem (collections and byte-valued files)
is driven through random MKCOL/PUT/GET/DELETE/COPY/MOVE/LOCK/
UNLOCK sequences against a live server on each adapter. Every
step asserts the server's status class against the model's
prediction, and every few steps the observable tree (GET per
file, PROPFIND Depth:1 per collection) is checked against the
model. This is phase 3 of docs/property-testing.md: the core
dispatch, store routing, and lock semantics tested together
against drawn operation sequences, with shrinking on failure.

Oracle notes (statuses verified by direct probes on both
adapters, 2026-12-21; the two adapters agree everywhere):

- MKCOL: 201 create; 405 exists (file or collection); 409
  parent missing or a file.
- PUT: 201 create; 204 overwrite; 405 over a collection; 409
  parent missing or a file. Locked target: 423 without a valid
  If token (even a malformed If yields 412, not 423 - see the
  lock gate in step_put).
- GET: 200 file with exact bytes; 404 missing; 403 collection.
- DELETE: 204 file or recursive collection; 404 missing.
- COPY/MOVE: 201 to a new destination; 204 over an existing
  destination (the default Overwrite is T in these adapters,
  with Overwrite: F refusing at 412); 404 missing source; 409
  destination parent missing or a file; 403 destination is the
  source or inside it. Destination type need not match the
  source (a file copied onto a collection path replaces it).
- LOCK (exclusive, file targets only in this model): 200 on an
  existing file; 201 creates a lock-null resource on a missing
  path - GET on it answers 200 with an empty body until a PUT
  with the If token materializes it (or UNLOCK reaps it); 423
  when already locked. Collection locks are deep (a locked
  collection blocks writes beneath it) and are excluded from
  this model: locking a collection is not issued.
- UNLOCK: 204 with the matching Lock-Token (including after
  the locked file was deleted under the token - the lock
  record persists until unlocked); 400 otherwise.
- PROPFIND Depth:1 enumerates exactly the model children.
- Failed operations (any 4xx) never change the tree.

Scope exclusions, stated plainly: lock timeouts and refresh,
shared locks, Depth headers on COPY, If-header variants beyond
the single-token form, and lock-null reaping by timeout are
not modeled. The lock token presented is always either the
resource's own token or absent; foreign-token and malformed-If
shapes are left to the unit tests and litmus locks suite.

Env overrides: PROP_SEED (default 20261221), PROP_STATE_STEPS
(default 40 steps per generated sequence), PROP_MAX_EXAMPLES
(default 25 sequences per adapter), PROP_ADAPTERS (default
both), PROP_PHASES (default "generate": the gate runs the
seeded generation stream only - deterministic and bounded;
PROP_PHASES=generate,shrink,explicit enables Hypothesis
shrinking for local debugging, at many server restarts per
case). Deterministic like the framing pilot: fixed seed,
example database disabled. Run under the tester venv python:
  .venvs/tester-venv/bin/python tests/property/state_model_property.py

The invariant that matters most is the final-tree check after
each sequence: whatever the intermediate statuses, every 2xx
must have left the tree exactly as the model says, and every
failure must have left it untouched.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hypothesis import Phase, seed, settings
from hypothesis.stateful import (RuleBasedStateMachine, invariant, rule,
                                 run_state_machine_as_test)
import hypothesis.strategies as st

from server_fixture import Server  # noqa: E402

SEED = int(os.environ.get("PROP_SEED", "20261221"))
MAX_STEPS = int(os.environ.get("PROP_STATE_STEPS", "40"))
MAX_EXAMPLES = int(os.environ.get("PROP_MAX_EXAMPLES", "25"))
ADAPTERS = [a.strip() for a in
            os.environ.get("PROP_ADAPTERS", "standalone,h2o").split(",")
            if a.strip()]

LOCK_BODY = (b'<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:">'
             b'<D:lockscope><D:exclusive/></D:lockscope>'
             b'<D:locktype><D:write/></D:locktype>'
             b'<D:owner><D:href>http://example.org/</D:href></D:owner>'
             b'</D:lockinfo>')
EMPTY = b""
MAX_DEPTH = 3
NAMES = ["a", "b", "c", "d"]


def path_strategy():
    depth = st.integers(1, MAX_DEPTH)
    segs = st.lists(st.sampled_from(NAMES), min_size=1, max_size=MAX_DEPTH)
    return st.builds(lambda d, s: "/" + "/".join(s[:d]), depth, segs)


def body_strategy():
    return st.binary(min_size=0, max_size=512)


# LOCK targets: fixed candidate set (never model state - the
# draw stream must be a pure function of Hypothesis's choices,
# or replay/shrinking breaks). All depth-1 and depth-2 paths
# over the name alphabet; the rule still issues LOCK for a
# candidate the model holds as a collection only when that
# candidate is absent from the model (lock-null); a collection
# candidate is a pure no-op step (no server call). Depth-3
# files are reachable by PUT/MOVE but never LOCK targets.
def lock_path_strategy():
    cands = ["/" + n for n in NAMES]
    cands += ["/" + a + "/" + b for a in NAMES for b in NAMES]
    return st.sampled_from(cands)


def parent(path):
    return "/" if "/" not in path[1:] else path.rsplit("/", 1)[0]


def ancestors(path):
    parts = path.strip("/").split("/")
    return ["/" + "/".join(parts[:i]) for i in range(1, len(parts))]


def token_of(data):
    m = re.search(rb"opaquelocktoken:([^<\s]+)", data)
    return m.group(1).decode() if m else None


class Model:
    """Tree of collections (set of paths, root "/" included)
    and files (path -> bytes), plus exclusive file locks
    (path -> opaque token) and lock-null resources (locked
    paths with no file yet)."""

    def __init__(self):
        self.dirs = {"/"}
        self.files = {}
        self.locks = {}
        self.lock_nulls = set()

    def copy(self):
        m = Model()
        m.dirs, m.files = set(self.dirs), dict(self.files)
        m.locks, m.lock_nulls = dict(self.locks), set(self.lock_nulls)
        return m

    def kind(self, path):
        if path in self.dirs:
            return "dir"
        if path in self.files:
            return "file"
        if path in self.lock_nulls:
            return "null"
        return None

    def parent_ok(self, path):
        return parent(path) in self.dirs

    def subtree(self, path):
        pref = path + "/"
        return [p for p in set(self.dirs) | set(self.files) | self.lock_nulls
                if p == path or p.startswith(pref)]

    def locked(self, path):
        return path in self.locks

    def drop_subtree(self, path, keep_locks=False):
        for p in self.subtree(path):
            self.dirs.discard(p)
            self.files.pop(p, None)
            self.lock_nulls.discard(p)
            if not keep_locks:
                self.locks.pop(p, None)
        if not keep_locks:
            # Stale records (deleted locked resources) are not in
            # the tree sets subtree() walks; an overwrite clears
            # them too (probed via COPY/MOVE onto stale paths).
            pref = path + "/"
            for p in [q for q in self.locks
                      if q == path or q.startswith(pref)]:
                self.locks.pop(p, None)

    # MKCOL
    def mkcol(self, path):
        if path == "/":
            return 405
        if self.kind(path) is not None:
            return 405
        if not self.parent_ok(path):
            return 409
        return 201

    def apply_mkcol(self, path):
        self.dirs.add(path)

    # PUT
    def put(self, path, data):
        if path in self.dirs:
            return 405
        if not self.parent_ok(path):
            return 409
        k = self.kind(path)
        return 201 if k is None else 204

    def apply_put(self, path, data):
        self.files[path] = data
        self.lock_nulls.discard(path)

    # DELETE
    def delete(self, path):
        if path == "/" or self.kind(path) is None:
            # A stale lock record alone does not make the path
            # exist, but deleting under a locked ancestor is
            # gated 423 before existence (handled in step_delete).
            return 404
        return 204

    def locked_under(self, path):
        """Every lock record at-or-under path, stale included."""
        pref = path + "/"
        return sorted(p for p in self.locks
                      if p == path or p.startswith(pref))

    def apply_delete(self, path):
        # Probed: lock records survive deletion of the locked
        # resource (UNLOCK after delete still answers 204; a
        # re-LOCK answers 423 until unlocked). Only UNLOCK
        # clears a record.
        self.drop_subtree(path, keep_locks=True)

    # COPY / MOVE
    def copy_move(self, path, dst, overwrite):
        # Order matters (both adapters, probed): exact self-copy
        # and ancestor destinations are 403 before existence
        # (the server refuses ancestor destinations outright -
        # overwriting would destroy the source). A
        # proper-descendant destination is 403 only when its
        # parent exists (the dst parent check fires first:
        # /c -> /c/a/b with /c/a missing is 409, with /c/a
        # present 403). A missing source is 404 before the
        # descendant check; a stale lock record at the source
        # (file deleted, lock kept) does not make it exist.
        if dst == path:
            return 403
        if dst != "/" and path.startswith(dst + "/"):
            return 403
        if path == "/" or self.kind(path) is None:
            return 404
        if not self.parent_ok(dst):
            return 409
        if self.kind(path) == "dir" and dst.startswith(path + "/"):
            # Overwrite:F on an existing descendant dst refuses
            # 412 before the descendant check (probed); absent
            # dst or F-absent stays 403.
            if overwrite == "F" and self.kind(dst) is not None:
                return 412
            return 403
        # Overwrite:F is NOT decided here: the server evaluates
        # lock gates (423) before the F refusal (412) - probed
        # with a well-formed LOCK body (an earlier malformed-body
        # probe suggested the reverse and was discarded). The
        # step rules convert 201/204 to 412 after gates pass.
        return 201 if self.kind(dst) is None else 204

    def apply_copy(self, path, dst):
        src_files = {p: v for p, v in self.files.items()
                     if p == path or p.startswith(path + "/")}
        src_dirs = {p for p in self.dirs
                    if p == path or p.startswith(path + "/")}
        src_nulls = {p for p in self.lock_nulls
                     if p == path or p.startswith(path + "/")}
        # Lock records do NOT travel with COPY (probed: a copy
        # of a locked file is itself unlocked). But every lock
        # record at-or-under the destination SURVIVES an
        # overwrite (probed 2026-12-21: COPY/MOVE onto a locked
        # dst keeps it locked under the old token, and locked
        # file / lock-null / stale members under dst keep their
        # records stale - LOCK of the member path answers 423
        # afterwards). Only UNLOCK clears a record.
        keep = {p: t for p, t in self.locks.items()
                if p == dst or p.startswith(dst + "/")}
        self.drop_subtree(dst)
        self.locks.update(keep)
        for p in src_dirs:
            self.dirs.add(dst + p[len(path):])
        for p, v in src_files.items():
            self.files[dst + p[len(path):]] = v
        # Copied lock-nulls materialize as empty files (probed:
        # COPY of a lock-null answers 201 and GET dst is 200).
        for p in src_nulls:
            self.files[dst + p[len(path):]] = EMPTY

    def apply_move(self, path, dst):
        # Neither COPY nor MOVE transfers lock records to the
        # destination (probed: PUT on the moved dst proceeds
        # untokened). Every record at-or-under the source
        # SURVIVES in place, stale (probed 2026-12-21: MOVE a
        # lock-null, then DELETE of the src path is gated 423
        # under the old token; MOVE a collection with a locked
        # member, then LOCK of the member path (after
        # recreating the collection) answers 423 while PUT of
        # the moved member proceeds untokened). Only UNLOCK
        # clears a record.
        keep = {p: t for p, t in self.locks.items()
                if p == path or p.startswith(path + "/")}
        self.apply_copy(path, dst)
        self.drop_subtree(path)
        self.locks.update(keep)

    # LOCK / UNLOCK (file targets only; collection lock excluded)
    def lock(self, path):
        pk = self.kind(parent(path))
        if pk is None:
            return 409
        if pk != "dir":
            return 404
        if path in self.locks:
            return 423
        if path in self.files:
            return 200
        # Stale record at a deleted path: lock() above already
        # returned 423. A lock-null resource counts as existing
        # for re-lock purposes through the locks check.
        return 201

    def apply_lock(self, path, token, created):
        self.locks[path] = token
        if created:
            self.lock_nulls.add(path)

    def unlock(self, path):
        return path in self.locks

    def apply_unlock(self, path):
        self.locks.pop(path, None)
        self.lock_nulls.discard(path)


class DavMachine(RuleBasedStateMachine):
    """One server per adapter run, reset per test case.

    Hypothesis replays each generated sequence during shrinking
    and expects identical behavior; a dirty store carries the
    previous sequence's tree into the next run, so runs stop at
    different points and Hypothesis reports inconsistent
    generation. __init__ resets via Server.wipe_store(), which
    restarts the process on an empty store: file deletion alone
    does not clear lock sidecars (LOCK after a wipe answers
    500), so only a restart is a clean slate. Every case and
    every replay constructs a fresh machine, hence a reset.
    """

    def __init__(self):
        super().__init__()
        self.model = Model()
        self.srv = _CURRENT[0]  # bound by check_adapter
        assert self.srv is not None and self.srv.ok, \
            "state-model server did not start"
        self.srv.wipe_store()

    def teardown(self):
        pass  # the server outlives the case; check_adapter stops it

    # -- helpers -------------------------------------------------
    def req(self, method, path, body=None, headers=None):
        # One pooled connection for the whole sequence. (Fresh
        # connections per request were tried first: under
        # invariant-check churn the accept backlog fills and the
        # kernel resets queued connects - ConnectionRefusedError
        # mid-sequence with the server alive - which is equally
        # timing-dependent. The pooled socket instead goes stale
        # only via the standalone child's 2 s idle timeout, and
        # the fixture's idempotent retry absorbs exactly that:
        # the reset lands before headers are read, re-sending
        # the identical request converges to the same state.)
        return self.srv.request(method, path, body, headers,
                                idempotent_put=True)

    def if_header(self, path):
        tok = self.model.locks.get(path)
        return {"If": f"(<opaquelocktoken:{tok}>)"} if tok else {}

    def if_header_tagged(self, path):
        # COPY/MOVE require the tagged If form on these adapters
        # (probed 2026-12-21: untagged If on COPY/MOVE is 412 even
        # with a valid token; tagged </src> succeeds). PUT and
        # DELETE accept the untagged form.
        tok = self.model.locks.get(path)
        return {"If": f"<{path}> (<opaquelocktoken:{tok}>)"} if tok else {}

    def check_tree(self):
        m = self.model
        problems = []
        for p in sorted(set(m.dirs) | set(m.files) | m.lock_nulls):
            if p == "/":
                st_, _ = self.req("PROPFIND", "/", b"", {"Depth": "0"})
                if st_ != 207:
                    problems.append(f"PROPFIND / -> {st_}")
                continue
            if p in m.files:
                st_, got = self.req("GET", p)
                if st_ != 200 or got != m.files[p]:
                    problems.append(
                        f"GET {p} -> {st_} len={len(got)} "
                        f"want={len(m.files[p])}")
            elif p in m.dirs:
                st_, got = self.req("GET", p)
                if st_ != 403:
                    problems.append(f"GET dir {p} -> {st_} want 403")
                st_, body = self.req("PROPFIND", p, b"", {"Depth": "1"})
                if st_ != 207:
                    problems.append(f"PROPFIND {p} -> {st_}")
                    continue
                # Only path-shaped hrefs count as listings: the
                # response also carries lock hrefs (owner URL,
                # opaquelocktoken URIs) which are not children.
                hrefs = {h.rstrip(b"/") for h in
                         re.findall(rb"<D:href>([^<]+)</D:href>", body)
                         if h.startswith(b"/")}
                want = set()
                pref = ("" if p == "/" else p) + "/"
                for q in set(m.dirs) | set(m.files) | m.lock_nulls:
                    if q != p and q.startswith(pref) \
                            and "/" not in q[len(pref):]:
                        want.add(q.encode())
                if not want <= hrefs:
                    problems.append(
                        f"PROPFIND {p} missing {sorted(want - hrefs)}")
                extra = hrefs - want - {p.encode(), b"/inbox", b"/outbox"}
                if extra:
                    problems.append(
                        f"PROPFIND {p} extra {sorted(extra)}")
            else:  # lock-null, not yet materialized
                st_, got = self.req("GET", p)
                if st_ != 200 or got != EMPTY:
                    problems.append(
                        f"GET lock-null {p} -> {st_} len={len(got)}")
        assert not problems, "tree mismatch: " + "; ".join(problems[:6])

    # -- rules ---------------------------------------------------
    def ancestor_locked(self, path):
        """Any locked ancestor (file, lock-null, or locked
        collection) gates writes beneath it with 423, evaluated
        before the parent-kind checks (probed). The target's
        own lock is handled separately below."""
        return any(self.model.locked(a) for a in ancestors(path))

    @rule(path=path_strategy(), use_token=st.booleans())
    def step_mkcol(self, path, use_token):
        m = self.model
        want = m.mkcol(path)
        headers = {}
        if use_token and self.ancestor_locked(path):
            a = [x for x in ancestors(path) if m.locked(x)][0]
            headers = {"If": f"(<opaquelocktoken:{m.locks[a]}>)"}
        elif use_token and m.locked(path):
            # Own stale lock record (file deleted, lock kept):
            # presenting its token passes the gate (probed).
            headers = self.if_header(path)
        st_, _ = self.req("MKCOL", path, None, headers)
        # Lock gates precede the parent-kind check (probed):
        # a locked ancestor without token -> 423 even when want
        # is 409. Target's own lock: over a lock-null resource
        # the exists check answers 405; over a stale record at
        # a deleted path the gate answers 423 untokened.
        if not use_token and (self.ancestor_locked(path)
                              or any(m.locked(a) and a in m.dirs
                                     for a in ancestors(path))):
            want = 423
        elif m.locked(path) and not use_token \
                and m.kind(path) is None:
            # Own lock record over a deleted path (stale):
            # gates MKCOL 423. Over an existing resource
            # (file, collection, live lock-null) the exists
            # check answers 405 first (probed).
            want = 423
        assert st_ == want, f"MKCOL {path}: {st_} != model {want}"
        if st_ in (201, 204):
            m.apply_mkcol(path)

    @rule(path=path_strategy(), data=body_strategy(),
          use_token=st.booleans())
    def step_put(self, path, data, use_token):
        m = self.model
        want = m.put(path, data)
        lock_gated = want in (201, 204) and m.locked(path)
        anc = self.ancestor_locked(path)
        headers = {}
        if use_token:
            # Present a token only when it addresses this put:
            # the target's own lock, else the nearest locked
            # ancestor's (probed: any valid token passes the
            # ancestor gate). Presenting an unrelated token is
            # 412 even on an unlocked path, so never send one.
            if m.locked(path):
                headers = self.if_header(path)
            elif anc:
                a = [x for x in ancestors(path) if m.locked(x)][0]
                headers = {"If": f"(<opaquelocktoken:{m.locks[a]}>)"}
        st_, _ = self.req("PUT", path, data, headers)
        if m.locked(path) and not use_token:
            # Own lock (incl. a stale record at a deleted path)
            # gates PUT with 423 regardless of existence.
            want = 423
        elif anc and not use_token:
            want = 423
        elif anc and use_token and not headers:
            # Locked ancestor exists but no token addresses it
            # (model sent none because the target itself is
            # unlocked and the ancestor token was not picked):
            # the gate still answers 423 untokened-equivalent.
            want = 423
        elif lock_gated:
            # No token: 423. Correct token: the PUT proceeds.
            # (A present-but-wrong If yields 412; the drawn
            # variants here are token-or-absent only.)
            want = 423 if not use_token else want
        assert st_ == want, (
            f"PUT {path} len={len(data)} token={use_token}: "
            f"{st_} != model {want} (parent kind "
            f"{m.kind(parent(path))}, kind {m.kind(path)})")
        if st_ in (201, 204):
            m.apply_put(path, data)

    @rule(path=path_strategy())
    def step_get(self, path):
        m = self.model
        st_, got = self.req("GET", path)
        k = m.kind(path)
        if k == "file":
            assert st_ == 200 and got == m.files[path], (
                f"GET {path}: {st_} len={len(got)}")
        elif k == "dir":
            assert st_ == 403, f"GET dir {path}: {st_} != 403"
        elif k == "null":
            assert st_ == 200 and got == EMPTY, (
                f"GET lock-null {path}: {st_} len={len(got)}")
        else:
            assert st_ == 404, f"GET missing {path}: {st_} != 404"

    @rule(path=path_strategy(), use_token=st.booleans())
    def step_delete(self, path, use_token):
        m = self.model
        want = m.delete(path)
        # Lock gates (probed): a locked ancestor gates with 423
        # before existence (404). Deleting a subtree containing
        # locks requires every locked member's token, each
        # tagged by its own path; with fewer presented the
        # server answers 423. No token at all is likewise 423.
        anc_locked = any(m.locked(a) for a in ancestors(path))
        # Members are locked paths in the subtree whether or not
        # the target exists. Stale lock records (deleted locked
        # resources) count too: subtree() walks the tree sets,
        # so union in every lock record at-or-under path.
        members = m.locked_under(path) if want == 204 else []
        if want == 404:
            # Every lock record at-or-under the path gates the
            # DELETE even when the target itself is gone
            # (probed: DELETE of a collection whose every
            # member was deleted under its locks answers 423;
            # presenting all member tokens passes the gate and
            # existence answers 404).
            sub_locks = [p for p in sorted(m.locks)
                         if p == path or p.startswith(path + "/")]
            if sub_locks:
                members = sub_locks
        headers = {}
        if use_token and members and members == [path]:
            # The target itself is the single locked member:
            # untagged form (probed).
            headers = self.if_header(path)
        elif use_token and members:
            headers = {"If": " ".join(
                f"<{p}> (<opaquelocktoken:{m.locks[p]}>)"
                for p in members)}
        elif use_token and anc_locked:
            # Present the locked ancestor's token (untagged):
            # passes the gate, existence check answers (probed).
            a = [x for x in ancestors(path) if m.locked(x)][0]
            headers = {"If": f"(<opaquelocktoken:{m.locks[a]}>)"}
        elif use_token and m.locked(path):
            # Stale lock record at a deleted path: presenting
            # its token passes the gate, existence answers 404
            # (probed); without it the gate answers 423.
            headers = self.if_header(path)
        st_, _ = self.req("DELETE", path, None, headers)
        if members and not use_token:
            # Any lock record at-or-under the path (live lock-
            # null, stale, or on an existing resource) gates
            # DELETE 423 before existence (probed).
            want = 423
        elif anc_locked and not use_token:
            want = 423
        elif want == 204 and members and not (
                use_token and members):
            want = 423
        assert st_ == want, (
            f"DELETE {path} token={use_token} members={members} "
            f"anc={anc_locked}: {st_} != model {want}")
        if st_ == 204:
            m.apply_delete(path)

    @rule(src=path_strategy(), dst=path_strategy(),
          overwrite=st.sampled_from([None, "T", "F"]),
          use_token=st.booleans())
    def step_copy(self, src, dst, overwrite, use_token):
        m = self.model
        want = m.copy_move(src, dst, overwrite or "T")
        headers = {"Destination": dst}
        if overwrite:
            headers["Overwrite"] = overwrite
        if use_token:
            # Present every lock the operation would need (src
            # members are NOT gated on COPY - probed - but the
            # dst lock is): tagged by path, src tag first.
            tags = []
            if m.locked(src):
                tags.append(f"<{src}> (<opaquelocktoken:{m.locks[src]}>)")
            if m.locked(dst):
                tags.append(f"<{dst}> (<opaquelocktoken:{m.locks[dst]}>)")
            if tags:
                headers["If"] = " ".join(tags)
        st_, _ = self.req("COPY", src, None, headers)
        # Probed: COPY never lock-gates on members of the source
        # subtree (a locked src copies fine untokened); the
        # destination ancestor gate behaves as on MOVE except
        # the src-lock gate itself does not apply (see
        # step_move), so a locked src token authorizes only
        # when src is itself the locked dst ancestor. A locked
        # dst (incl. lock-null) gates 423 untokened even when
        # want is 403 (descendant) - and Overwrite:F (412) is
        # evaluated after the gates (probed).
        dst_anc = [a for a in ancestors(dst) if m.locked(a)]
        if dst_anc and src != dst and want in (403, 409, 201, 204):
            src_is_anc = src in dst_anc
            if use_token and m.locked(src) and src_is_anc:
                pass
            else:
                want = 423
        if want in (403, 201, 204) and m.locked(dst) and not use_token \
                and src != dst and dst not in ancestors(src):
            # An ancestor destination is refused outright (403)
            # before any lock gate (probed: locked ancestor dst
            # still answers 403 untokened).
            want = 423
        if overwrite == "F" and m.kind(dst) is not None \
                and want in (201, 204):
            want = 412
        assert st_ == want, (
            f"COPY {src} -> {dst} ow={overwrite} token={use_token}: "
            f"{st_} != model {want} (src kind {m.kind(src)}, "
            f"dst kind {m.kind(dst)}, src locked={m.locked(src)}, "
            f"dst locked={m.locked(dst)})")
        if st_ in (201, 204):
            m.apply_copy(src, dst)

    @rule(src=path_strategy(), dst=path_strategy(),
          overwrite=st.sampled_from([None, "T", "F"]),
          use_token=st.booleans())
    def step_move(self, src, dst, overwrite, use_token):
        m = self.model
        want = m.copy_move(src, dst, overwrite or "T")
        headers = {"Destination": dst}
        if overwrite:
            headers["Overwrite"] = overwrite
        if use_token:
            # Both sides must be authorized (probed): src tag
            # first, then dst tag, plus every locked member of
            # the moved subtree (probed: MOVE of a collection
            # with a locked member untokened is 423). A valid
            # src-only tag with an absent dst gives 412 (the
            # gate wants the dst precondition too); predicted
            # below.
            tags = []
            if m.locked(src):
                tags.append(f"<{src}> (<opaquelocktoken:{m.locks[src]}>)")
            for p in [q for q in m.locked_under(src) if q != src]:
                tags.append(f"<{p}> (<opaquelocktoken:{m.locks[p]}>)")
            if m.locked(dst):
                tags.append(f"<{dst}> (<opaquelocktoken:{m.locks[dst]}>)")
            if tags:
                headers["If"] = " ".join(tags)
        st_, _ = self.req("MOVE", src, None, headers)
        # Lock gates precede the dst parent-kind check (probed):
        # a locked src without its token is 423 even when the
        # dst parent is missing (409); so is a locked dst
        # ancestor (incl. a locked file used as dst parent)
        # without a token addressing it. Presenting src's own
        # token passes the gate only when the locked ancestor
        # IS src (dst inside src); otherwise still 423. The
        # gate applies even when want is 403 (dst inside src
        # with missing parent): 423 precedes the 403 there too.
        dst_anc = [a for a in ancestors(dst) if m.locked(a)]
        gated = (bool(dst_anc) and dst not in ancestors(src)) \
            or (m.locked(src) and not use_token)
        # Exact self-MOVE/COPY is refused 403 by the dispatcher
        # before any lock gate (probed), so the equality case
        # never reaches the gates below.
        if gated and src != dst and want in (403, 409, 201, 204):
            src_is_anc = src in dst_anc
            if use_token and m.locked(src) and src_is_anc:
                pass  # gate passed; want stands
            else:
                want = 423
        if want in (201, 204) and m.locked(src):
            if not use_token:
                want = 423
            # Probed: a valid src tag alone authorizes MOVE to an
            # absent destination (201); the earlier 412 shape was
            # a second dst tag reusing the src token.
        src_members_locked = len(m.locked_under(src)) > (
            1 if m.locked(src) else 0)
        if want in (403, 201, 204, 409) and src_members_locked \
                and not use_token and src != dst:
            # Member-lock gate precedes the descendant and
            # parent-kind checks too (probed: MOVE coll with
            # locked member to a descendant dst is 423; to a
            # missing-parent dst is 423, not 409). Exact
            # self-MOVE stays 403 (dispatcher equality first).
            want = 423
        if want in (403, 201, 204) and m.locked(dst) and not use_token \
                and src != dst and dst not in ancestors(src):
            want = 423
        if overwrite == "F" and m.kind(dst) is not None \
                and want in (201, 204):
            want = 412
        assert st_ == want, (
            f"MOVE {src} -> {dst} ow={overwrite} token={use_token}: "
            f"{st_} != model {want} (dst kind {m.kind(dst)}, "
            f"src locked={m.locked(src)}, dst locked={m.locked(dst)})")
        if st_ in (201, 204):
            m.apply_move(src, dst)

    @rule(path=lock_path_strategy())
    def step_lock(self, path):
        # File/lock-null targets only: collection locks are deep
        # (they block writes beneath the collection) and are
        # excluded from this model. The strategy draws from a
        # fixed candidate set, never from model state, so replay
        # draw counts stay consistent (Hypothesis requires
        # generation to be a pure function of the draw stream).
        # A collection candidate is a pure no-op step below.
        m = self.model
        if m.kind(path) == "dir":
            return
        # A locked COLLECTION ancestor gates LOCK beneath it
        # with 423 (deep lock; probed). A locked file/lock-null
        # ancestor used as parent answers the parent-kind 404
        # via m.lock() below.
        if any(m.locked(a) and a in m.dirs for a in ancestors(path)):
            want = 423
        else:
            want = m.lock(path)
        st_, data = self.req("LOCK", path, LOCK_BODY,
                             {"Content-Type": "application/xml"})
        assert st_ == want, f"LOCK {path}: {st_} != model {want}"
        if st_ in (200, 201):
            tok = token_of(data)
            assert tok, f"LOCK {path} gave no token in body"
            m.apply_lock(path, tok, created=(st_ == 201))

    @rule(path=path_strategy())
    def step_unlock(self, path):
        m = self.model
        tok = m.locks.get(path)
        if tok:
            st_, _ = self.req("UNLOCK", path, None,
                              {"Lock-Token": f"<opaquelocktoken:{tok}>"})
            assert st_ == 204, f"UNLOCK {path}: {st_} != 204"
            m.apply_unlock(path)
        else:
            st_, _ = self.req("UNLOCK", path, None,
                              {"Lock-Token": "<opaquelocktoken:deadbeef>"})
            assert st_ == 400, f"UNLOCK unlocked {path}: {st_} != 400"

    @invariant()
    def tree_matches_model(self):
        self.check_tree()


# One server per adapter run; DavMachine.__init__ wipes its
# store per case (see the DavMachine docstring).
_CURRENT = [None]


def check_adapter(name):
    phase_names = [p.strip() for p in
                   os.environ.get("PROP_PHASES", "generate").split(",")
                   if p.strip()]
    phase_map = {"generate": Phase.generate, "shrink": Phase.shrink,
                 "explicit": Phase.explicit}
    try:
        phases = [phase_map[p] for p in phase_names]
    except KeyError as e:
        print(f"unknown PROP_PHASES entry {e}", file=sys.stderr)
        return 1
    print(f"adapter: {name} (seed={SEED} sequences={MAX_EXAMPLES} "
          f"steps<={MAX_STEPS} phases={','.join(phase_names)})")
    machine_settings = settings(
        max_examples=MAX_EXAMPLES, stateful_step_count=MAX_STEPS,
        database=None, deadline=None, derandomize=False, phases=phases)
    with Server(name) as srv:
        if not srv.ok:
            # Startup under load is occasionally slow; one
            # restart on a fresh port before declaring failure.
            srv.wipe_store()
        if not srv.ok:
            print(f"  [FAIL] {name} starts", file=sys.stderr)
            return 1
        _CURRENT[0] = srv
        try:
            seed(SEED)(lambda: run_state_machine_as_test(
                DavMachine, settings=machine_settings))()
        except Exception:
            srv.keep = True
            raise
        finally:
            _CURRENT[0] = None
    print(f"  [ok] {name} state-model property")
    return 0


def main():
    rc = 0
    for name in ADAPTERS:
        try:
            rc |= check_adapter(name)
        except Exception as e:
            print(f"  [FAIL] {name} state-model property: {e}",
                  file=sys.stderr)
            rc = 1
    if rc:
        print("STATE-MODEL PROPERTY FAILED")
        return 1
    print("STATE-MODEL PROPERTY OK: drawn operation sequences "
          "match the model filesystem on both adapters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
