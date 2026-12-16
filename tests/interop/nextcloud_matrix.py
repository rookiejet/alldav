#!/usr/bin/env python3
"""Scripted Nextcloud-client matrix (DESIGN Sec. 14 gate).

Drives the Tier-1 client contract over real HTTP against both
adapters (standalone and h2o), mimicking the request shapes the
desktop/Android clients use:


  1. PROPFIND files/{user} Depth 1 - oc:id/oc:size/oc:etag/
     oc:permissions/oc:checksums on members, oc:quota on the root.
  2. PUT with X-OC-MTime + OC-Checksum + X-Hash: all - accepted
     echoes, X-Hash-* answers, OC-FileId.
  3. GET returns OC-Checksum + OC-FileId headers.
  4. Chunking v2: MKCOL uploads session, out-of-order chunk PUTs,
     MOVE .file with X-Hash - assembled bytes check.
  5. MOVE preserves oc:id; COPY regenerates it.

Run: python3 tests/interop/nextcloud_matrix.py
Requires: build/alldavd-standalone and build/alldavd-h2o.
Exit 0 iff every check passes on both adapters.
"""
import http.client
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
NC = "/remote.php/dav"
USER = "alice"
PORTS = {"standalone": 18791, "h2o": 18792}
FAILS = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def req(port, method, path, body=None, headers=None, timeout=15):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


def wait_port(port, proc, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early rc={proc.returncode}")
        try:
            st, _, _ = req(port, "PROPFIND", "/", timeout=2)
            if st in (207, 200, 401, 403):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port {port} never became ready")


def prop_text(body, local):
    import re

    m = re.search(rf"<[^>]*:{local}[ >](.*?)</[^>]*:{local}>", body, re.S)
    if not m:
        m = re.search(rf"<[^>]*:{local}/>", body)
        return None
    return m.group(1)


def run_adapter(label, binary, port, workdir):
    root = os.path.join(workdir, label + "-root")
    os.makedirs(root)
    if label == "standalone":
        argv = [binary, root, str(port)]
        env = dict(os.environ, ALLDAV_NEXTCLOUD="1", ALLDAV_NC_USER=USER)
    else:
        cfg = os.path.join(workdir, label + ".ini")
        with open(cfg, "w") as f:
            f.write(
                "[server]\n"
                f"host = 127.0.0.1\nport = {port}\nworkers = 1\n"
                f"[storage]\nroot = {root}\n"
                "[dav]\nmount = /\n"
                "[nextcloud]\nenabled = yes\nuser = alice\n"
                "[log]\nlevel = error\n"
            )
        argv = [binary, cfg]
        env = dict(os.environ)
    logpath = os.path.join(workdir, label + ".log")
    with open(logpath, "wb") as log:
        proc = subprocess.Popen(
            argv, stdout=log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, start_new_session=True, env=env,
        )
    try:
        wait_port(port, proc)
        p = f"{label}: nc-files"
        # 1. Depth-1 PROPFIND of the user root shape (empty tree ok)
        st, hd, body = req(port, "PROPFIND", f"{NC}/files/{USER}/",
                           headers={"Depth": "1"})
        check(st == 207, f"{p} PROPFIND files root -> 207 (got {st})")
        text = body.decode("utf-8", "replace")
        check("quota" in text, f"{p} oc:quota present on root")
        check("RGDNVWCK" in text, f"{p} oc:permissions RGDNVWCK on root")
        # 2. PUT with checksum + hashes
        st, hd, body = req(
            port, "PUT", f"{NC}/files/{USER}/hello.txt", b"hello",
            {"X-OC-MTime": "1700000000",
             "OC-Checksum": "md5:5d41402abc4b2a76b9719d911017c592",
             "X-Hash": "all"},
        )
        check(st in (201, 204), f"{p} PUT hello.txt -> 201/204 (got {st})")
        check(hd.get("x-oc-mtime") == "accepted", f"{p} X-OC-MTime accepted")
        check(hd.get("oc-fileid"), f"{p} OC-FileId present")
        check(hd.get("x-hash-md5") == "5d41402abc4b2a76b9719d911017c592",
              f"{p} X-Hash-MD5 correct")
        check(bool(hd.get("x-hash-sha1")) and bool(hd.get("x-hash-sha256")),
              f"{p} X-Hash-SHA1/SHA256 present")
        file_id = hd.get("oc-fileid", "")
        # 3. GET echoes stored checksum + id
        st, hd, body = req(port, "GET", f"{NC}/files/{USER}/hello.txt")
        check(st == 200 and body == b"hello", f"{p} GET hello.txt content")
        check(hd.get("oc-checksum") == "md5:5d41402abc4b2a76b9719d911017c592",
              f"{p} GET OC-Checksum header")
        check(hd.get("oc-fileid") == file_id, f"{p} GET OC-FileId stable")
        # PROPFIND member props
        st, hd, body = req(port, "PROPFIND", f"{NC}/files/{USER}/hello.txt",
                           headers={"Depth": "0"})
        text = body.decode("utf-8", "replace")
        check("MD5:5D41402ABC4B2A76B9719D911017C592" in text
              or "MD5:5d41402abc4b2a76b9719d911017c592" in text,
              f"{p} oc:checksums on member")
        check(prop_text(text, "size") == "5", f"{p} oc:size == 5 (got {prop_text(text, 'size')})")
        # etag parity: oc:etag == D:getetag minus quotes (or equal)
        getetag = prop_text(text, "getetag")
        ocetag = prop_text(text, "etag")
        check(getetag is not None and ocetag is not None
              and (ocetag == getetag or ocetag == getetag.strip('"')),
              f"{p} oc:etag parity (oc={ocetag!r} getetag={getetag!r})")
        # 4. chunking v2 out of order
        sess = f"{NC}/uploads/{USER}/matrix1"
        st, hd, body = req(port, "MKCOL", sess,
                           headers={"Destination": f"http://127.0.0.1:{port}{NC}/files/{USER}/big.bin",
                                    "OC-Total-Length": "10"})
        check(st == 201, f"{p} chunk MKCOL -> 201 (got {st})")
        st, _, _ = req(port, "PUT", f"{sess}/2", b"world")
        check(st == 201, f"{p} chunk 2 PUT -> 201 (got {st})")
        st, _, _ = req(port, "PUT", f"{sess}/1", b"hello")
        check(st == 201, f"{p} chunk 1 PUT -> 201 (got {st})")
        st, hd, _ = req(port, "MOVE", f"{sess}/.file",
                        headers={"Destination": f"http://127.0.0.1:{port}{NC}/files/{USER}/big.bin",
                                 "X-Hash": "md5"})
        check(st in (201, 204), f"{p} chunk MOVE .file -> 201/204 (got {st})")
        chunk_id = hd.get("oc-fileid", "")
        st, _, body = req(port, "GET", f"{NC}/files/{USER}/big.bin")
        check(st == 200 and body == b"helloworld", f"{p} assembled content helloworld")
        # session gone
        st, _, _ = req(port, "PROPFIND", sess, headers={"Depth": "0"})
        check(st == 404, f"{p} session gone after assembly (got {st})")
        # 5. MOVE keeps id, COPY mints new
        st, hd, _ = req(port, "MOVE", f"{NC}/files/{USER}/hello.txt",
                        headers={"Destination": f"http://127.0.0.1:{port}{NC}/files/{USER}/moved.txt"})
        check(st in (201, 204), f"{p} MOVE -> 201/204 (got {st})")
        check(hd.get("oc-fileid") == file_id, f"{p} MOVE preserves OC-FileId header")
        st, hd, _ = req(port, "COPY", f"{NC}/files/{USER}/moved.txt",
                        headers={"Destination": f"http://127.0.0.1:{port}{NC}/files/{USER}/copied.txt"})
        check(st in (201, 204), f"{p} COPY -> 201/204 (got {st})")
        check(hd.get("oc-fileid") not in (None, "", file_id),
              f"{p} COPY mints fresh OC-FileId (got {hd.get('oc-fileid')!r})")
        check(bool(chunk_id), f"{p} chunk assembly set OC-FileId")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    # Gate runs use the build-clang tree (see gate.sh); manual dev
    # setups keep the plain build/ tree.
    bindir = "build-clang" if os.path.exists(
        os.path.join(ROOT, "build-clang", "alldavd-standalone")) else "build"
    standalone = os.path.join(ROOT, bindir, "alldavd-standalone")
    # alldavd-h2o is the argv-style harness binary (root/port args);
    # the production config-driven daemon (nextcloud section) is
    # the sibling alldavd binary.
    h2o_bin = os.path.join(ROOT, bindir, "alldavd")
    for b in (standalone, h2o_bin):
        if not os.path.exists(b):
            print(f"missing {b}; build first", file=sys.stderr)
            return 2
    # Workdir under build/ (git-ignored), not /tmp: in sandboxed
    # runners /tmp may not persist across server lifetimes.
    os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="alldav-nc-matrix-", dir=os.path.join(ROOT, "build"))
    try:
        run_adapter("standalone", standalone, PORTS["standalone"], workdir)
        run_adapter("h2o", h2o_bin, PORTS["h2o"], workdir)
    finally:
        if FAILS:
            print(f"workdir kept for inspection: {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    if FAILS:
        print(f"NEXTCLOUD MATRIX FAILED: {len(FAILS)} check(s)")
        return 1
    print("NEXTCLOUD MATRIX OK: Tier-1 contract holds on both adapters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
