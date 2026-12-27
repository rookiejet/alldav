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
  6. Bulk upload: POST /bulk multipart/related - per-file JSON
     replies, mtime, md5/original-checksum enforcement, GET parity.
  7. Comments: POST JSON -> 201 + Content-Location, REPORT
     filter-comments (207, newest first), PROPFIND collection/node,
     PROPPATCH readMarker/message, DELETE author rules, 415/400s.
  8. Client discovery: /.well-known/nextcloud 301 -> DAV mount,
     /.well-known/caldav|carddav 307 -> mount root (RFC 6764),
     /status.php JSON (anon), /ocs/v{1,2}.php/cloud/capabilities
     JSON (Accept) and XML (default) with the dav capability block,
     /ocs/v1.php/cloud/user identity document (the real client's
     post-login fetch) and the plural cloud/users/{id} form
     (iOS per-session fetch, self-scoped); missing
     OCS-APIRequest -> 412; discovery POST -> 405.
  9. Trashbin: files DELETE -> trash (gone from files area),
     trashbin PROPFIND props (filename / original-location /
     deletion-time), MOVE restore with oc:id preserved,
     permanent DELETE of an item, DELETE collection empties,
     root refused.
 10. Versions: overwrite PUT snapshots the previous bytes under
     the file's oc:id, versions PROPFIND advertises the rev,
     GET downloads the snapshot, MOVE restore brings the bytes
     back (and snapshots the current), unknown rev 404.
 11. Public links: OCS shareType=3 mint/list/get/update/delete
     (gated, 400 on bad params), anonymous /public.php mount
     confined to the grant root (read-only 403 on writes,
     read-write PUT lands), unknown token 404; caps advertise
     files_sharing.public only when configured.
 12. Login flow v2: POST /index.php/login/v2 init JSON, pending
     poll 404, browser grant page, form grant mints an app
     password, consuming poll (form token and ?token= query)
     returns credentials exactly once.
 13. DASL SEARCH: arbiter media query (image/video LIKE + date
     range + orderby + limit) with oc:/nc: props in the 200
     propstat, nc:upload_time rendering, header pagination
     true->false, empty-result 207, cross-user scope refused.
     Unified search (OCS): providers list (files only), files
     filename search with cursor pagination, empty-term 400,
     known-provider empty shapes, unknown-provider 500/996,
     anonymous 401.
     Previews: /index.php/core/preview by fileId and the
     preview.png file= form, JPEG decode through the helper,
     ETag/Cache-Control, If-None-Match 304, HEAD, stock error
     shapes (400/404/405).
 14. Per-user files mode (the production default): a second
     adapter run per binary with per_user_files on, two basic-auth
     users, asserting delegate isolation over HTTP, strict
     files/{user} binding, and arbiter SEARCH scoping.

Run: python3 tests/interop/nextcloud_matrix.py
Requires: build/alldavd-standalone and build/alldavd-h2o.
Exit 0 iff every check passes on both adapters.
"""
import hashlib
import http.client
import re as _re
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
NC = "/remote.php/dav"
USER = "alice"
PORTS = {"standalone": 18791, "h2o": 18792}
FAILS = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def req(port, method, path, body=None, headers=None, timeout=15, auth=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = dict(headers or {})
    if auth:
        import base64 as _b64
        hdrs["Authorization"] = "Basic " + _b64.b64encode(
            auth.encode()).decode()
    try:
        conn.request(method, path, body=body, headers=hdrs)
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


def bulk_body(parts, boundary="NCBULKBOUNDARY"):
    """Build a multipart/related body like Qt's QHttpMultiPart does:
    CRLF framing, per-part raw headers, Content-Length framing."""
    out = bytearray()
    for headers, data in parts:
        out += f"--{boundary}\r\n".encode()
        for k, v in headers:
            out += f"{k}: {v}\r\n".encode()
        out += b"\r\n"
        out += data
        out += b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return bytes(out)


def bulk_req(port, parts, boundary="NCBULKBOUNDARY"):
    return req(port, "POST", f"{NC}/bulk", bulk_body(parts, boundary),
               {"Content-Type": f"multipart/related; boundary={boundary}"})


# Tiny 64x48 1s H.264 MP4 for the video-poster preview case
# (same bytes as the helper smoke fixture; moov at end).
MP4_B64 = (
    "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yYXZjMW1wNDEAAAAIZnJlZQAAA1RtZGF0AAACoAYF//+c"
    "3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2NSAtIEguMjY0L01QRUctNCBBVkMgY29kZWMg"
    "LSBDb3B5bGVmdCAyMDAzLTIwMjUgLSBodHRwOi8vd3d3LnZpZGVvbGFuLm9yZy94MjY0Lmh0bWwg"
    "LSBvcHRpb25zOiBjYWJhYz0xIHJlZj0zIGRlYmxvY2s9MTowOjAgYW5hbHlzZT0weDM6MHgxMTMg"
    "bWU9aGV4IHN1Ym1lPTcgcHN5PTEgcHN5X3JkPTEuMDA6MC4wMCBtaXhlZF9yZWY9MSBtZV9yYW5n"
    "ZT0xNiBjaHJvbWFfbWU9MSB0cmVsbGlzPTEgOHg4ZGN0PTEgY3FtPTAgZGVhZHpvbmU9MjEsMTEg"
    "ZmFzdF9wc2tpcD0xIGNocm9tYV9xcF9vZmZzZXQ9LTIgdGhyZWFkcz0xIGxvb2thaGVhZF90aHJl"
    "YWRzPTEgc2xpY2VkX3RocmVhZHM9MCBucj0wIGRlY2ltYXRlPTEgaW50ZXJsYWNlZD0wIGJsdXJh"
    "eV9jb21wYXQ9MCBjb25zdHJhaW5lZF9pbnRyYT0wIGJmcmFtZXM9MyBiX3B5cmFtaWQ9MiBiX2Fk"
    "YXB0PTEgYl9iaWFzPTAgZGlyZWN0PTEgd2VpZ2h0Yj0xIG9wZW5fZ29wPTAgd2VpZ2h0cD0yIGtl"
    "eWludD0yNTAga2V5aW50X21pbj0xMCBzY2VuZWN1dD00MCBpbnRyYV9yZWZyZXNoPTAgcmNfbG9v"
    "a2FoZWFkPTQwIHJjPWNyZiBtYnRyZWU9MSBjcmY9MjMuMCBxY29tcD0wLjYwIHFwbWluPTAgcXBt"
    "YXg9NjkgcXBzdGVwPTQgaXBfcmF0aW89MS40MCBhcT0xOjEuMDAAgAAAACRliIQAEf/+5+P8Cmsr"
    "EcS/TVAozem13Ki6Nce2KM2pLx924T8AAAAKQZokbEEP/qpysAAAAAhBnkJ4h38K+QAAAAgBnmF0"
    "Q38N6AAAAAgBnmNqQ38N6QAAABBBmmhJqEFomUwId//+qdOhAAAACkGehkURLDv/CvkAAAAIAZ6l"
    "dEN/DekAAAAIAZ6nakN/DegAAAAQQZqpSahBbJlMCG///qfuQAAAA7Jtb292AAAAbG12aGQAAAAA"
    "AAAAAAAAAAAAAAPoAAAD6AABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAA"
    "AAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAC3HRyYWsAAABcdGtoZAAA"
    "AAMAAAAAAAAAAAAAAAEAAAAAAAAD6AAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEA"
    "AAAAAAAAAAAAAAAAAEAAAAAAQAAAADAAAAAAACRlZHRzAAAAHGVsc3QAAAAAAAAAAQAAA+gAAAgA"
    "AAEAAAAAAlRtZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAACgAAAAoAFXEAAAAAAAtaGRscgAAAAAA"
    "AAAAdmlkZQAAAAAAAAAAAAAAAFZpZGVvSGFuZGxlcgAAAAH/bWluZgAAABR2bWhkAAAAAQAAAAAA"
    "AAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADHVybCAAAAABAAABv3N0YmwAAAC/c3RzZAAA"
    "AAAAAAABAAAAr2F2YzEAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAQAAwAEgAAABIAAAAAAAAAAEV"
    "TGF2YzYwLjMxLjEwMiBsaWJ4MjY0AAAAAAAAAAAAAAAY//8AAAA1YXZjQwFkAAr/4QAYZ2QACqzZ"
    "RHsBEAAAAwAQAAADAUDxIllgAQAGaOvjyyLA/fj4AAAAABBwYXNwAAAAAQAAAAEAAAAUYnRydAAA"
    "AAAAABpgAAAaYAAAABhzdHRzAAAAAAAAAAEAAAAKAAAEAAAAABRzdHNzAAAAAAAAAAEAAAABAAAA"
    "YGN0dHMAAAAAAAAACgAAAAEAAAgAAAAAAQAAFAAAAAABAAAIAAAAAAEAAAAAAAAAAQAABAAAAAAB"
    "AAAUAAAAAAEAAAgAAAAAAQAAAAAAAAABAAAEAAAAAAEAAAgAAAAAHHN0c2MAAAAAAAAAAQAAAAEA"
    "AAAKAAAAAQAAADxzdHN6AAAAAAAAAAAAAAAKAAACzAAAAA4AAAAMAAAADAAAAAwAAAAUAAAADgAA"
    "AAwAAAAMAAAAFAAAABRzdGNvAAAAAAAAAAEAAAAwAAAAYnVkdGEAAABabWV0YQAAAAAAAAAhaGRs"
    "cgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAtaWxzdAAAACWpdG9vAAAAHWRhdGEAAAABAAAA"
    "AExhdmY2MC4xNi4xMDE="
)

def run_adapter(label, binary, port, workdir):
    root = os.path.join(workdir, label + "-root")
    os.makedirs(root)
    links_dir = os.path.join(workdir, label + "-links")
    os.makedirs(links_dir)
    lf_dir = os.path.join(workdir, label + "-loginflow")
    ap_dir = os.path.join(workdir, label + "-app_password")
    if label == "standalone":
        argv = [binary, root, str(port)]
        env = dict(os.environ, ALLDAV_NEXTCLOUD="1", ALLDAV_NC_USER=USER,
                   ALLDAV_NC_PUBLIC_LINKS_DIR=links_dir,
                   ALLDAV_NC_LOGIN_FLOW_DIR=lf_dir,
                   ALLDAV_NC_APP_PASSWORDS_DIR=ap_dir,
                   ALLDAV_NC_LOGIN_FLOW_USER=USER,
                   ALLDAV_NC_LOGIN_FLOW_PASS="hunter2")
        _ff = shutil.which("ffmpeg")
        if _ff:
            env["ALLDAV_NC_PREVIEW_FFMPEG"] = _ff
    else:
        cfg = os.path.join(workdir, label + ".ini")
        with open(cfg, "w") as f:
            f.write(
                "[server]\n"
                f"host = 127.0.0.1\nport = {port}\nworkers = 1\n"
                f"[storage]\nroot = {root}\nper_user_files = no\n"
                "[dav]\nmount = /\n"
                "[nextcloud]\nenabled = yes\nuser = alice\n"
                f"public_links_dir = {links_dir}\n"
                f"login_flow_dir = {lf_dir}\n"
                + (f"preview_ffmpeg = {shutil.which('ffmpeg')}\n" if shutil.which("ffmpeg") else "")
                + "[auth_app_password]\n"
                f"store_dir = {ap_dir}\n"
                "[log]\nlevel = error\n"
            )
        argv = [binary, cfg]
        env = dict(os.environ, ALLDAV_NC_LOGIN_FLOW_USER=USER,
                   ALLDAV_NC_LOGIN_FLOW_PASS="hunter2")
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
        check(hd.get("oc-checksum") == "MD5:5d41402abc4b2a76b9719d911017c592",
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
        # 6. bulk upload
        data1 = b"bulk one"
        data2 = b"bulk two!"
        md5_1 = hashlib.md5(data1).hexdigest()
        md5_2 = hashlib.md5(data2).hexdigest()
        st, hd, body = bulk_req(port, [
            ([("X-File-Path", f"{NC}/files/{USER}/bulk/sub dir/one.txt"),
              ("X-File-Mtime", "1700000000"),
              ("X-File-MD5", md5_1),
              ("Content-Length", str(len(data1))),
              ("Content-Type", "application/octet-stream")], data1),
            ([("X-File-Path", f"{NC}/files/{USER}/bulk/two.txt"),
              ("OC-Checksum", f"md5:{md5_2}"),
              ("Content-Length", str(len(data2)))], data2),
            ([("X-File-Path", f"{NC}/files/{USER}/bulk/bad.txt"),
              ("X-File-MD5", "0" * 32),
              ("Content-Length", str(len(data1)))], data1),
        ])
        check(st == 200, f"{p} bulk POST -> 200 (got {st})")
        try:
            reply = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            reply = {}
        if not reply and hd.get("content-encoding", "").lower() == "gzip":
            import gzip as _gz

            try:
                reply = json.loads(_gz.decompress(body).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, OSError):
                reply = {}
        k1 = f"{NC}/files/{USER}/bulk/sub dir/one.txt"
        k2 = f"{NC}/files/{USER}/bulk/two.txt"
        k3 = f"{NC}/files/{USER}/bulk/bad.txt"
        row1 = reply.get(k1, {})
        row2 = reply.get(k2, {})
        row3 = reply.get(k3, {})
        check(row1.get("error") is False, f"{p} bulk row1 error:false (got {row1!r})")
        check(bool(row1.get("etag")), f"{p} bulk row1 etag present")
        check(bool(row1.get("fileid")), f"{p} bulk row1 fileid present")
        check(row1.get("permissions") == "RGDNVW", f"{p} bulk row1 permissions")
        check(row1.get("X-OC-MTime") == "accepted", f"{p} bulk row1 X-OC-MTime accepted")
        check(row2.get("error") is False, f"{p} bulk row2 (OC-Checksum) ok (got {row2!r})")
        check(row3.get("error") is True and "mismatch" in str(row3.get("message", "")),
              f"{p} bulk row3 md5 mismatch error (got {row3!r})")
        st, hd, body = req(port, "GET", f"{NC}/files/{USER}/bulk/sub%20dir/one.txt")
        check(st == 200 and body == data1,
              f"{p} bulk file1 GET content (got {st} {len(body)} bytes)")
        st, hd, body = req(port, "GET", f"{NC}/files/{USER}/bulk/two.txt")
        check(st == 200 and body == data2, f"{p} bulk file2 GET content (got {st})")
        check(hd.get("oc-checksum") == f"MD5:{md5_2}",
              f"{p} bulk file2 stored OC-Checksum (got {hd.get('oc-checksum')!r})")
        st, _, _ = req(port, "GET", f"{NC}/files/{USER}/bulk/bad.txt")
        check(st == 404, f"{p} bulk bad file not stored (got {st})")
        # truncated second part -> 400 with first row present
        trunc = bulk_body([
            ([("X-File-Path", f"{NC}/files/{USER}/bulk/ok.txt"),
              ("X-File-MD5", hashlib.md5(b"ok").hexdigest()),
              ("Content-Length", "2")], b"ok"),
            ([("X-File-Path", f"{NC}/files/{USER}/bulk/ok2.txt"),
              ("X-File-MD5", hashlib.md5(b"ok2").hexdigest()),
              ("Content-Length", "3")], b"ok2"),
        ])[:-10]
        st, hd, body = req(port, "POST", f"{NC}/bulk", trunc,
                           {"Content-Type": "multipart/related; boundary=NCBULKBOUNDARY"})
        check(st == 400, f"{p} bulk truncated -> 400 (got {st})")
        raw = body
        if hd.get("content-encoding", "").lower() == "gzip":
            import gzip as _gz2

            try:
                raw = _gz2.decompress(body)
            except OSError:
                raw = body
        check(b"ok.txt" in raw and b'"error":false' in raw,
              f"{p} bulk truncated keeps first row")
        st, hd, _ = req(port, "GET", f"{NC}/bulk")
        check(st == 405, f"{p} bulk GET -> 405 (got {st})")
        # 7. comments (keyed by the assembled file's OC-FileId)
        cmnt = f"{NC}/comments/files/{chunk_id}"
        cbody = json.dumps({"actorType": "users", "verb": "comment",
                            "message": "matrix first note"}).encode()
        st, hd2, _ = req(port, "POST", cmnt, cbody,
                         {"Content-Type": "application/json"})
        check(st == 201, f"{p} comment POST -> 201 (got {st})")
        loc = hd2.get("content-location", "")
        check(loc.endswith("/1"), f"{p} comment Content-Location /1 (got {loc!r})")
        cbody2 = json.dumps({"actorType": "users", "verb": "comment",
                             "message": "second <note>"}).encode()
        st, hd2, _ = req(port, "POST", cmnt, cbody2,
                         {"Content-Type": "application/json; charset=utf-8"})
        check(st == 201 and hd2.get("content-location", "").endswith("/2"),
              f"{p} comment POST 2 -> 201 /2 (got {st})")
        rep = ("<?xml version=\"1.0\"?>"
               "<oc:filter-comments xmlns:D=\"DAV:\" "
               "xmlns:oc=\"http://owncloud.org/ns\">"
               "<oc:limit>5</oc:limit><oc:offset>0</oc:offset>"
               "</oc:filter-comments>").encode()
        st, hd2, body = req(port, "REPORT", cmnt, rep,
                            {"Content-Type": "text/xml"})
        raw = body
        if hd2.get("content-encoding", "").lower() == "gzip":
            import gzip as _gz3

            try:
                raw = _gz3.decompress(body)
            except OSError:
                raw = body
        text = raw.decode("utf-8", "replace")
        check(st == 207, f"{p} comment REPORT -> 207 (got {st})")
        check("second &lt;note&gt;" in text and "matrix first note" in text,
              f"{p} comment REPORT bodies (escaped)")
        idx2 = text.find("second")
        idx1 = text.find("matrix first note")
        check(0 <= idx2 < idx1, f"{p} comment REPORT newest first")
        check("objectId" in text, f"{p} comment REPORT objectId present")
        check("GMT" in text, f"{p} comment REPORT creationDateTime RFC7231")
        # PROPFIND collection lists the comments
        st, hd2, body = req(port, "PROPFIND", cmnt, headers={"Depth": "1"})
        text = body.decode("utf-8", "replace") if hd2.get(
            "content-encoding", "").lower() != "gzip" else ""
        check(st == 207 and "matrix first note" in text,
              f"{p} comment PROPFIND collection -> 207 with children (got {st})")
        # PROPFIND one node
        st, hd2, body = req(port, "PROPFIND", f"{cmnt}/1", headers={"Depth": "0"})
        text = body.decode("utf-8", "replace") if hd2.get(
            "content-encoding", "").lower() != "gzip" else ""
        check(st == 207 and "matrix first note" in text,
              f"{p} comment PROPFIND node -> 207 (got {st})")
        # PROPPATCH readMarker on the collection
        pp_marker = ("<?xml version=\"1.0\"?>"
                     "<D:propertyupdate xmlns:D=\"DAV:\" "
                     "xmlns:oc=\"http://owncloud.org/ns\">"
                     "<D:set><D:prop><oc:readMarker>2026-12-19 00:00:00"
                     "</oc:readMarker></D:prop></D:set></D:propertyupdate>").encode()
        st, hd2, body = req(port, "PROPPATCH", cmnt, pp_marker,
                            {"Content-Type": "text/xml"})
        text = body.decode("utf-8", "replace") if hd2.get(
            "content-encoding", "").lower() != "gzip" else ""
        check(st == 207 and "HTTP/1.1 200" in text,
              f"{p} comment PROPPATCH readMarker -> 207/200 (got {st})")
        # PROPPATCH message as the author
        pp_msg = ("<?xml version=\"1.0\"?>"
                  "<D:propertyupdate xmlns:D=\"DAV:\" "
                  "xmlns:oc=\"http://owncloud.org/ns\">"
                  "<D:set><D:prop><oc:message>edited by matrix</oc:message>"
                  "</D:prop></D:set></D:propertyupdate>").encode()
        st, hd2, body = req(port, "PROPPATCH", f"{cmnt}/1", pp_msg,
                            {"Content-Type": "text/xml"})
        text = body.decode("utf-8", "replace") if hd2.get(
            "content-encoding", "").lower() != "gzip" else ""
        check(st == 207 and "HTTP/1.1 200" in text,
              f"{p} comment PROPPATCH message -> 207/200 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{cmnt}/1", headers={"Depth": "0"})
        text = body.decode("utf-8", "replace") if hd2.get(
            "content-encoding", "").lower() != "gzip" else ""
        check("edited by matrix" in text, f"{p} comment edit persisted")
        # DELETE the second comment (author), then it is gone
        st, hd2, _ = req(port, "DELETE", f"{cmnt}/2")
        check(st == 204, f"{p} comment DELETE -> 204 (got {st})")
        st, hd2, _ = req(port, "PROPFIND", f"{cmnt}/2", headers={"Depth": "0"})
        check(st == 404, f"{p} deleted comment PROPFIND -> 404 (got {st})")
        # negatives: wrong media type, bad actor, unknown report
        st, hd2, _ = req(port, "POST", cmnt, b"hello",
                         {"Content-Type": "text/plain"})
        check(st == 415, f"{p} comment POST text/plain -> 415 (got {st})")
        bad_actor = json.dumps({"actorType": "robots", "verb": "comment",
                                "message": "x"}).encode()
        st, hd2, _ = req(port, "POST", cmnt, bad_actor,
                         {"Content-Type": "application/json"})
        check(st == 400, f"{p} comment POST robots actor -> 400 (got {st})")
        st, hd2, _ = req(port, "REPORT", f"{cmnt}/1", rep,
                         {"Content-Type": "text/xml"})
        check(st == 405, f"{p} comment REPORT on node -> 405 (got {st})")
        # 8. client discovery (anonymous: no credentials sent)
        p = f"{label}: nc-discovery"
        # nothing in the matrix runs with credentials, so these
        # requests are anonymous by construction on both adapters
        st, hd2, body = req(port, "GET", "/status.php")
        check(st == 200, f"{p} GET /status.php -> 200 (got {st})")
        try:
            status_doc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            status_doc = {}
        check(status_doc.get("installed") is True,
              f"{p} status installed:true (got {status_doc!r})")
        check(status_doc.get("maintenance") is False, f"{p} status maintenance:false")
        check(status_doc.get("needsDbUpgrade") is False, f"{p} status needsDbUpgrade:false")
        check(status_doc.get("version") == "33.0.0",
              f"{p} status version 33.0.0 (got {status_doc.get('version')!r})")
        check(status_doc.get("productname") == "alldav",
              f"{p} status productname alldav (got {status_doc.get('productname')!r})")
        check(hd2.get("access-control-allow-origin") == "*",
              f"{p} status CORS header")
        # well-known redirect (absolute on standalone, root-relative
        # on h2o: both name the DAV mount root)
        st, hd2, _ = req(port, "GET", "/.well-known/nextcloud")
        loc = hd2.get("location", "")
        check(st == 301, f"{p} GET /.well-known/nextcloud -> 301 (got {st})")
        check(loc.endswith("/remote.php/dav"), f"{p} well-known Location -> DAV mount (got {loc!r})")
        # CalDAV/CardDAV discovery (RFC 6764/5397): 307 to the DAV
        # mount root (root mount in this matrix, so Location "/"),
        # method-preserving (PROPFIND too) and slash-tolerant.
        for name in ("caldav", "carddav"):
            st, hd2, _ = req(port, "GET", f"/.well-known/{name}")
            loc = hd2.get("location", "")
            check(st == 307, f"{p} GET /.well-known/{name} -> 307 (got {st})")
            check(loc == "/", f"{p} well-known/{name} Location -> mount root (got {loc!r})")
            st, hd2, _ = req(port, "PROPFIND", f"/.well-known/{name}/")
            loc = hd2.get("location", "")
            check(st == 307 and loc == "/",
                  f"{p} PROPFIND /.well-known/{name}/ -> 307 / (got {st} {loc!r})")
        # capabilities JSON via Accept (desktop JsonApiJob shape)
        st, hd2, body = req(port, "GET", "/ocs/v2.php/cloud/capabilities",
                            headers={"OCS-APIRequest": "true",
                                     "Accept": "application/json"})
        check(st == 200, f"{p} caps v2 JSON -> 200 (got {st})")
        try:
            caps = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            caps = {}
        ocs = caps.get("ocs", {})
        check(ocs.get("meta", {}).get("statuscode") == 200,
              f"{p} caps meta statuscode 200 on v2 (got {ocs.get('meta')!r})")
        data = ocs.get("data", {})
        dav_caps = data.get("capabilities", {}).get("dav", {})
        check(dav_caps.get("chunking") == "1.0",
              f"{p} caps dav.chunking 1.0 (got {dav_caps!r})")
        check(dav_caps.get("bulkupload") == "1.0", f"{p} caps dav.bulkupload 1.0")
        check(dav_caps.get("public_shares_chunking") is True,
              f"{p} caps dav.public_shares_chunking true")
        check(data.get("version", {}).get("string") == "33.0.0",
              f"{p} caps version string (got {data.get('version')!r})")
        check(data.get("capabilities", {}).get("core", {}).get("status", {}).get("installed") is True,
              f"{p} caps core.status installed:true")
        # files.comments backs the iOS Details sheet gates (with
        # files_sharing.api_enabled when configured, asserted in
        # the public-links section)
        check(data.get("capabilities", {}).get("files", {}).get("comments") is True,
              f"{p} caps files.comments true (got {data.get('capabilities', {}).get('files')!r})")

        # cloud/user: the identity document the real desktop
        # client fetches after login (JSON with Accept, XML else)
        st, hd2, body = req(port, "GET", "/ocs/v1.php/cloud/user",
                            headers={"OCS-APIRequest": "true",
                                     "Accept": "application/json"})
        check(st == 200, f"{p} cloud/user JSON -> 200 (got {st})")
        try:
            userdoc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            userdoc = {}
        udata = userdoc.get("ocs", {}).get("data", {})
        check(udata.get("id") == USER, f"{p} cloud/user id == {USER} (got {udata!r})")
        check(udata.get("displayname") == USER, f"{p} cloud/user displayname == {USER}")
        # v1 meta keeps the legacy 100; v2 mirrors the HTTP status.
        # The iOS client gates login on v2 meta.statuscode == 200,
        # so this distinction is what broke iOS logins before.
        check(userdoc.get("ocs", {}).get("meta", {}).get("statuscode") == 100,
              f"{p} cloud/user v1 meta statuscode 100")
        st, hd2, body = req(port, "GET", "/ocs/v2.php/cloud/user",
                            headers={"OCS-APIRequest": "true",
                                     "Accept": "application/json"})
        check(st == 200, f"{p} cloud/user v2 JSON -> 200 (got {st})")
        try:
            userdoc2 = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            userdoc2 = {}
        check(userdoc2.get("ocs", {}).get("meta", {}).get("statuscode") == 200,
              f"{p} cloud/user v2 meta statuscode 200")
        check(userdoc2.get("ocs", {}).get("data", {}).get("id") == USER,
              f"{p} cloud/user v2 id == {USER}")
        st, hd2, body = req(port, "GET", "/ocs/v1.php/cloud/user",
                            headers={"OCS-APIRequest": "true"})
        text = body.decode("utf-8", "replace")
        check(st == 200 and f"<id>{USER}</id>" in text,
              f"{p} cloud/user XML -> id (got {st})")
        st, hd2, _ = req(port, "GET", "/ocs/v1.php/cloud/user")
        check(st == 412, f"{p} cloud/user without OCS header -> 412 (got {st})")
        # plural form (the iOS client's per-session fetch): same
        # identity document, self-scoped only
        st, hd2, body = req(port, "GET", f"/ocs/v2.php/cloud/users/{USER}",
                            headers={"OCS-APIRequest": "true",
                                     "Accept": "application/json"})
        check(st == 200, f"{p} cloud/users/{{id}} v2 JSON -> 200 (got {st})")
        try:
            userdoc3 = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            userdoc3 = {}
        check(userdoc3.get("ocs", {}).get("data", {}).get("id") == USER,
              f"{p} cloud/users/{{id}} v2 id == {USER}")
        st, hd2, _ = req(port, "GET", "/ocs/v2.php/cloud/users/someone-else",
                         headers={"OCS-APIRequest": "true",
                                  "Accept": "application/json"})
        check(st == 404, f"{p} cloud/users/other -> 404 (got {st})")
        st, hd2, _ = req(port, "GET", "/ocs/v2.php/cloud/users",
                         headers={"OCS-APIRequest": "true"})
        check(st == 404, f"{p} cloud/users bare -> 404 (got {st})")
        # capabilities XML is the default without Accept/format
        st, hd2, body = req(port, "GET", "/ocs/v1.php/cloud/capabilities",
                            headers={"OCS-APIRequest": "true"})
        text = body.decode("utf-8", "replace")
        check(st == 200 and "<statuscode>100</statuscode>" in text,
              f"{p} caps v1 XML -> 200/100 (got {st})")
        check("<bulkupload>1.0</bulkupload>" in text, f"{p} caps v1 XML bulkupload")
        check("<string>33.0.0</string>" in text, f"{p} caps v1 XML version string")
        # missing OCS-APIRequest header -> 412 envelope
        st, hd2, _ = req(port, "GET", "/ocs/v2.php/cloud/capabilities")
        check(st == 412, f"{p} caps without OCS-APIRequest -> 412 (got {st})")
        # discovery documents are GET/HEAD only
        st, hd2, _ = req(port, "POST", "/status.php")
        check(st == 405, f"{p} POST /status.php -> 405 (got {st})")
        # 12. login flow v2: init -> pending poll -> browser grant
        # -> consuming poll returns a working app password once.
        p = f"{label}: nc-loginflow"
        ua = {"User-Agent": "Nextcloud-iOS/matrix"}
        st, hd2, body = req(port, "POST", "/index.php/login/v2", b"", ua)
        check(st == 200, f"{p} init POST -> 200 (got {st})")
        try:
            init_doc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            init_doc = {}
        poll_info = init_doc.get("poll", {})
        poll_token = poll_info.get("token", "")
        login_url = init_doc.get("login", "")
        check(len(poll_token) == 128, f"{p} init poll token len 128 (got {len(poll_token)})")
        check(str(poll_info.get("endpoint", "")).endswith("/index.php/login/v2/poll"),
              f"{p} init poll endpoint (got {poll_info.get('endpoint')!r})")
        check("/index.php/login/v2/flow/" in login_url,
              f"{p} init login URL names a flow (got {login_url!r})")
        # the login URL is absolute (scheme://host from the request
        # authority; the h2o adapter stamps it from req->authority
        # since h2o consumes the Host header out of band)
        check(login_url.startswith(f"http://127.0.0.1:{port}/index.php/login/v2/flow/"),
              f"{p} init login URL is absolute (got {login_url!r})")
        check(str(poll_info.get("endpoint", "")).startswith(f"http://127.0.0.1:{port}/"),
              f"{p} init poll endpoint is absolute (got {poll_info.get('endpoint')!r})")
        login_token = login_url.rsplit("/", 1)[-1] if login_url else ""
        check(len(login_token) == 128, f"{p} login token len 128 (got {len(login_token)})")
        # pending poll (desktop form shape) -> 404 []
        st, hd2, body = req(port, "POST", "/index.php/login/v2/poll",
                            urllib.parse.urlencode({"token": poll_token}).encode(), ua)
        check(st == 404 and body == b"[]",
              f"{p} pending poll -> 404 [] (got {st} {body!r})")
        # browser landing page names the grant form
        st, hd2, body = req(port, "GET", f"/index.php/login/v2/flow/{login_token}")
        check(st == 200 and b"<form" in body and b'name="password"' in body,
              f"{p} flow page -> 200 form (got {st})")
        # bad grant -> 401, flow stays pending
        st, hd2, body = req(port, "POST", f"/index.php/login/v2/flow/{login_token}/grant",
                            urllib.parse.urlencode(
                                {"user": USER, "password": "wrong"}).encode())
        check(st == 401, f"{p} bad grant -> 401 (got {st})")
        # good grant mints (standalone: ALLDAV_BASIC_* stub;
        # h2o: the same credentials via app-passwords/LDAP comp)
        st, hd2, body = req(port, "POST", f"/index.php/login/v2/flow/{login_token}/grant",
                            urllib.parse.urlencode(
                                {"user": USER, "password": "hunter2"}).encode())
        check(st == 200 and b"Access granted" in body,
              f"{p} good grant -> 200 (got {st})")
        # wrong-UA poll does not consume
        st, hd2, body = req(port, "POST", "/index.php/login/v2/poll",
                            urllib.parse.urlencode({"token": poll_token}).encode(),
                            {"User-Agent": "Other/1.0"})
        check(st == 404, f"{p} wrong-UA poll -> 404 (got {st})")
        # consuming poll via the iOS query shape returns credentials
        st, hd2, body = req(port, "POST",
                            f"/index.php/login/v2/poll?token={urllib.parse.quote(poll_token)}",
                            b"", ua)
        check(st == 200, f"{p} consume poll (?token=) -> 200 (got {st})")
        try:
            creds = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            creds = {}
        check(creds.get("loginName") == USER,
              f"{p} consume loginName == {USER} (got {creds!r})")
        check(bool(creds.get("server")), f"{p} consume server present (got {creds.get('server')!r})")
        app_pw = creds.get("appPassword", "")
        check(len(app_pw) == 43, f"{p} consume appPassword len 43 (got {len(app_pw)})")
        # second poll -> 404 (exactly once)
        st, hd2, body = req(port, "POST", "/index.php/login/v2/poll",
                            urllib.parse.urlencode({"token": poll_token}).encode(), ua)
        check(st == 404, f"{p} second poll -> 404 (got {st})")
        # the minted app password authenticates on DAV
        import base64 as _b64
        auth = "Basic " + _b64.b64encode(f"{USER}:{app_pw}".encode()).decode()
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/",
                            headers={"Depth": "1", "Authorization": auth})
        check(st == 207, f"{p} minted app password PROPFIND -> 207 (got {st})")
        # 9. trashbin: DELETE on the files mount moves to trash
        p = f"{label}: nc-trashbin"
        trash_root = f"{NC}/trashbin/{USER}"
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/junk.txt", b"junk-bytes")
        check(st in (201, 204), f"{p} seed PUT -> 201/204 (got {st})")
        # remember its oc:id for the restore round-trip check
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/junk.txt",
                            headers={"Depth": "0"})
        junk_id = ""
        text_id = body.decode("utf-8", "replace")
        import re as _re
        m = _re.search(r"<[^>]*:?id>([^<]+)</[^>]*:?id>", text_id)
        if m:
            junk_id = m.group(1)
        check(bool(junk_id), f"{p} junk.txt oc:id present (got {junk_id!r})")
        st, hd2, _ = req(port, "DELETE", f"{NC}/files/{USER}/junk.txt")
        check(st == 204, f"{p} files DELETE -> 204 (got {st})")
        st, hd2, _ = req(port, "GET", f"{NC}/files/{USER}/junk.txt")
        check(st == 404, f"{p} trashed file gone from files area (got {st})")
        # trash listing carries the three oc:trashbin-* props.
        # Upstream serves the items under the trash/ collection
        # beneath the bare trashbin root, so list there.
        st, hd2, body = req(port, "PROPFIND", f"{trash_root}/trash",
                            headers={"Depth": "1"})
        text = body.decode("utf-8", "replace")
        check(st == 207, f"{p} trashbin PROPFIND depth-1 -> 207 (got {st})")

        def _hrefs(t):
            # response-level hrefs only (prop values may nest hrefs,
            # e.g. principal links; match within D:response blocks)
            out = []
            for blk in _re.findall(r"<D:response>(.*?)</D:response>", t, _re.S):
                m = _re.search(r"<D:href>([^<]*)</D:href>", blk)
                if m:
                    out.append(m.group(1))
            return out

        def _trash_item(t):
            for h in _hrefs(t):
                seg = h.rstrip("/").rsplit("/", 1)[-1]
                if ".d" in seg and "/trash/" in h:
                    return seg
            return ""

        tname = _trash_item(text)
        check(bool(tname), f"{p} trash item listed (hrefs {_hrefs(text)!r})")
        check("trashbin-filename" in text and ">junk.txt<" in text,
              f"{p} nc:trashbin-filename = junk.txt")
        check("trashbin-original-location" in text and ">/files/alice/junk.txt<" in text,
              f"{p} nc:trashbin-original-location recorded")
        check("trashbin-deletion-time" in text, f"{p} nc:trashbin-deletion-time present")
        check("http://nextcloud.org/ns" in text, f"{p} trashbin props in nextcloud ns")
        # restore via MOVE to the restore collection; oc:id survives
        if tname:
            st, hd2, _ = req(port, "MOVE", f"{trash_root}/trash/{tname}",
                             headers={"Destination":
                                      f"http://127.0.0.1:{port}{trash_root}/restore/{tname}"})
            check(st in (201, 204), f"{p} restore MOVE -> 201/204 (got {st})")
            st, hd2, body = req(port, "GET", f"{NC}/files/{USER}/junk.txt")
            check(st == 200 and body == b"junk-bytes",
                  f"{p} restored content (got {st})")
            st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/junk.txt",
                                headers={"Depth": "0"})
            text2 = body.decode("utf-8", "replace")
            check(junk_id and f">{junk_id}<" in text2,
                  f"{p} oc:id preserved across trash round trip ({junk_id!r})")
        # permanent delete from the trash collection
        st, hd2, _ = req(port, "DELETE", f"{NC}/files/{USER}/junk.txt")
        check(st == 204, f"{p} second files DELETE -> 204 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{trash_root}/trash",
                            headers={"Depth": "1"})
        tname2 = _trash_item(body.decode("utf-8", "replace"))
        if tname2:
            st, hd2, _ = req(port, "DELETE", f"{trash_root}/trash/{tname2}")
            check(st == 204, f"{p} permanent item DELETE -> 204 (got {st})")
            st, hd2, _ = req(port, "GET", f"{trash_root}/trash/{tname2}")
            check(st == 404, f"{p} permanently deleted item gone (got {st})")
        # DELETE on the trash root empties the bin
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/junk2.txt", b"x")
        check(st in (201, 204), f"{p} seed2 PUT (got {st})")
        req(port, "DELETE", f"{NC}/files/{USER}/junk2.txt")
        st, hd2, _ = req(port, "DELETE", trash_root)
        check(st == 204, f"{p} trash root DELETE empties -> 204 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{trash_root}/trash",
                            headers={"Depth": "1"})
        leftovers = [h for h in _hrefs(body.decode("utf-8", "replace"))
                     if "/trash/" in h and ".d" in h]
        check(not leftovers, f"{p} bin empty after root DELETE ({leftovers!r})")
        # the files root itself cannot be trashed
        st, hd2, _ = req(port, "DELETE", f"{NC}/files/{USER}")
        check(st == 403, f"{p} DELETE files root -> 403 (got {st})")
        # 10. versions: overwrite snapshot + restore round trip
        p = f"{label}: nc-versions"
        ver_root = f"{NC}/versions/{USER}"
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/verdoc.txt", b"ver-one")
        check(st in (201, 204), f"{p} seed PUT -> 201/204 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/verdoc.txt",
                            headers={"Depth": "0"})
        ver_id = ""
        m = _re.search(r"<[^>]*:?id>([^<]+)</[^>]*:?id>", body.decode("utf-8", "replace"))
        if m:
            ver_id = m.group(1)
        check(bool(ver_id), f"{p} verdoc.txt oc:id present (got {ver_id!r})")
        # overwrite: the previous generation becomes a version
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/verdoc.txt", b"ver-two-longer")
        check(st in (201, 204), f"{p} overwrite PUT -> 201/204 (got {st})")

        def _version_rev(t, fid):
            for h in _hrefs(t):
                seg = h.rstrip("/").rsplit("/", 1)[-1]
                head = seg.split("-", 1)[0]
                parts = [p for p in h.split("/") if p]
                if "/versions/" in h and len(parts) >= 7 and parts[-2] == fid and head.isdigit():
                    return seg
            return ""

        st, hd2, body = req(port, "PROPFIND", f"{ver_root}/versions/{ver_id}",
                            headers={"Depth": "1"})
        text = body.decode("utf-8", "replace")
        check(st == 207, f"{p} versions PROPFIND -> 207 (got {st})")
        vrev = _version_rev(text, ver_id)
        check(bool(vrev), f"{p} snapshot listed (hrefs {_hrefs(text)!r})")
        if vrev:
            st, hd2, body = req(port, "GET", f"{ver_root}/versions/{ver_id}/{vrev}")
            check(st == 200 and body == b"ver-one",
                  f"{p} snapshot bytes are the first generation (got {st} {body!r})")
            # restore brings those bytes back as the live file
            st, hd2, _ = req(port, "MOVE", f"{ver_root}/versions/{ver_id}/{vrev}",
                             headers={"Destination":
                                      f"http://127.0.0.1:{port}{ver_root}/restore/{ver_id}"})
            check(st in (201, 204), f"{p} restore MOVE -> 201/204 (got {st})")
            st, hd2, body = req(port, "GET", f"{NC}/files/{USER}/verdoc.txt")
            check(st == 200 and body == b"ver-one",
                  f"{p} live file restored to first generation (got {st} {body!r})")
            # the restore itself snapshotted the second generation
            st, hd2, body = req(port, "PROPFIND", f"{ver_root}/versions/{ver_id}",
                                headers={"Depth": "1"})
            check(st == 207, f"{p} versions PROPFIND after restore -> 207 (got {st})")
            revs = [h.rstrip("/").rsplit("/", 1)[-1] for h in _hrefs(body.decode("utf-8", "replace"))
                    if f"/versions/{ver_id}/" in h]
            check(len(revs) >= 2,
                  f"{p} pre-restore generation kept too (revs {revs!r})")
            st, hd2, _ = req(port, "GET", f"{ver_root}/versions/{ver_id}/9999999999")
            check(st == 404, f"{p} unknown revision -> 404 (got {st})")

        # 11. public links: OCS shareType=3 + anonymous mount
        p = f"{label}: nc-publinks"
        shares = "/ocs/v2.php/apps/files_sharing/api/v1/shares"
        ocs = {"OCS-APIRequest": "true", "Accept": "application/json"}
        # seed a folder with two members
        st, hd2, _ = req(port, "MKCOL", f"{NC}/files/{USER}/shareddoc")
        check(st in (201, 204), f"{p} MKCOL shareddoc -> 201/204 (got {st})")
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/shareddoc/one.txt", b"one")
        check(st in (201, 204), f"{p} PUT member -> 201/204 (got {st})")
        # gate: no OCS header -> 412
        st, hd2, _ = req(port, "GET", shares)
        check(st == 412, f"{p} shares without OCS header -> 412 (got {st})")
        # create read-only link on the folder
        form = urllib.parse.urlencode(
            {"path": "/shareddoc", "shareType": "3", "permissions": "1",
             "name": "Shared Doc"})
        st, hd2, body = req(port, "POST", shares, form.encode(), dict(
            ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
        check(st == 200, f"{p} OCS create -> 200 (got {st} {body!r})")
        share = {}
        if st == 200:
            try:
                share = json.loads(body.decode())["ocs"]["data"]
            except Exception as exc:  # noqa: BLE001
                check(False, f"{p} create JSON parses ({exc})")
        check(share.get("share_type") == 3, f"{p} share_type 3 (got {share.get('share_type')!r})")
        check(share.get("permissions") == 1, f"{p} permissions 1 read-only")
        check(share.get("name") == "Shared Doc", f"{p} name round-trips")
        tok = ""
        url = share.get("url", "")
        if "/public.php/s/" in url:
            tok = url.rsplit("/public.php/s/", 1)[1]
        check(bool(tok), f"{p} token in url (got {url!r})")
        sid = str(share.get("id", ""))
        check(bool(sid), f"{p} id present")
        # bad params -> 400 (never a silently permanent link)
        bad = urllib.parse.urlencode(
            {"path": "/shareddoc", "shareType": "3", "expireDate": "2000-01-01"})
        st, hd2, _ = req(port, "POST", shares, bad.encode(), dict(
            ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
        check(st == 400, f"{p} past expireDate -> 400 (got {st})")
        # list + get by id
        st, hd2, body = req(port, "GET", shares, headers=ocs)
        check(st == 200 and tok.encode() in body,
              f"{p} list shows the link (got {st})")
        # path-filtered list (stock getSharesByPath; the iOS
        # Details Sharing tab): a second link on another path,
        # then ?path= selects exactly the matching link(s)
        form = urllib.parse.urlencode(
            {"path": "/shareddoc/one.txt", "shareType": "3", "permissions": "1"})
        st, hd2, body = req(port, "POST", shares, form.encode(), dict(
            ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
        check(st == 200, f"{p} OCS create second link -> 200 (got {st})")
        tok2 = ""
        if st == 200:
            try:
                _u2 = json.loads(body.decode())["ocs"]["data"].get("url", "")
                if "/public.php/s/" in _u2:
                    tok2 = _u2.rsplit("/public.php/s/", 1)[1]
            except Exception:  # noqa: BLE001
                tok2 = ""
        check(bool(tok2), f"{p} second link token present")
        for fq, want_tok, want_tok2, label in (
                ("/shareddoc", True, False, "dir path"),
                ("/shareddoc/one.txt", False, True, "file path"),
                ("/shareddoc/", True, False, "trailing slash"),
                ("/no-such-path", False, False, "unknown path")):
            st, hd2, body = req(port, "GET",
                                f"{shares}?path={urllib.parse.quote(fq, safe='')}",
                                headers=ocs)
            check(st == 200 and ((tok.encode() in body) == want_tok)
                  and ((tok2.encode() in body) == want_tok2),
                  f"{p} shares ?path= filter ({label}) (got {st})")
        st, hd2, body = req(port, "GET", shares, headers=ocs)
        check(st == 200 and tok.encode() in body and tok2.encode() in body,
              f"{p} unfiltered list shows both links (got {st})")
        if sid:
            st, hd2, body = req(port, "GET", f"{shares}/{sid}", headers=ocs)
            check(st == 200 and b'"share_type":3' in body,
                  f"{p} GET by id -> share (got {st})")
            st, hd2, _ = req(port, "GET", f"{shares}/nope", headers=ocs)
            check(st == 404, f"{p} unknown id -> 404 (got {st})")
        # anonymous mount: confined to the grant root
        mount = f"/public.php/dav/files/{tok}" if tok else "/public.php/dav/files/x"
        st, hd2, body = req(port, "PROPFIND", f"{mount}/", headers={"Depth": "1"})
        text = body.decode("utf-8", "replace")
        check(st == 207 and "one.txt" in text and mount + "/" in text,
              f"{p} anon PROPFIND lists member under token mount (got {st})")
        st, hd2, body = req(port, "GET", f"{mount}/one.txt")
        check(st == 200 and body == b"one", f"{p} anon GET member bytes (got {st})")
        check(hd2.get("x-nc-permissions") == "RG",
              f"{p} X-NC-Permissions RG for ro file (got {hd2.get('x-nc-permissions')!r})")
        # read-only: writes refused before dispatch
        st, hd2, _ = req(port, "PUT", f"{mount}/three.txt", b"x")
        check(st == 403, f"{p} anon PUT on ro grant -> 403 (got {st})")
        # widen to rw over OCS: anonymous PUT lands
        if sid:
            form = urllib.parse.urlencode({"permissions": "31"})
            st, hd2, _ = req(port, "PUT", f"{shares}/{sid}", form.encode(), dict(
                ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
            check(st == 200, f"{p} OCS widen -> 200 (got {st})")
        st, hd2, _ = req(port, "PUT", f"{mount}/three.txt", b"three")
        check(st in (201, 204), f"{p} anon PUT on rw grant -> 201/204 (got {st})")
        st, hd2, body = req(port, "GET", f"{mount}/three.txt")
        check(st == 200 and body == b"three", f"{p} rw write readable back (got {st})")
        # unknown token -> 404 both adapters anonymously
        st, hd2, _ = req(port, "GET", "/public.php/dav/files/deadbeefdeadbeefdeadbeef/")
        check(st == 404, f"{p} unknown token -> 404 (got {st})")
        # revoke over OCS: mount dies
        if sid:
            st, hd2, _ = req(port, "DELETE", f"{shares}/{sid}", headers=ocs)
            check(st == 200, f"{p} OCS DELETE -> 200 (got {st})")
        st, hd2, _ = req(port, "GET", f"{mount}/one.txt")
        check(st == 404, f"{p} revoked token mount -> 404 (got {st})")
        # caps advertise files_sharing.public when configured
        st, hd2, body = req(
            port, "GET", "/ocs/v2.php/cloud/capabilities",
            headers={"OCS-APIRequest": "true", "Accept": "application/json"})
        check(st == 200 and b'"files_sharing"' in body and b'"public"' in body,
              f"{p} caps files_sharing.public advertised (got {st})")
        # api_enabled is the iOS Details-sheet gate (NK
        # fileSharingApiEnabled); it rides the same configured gate
        check(st == 200 and b'"api_enabled":true' in body,
              f"{p} caps files_sharing.api_enabled true (got {st})")

        # 11b. password-protected link (Basic anonymous:<pw>)
        p = f"{label}: nc-publinks-pw"
        form = urllib.parse.urlencode(
            {"path": "/shareddoc", "shareType": "3", "permissions": "1",
             "password": "matrixpass"})
        st, hd2, body = req(port, "POST", shares, form.encode(), dict(
            ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
        check(st == 200, f"{p} OCS create (protected) -> 200 (got {st})")
        pwshare = {}
        if st == 200:
            try:
                pwshare = json.loads(body.decode())["ocs"]["data"]
            except Exception as exc:  # noqa: BLE001
                check(False, f"{p} create JSON parses ({exc})")
        check(pwshare.get("has_password") is True,
              f"{p} has_password true (got {pwshare.get('has_password')!r})")
        check(b"matrixpass" not in body, f"{p} plaintext never echoed")
        check(b"pbkdf2" not in body, f"{p} hash record never echoed")
        pwtok = ""
        if "/public.php/s/" in pwshare.get("url", ""):
            pwtok = pwshare["url"].rsplit("/public.php/s/", 1)[1]
        pwmount = f"/public.php/dav/files/{pwtok}" if pwtok else "/public.php/dav/files/x"
        # no credentials -> 401 challenge
        st, hd2, _ = req(port, "GET", f"{pwmount}/one.txt")
        check(st == 401, f"{p} anon GET without password -> 401 (got {st})")
        check("public" in hd2.get("www-authenticate", ""),
              f"{p} 401 carries the public realm (got {hd2.get('www-authenticate')!r})")
        # wrong password -> 401
        import base64 as _b64
        bad = "Basic " + _b64.b64encode(b"anonymous:wrong").decode()
        st, hd2, _ = req(port, "GET", f"{pwmount}/one.txt", headers={"Authorization": bad})
        check(st == 401, f"{p} wrong password -> 401 (got {st})")
        # correct password -> 200 (user half ignored, upstream shape)
        good = "Basic " + _b64.b64encode(b"anonymous:matrixpass").decode()
        st, hd2, body = req(port, "GET", f"{pwmount}/one.txt", headers={"Authorization": good})
        check(st == 200 and body == b"one",
              f"{p} correct password -> bytes (got {st})")
        # a different user name with the right password also passes
        other = "Basic " + _b64.b64encode(b"whoever:matrixpass").decode()
        st, hd2, _ = req(port, "GET", f"{pwmount}/one.txt", headers={"Authorization": other})
        check(st == 200, f"{p} user half ignored (got {st})")
        # clear via PUT; mount is anonymous again
        pwid = str(pwshare.get("id", ""))
        if pwid:
            form = urllib.parse.urlencode({"password": ""})
            st, hd2, body = req(port, "PUT", f"{shares}/{pwid}", form.encode(), dict(
                ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
            check(st == 200 and b'"has_password":false' in body,
                  f"{p} PUT clears protection (got {st})")
        st, hd2, body = req(port, "GET", f"{pwmount}/one.txt")
        check(st == 200 and body == b"one", f"{p} mount anonymous after clear (got {st})")
        # caps advertise password support
        st, hd2, body = req(
            port, "GET", "/ocs/v2.php/cloud/capabilities",
            headers={"OCS-APIRequest": "true", "Accept": "application/json"})
        check(st == 200 and b'"password":{"enforced":false' in body
              and b'"password":true' not in body,
              f"{p} caps files_sharing.public.password object (got {st})")

        # 11c. public chunking v2 + bulk on an rw grant
        p = f"{label}: nc-publinks-chunk"
        # rw folder grant for the upload surface
        form = urllib.parse.urlencode(
            {"path": "/shareddoc", "shareType": "3", "permissions": "31"})
        st, hd2, body = req(port, "POST", shares, form.encode(), dict(
            ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
        check(st == 200, f"{p} create rw grant -> 200 (got {st})")
        rwshare = {}
        if st == 200:
            try:
                rwshare = json.loads(body.decode())["ocs"]["data"]
            except Exception as exc:  # noqa: BLE001
                check(False, f"{p} create JSON parses ({exc})")
        rwtok = ""
        if "/public.php/s/" in rwshare.get("url", ""):
            rwtok = rwshare["url"].rsplit("/public.php/s/", 1)[1]
        check(bool(rwtok), f"{p} rw token present")
        rw_mount = f"/public.php/dav/files/{rwtok}" if rwtok else "/public.php/dav/files/x"
        # chunking v2: MKCOL session, out-of-order PUTs, MOVE .file
        sess = f"{rw_mount}/uploads/m1"
        st, hd2, _ = req(port, "MKCOL", sess,
                         headers={"Destination": f"http://127.0.0.1:{port}{sess}/joined.bin",
                                  "OC-Total-Length": "10"})
        check(st == 201, f"{p} chunk MKCOL -> 201 (got {st})")
        for num, data in (("2", b"world"), ("1", b"hello")):
            st, hd2, _ = req(port, "PUT", f"{sess}/{num}", data)
            check(st == 201, f"{p} chunk PUT {num} -> 201 (got {st})")
        st, hd2, _ = req(port, "MOVE", f"{sess}/.file",
                         headers={"Destination":
                                  f"http://127.0.0.1:{port}{rw_mount}/joined.bin",
                                  "X-Hash": "md5"})
        check(st in (201, 204), f"{p} assemble MOVE -> 201/204 (got {st})")
        check(bool(hd2.get("x-hash-md5")), f"{p} X-Hash-MD5 present")
        st, hd2, body = req(port, "GET", f"{rw_mount}/joined.bin")
        check(st == 200 and body == b"helloworld",
              f"{p} assembled bytes readable anon (got {st} {body!r})")
        # read-only grant refuses the chunk surface
        form = urllib.parse.urlencode(
            {"path": "/shareddoc", "shareType": "3", "permissions": "1"})
        st, hd2, body = req(port, "POST", shares, form.encode(), dict(
            ocs, **{"Content-Type": "application/x-www-form-urlencoded"}))
        roshare = {}
        if st == 200:
            try:
                roshare = json.loads(body.decode())["ocs"]["data"]
            except Exception:  # noqa: BLE001
                pass
        rotok = ""
        if "/public.php/s/" in roshare.get("url", ""):
            rotok = roshare["url"].rsplit("/public.php/s/", 1)[1]
        ro_sess = f"/public.php/dav/files/{rotok}/uploads/m2"
        st, hd2, _ = req(port, "MKCOL", ro_sess,
                         headers={"Destination": f"http://127.0.0.1:{port}{ro_sess}/x"})
        check(st == 403, f"{p} ro grant chunk MKCOL -> 403 (got {st})")
        # escaping Destination (owner files mount) refused
        sess2 = f"{rw_mount}/uploads/m3"
        st, hd2, _ = req(port, "MKCOL", sess2,
                         headers={"Destination": f"http://127.0.0.1:{port}{sess2}/esc.bin"})
        check(st == 201, f"{p} second session MKCOL -> 201 (got {st})")
        st, hd2, _ = req(port, "PUT", f"{sess2}/1", b"data")
        check(st == 201, f"{p} second session PUT -> 201 (got {st})")
        st, hd2, _ = req(port, "MOVE", f"{sess2}/.file",
                         headers={"Destination":
                                  f"http://127.0.0.1:{port}{NC}/files/{USER}/esc.bin"})
        check(st == 400, f"{p} escaping MOVE -> 400 (got {st})")
        st, hd2, _ = req(port, "DELETE", sess2)
        check(st == 204, f"{p} session DELETE cancels -> 204 (got {st})")
        # bulk on the public mount: confined parts land, escaping
        # parts error per-row
        bulk_url = f"{rw_mount}/bulk"
        parts = [
            ([("X-File-Path", f"{rw_mount}/b1.txt"),
              ("X-File-MD5", hashlib.md5(b"one").hexdigest()),
              ("Content-Length", "3")], b"one"),
            ([("X-File-Path", f"{rw_mount}/sub/b2.txt"),
              ("X-File-MD5", hashlib.md5(b"two").hexdigest()),
              ("Content-Length", "3")], b"two"),
            ([("X-File-Path", f"/public.php/dav/files/deadbeefdead/evil.txt"),
              ("X-File-MD5", hashlib.md5(b"bad").hexdigest()),
              ("Content-Length", "3")], b"bad"),
            ([("X-File-Path", f"{NC}/files/{USER}/evil2.txt"),
              ("X-File-MD5", hashlib.md5(b"bad").hexdigest()),
              ("Content-Length", "3")], b"bad"),
        ]
        # bulk_req posts to the authenticated endpoint; do it manually
        st, hd2, body = req(port, "POST", bulk_url, bulk_body(parts),
                            {"Content-Type": "multipart/related; boundary=NCBULKBOUNDARY"})
        check(st == 200, f"{p} public bulk POST -> 200 (got {st})")
        rows = {}
        if st == 200:
            try:
                rows = json.loads(body.decode())
            except Exception as exc:  # noqa: BLE001
                check(False, f"{p} bulk JSON parses ({exc})")
        good = [k for k, v in rows.items() if isinstance(v, dict) and not v.get("error")]
        badrows = [k for k, v in rows.items() if isinstance(v, dict) and v.get("error")]
        check(len(good) >= 2, f"{p} confined parts landed (rows {list(rows)!r})")
        check(len(badrows) >= 2, f"{p} escaping parts errored (rows {list(rows)!r})")
        st, hd2, body = req(port, "GET", f"{rw_mount}/b1.txt")
        check(st == 200 and body == b"one", f"{p} bulk file readable anon (got {st})")
        st, hd2, _ = req(port, "GET", f"{NC}/files/{USER}/evil2.txt")
        check(st == 404, f"{p} escape target absent on owner mount (got {st})")
        # caps flip to true
        st, hd2, body = req(port, "GET", "/ocs/v2.php/cloud/capabilities",
                            headers={"OCS-APIRequest": "true",
                                     "Accept": "application/json"})
        check(st == 200 and b'"public_shares_chunking":true' in body,
              f"{p} caps public_shares_chunking true (got {st})")

        # 13. DASL SEARCH: the iOS media-tab shape over HTTP
        p = f"{label}: nc-search"
        st, hd2, _ = req(port, "MKCOL", f"{NC}/files/{USER}/media")
        check(st in (201, 204), f"{p} MKCOL media -> 201/204 (got {st})")
        st, hd2, _ = req(port, "MKCOL", f"{NC}/files/{USER}/media/sub")
        check(st in (201, 204), f"{p} MKCOL media/sub -> 201/204 (got {st})")
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/pic.jpg", b"imgbytes",
                         {"X-OC-CTime": "1700000001"})
        check(st in (201, 204), f"{p} PUT pic.jpg -> 201/204 (got {st})")
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/sub/pic2.png", b"img2bytes")
        check(st in (201, 204), f"{p} PUT pic2.png -> 201/204 (got {st})")
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/note.txt", b"words")
        check(st in (201, 204), f"{p} PUT note.txt -> 201/204 (got {st})")

        def _media_q(scope_href, limit=100):
            return (
                '<?xml version="1.0" encoding="utf-8" ?>'
                '<D:searchrequest xmlns:D="DAV:" xmlns:oc="http://owncloud.org/ns" '
                'xmlns:nc="http://nextcloud.org/ns">'
                '<D:basicsearch>'
                '<D:select><D:prop><oc:id/><oc:fileid/><oc:permissions/><oc:favorite/>'
                '<D:getetag/><D:getlastmodified/><nc:upload_time/><oc:size/>'
                '<nc:has-preview/><nc:metadata-files-live-photo/>'
                '<nc:metadata-photos-gps/></D:prop></D:select>'
                f'<D:from><D:scope><D:href>{scope_href}</D:href>'
                '<D:depth>infinity</D:depth></D:scope></D:from>'
                '<D:where><D:and>'
                '<D:or>'
                '<D:like><D:prop><D:getcontenttype/></D:prop>'
                '<D:literal>image/%</D:literal></D:like>'
                '<D:like><D:prop><D:getcontenttype/></D:prop>'
                '<D:literal>video/%</D:literal></D:like>'
                '</D:or>'
                '<D:gte><D:prop><D:getlastmodified/></D:prop><D:literal>0</D:literal></D:gte>'
                '</D:and></D:where>'
                '<D:orderby>'
                '<D:order><D:prop><D:getlastmodified/></D:prop><D:descending/></D:order>'
                '<D:order><D:prop><D:displayname/></D:prop><D:descending/></D:order>'
                '</D:orderby>'
                f'<D:limit><D:nresults>{limit}</D:nresults></D:limit>'
                '</D:basicsearch></D:searchrequest>'
            ).encode()

        scope = f"{NC}/files/{USER}"
        st, hd2, body = req(port, "SEARCH", NC, _media_q(scope),
                            {"Content-Type": "application/xml"})
        text = body.decode("utf-8", "replace")
        check(st == 207, f"{p} arbiter SEARCH -> 207 (got {st})")
        hrefs = _hrefs(text)
        check(f"{NC}/files/{USER}/media/pic.jpg" in hrefs,
              f"{p} pic.jpg row (hrefs {hrefs!r})")
        check(f"{NC}/files/{USER}/media/sub/pic2.png" in hrefs,
              f"{p} nested pic2.png row (hrefs {hrefs!r})")
        check(not any("note.txt" in h for h in hrefs),
              f"{p} note.txt excluded by contenttype LIKE")
        check(not any(h == f"{NC}/files/{USER}" for h in hrefs),
              f"{p} scope node itself never a row")
        # injected props land in the 200 propstat (first propstat,
        # the one NextcloudKit reads)
        check("upload_time" in text, f"{p} nc:upload_time selected")
        check(">1700000001<" in text, f"{p} upload_time from X-OC-CTime")
        check(prop_text(text, "size") is not None, f"{p} oc:size in 200 propstat")
        check("RGDNVW" in text, f"{p} oc:permissions in 200 propstat")
        check("getetag" in text, f"{p} D:getetag in 200 propstat")
        # nc:has-preview must be defined (true) for image rows: the
        # iOS media loop's early-exit keys on it
        check(prop_text(text, "has-preview") == "true",
              f"{p} nc:has-preview true for image rows")
        # oc:fileid defined (stock parity; preview endpoint keys on
        # it) and oc:favorite defined "0" in the 200 propstat
        check(prop_text(text, "fileid") is not None and prop_text(text, "fileid") != "",
              f"{p} oc:fileid defined for rows")
        check(prop_text(text, "favorite") == "0",
              f"{p} oc:favorite defined 0 for rows")
        # files-addressed form answers identically
        st, hd2, body = req(port, "SEARCH", f"{NC}/files/{USER}", _media_q(scope),
                            {"Content-Type": "application/xml"})
        check(st == 207 and b"pic.jpg" in body,
              f"{p} files-addressed SEARCH -> 207 with rows (got {st})")
        # header pagination: page 1 of 1-row pages advertises more,
        # the last page stops advertising
        pg = {"Content-Type": "application/xml", "X-NC-Paginate": "true",
              "X-NC-Paginate-Count": "1", "X-NC-Paginate-Offset": "0"}
        st, hd2, body = req(port, "SEARCH", NC, _media_q(scope), pg)
        check(st == 207, f"{p} paginated SEARCH -> 207 (got {st})")
        check(hd2.get("x-nc-paginate") == "true",
              f"{p} first page advertises more (got {hd2.get('x-nc-paginate')!r})")
        check("x-nc-paginate-token" in hd2, f"{p} token header present on more-pages")
        pg["X-NC-Paginate-Offset"] = "100"
        st, hd2, body = req(port, "SEARCH", NC, _media_q(scope), pg)
        check(st == 207, f"{p} last page SEARCH -> 207 (got {st})")
        check(hd2.get("x-nc-paginate") == "false",
              f"{p} last page stops advertising (got {hd2.get('x-nc-paginate')!r})")
        # D:creationdate (Sec. 6.2): the capability is advertised
        # true, and the prop is defined exactly where the store
        # reports a birth time (both matrix stores are fs-backed
        # under build/, statx btime on Linux, st_birthtim on
        # BSD). Where absent the server omits it -- never a
        # fabricated mtime -- so accept either defined-with-a-
        # date or absent, but creationdate-gte-0 must agree with
        # the selected form.
        cd_q = (
            '<?xml version="1.0"?>'
            '<D:searchrequest xmlns:D="DAV:">'
            '<D:basicsearch>'
            '<D:select><D:prop><D:creationdate/><D:displayname/></D:prop></D:select>'
            f'<D:from><D:scope><D:href>{scope}</D:href>'
            '<D:depth>infinity</D:depth></D:scope></D:from>'
            '</D:basicsearch></D:searchrequest>'
        ).encode()
        st, hd2, body = req(port, "SEARCH", NC, cd_q, {"Content-Type": "application/xml"})
        text_cd = body.decode("utf-8", "replace")
        check(st == 207, f"{p} creationdate select -> 207 (got {st})")
        cd_seen = "creationdate" in text_cd and "<D:creationdate>" in text_cd
        cd_q2 = (
            '<?xml version="1.0"?>'
            '<D:searchrequest xmlns:D="DAV:">'
            '<D:basicsearch>'
            '<D:select><D:prop><D:displayname/></D:prop></D:select>'
            f'<D:from><D:scope><D:href>{scope}</D:href>'
            '<D:depth>infinity</D:depth></D:scope></D:from>'
            '<D:where><D:gte><D:prop><D:creationdate/></D:prop>'
            '<D:literal>0</D:literal></D:gte></D:where>'
            '</D:basicsearch></D:searchrequest>'
        ).encode()
        st, hd2, body = req(port, "SEARCH", NC, cd_q2, {"Content-Type": "application/xml"})
        text_cd2 = body.decode("utf-8", "replace")
        check(st == 207, f"{p} creationdate gte 0 -> 207 (got {st})")
        if cd_seen:
            check("pic.jpg" in text_cd2,
                  f"{p} defined creationdate admits gte 0")
            check(prop_text(text_cd, "creationdate") not in (None, ""),
                  f"{p} creationdate value present when defined")
        else:
            check("pic.jpg" not in text_cd2,
                  f"{p} omitted creationdate never matches gte 0")
        # EXIF capture date (Sec. 6.3): a JPEG carrying
        # DateTimeOriginal 2023:07:15 13:59:47 +02:00 extracts to
        # the bare-epoch dead prop on PUT (OffsetTimeOriginal
        # applied: wall clock minus 2h = 1689422387 -- a
        # deliberate divergence from stock, which reads the
        # naive wall clock as UTC);
        # the prop is defined on PROPFIND and a capture-date
        # SEARCH clause matches it. GPS coordinates persist as
        # the metadata-photos-gps raw-XML dead prop (PHP float
        # strings). Overwriting with non-JPEG bytes clears both
        # (PUT is an invalidation point); the capture-date
        # fallback chain (filename, then mtime) then defines
        # original_date_time again. The seed bytes are the
        # tracked fuzz corpus fixture so parser and corpus
        # cannot drift.
        seed_path = os.path.join(ROOT, "tests", "fuzz", "corpus", "exif", "seed-le-exif")
        with open(seed_path, "rb") as fh:
            exif_jpeg = fh.read()
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/capture.jpg", exif_jpeg)
        check(st in (201, 204), f"{p} PUT capture.jpg -> 201/204 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/media/capture.jpg",
                            headers={"Depth": "0"})
        text_ex = body.decode("utf-8", "replace")
        check(prop_text(text_ex, "metadata-photos-original_date_time") == "1689422387",
              f"{p} EXIF original_date_time on PROPFIND "
              f"(got {prop_text(text_ex, 'original_date_time')!r})")
        check("<nc:metadata-photos-gps><latitude>48.208333333333</latitude>"
              "<longitude>2.3520833333333</longitude></nc:metadata-photos-gps>" in text_ex
              or "<latitude>48.208333333333</latitude><longitude>2.3520833333333</longitude>"
              in text_ex,
              f"{p} EXIF GPS dead prop on PROPFIND")
        # HEIF extraction (deliberate divergence from stock, whose
        # PHP exif reader returns false for HEIF containers): the
        # tracked corpus HEIC carries the same TIFF payload, so
        # the same stamp + GPS must land, and the capture-window
        # SEARCH below must find the .heic row too.
        heic_path = os.path.join(ROOT, "tests", "fuzz", "corpus", "exif", "seed-heic-exif")
        with open(heic_path, "rb") as fh:
            exif_heic = fh.read()
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/capture.heic", exif_heic)
        check(st in (201, 204), f"{p} PUT capture.heic -> 201/204 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/media/capture.heic",
                            headers={"Depth": "0"})
        text_ex = body.decode("utf-8", "replace")
        check(prop_text(text_ex, "metadata-photos-original_date_time") == "1689422387",
              f"{p} HEIF original_date_time on PROPFIND "
              f"(got {prop_text(text_ex, 'original_date_time')!r})")
        check("<latitude>48.208333333333</latitude><longitude>2.3520833333333</longitude>"
              in text_ex,
              f"{p} HEIF GPS dead prop on PROPFIND")

        def _capture_q(lo, hi):
            return (
                '<?xml version="1.0" encoding="utf-8" ?>'
                '<D:searchrequest xmlns:D="DAV:" xmlns:nc="http://nextcloud.org/ns">'
                '<D:basicsearch>'
                '<D:select><D:prop><D:displayname/>'
                '<nc:metadata-photos-original_date_time/></D:prop></D:select>'
                f'<D:from><D:scope><D:href>{scope}</D:href>'
                '<D:depth>infinity</D:depth></D:scope></D:from>'
                f'<D:where><D:and>'
                f'<D:gte><D:prop><nc:metadata-photos-original_date_time/></D:prop>'
                f'<D:literal>{lo}</D:literal></D:gte>'
                f'<D:lte><D:prop><nc:metadata-photos-original_date_time/></D:prop>'
                f'<D:literal>{hi}</D:literal></D:lte>'
                '</D:and></D:where>'
                '</D:basicsearch></D:searchrequest>'
            ).encode()

        st, hd2, body = req(port, "SEARCH", NC, _capture_q(1689422387, 1689422387),
                            {"Content-Type": "application/xml"})
        check(st == 207 and b"capture.jpg" in body,
              f"{p} capture-date SEARCH matches EXIF stamp (got {st})")
        check(st == 207 and b"capture.heic" in body,
              f"{p} capture-date SEARCH matches HEIF stamp (got {st})")
        st, hd2, body = req(port, "SEARCH", NC, _capture_q(1700000000, 1800000000),
                            {"Content-Type": "application/xml"})
        check(st == 207 and b"capture.jpg" not in body,
              f"{p} wrong-window SEARCH excludes capture.jpg (got {st})")
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/capture.jpg", b"not a jpeg")
        check(st in (201, 204), f"{p} overwrite capture.jpg -> 201/204 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/media/capture.jpg",
                            headers={"Depth": "0"})
        text_ex = body.decode("utf-8", "replace")
        # EXIF stamp and GPS cleared; the mtime fallback defines
        # original_date_time again (stock parity), with a value
        # that is not the EXIF epoch.
        _odt_after = prop_text(text_ex, "metadata-photos-original_date_time")
        check(_odt_after not in (None, "", "1689422387"),
              f"{p} EXIF stamp cleared on overwrite, mtime fallback serves "
              f"(got {_odt_after!r})")
        check("<latitude>" not in text_ex,
              f"{p} GPS dead prop cleared on overwrite")
        # Filename-pattern fallback: junk bytes under a camera
        # name still yield the name-derived capture date.
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/IMG_20230715_135947.jpg",
                         b"not a jpeg")
        check(st in (201, 204), f"{p} PUT IMG-named jpg -> 201/204 (got {st})")
        st, hd2, body = req(port, "PROPFIND",
                            f"{NC}/files/{USER}/media/IMG_20230715_135947.jpg",
                            headers={"Depth": "0"})
        text_ex = body.decode("utf-8", "replace")
        check(prop_text(text_ex, "metadata-photos-original_date_time") == "1689429587",
              f"{p} filename-pattern capture date on PROPFIND "
              f"(got {prop_text(text_ex, 'original_date_time')!r})")
        # Live-photo pairing: client-written dead prop echoing
        # the peer fileid (stock synthesises no pairing).
        _lp = ('<?xml version="1.0"?>'
               '<D:propertyupdate xmlns:D="DAV:" xmlns:nc="http://nextcloud.org/ns">'
               '<D:set><D:prop><nc:metadata-files-live-photo>4242'
               '</nc:metadata-files-live-photo></D:prop></D:set></D:propertyupdate>').encode()
        st, hd2, _ = req(port, "PROPPATCH", f"{NC}/files/{USER}/media/capture.jpg", _lp)
        check(st == 207, f"{p} live-photo PROPPATCH -> 207 (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/media/capture.jpg",
                            headers={"Depth": "0"})
        check(prop_text(body.decode("utf-8", "replace"),
                        "metadata-files-live-photo") == "4242",
              f"{p} live-photo dead prop round-trips on PROPFIND")
        # empty result is a successful empty multistatus, not an error
        empty_q = _media_q(scope).replace(b"image/%", b"audio/%").replace(b"video/%", b"audio/%")
        st, hd2, body = req(port, "SEARCH", NC, empty_q, {"Content-Type": "application/xml"})
        check(st == 207 and b"<D:response>" not in body,
              f"{p} empty result -> 207 empty (got {st})")
        # cross-user scope gets no rows (400 on the pin store,
        # route decline on per-user deployments)
        bob = (f'<?xml version="1.0"?>'
               f'<D:searchrequest xmlns:D="DAV:"><D:basicsearch>'
               f'<D:from><D:scope><D:href>{NC}/files/bob</D:href></D:scope></D:from>'
               f'</D:basicsearch></D:searchrequest>').encode()
        st, hd2, body = req(port, "SEARCH", NC, bob, {"Content-Type": "application/xml"})
        check(st in (400, 404) and b"pic.jpg" not in body,
              f"{p} cross-user scope refused without rows (got {st})")
        # full-text <contains>: the PUT below is indexed by the
        # fs write hooks; the predicate matches content, and
        # ANDs with property predicates. Builds without the
        # index answer 207-empty (asserted structurally).
        st, hd2, _ = req(port, "PUT", f"{NC}/files/{USER}/media/fox.txt",
                         b"the quick brown fox databases")
        check(st in (201, 204), f"{p} PUT fox.txt -> 201/204 (got {st})")

        def _contains_q(phrase):
            return (
                '<?xml version="1.0" encoding="utf-8" ?>'
                '<D:searchrequest xmlns:D="DAV:">'
                '<D:basicsearch>'
                '<D:select><D:prop><D:displayname/></D:prop></D:select>'
                f'<D:from><D:scope><D:href>{scope}</D:href>'
                '<D:depth>infinity</D:depth></D:scope></D:from>'
                f'<D:where><D:contains>{phrase}</D:contains></D:where>'
                '</D:basicsearch></D:searchrequest>'
            ).encode()

        st, hd2, body = req(port, "SEARCH", NC, _contains_q("databases"),
                            {"Content-Type": "application/xml"})
        text = body.decode("utf-8", "replace")
        hrefs = _hrefs(text)
        check(st == 207, f"{p} contains SEARCH -> 207 (got {st})")
        if f"{NC}/files/{USER}/media/fox.txt" in hrefs:
            check(f"{NC}/files/{USER}/media/note.txt" not in hrefs,
                  f"{p} contains matches only the hit file")
            check(not any("pic.jpg" in h for h in hrefs),
                  f"{p} contains excludes non-text rows")
        else:
            print(f"NOTE {p} full-text index unavailable in this build; "
                  "contains answered empty (shape checked)")
            check(not hrefs, f"{p} contains unavailable -> no rows (got {hrefs!r})")

        # unified search content term: "databases" appears only
        # in fox.txt content (no filename contains it). With the
        # index, the files provider surfaces fox.txt with the
        # match excerpt as subline; without, no entry (shape ok).
        st, hd2, body = req(port, "GET",
                            "/ocs/v2.php/search/providers/files/search?term=databases",
                            headers={"OCS-APIRequest": "true", "Accept": "application/json"})
        check(st == 200, f"{p} usearch content term -> 200 (got {st})")
        try:
            cdata = json.loads(body)["ocs"]["data"]
            centries = cdata.get("entries") or []
        except Exception:
            centries = []
        cpaths = [e.get("attributes", {}).get("path") for e in centries]
        if f"/media/fox.txt" in cpaths:
            fentry = next(e for e in centries
                          if e.get("attributes", {}).get("path") == "/media/fox.txt")
            check("databases" in (fentry.get("subline") or ""),
                  f"{p} usearch content hit carries excerpt subline")
        else:
            check(not cpaths, f"{p} usearch content unavailable -> no rows (got {cpaths!r})")

        # --- unified search (OCS): providers list + files search ---
        uj = {"OCS-APIRequest": "true", "Accept": "application/json"}
        st, hd2, body = req(port, "GET", "/ocs/v2.php/search/providers", headers=uj)
        check(st == 200, f"{p} usearch providers -> 200 (got {st})")
        try:
            prov = json.loads(body)["ocs"]["data"]
        except Exception:
            prov = []
        check(len(prov) == 1 and prov[0].get("id") == "files",
              f"{p} usearch lists exactly the files provider (got {prov!r})")
        check(prov and prov[0].get("filters") == {"term": "string"},
              f"{p} usearch files provider advertises term filter")
        check(prov and prov[0].get("triggers") == ["files"],
              f"{p} usearch files provider triggers")
        # The matrix adapters run with no credential check
        # configured, so an anonymous call reaches the handler
        # (the auth-gated 401 is covered by the oracle run and
        # the is_discovery_request unit checks: unified search
        # never joins the anonymous discovery bypass).
        def _anon(port_, path):
            import urllib.request as _u
            import urllib.error as _e
            r = _u.Request(f"http://127.0.0.1:{port_}{path}", method="GET")
            try:
                with _u.urlopen(r, timeout=10) as resp:
                    return resp.status, resp.read()
            except _e.HTTPError as e:
                return e.code, e.read()
        _st, _body = _anon(port, "/ocs/v2.php/search/providers")
        check(_st == 200 and b"<id>files</id>" in _body,
              f"{p} usearch providers answered without OCS gate header (no-auth matrix, XML form)")
        # files search: filename substring over the seeded tree
        st, hd2, body = req(port, "GET",
                            "/ocs/v2.php/search/providers/files/search?term=pic",
                            headers=uj)
        check(st == 200, f"{p} usearch files search -> 200 (got {st})")
        text = body.decode("utf-8", "replace")
        check('"path":"/media/pic.jpg"' in text, f"{p} usearch entry media/pic.jpg")
        check('"path":"/media/sub/pic2.png"' in text, f"{p} usearch entry nested pic2.png")
        check('"subline":"in media"' in text, f"{p} usearch subline names the folder")
        check('"subline":"in media/sub"' in text, f"{p} usearch nested subline")
        check('"icon":"/index.php/apps/theming/img/core/filetypes/image.svg"' in text,
              f"{p} usearch image icon")
        check('"rounded":false' in text, f"{p} usearch rounded false")
        check("/index.php/core/preview?x=32&y=32&fileId=" in text,
              f"{p} usearch thumbnailUrl shape")
        check("/index.php/f/" in text, f"{p} usearch resourceUrl shape")
        try:
            data = json.loads(body)["ocs"]["data"]
        except Exception:
            data = {}
        check(data.get("isPaginated") is True, f"{p} usearch isPaginated true")
        # pagination: limit=1 + cursor walks the pic hits
        def _page(qs):
            _st, _hd, _body = req(port, "GET",
                                  f"/ocs/v2.php/search/providers/files/search?{qs}",
                                  headers=uj)
            try:
                return json.loads(_body)["ocs"]["data"]
            except Exception:
                return {}
        d1 = _page("term=pic&limit=1")
        check(len(d1.get("entries") or []) == 1 and d1.get("cursor") == 1,
              f"{p} usearch page 1 of walk (got {d1.get('cursor')!r})")
        d2 = _page("term=pic&limit=1&cursor=1")
        check(len(d2.get("entries") or []) == 1 and d2.get("cursor") == 2,
              f"{p} usearch page 2 of walk (got {d2.get('cursor')!r})")
        paths = {(d1.get("entries") or [{}])[0].get("attributes", {}).get("path"),
                 (d2.get("entries") or [{}])[0].get("attributes", {}).get("path")}
        check(paths == {"/media/pic.jpg", "/media/sub/pic2.png"},
              f"{p} usearch walk visits path-sorted entries (got {paths!r})")
        # XML form mirrors the JSON contract
        st, hd2, body = req(port, "GET",
                            "/ocs/v2.php/search/providers/files/search?term=pic",
                            headers={"OCS-APIRequest": "true"})
        text = body.decode("utf-8", "replace")
        check(st == 200 and "<isPaginated>1</isPaginated>" in text,
              f"{p} usearch XML isPaginated (got {st})")
        check("<path>/media/pic.jpg</path>" in text, f"{p} usearch XML entry path")
        check("<rounded></rounded>" in text, f"{p} usearch XML rounded empty element")
        # no term -> 400 envelope (stock parity)
        st, hd2, body = req(port, "GET",
                            "/ocs/v2.php/search/providers/files/search", headers=uj)
        check(st == 400 and b"No valid filters provided" in body,
              f"{p} usearch empty term -> 400 (got {st})")
        # known stock providers answer stock-shaped empty results
        st, hd2, body = req(port, "GET",
                            "/ocs/v2.php/search/providers/comments/search?term=x",
                            headers=uj)
        text = body.decode("utf-8", "replace")
        check(st == 200 and '"name":"Comments"' in text and '"cursor":null' in text,
              f"{p} usearch comments provider empty shape (got {st})")
        st, hd2, body = req(port, "GET",
                            "/ocs/v2.php/search/providers/circles/search?term=x",
                            headers=uj)
        text = body.decode("utf-8", "replace")
        check(st == 200 and '"name":"Teams"' in text and '"cursor":5' in text,
              f"{p} usearch circles provider empty shape (got {st})")
        # unknown provider -> stock 500/996 envelope
        st, hd2, body = req(port, "GET",
                            "/ocs/v2.php/search/providers/bogus/search?term=x",
                            headers=uj)
        check(st == 500 and b'"statuscode":996' in body,
              f"{p} usearch unknown provider -> 500/996 (got {st})")

        # --- previews: /index.php/core/preview (docs/thumbnails-design.md) ---
        # seed is a 16x12 RGB PNG gradient (generated bytes, b64
        # embedded): PNG decodes wherever libpng was probed, and
        # the helper always answers JPEG.
        import base64 as _b64
        tiny_png = _b64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAABAAAAAMCAIAAADkharWAAAAG0lEQVR4nGNkYGgQYGAgHrEwiDKQBEY1jBQNAHMoAoUZ1rPmAAAAAElFTkSuQmCC",
        )
        st, hd2, body = req(port, "PUT", f"{NC}/files/{USER}/media/tiny.png", tiny_png)
        check(st in (201, 204), f"{p} preview seed tiny.png PUT (got {st})")
        st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/media/tiny.png",
                            headers={"Depth": "0", "Content-Type": "application/xml"},
                            body=b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:fileid/></d:prop></d:propfind>')
        mFID = _re.search(r"<[^>]*fileid>([^<]+)<", body.decode("utf-8", "replace"))
        pfid = mFID.group(1) if mFID else ""
        check(bool(pfid), f"{p} preview seed fileid minted ({pfid!r})")
        pvq = f"/index.php/core/preview?fileId={pfid}&x=32&y=32&a=1&mode=cover&forceIcon=0"
        st, hd2, body = req(port, "GET", pvq)
        if st == 200:
            check(hd2.get("content-type") == "image/jpeg",
                  f"{p} preview Content-Type image/jpeg (got {hd2.get('content-type')!r})")
            check(body[:2] == b"\xff\xd8" and body[-2:] == b"\xff\xd9",
                  f"{p} preview JPEG magic + EOI (len {len(body)})")
            check(bool(hd2.get("etag")), f"{p} preview ETag present")
            check("max-age=86400" in (hd2.get("cache-control") or ""),
                  f"{p} preview Cache-Control max-age (got {hd2.get('cache-control')!r})")
            # conditional revalidation
            st3, _h3, _b3 = req(port, "GET", pvq, headers={"If-None-Match": hd2.get("etag", "")})
            check(st3 == 304, f"{p} preview If-None-Match -> 304 (got {st3})")
            # HEAD: headers only
            st4, hd4, body4 = req(port, "HEAD", pvq)
            check(st4 == 200 and len(body4) == 0,
                  f"{p} preview HEAD -> 200 empty (got {st4}, {len(body4)} bytes)")
            # file= path form (.png spelling)
            st5, _h5, body5 = req(port, "GET",
                                  "/index.php/core/preview.png?file=/media/tiny.png&x=32&y=32")
            check(st5 == 200 and body5[:2] == b"\xff\xd8",
                  f"{p} preview file= form -> 200 JPEG (got {st5})")
            # video poster: tiny mp4 seed (1s H.264, moov at
            # end), preview via fileId. Decodes only where an
            # ffmpeg binary is configured for the helper; the
            # 404 shape holds either way.
            tiny_mp4 = _b64.b64decode(
                MP4_B64,
            )
            st, hd2, body = req(port, "PUT", f"{NC}/files/{USER}/media/tiny.mp4", tiny_mp4)
            check(st in (201, 204), f"{p} preview seed tiny.mp4 PUT (got {st})")
            st, hd2, body = req(port, "PROPFIND", f"{NC}/files/{USER}/media/tiny.mp4",
                                headers={"Depth": "0", "Content-Type": "application/xml"},
                                body=b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:fileid/></d:prop></d:propfind>')
            mFID = _re.search(r"<[^>]*fileid>([^<]+)<", body.decode("utf-8", "replace"))
            vfid = mFID.group(1) if mFID else ""
            check(bool(vfid), f"{p} video preview seed fileid minted ({vfid!r})")
            if vfid:
                st, hd2, body = req(port, "GET",
                                    f"/index.php/core/preview?fileId={vfid}&x=32&y=32&a=1")
                if st == 200:
                    check(body[:2] == b"\xff\xd8" and body[-2:] == b"\xff\xd9",
                          f"{p} video poster JPEG magic + EOI (len {len(body)})")
                    check(hd2.get("content-type") == "image/jpeg",
                          f"{p} video poster Content-Type image/jpeg")
                else:
                    print(f"NOTE {p} video poster unavailable (ffmpeg unconfigured?) "
                          f"got {st}; 404 shape checked")
                    check(st == 404, f"{p} video poster unavailable -> 404 (got {st})")
        else:
            # codec-less build or helper missing: decode unavailable,
            # endpoint must still answer the stock error shapes
            print(f"NOTE {p} preview decode unavailable in this build (got {st}); "
                  "success-path asserts skipped, error shapes still checked")
            check(st == 404, f"{p} preview unavailable -> 404 (got {st})")
        # error shapes hold in every build
        st, hd2, body = req(port, "GET",
                            "/index.php/core/preview?fileId=42424242&x=32&y=32")
        check(st == 404 and body.strip() == b"[]",
              f"{p} preview unknown fileId -> 404 [] (got {st}, {body[:20]!r})")
        st, hd2, body = req(port, "GET", "/index.php/core/preview?x=32&y=32")
        check(st == 400 and body.strip() == b"[]",
              f"{p} preview missing fileId -> 400 [] (got {st})")
        # zero dimensions: clients sizing a cell before layout
        # send x=0/y=0 (iOS Details placeholder); serve the 32
        # default instead of the stock 400 the client cannot
        # recover from. Below -1 keeps the stock 400.
        st, hd2, body = req(port, "GET", f"/index.php/core/preview?fileId={pfid}&x=0&y=0")
        check(st != 400, f"{p} preview x=0/y=0 tolerated (got {st})")
        st, hd2, body = req(port, "GET", f"/index.php/core/preview?fileId={pfid}&x=-2&y=32")
        check(st == 400, f"{p} preview x=-2 -> 400 (got {st})")
        st, hd2, body = req(port, "POST", "/index.php/core/preview")
        check(st == 405, f"{p} preview POST -> 405 (got {st})")
        # non-image target: 404 (alldav does not render mime icons)
        st, hd2, body = req(port, "GET",
                            "/index.php/core/preview.png?file=/media/note.txt&x=32&y=32")
        check(st == 404, f"{p} preview text file -> 404 (got {st})")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_per_user_adapter(label, binary, port, workdir, bindir="build"):
    """Section 14: per-user files mode (the production default)
    over real HTTP on each adapter. Two basic-auth users; plain
    files requests land in identity-selected delegates, the
    Nextcloud files/{user} route binds strictly to the principal,
    and arbiter SEARCH scopes to the caller's tree only."""
    root = os.path.join(workdir, label + "-pu-root")
    files_root = os.path.join(workdir, label + "-pu-files")
    links_dir = os.path.join(workdir, label + "-pu-links")
    ap_dir = os.path.join(workdir, label + "-pu-app_password")
    os.makedirs(root)
    os.makedirs(files_root)
    os.makedirs(links_dir)
    p = f"{label}: nc-peruser"
    # Credentials for the h2o (config-driven daemon) run: real
    # app-password rows minted with alldav-admin, since the daemon
    # has no basic-auth backend. The standalone run uses its
    # ALLDAV_BASIC_AUTH_PASSWORD stub instead (see env below).
    admin_bin = os.path.join(ROOT, bindir, "alldav-admin") \
        if os.path.exists(os.path.join(ROOT, bindir, "alldav-admin")) else None
    creds = {}
    if label != "standalone":
        for u in ("alice", "bob"):
            out = subprocess.run(
                [admin_bin, "--store-dir", ap_dir,
                 "app-password", "add", u, "matrix-peruser"],
                capture_output=True, text=True)
            pw = None
            for line in out.stdout.splitlines():
                if line.startswith("app-password: "):
                    pw = line.split(": ", 1)[1].strip()
            check(pw is not None,
                  f"{p} minted app password for {u} (rc={out.returncode})")
            creds[u] = f"{u}:{pw}"
    if label == "standalone":
        argv = [binary, root, str(port)]
        env = dict(os.environ, ALLDAV_NEXTCLOUD="1", ALLDAV_UIDS="alice,bob",
                   ALLDAV_BASIC_PASS="pw-shared",
                   ALLDAV_PER_USER_FILES="1",
                   ALLDAV_FILES_ROOT=files_root,
                   ALLDAV_NC_PUBLIC_LINKS_DIR=links_dir,
                   ALLDAV_NC_APP_PASSWORDS_DIR=ap_dir,
                   ALLDAV_NC_USER="alice")
    else:
        cfg = os.path.join(workdir, label + "-pu.ini")
        with open(cfg, "w") as f:
            f.write(
                "[server]\n"
                f"host = 127.0.0.1\nport = {port}\nworkers = 1\n"
                f"[storage]\nroot = {root}\nfiles_root = {files_root}\n"
                "[dav]\nmount = /\n"
                "[nextcloud]\nenabled = yes\nuser = alice\n"
                f"public_links_dir = {links_dir}\n"
                "[auth_app_password]\n"
                "enabled = yes\n"
                f"store_dir = {ap_dir}\n"
                "[log]\nlevel = error\n"
            )
        argv = [binary, cfg]
        env = dict(os.environ)
    logpath = os.path.join(workdir, label + "-pu.log")
    with open(logpath, "wb") as log:
        proc = subprocess.Popen(
            argv, stdout=log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, start_new_session=True, env=env,
        )
    try:
        wait_port(port, proc)
        A = "alice:pw-shared" if label == "standalone" else creds["alice"]
        B = "bob:pw-shared" if label == "standalone" else creds["bob"]
        # plain-files delegate isolation: alice's PUT lands under
        # files_root/alice, bob sees nothing at the same path
        st, _, _ = req(port, "PUT", "/notes.txt", b"alice-bytes", auth=A)
        check(st in (201, 204), f"{p} alice PUT plain -> 201/204 (got {st})")
        check(os.path.isfile(os.path.join(files_root, "alice", "notes.txt")),
              f"{p} alice delegate holds notes.txt")
        st, _, body = req(port, "GET", "/notes.txt", auth=B)
        check(st == 404, f"{p} bob GET same path -> 404 (got {st})")
        st, _, _ = req(port, "PUT", "/notes.txt", b"bob-bytes", auth=B)
        check(st in (201, 204), f"{p} bob PUT plain -> 201/204 (got {st})")
        st, _, body = req(port, "GET", "/notes.txt", auth=A)
        check(body == b"alice-bytes", f"{p} alice bytes intact after bob PUT")
        # unauthenticated plain request refused (delegate needs identity)
        st, _, _ = req(port, "GET", "/notes.txt")
        check(st in (401, 403), f"{p} anon plain GET refused (got {st})")
        # Nextcloud files/{user} strict binding
        st, _, _ = req(port, "PUT", f"{NC}/files/alice/nc.txt", b"nc-alice",
                       auth=A)
        check(st in (201, 204), f"{p} NC alice PUT -> 201/204 (got {st})")
        st, _, body = req(port, "GET", f"{NC}/files/alice/nc.txt", auth=A)
        check(body == b"nc-alice", f"{p} NC alice GET round-trips")
        st, _, body = req(port, "GET", f"{NC}/files/alice/nc.txt", auth=B)
        check(st in (400, 403, 404) and b"nc-alice" not in body,
              f"{p} NC cross-user GET refused without bytes (got {st})")
        st, _, _ = req(port, "PUT", f"{NC}/files/alice/evil.txt", b"x", auth=B)
        check(st in (400, 403, 404, 409),
              f"{p} NC cross-user PUT refused (got {st})")
        check(not os.path.exists(os.path.join(files_root, "alice", "evil.txt")),
              f"{p} NC cross-user PUT wrote nothing")
        # arbiter SEARCH: alice scope finds her delegate rows under
        # file URLs; bob scope as alice finds nothing
        q = (f'<?xml version="1.0"?>'
             f'<D:searchrequest xmlns:D="DAV:" xmlns:nc="http://nextcloud.org/ns">'
             f'<D:basicsearch>'
             f'<D:select><D:prop><D:displayname/><nc:upload_time/></D:prop></D:select>'
             f'<D:from><D:scope><D:href>{NC}/files/alice</D:href>'
             f'<D:depth>infinity</D:depth></D:scope></D:from>'
             f'</D:basicsearch></D:searchrequest>').encode()
        st, _, body = req(port, "SEARCH", NC, q,
                          {"Content-Type": "application/xml"}, auth=A)
        text = body.decode("utf-8", "replace")
        check(st == 207 and f"{NC}/files/alice/nc.txt" in text,
              f"{p} arbiter SEARCH alice rows (got {st})")
        bob_q = q.replace(b"/files/alice", b"/files/bob")
        st, _, body = req(port, "SEARCH", NC, bob_q,
                          {"Content-Type": "application/xml"}, auth=A)
        check(st in (400, 404) and b"notes.txt" not in body,
              f"{p} arbiter SEARCH cross-user scope refused (got {st})")
        # shares API is authenticated-only (stock 401s anonymous):
        # it must not ride the anonymous discovery bypass, or the
        # handler's own 401 reaches authenticated clients (the iOS
        # Details Sharing tab showed exactly that banner). Anon ->
        # the adapter gate's 401; alice -> her (empty) link list.
        shares = "/ocs/v2.php/apps/files_sharing/api/v1/shares"
        st, _, _ = req(port, "GET", shares,
                       headers={"OCS-APIRequest": "true"})
        check(st == 401, f"{p} anon shares list -> 401 (got {st})")
        st, _, _ = req(port, "GET", shares,
                       headers={"OCS-APIRequest": "true"}, auth=A)
        check(st == 200, f"{p} authed shares list -> 200 (got {st})")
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
        run_per_user_adapter("standalone", standalone, PORTS["standalone"] + 10,
                             workdir, bindir)
        run_per_user_adapter("h2o", h2o_bin, PORTS["h2o"] + 10, workdir, bindir)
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
