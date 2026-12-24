#!/usr/bin/env python3
"""Stock-Nextcloud differential oracle prototype (docs/client-compat.md Sec. 4/6/11).

Runs one seeded scenario set against a stock Nextcloud oracle and
against alldav, then reports classified diffs:

  - status mismatch
  - header mismatch (named contract headers)
  - missing/extra prop (by expanded name, per propstat)
  - propstat placement mismatch (200 vs 404 group)
  - OCS key/type/value mismatch
  - href-set mismatch

Normalization (narrow, per docs/client-compat.md Sec. 6.2):
server-generated ids (oc:id/oc:fileid), etags, and timestamps are
replaced with placeholders; XML prefixes are canonicalized;
volatile headers (Date, Content-Length) are ignored. Everything
else must match or is reported -- normalization never hides a
missing prop/header/key.

Classification: every diff is printed with a suggested class.
Intentional omissions (minimal capabilities strategy) are
recorded in EXPECTED below with reasons; anything not listed is
an unclassified diff and fails the run.

Usage:
  ORACLE_URL=http://127.0.0.1:18080 python3 tests/interop/nextcloud_oracle.py
  ALLDAV_URL=http://127.0.0.1:18081 python3 tests/interop/nextcloud_oracle.py --alldav-only-setup

Requires both servers seeded identically (same user alice, same
media tree). For alldav, seed via the standalone adapter env
matrix shape or the production daemon with an app password; see
--seed-alldav below. Exit 0 iff no unclassified diffs.
"""
import base64
import json
import os
import re
import sys
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET

ORACLE = os.environ.get("ORACLE_URL", "http://127.0.0.1:18080").rstrip("/")
ALLDAV = os.environ.get("ALLDAV_URL", "http://127.0.0.1:18081").rstrip("/")
USER = "alice"
PASS = os.environ.get("ORACLE_PASS", "Oracle-Alice-2026!")
NC = "/remote.php/dav"

# Intentional, reviewed expected diffs: (kind, detail-substr, reason).
# Matched against the flattened key / detail suffix so prefix
# changes do not break them. Anything not listed here fails.
EXPECTED = [
    # --- capabilities inventory (docs/client-compat.md Sec. 7) ---
    # Whole stock-only blocks (minimal-capabilities strategy):
    ("ocs-key", "capabilities.activity", "stock-only block; activity API not implemented, clients hide it"),
    ("ocs-key", "capabilities.app_api", "stock-only block; app API not implemented"),
    ("ocs-key", "capabilities.bruteforce", "stock-only block; delay info not advertised"),
    ("ocs-key", "capabilities.circles", "stock-only block; circles not implemented"),
    ("ocs-key", "capabilities.downloadlimit", "stock-only block; download limits not advertised"),
    ("ocs-key", "capabilities.notifications", "stock-only block; notifications API not implemented"),
    ("ocs-key", "capabilities.password_policy", "stock-only block; clients fall back to server-side policy"),
    ("ocs-key", "capabilities.provisioning_api", "stock-only block; provisioning API not implemented"),
    ("ocs-key", "capabilities.recommendations", "stock-only block; recommendations not implemented"),
    ("ocs-key", "capabilities.systemtags", "stock-only block; systemtags not implemented"),
    ("ocs-key", "capabilities.theming", "stock-only block; no theming surface, clients use defaults"),
    ("ocs-key", "capabilities.user_status", "stock-only block; user status not implemented, clients hide it"),
    ("ocs-key", "capabilities.weather_status", "stock-only block; weather widget not implemented"),
    # Missing keys inside shared blocks (core/dav/files): the
    # block exists on both sides; absent keys mean the client
    # takes its documented fallback. VALUE diffs on shared keys
    # still fail (kind "value" is not matched by these entries).
    ("ocs-key", "capabilities.core.", "stock-only core keys (pollinterval, reference-*, user locale, token creation); absence = client defaults/feature-off"),
    ("ocs-key", "capabilities.dav.absence", "stock-only dav keys (absence handling absent; clients proceed without)"),
    ("ocs-key", "capabilities.dav.search_supports_last_activity", "stock-only dav key; last-activity sort unsupported"),
    ("ocs-key", "capabilities.files.", "stock-only files keys (chunk limits, directEditing, forbidden names, version flags); absence = client defaults"),
    ("ocs-key", "capabilities.files_sharing.", "stock-only sharing sub-keys (sharee/user policies); absence = client defaults"),
    # alldav-only core.status embedding (stock omits it in the
    # capabilities document; clients ignore unknown keys)
    ("ocs-key", "capabilities.core.status.", "alldav embeds status.php fields under core.status; stock leaves them out"),
    ("value", "productname", "productname is the server's own name (Nextcloud vs alldav)"),
    ("value", "version.edition", "edition string is the server's own (empty vs productname)"),
    ("value", "status.version", "patch-level drift within pinned 33.x (normalized in the runner)"),
    # --- SEARCH route supersets ---
    # Stock 404s the arbiter form when the scope href carries the
    # full mount; alldav accepts both forms (79b43c9).
    ("status", "404 vs 207",
     "alldav accepts full-mount scope hrefs stock rejects; permissive superset"),
    # Stock SabreDAV has no SEARCH handler at the files path (501);
    # alldav answers via the NC_ROUTE_FILES intercept. Superset.
    ("status", "501 vs 207",
     "stock files-path SEARCH is 501; alldav answers 207 (superset)"),
    # Seed artifact: clip.mp4 contains text bytes, so stock cannot
    # generate a preview frame and reports has-preview=false.
    # alldav reports true on content-type alone (loop-termination
    # semantics from a6416dc; narrowing is a thumbnails phase-4
    # decision). Real mp4s make stock agree.
    ("propstat", "clip.mp4",
     "fake-mp4 seed artifact: stock has-preview=false (undecodable), alldav=true by type"),
]

CONTRACT_HEADERS = [
    "content-type", "etag", "oc-fileid", "oc-checksum",
    "x-nc-paginate", "x-nc-paginate-token", "allow",
    "www-authenticate", "location",
]

diffs = []
unclassified = []


def record(scenario, kind, detail, side_a, side_b, klass="unclassified"):
    diffs.append((scenario, kind, detail, klass))
    is_expected = any(kind == k and (sub in detail or detail.endswith(sub) or sub in detail.rsplit(".", 1)[-1])
                      for (k, sub, _r) in EXPECTED)
    tag = "EXPECTED" if is_expected else "DIFF"
    if not is_expected:
        unclassified.append((scenario, kind, detail))
    print(f"{tag:9s} [{scenario}] {kind}: {detail}  (stock={side_a!r} alldav={side_b!r})")


def req(base, method, path, body=None, headers=None, auth=True, timeout=30):
    url = base + path
    h = dict(headers or {})
    if auth:
        h["Authorization"] = "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode()
    r = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def media_body(scope_href, comments=True, limit=100):
    c1 = "<!-- ====================================================== -->\n" if comments else ""
    c2 = "<!-- Media search: image/video by modified date, newest first. -->\n" if comments else ""
    return (
        '<?xml version="1.0"?>\n'
        f'<d:searchrequest xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" '
        'xmlns:nc="http://nextcloud.org/ns">\n'
        f'{c1}<d:basicsearch>\n{c2}<d:select><d:prop>'
        '<oc:id/><oc:fileid/><oc:permissions/><oc:favorite/>'
        '<d:getetag/><d:getlastmodified/><nc:upload_time/><oc:size/>'
        '<nc:has-preview/><nc:metadata-files-live-photo/>'
        '<nc:metadata-photos-gps/><nc:metadata-photos-original_date_time/>'
        '</d:prop></d:select>\n'
        f'<d:from><d:scope><d:href>{scope_href}</d:href>'
        '<d:depth>infinity</d:depth></d:scope></d:from>\n'
        '<d:where><d:and><d:or>'
        '<d:like><d:prop><d:getcontenttype/></d:prop><d:literal>image/%</d:literal></d:like>'
        '<d:like><d:prop><d:getcontenttype/></d:prop><d:literal>video/%</d:literal></d:like>'
        '</d:or><d:and>'
        '<d:lte><d:prop><d:getlastmodified/></d:prop><d:literal>2035-01-01T00:00:00+00:00</d:literal></d:lte>'
        '<d:gte><d:prop><d:getlastmodified/></d:prop><d:literal>1970-01-01T00:00:00+00:00</d:literal></d:gte>'
        '</d:and></d:and></d:where>\n'
        '<d:orderby>'
        '<d:order><d:prop><d:getlastmodified/></d:prop><d:descending/></d:order>'
        '<d:order><d:prop><d:displayname/></d:prop><d:descending/></d:order>'
        '</d:orderby>\n'
        f'<d:limit><d:nresults>{limit}</d:nresults></d:limit>\n'
        '</d:basicsearch></d:searchrequest>'
    ).encode()


VOLATILE_PROP_LOCALS = {"id", "fileid", "etag", "getetag", "getlastmodified",
                        "upload_time", "creationtime"}


def local(tag):
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def nsuri(tag):
    if tag.startswith("{"):
        return tag[1:].split("}", 1)[0]
    return ""


def parse_multistatus(body):
    """Return {href: {status-group: {(ns,local): value-or-None}}}."""
    out = {}
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    for resp in root:
        href_el = resp.find("{DAV:}href")
        if href_el is None:
            continue
        href = href_el.text or ""
        groups = {}
        for ps in resp.findall("{DAV:}propstat"):
            st_el = ps.find("{DAV:}status")
            st = (st_el.text or "").strip() if st_el is not None else "?"
            code = st.split()[1] if len(st.split()) >= 2 else st
            props = {}
            prop_el = ps.find("{DAV:}prop")
            if prop_el is not None:
                for p in prop_el:
                    name = (nsuri(p.tag), local(p.tag))
                    val = (p.text or "").strip()
                    if name[1] in VOLATILE_PROP_LOCALS:
                        val = "<volatile>"
                    props[name] = val
            groups[code] = props
        out[href] = groups
    return out


def norm_href(h):
    return re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16))
                  if int(m.group(1), 16) < 128 else m.group(0), h)


def canon_header(h, v):
    if v is None:
        return None
    if h == "content-type":
        # charset quoting is representation, not contract:
        # stock emits charset="utf-8", alldav charset=utf-8
        return v.replace('"', "").strip().lower()
    return v


def compare_headers(scen, ha, hb):
    for h in CONTRACT_HEADERS:
        va, vb = ha.get(h), hb.get(h)
        if h in ("etag", "oc-fileid"):
            va = vb = "<volatile>" if (va or vb) else None
        va, vb = canon_header(h, va), canon_header(h, vb)
        if va != vb:
            record(scen, "header", h, va, vb)


def compare_status(scen, sa, sb):
    if sa != sb:
        record(scen, "status", f"HTTP {sa} vs {sb}", sa, sb)


def flatten_ocs(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten_ocs(v, f"{prefix}.{k}" if prefix else k))
    elif isinstance(obj, list):
        out[prefix] = f"list[{len(obj)}]"
        for i, v in enumerate(obj):
            out.update(flatten_ocs(v, f"{prefix}[{i}]"))
    else:
        t = type(obj).__name__
        out[prefix] = f"{t}:{obj if not isinstance(obj, (int, float)) or prefix.endswith(('version','string')) else '<num>'}"
    return out


def scenario_discovery():
    scen = "discovery"
    # status.php (anonymous)
    sa, ha, ba = req(ORACLE, "GET", "/status.php", auth=False)
    sb, hb, bb = req(ALLDAV, "GET", "/status.php", auth=False)
    compare_status(scen, sa, sb)
    try:
        ja, jb = json.loads(ba), json.loads(bb)
        for doc in (ja, jb):
            v = doc.get("version")
            if isinstance(v, str):
                m = re.match(r"(\d+\.\d+)", v)
                if m:
                    doc["version"] = m.group(1)
        for k in sorted(set(ja) | set(jb)):
            if ja.get(k) != jb.get(k):
                record(scen, "value" if k in ja and k in jb else "ocs-key",
                       f"status.{k}", ja.get(k), jb.get(k))
    except ValueError:
        record(scen, "status", "status.php body not JSON on a side", ba[:40], bb[:40])
    # capabilities v2 JSON (authenticated shape clients fetch)
    hdrs = {"OCS-APIRequest": "true", "Accept": "application/json"}
    sa, ha, ba = req(ORACLE, "GET", "/ocs/v2.php/cloud/capabilities", headers=hdrs)
    sb, hb, bb = req(ALLDAV, "GET", "/ocs/v2.php/cloud/capabilities", headers=hdrs)
    compare_status(scen, sa, sb)
    compare_headers(scen, ha, hb)
    try:
        da = json.loads(ba).get("ocs", {}).get("data", {})
        db = json.loads(bb).get("ocs", {}).get("data", {})
    except ValueError:
        record(scen, "status", "capabilities body not JSON on a side", ba[:40], bb[:40])
        return
    # version*: compare major.minor only (patch drift within the
    # pinned 33.x line is not a contract difference)
    for doc in (da, db):
        for holder in (doc, doc.get("version", {})):
            if isinstance(holder, dict):
                for k in ("version", "versionstring", "string"):
                    v = holder.get(k)
                    if isinstance(v, str):
                        m = re.match(r"(\d+\.\d+)", v)
                        if m:
                            holder[k] = m.group(1)
    # block-level comparison: one diff per top-level block present
    # on exactly one side; leaf-level only inside shared blocks
    ca = da.get("capabilities", {}) if isinstance(da.get("capabilities"), dict) else {}
    cb = db.get("capabilities", {}) if isinstance(db.get("capabilities"), dict) else {}
    for k in sorted(set(ca) | set(cb)):
        if k not in ca or k not in cb:
            record(scen, "ocs-key", f"capabilities.{k}", "present" if k in ca else "absent",
                   "present" if k in cb else "absent")
            continue
        fa = flatten_ocs(ca.get(k), f"capabilities.{k}")
        fb = flatten_ocs(cb.get(k), f"capabilities.{k}")
        for kk in sorted(set(fa) | set(fb)):
            if fa.get(kk) != fb.get(kk):
                kind = "value" if kk in fa and kk in fb else "ocs-key"
                record(scen, kind, kk, fa.get(kk), fb.get(kk))
    # version block leaf compare (string normalized above)
    fa = flatten_ocs(da.get("version", {}), "version")
    fb = flatten_ocs(db.get("version", {}), "version")
    for kk in sorted(set(fa) | set(fb)):
        if fa.get(kk) != fb.get(kk):
            kind = "value" if kk in fa and kk in fb else "ocs-key"
            record(scen, kind, kk, fa.get(kk), fb.get(kk))


def scenario_search(label, body, headers=None, path=NC):
    scen = f"search:{label}"
    hdrs = {"Content-Type": "application/xml"}
    hdrs.update(headers or {})
    sa, ha, ba = req(ORACLE, "SEARCH", path, body=body, headers=hdrs)
    sb, hb, bb = req(ALLDAV, "SEARCH", path, body=body, headers=hdrs)
    compare_status(scen, sa, sb)
    if sa != sb:
        # body/header diffs downstream of a status diff are noise
        # (e.g. stock 404 body compared against alldav 207 rows)
        return
    compare_headers(scen, ha, hb)
    ma, mb = parse_multistatus(ba), parse_multistatus(bb)
    if ma is None or mb is None:
        record(scen, "status", "multistatus unparseable on a side",
               None if ma is None else "ok", None if mb is None else "ok")
        return
    ha_set = {norm_href(h) for h in ma}
    hb_set = {norm_href(h) for h in mb}
    for h in sorted(ha_set - hb_set):
        record(scen, "href-set", f"stock-only row {h}", "present", "absent")
    for h in sorted(hb_set - ha_set):
        record(scen, "href-set", f"alldav-only row {h}", "absent", "present")
    for h in sorted(ha_set & hb_set):
        ga, gb = ma[[k for k in ma if norm_href(k) == h][0]], mb[[k for k in mb if norm_href(k) == h][0]]
        for code in sorted(set(ga) | set(gb)):
            pa, pb = ga.get(code, {}), gb.get(code, {})
            for name in sorted(set(pa) | set(pb)):
                if pa.get(name) != pb.get(name):
                    record(scen, "propstat" if name in pa and name in pb else "prop-placement",
                           f"{h} [{code}] {name[0]}#{name[1]}", pa.get(name), pb.get(name))
        # cross-group placement: prop in 200 on one side, 404 on the other
        all_a = {n for g in ga.values() for n in g}
        all_b = {n for g in gb.values() for n in g}
        for name in sorted(all_a & all_b):
            ca = next((c for c, g in ga.items() if name in g), None)
            cb = next((c for c, g in gb.items() if name in g), None)
            if ca != cb:
                record(scen, "prop-placement", f"{h} {name[1]} stock@{ca} alldav@{cb}", ca, cb)


def main():
    scenario_discovery()
    full_scope = f"{NC}/files/{USER}"
    mount_rel = f"/files/{USER}"
    scenario_search("arbiter-full-scope", media_body(full_scope))
    scenario_search("arbiter-mount-relative-scope", media_body(mount_rel))
    scenario_search("arbiter-no-comments", media_body(full_scope, comments=False))
    scenario_search("paginate-page1", media_body(full_scope, limit=1000),
                    headers={"X-NC-Paginate": "true", "X-NC-Paginate-Count": "2",
                             "X-NC-Paginate-Offset": "0"})
    scenario_search("files-addressed", media_body(full_scope), path=f"{NC}/files/{USER}")
    print(f"\n{len(diffs)} diff(s), {len(unclassified)} unclassified")
    if unclassified:
        print("UNCLASSIFIED DIFFS:")
        for s, k, d in unclassified:
            print(f"  [{s}] {k}: {d}")
        return 1
    print("ORACLE OK: no unclassified diffs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
