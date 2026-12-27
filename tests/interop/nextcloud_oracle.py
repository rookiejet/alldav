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
    ("ocs-key", "capabilities.activity", "activity block present on both sides since the apiv2 implementation; remaining diffs are value-level (filter names, icon URLs) and classified per-run"),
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
    # The whole block is absent unless a public-links directory
    # is configured (nc_public_dir gate); clients take defaults.
    ("ocs-key", "capabilities.files_sharing", "files_sharing block absent without public-links config; clients take defaults"),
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
    # Stock falls back to the file mtime as
    # metadata-photos-original_date_time when a photo has no
    # EXIF (rootpic.jpg seed bytes are not a real JPEG); alldav
    # implements the same EXIF -> filename -> mtime chain live
    # at collect (docs/search.md Sec. 6.3), so placements agree.
    # gps.jpg is the fuzz corpus seed: PHP's exif reader rejects
    # it (stock falls back to mtime, no GPS prop), alldav's
    # parser accepts it. Real JPEGs agree byte-for-byte.
    ("prop-placement", "metadata-photos-gps",
     "gps.jpg fuzz seed: stock PHP exif rejects it (404), alldav parses it (200)"),
    ("propstat", "metadata-photos-original_date_time",
     "gps.jpg fuzz seed: stock falls back to mtime, alldav reads EXIF DTO"),
    # --- unified search (OCS) provider inventory ---
    # Stock ships six default providers; alldav implements files
    # only. The other five search endpoints still answer with
    # stock-shaped empty results (scenario usearch:known-empty).
    ("ocs-key", "provider.systemtags", "stock-only unified-search provider (Tags); alldav keeps the empty-result shape only"),
    ("ocs-key", "provider.circles", "stock-only unified-search provider (Teams); alldav keeps the empty-result shape only"),
    ("ocs-key", "provider.comments", "stock-only unified-search provider (Comments); alldav keeps the empty-result shape only"),
    ("ocs-key", "provider.settings_apps", "stock-only unified-search provider (Apps); alldav keeps the empty-result shape only"),
    ("ocs-key", "provider.settings", "stock-only unified-search provider (Settings); alldav keeps the empty-result shape only"),
    ("ocs-key", "xml-provider.systemtags", "stock-only unified-search provider (Tags), XML form"),
    ("ocs-key", "xml-provider.circles", "stock-only unified-search provider (Teams), XML form"),
    ("ocs-key", "xml-provider.comments", "stock-only unified-search provider (Comments), XML form"),
    ("ocs-key", "xml-provider.settings_apps", "stock-only unified-search provider (Apps), XML form"),
    ("ocs-key", "xml-provider.settings", "stock-only unified-search provider (Settings), XML form"),
    # The files provider filter map: stock advertises the full
    # filter set; alldav supports term only and says so.
    ("ocs-key", "provider.files.filters.", "stock files-provider filters beyond term are not implemented; client falls back to term search"),
    ("ocs-key", "xml-provider.files.filters.", "stock files-provider filters beyond term, XML form"),
    # --- previews (docs/thumbnails-design.md phases 1-2) ---
    # Stock preserves the source container (a PNG source answers
    # image/png); alldav always transcodes to JPEG. Clients only
    # need an image players accept: this is the documented
    # deviation recorded in the design doc.
    ("header", "content-type",
     "stock preserves source format (image/png for PNG sources); alldav always transcodes previews to image/jpeg"),
    ("value", "preview body format",
     "body container differs with the content-type deviation above (stock PNG/SVG bytes vs alldav JPEG bytes)"),
    # Stock caps previews at the source pixels and quantizes the
    # requested box to cached size classes; alldav scales into
    # the requested class box (upscaling past the source). The
    # client centers whatever box it gets; the render size
    # differs, the contract does not.
    ("value", "preview dims",
     "stock serves source-sized previews (no upscale; bucketed cache sizes); alldav scales to the requested size-class box"),
    # ETags are over the served bytes: different bytes, different
    # hash, different algorithm (md5 stock, sha256 alldav).
    ("header", "etag",
     "preview ETag hashes differ: distinct bytes (format/size classes above) and md5 vs sha256 namespaces; presence handled by compare_headers volatile rule"),
    # Stock renders a mime-type icon PNG for previews of
    # undecodable files (text files, undecodable images with
    # mimeFallback); alldav answers the stock 404 [] shape and
    # never renders icons. Documented deviation.
    ("status", "HTTP 200 vs 404",
     "stock renders a mime-icon preview for undecodable files; alldav 404s (documented deviation, no icon rendering)"),
    # mimeFallback=1 on an undecodable image: stock redirects to
    # the filetype SVG; alldav has no icon surface and keeps the
    # 404 [] shape. Same deviation as the previous entry.
    ("status", "HTTP 303 vs 404",
     "mimeFallback redirect to the stock filetype icon is not implemented; alldav answers 404 []"),
    # Stock 405 carries no Allow header; alldav sends
    # "Allow: GET, HEAD". Header superset on the error path.
    ("header", "allow",
     "alldav adds Allow: GET, HEAD to the preview 405; stock sends none"),
    # Oracle GD lacks JPEG support, so stock cannot decode the
    # seeded pic.jpg: 404 (or the 303 above with mimeFallback)
    # while alldav serves the real preview. This is an oracle
    # build artifact, not a contract difference: a stock server
    # with JPEG GD agrees with alldav.
    ("status", "HTTP 404 vs 200",
     "oracle stock GD cannot decode JPEG seeds (404 vs alldav 200); oracle build artifact, not a contract difference"),
    # Standalone-adapter environment artifacts: the env-stub auth
    # layer maps anonymous requests differently than stock's
    # session auth (401). The production adapters (h2o/pam+cgi)
    # reject anonymous calls like stock.
    ("status", "401 vs 200",
     "standalone env-stub auth accepts anonymous unified search; stock 401s (adapter artifact)"),
    ("status", "401 vs 400",
     "standalone env-stub auth maps anonymous preview to 400; stock 401s (adapter artifact)"),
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


def _norm_usearch_entry(e, base):
    """Normalize one unified-search entry: server ids/hosts are
    volatile; the icon version hash is per-install."""
    out = dict(e)
    for k in ("thumbnailUrl", "resourceUrl"):
        v = out.get(k)
        if isinstance(v, str):
            v = v.replace(base, "<base>")
            v = re.sub(r"(fileId=|/f/)\d+", r"\1<id>", v)
            out[k] = v
    attrs = out.get("attributes")
    if isinstance(attrs, dict) and "fileId" in attrs:
        attrs = dict(attrs)
        attrs["fileId"] = "<id>"
        out["attributes"] = attrs
    icon = out.get("icon")
    if isinstance(icon, str):
        out["icon"] = icon.split("?v=")[0]
    return out


def _flatten_xml_elem(el, prefix, out):
    kids = list(el)
    if not kids:
        out[prefix] = (el.text or "").strip()
        return
    seen = {}
    for k in kids:
        tag = local(k.tag)
        n = seen.get(tag, 0)
        seen[tag] = n + 1
        seg = tag if n == 0 else f"{tag}[{n}]"
        _flatten_xml_elem(k, f"{prefix}.{seg}", out)


def scenario_unified_search():
    scen = "usearch"
    hdrs = {"OCS-APIRequest": "true", "Accept": "application/json"}

    def get(base, path, headers=None, auth=True):
        return req(base, "GET", path, headers=headers or hdrs, auth=auth)

    def doc(body):
        try:
            return json.loads(body)
        except ValueError:
            return None

    def meta_of(body):
        d = doc(body)
        if not isinstance(d, dict):
            return None
        m = d.get("ocs", {}).get("meta", {})
        return {k: m.get(k) for k in ("status", "statuscode", "message")}

    # --- provider list (JSON): set-compare by id, then per-id ---
    sa, ha, ba = get(ORACLE, "/ocs/v2.php/search/providers")
    sb, hb, bb = get(ALLDAV, "/ocs/v2.php/search/providers")
    compare_status(scen, sa, sb)
    compare_headers(scen, ha, hb)
    if meta_of(ba) != meta_of(bb):
        record(scen, "value", "meta.providers", meta_of(ba), meta_of(bb))
    da = (doc(ba) or {}).get("ocs", {}).get("data") or []
    db = (doc(bb) or {}).get("ocs", {}).get("data") or []
    pa = {p.get("id"): p for p in da if isinstance(p, dict)}
    pb = {p.get("id"): p for p in db if isinstance(p, dict)}
    for pid in sorted(set(pa) | set(pb)):
        if pid not in pb:
            record(scen, "ocs-key", f"provider.{pid}", "present", "absent")
            continue
        if pid not in pa:
            record(scen, "ocs-key", f"provider.{pid}", "absent", "present")
            continue
        fa = flatten_ocs(pa[pid], f"provider.{pid}")
        fb = flatten_ocs(pb[pid], f"provider.{pid}")
        for kk in sorted(set(fa) | set(fb)):
            if fa.get(kk) != fb.get(kk):
                kind = "value" if kk in fa and kk in fb else "ocs-key"
                record(scen, kind, kk, fa.get(kk), fb.get(kk))
    # --- provider list (XML): per-id element compare ---
    xh = {"OCS-APIRequest": "true"}
    sa, ha, ba = get(ORACLE, "/ocs/v2.php/search/providers", headers=xh)
    sb, hb, bb = get(ALLDAV, "/ocs/v2.php/search/providers", headers=xh)
    compare_status(scen, sa, sb)
    xa = xb = None
    try:
        xa = ET.fromstring(ba)
        xb = ET.fromstring(bb)
    except ET.ParseError:
        pass
    if xa is None or xb is None:
        record(scen, "status", "providers XML unparseable on a side",
               None if xa is None else "ok", None if xb is None else "ok")
    else:
        def by_id(root):
            out = {}
            data = root.find("data")
            if data is None:
                return out
            for el in data:
                id_el = el.find("id")
                if id_el is not None and id_el.text:
                    out[id_el.text.strip()] = el
            return out
        ea, eb = by_id(xa), by_id(xb)
        for pid in sorted(set(ea) | set(eb)):
            if pid not in eb:
                record(scen, "ocs-key", f"xml-provider.{pid}", "present", "absent")
                continue
            if pid not in ea:
                record(scen, "ocs-key", f"xml-provider.{pid}", "absent", "present")
                continue
            fa, fb = {}, {}
            _flatten_xml_elem(ea[pid], f"xml-provider.{pid}", fa)
            _flatten_xml_elem(eb[pid], f"xml-provider.{pid}", fb)
            for kk in sorted(set(fa) | set(fb)):
                if fa.get(kk) != fb.get(kk):
                    kind = "value" if kk in fa and kk in fb else "ocs-key"
                    record(scen, kind, kk, fa.get(kk), fb.get(kk))

    # --- files search: entries set-compare on normalized paths ---
    # Term chosen to hit only the seeded media tree on both sides
    # (stock carries welcome files alldav lacks; "pic" hits none).
    def files_search(base, qs):
        return get(base, f"/ocs/v2.php/search/providers/files/search?{qs}")

    def entries_of(body, base):
        d = doc(body)
        if not isinstance(d, dict):
            return None, None
        data = d.get("ocs", {}).get("data") or {}
        if not isinstance(data, dict):
            return {}, data
        ents = data.get("entries") or []
        return {_norm_usearch_entry(e, base).get("attributes", {}).get("path", "?"):
                _norm_usearch_entry(e, base) for e in ents if isinstance(e, dict)}, data

    def compare_entries(label, qs, auth=True):
        s2 = f"usearch:{label}"
        sa, ha, ba = files_search(ORACLE, qs) if auth else get(ORACLE, f"/ocs/v2.php/search/providers/files/search?{qs}", auth=False)
        sb, hb, bb = files_search(ALLDAV, qs) if auth else get(ALLDAV, f"/ocs/v2.php/search/providers/files/search?{qs}", auth=False)
        compare_status(s2, sa, sb)
        if sa != sb:
            return
        if not auth:
            return
        ea, da2 = entries_of(ba, ORACLE)
        eb, db2 = entries_of(bb, ALLDAV)
        if ea is None or eb is None:
            record(s2, "status", "files-search body not JSON on a side", "ok" if ea is not None else None,
                   "ok" if eb is not None else None)
            return
        ca = da2.get("cursor") if isinstance(da2, dict) else None
        cb = db2.get("cursor") if isinstance(db2, dict) else None
        # stock cursors are positional (offset+limit); compare the
        # echoed isPaginated/name and entry payloads, not the raw
        # count, which depends on stock-only welcome files never
        # matching the chosen terms (verified live).
        for k in ("name", "isPaginated"):
            va = da2.get(k) if isinstance(da2, dict) else None
            vb = db2.get(k) if isinstance(db2, dict) else None
            if va != vb:
                record(s2, "value", f"data.{k}", va, vb)
        if ca != cb:
            record(s2, "value", "data.cursor", ca, cb)
        for p in sorted(set(ea) | set(eb)):
            if p not in ea:
                record(s2, "href-set", f"alldav-only entry {p}", "absent", "present")
            elif p not in eb:
                record(s2, "href-set", f"stock-only entry {p}", "present", "absent")
            elif ea[p] != eb[p]:
                fa = flatten_ocs(ea[p], "entry")
                fb = flatten_ocs(eb[p], "entry")
                for kk in sorted(set(fa) | set(fb)):
                    if fa.get(kk) != fb.get(kk):
                        kind = "value" if kk in fa and kk in fb else "ocs-key"
                        record(s2, kind, f"entry{kk[5:]}", fa.get(kk), fb.get(kk))

    compare_entries("term-pic", "term=pic")
    compare_entries("term-rootpic", "term=rootpic")
    compare_entries("term-nomatch", "term=zzzqq")
    compare_entries("empty-term", "")
    compare_entries("term-pic-anon", "term=pic", auth=False)

    # Paginated walk (limit=1): entry ORDER differs between the
    # implementations (stock: internal file order; alldav:
    # path-sorted) -- clients page by cursor and never assume an
    # order across pages, so compare the union plus page count.
    s2 = "usearch:paginate-walk"
    def walk(base):
        seen, cursor, pages = {}, 0, 0
        while pages < 25:
            _s, _h, body = get(base, f"/ocs/v2.php/search/providers/files/search?term=pic&limit=1&cursor={cursor}")
            ents, data = entries_of(body, base)
            if ents is None or not isinstance(data, dict):
                return None, pages
            for p, e in ents.items():
                seen[p] = e
            pages += 1
            nxt = data.get("cursor")
            if not ents or not isinstance(nxt, int) or nxt <= cursor:
                if not ents:
                    break
                return None, pages
            cursor = nxt
        return seen, pages
    wa, pa_ge = walk(ORACLE)
    wb, pb_ge = walk(ALLDAV)
    if wa is None or wb is None:
        record(s2, "status", "paginate walk failed on a side",
               None if wa is None else "ok", None if wb is None else "ok")
    else:
        for p in sorted(set(wa) | set(wb)):
            if p not in wa:
                record(s2, "href-set", f"alldav-only entry {p}", "absent", "present")
            elif p not in wb:
                record(s2, "href-set", f"stock-only entry {p}", "present", "absent")
            elif wa[p] != wb[p]:
                record(s2, "value", f"entry {p}", "differs", "differs")
        if pa_ge != pb_ge:
            record(s2, "value", "paginate page count", pa_ge, pb_ge)

    # --- known stock providers: empty-result shapes ---
    for pid, pname, pag in (("systemtags", "Tags", False), ("circles", "Teams", True),
                            ("comments", "Comments", False), ("settings_apps", "Apps", False),
                            ("settings", "Settings", False)):
        s2 = f"usearch:known-{pid}"
        path = f"/ocs/v2.php/search/providers/{pid}/search?term=x"
        sa, ha, ba = get(ORACLE, path)
        sb, hb, bb = get(ALLDAV, path)
        compare_status(s2, sa, sb)
        if sa != sb:
            continue
        d_a = (doc(ba) or {}).get("ocs", {}).get("data") or {}
        d_b = (doc(bb) or {}).get("ocs", {}).get("data") or {}
        for k in ("name", "isPaginated", "cursor"):
            if d_a.get(k) != d_b.get(k):
                record(s2, "value", f"data.{k}", d_a.get(k), d_b.get(k))
        if d_a.get("entries") != d_b.get("entries"):
            record(s2, "value", "data.entries", d_a.get("entries"), d_b.get("entries"))

    # --- unknown provider: 500/996 envelope ---
    s2 = "usearch:unknown-provider"
    path = "/ocs/v2.php/search/providers/bogus/search?term=x"
    sa, ha, ba = get(ORACLE, path)
    sb, hb, bb = get(ALLDAV, path)
    compare_status(s2, sa, sb)
    if meta_of(ba) != meta_of(bb):
        record(s2, "value", "meta.unknown", meta_of(ba), meta_of(bb))

    # --- v1 shape (statuscode 100 + legacy fields) ---
    s2 = "usearch:v1"
    sa, ha, ba = get(ORACLE, "/ocs/v1.php/search/providers/files/search?term=rootpic")
    sb, hb, bb = get(ALLDAV, "/ocs/v1.php/search/providers/files/search?term=rootpic")
    compare_status(s2, sa, sb)
    d_a = doc(ba) or {}
    d_b = doc(bb) or {}
    ma_ = d_a.get("ocs", {}).get("meta", {})
    mb_ = d_b.get("ocs", {}).get("meta", {})
    for k in ("status", "statuscode", "totalitems", "itemsperpage"):
        if ma_.get(k) != mb_.get(k):
            record(s2, "value", f"meta.{k}", ma_.get(k), mb_.get(k))


def _jpeg_dims(body):
    """(w, h) from the SOF segment, or None for non-JPEG bodies."""
    if len(body) < 4 or body[0] != 0xFF or body[1] != 0xD8:
        return None
    i = 2
    while i + 9 < len(body):
        if body[i] != 0xFF:
            i += 1
            continue
        mk = body[i + 1]
        if mk in (0xC0, 0xC1, 0xC2):
            return (int.from_bytes(body[i + 7:i + 9], "big"),
                    int.from_bytes(body[i + 5:i + 7], "big"))
        if mk in (0xD9, 0xDA):
            break
        seg = int.from_bytes(body[i + 2:i + 4], "big")
        if seg < 2:
            break
        i += 2 + seg
    return None


def _preview_fid(base, rel):
    """Mint/observe a file's oc:fileid via PROPFIND (each server
    has its own id space; the runner never compares the values)."""
    body = (b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:" '
            b'xmlns:oc="http://owncloud.org/ns"><d:prop><oc:fileid/></d:prop></d:propfind>')
    st, _h, b = req(base, "PROPFIND", f"{NC}/files/{USER}/{rel}", body=body,
                    headers={"Depth": "0", "Content-Type": "application/xml"})
    if st != 207:
        return None
    m = re.search(r"<[^>]*fileid>([^<]+)<", b.decode("utf-8", "replace"))
    return m.group(1) if m else None


def _preview_pair(scen, label, path_a, path_b, **kw):
    """One preview request pair with per-side paths (fileIds
    differ per server). Status and contract headers compare
    directly; image bodies compare by JPEG-ness and, when both
    sides serve JPEG, by decoded dimensions."""
    sa, ha, ba = req(ORACLE, "GET", path_a, **kw)
    sb, hb, bb = req(ALLDAV, "GET", path_b, **kw)
    compare_status(scen, sa, sb)
    if sa == sb == 200:
        compare_headers(scen, ha, hb)
        da, db = _jpeg_dims(ba), _jpeg_dims(bb)
        if (da is None) != (db is None):
            record(scen, "value", "preview body format",
                   "jpeg" if da else "non-jpeg", "jpeg" if db else "non-jpeg")
        elif da is not None and da != db:
            record(scen, "value", "preview dims", da, db)
    return sa, ha, ba, sb, hb, bb


def scenario_preview():
    scen = "preview"
    # real.png: decodable by both stacks (stock GD has PNG).
    fa = _preview_fid(ORACLE, "media/real.png")
    fb = _preview_fid(ALLDAV, "media/real.png")
    if fa and fb:
        _preview_pair(scen, "fileId png",
                      f"/index.php/core/preview?fileId={fa}&x=32&y=32&a=1&mode=cover&forceIcon=0",
                      f"/index.php/core/preview?fileId={fb}&x=32&y=32&a=1&mode=cover&forceIcon=0")
        _preview_pair(scen, "fileId png big",
                      f"/index.php/core/preview?fileId={fa}&x=512&y=512&a=1",
                      f"/index.php/core/preview?fileId={fb}&x=512&y=512&a=1")
        _preview_pair(scen, "fileId png defaults",
                      f"/index.php/core/preview?fileId={fa}",
                      f"/index.php/core/preview?fileId={fb}")
        _preview_pair(scen, "fileId png mimeFallback",
                      f"/index.php/core/preview?fileId={fa}&x=32&y=32&mimeFallback=1",
                      f"/index.php/core/preview?fileId={fb}&x=32&y=32&mimeFallback=1")
        # HEAD + conditional revalidation on the decodable PNG.
        sa, ha, ba = req(ORACLE, "HEAD",
                         f"/index.php/core/preview?fileId={fa}&x=32&y=32&a=1&mode=cover")
        sb, hb, bb = req(ALLDAV, "HEAD",
                         f"/index.php/core/preview?fileId={fb}&x=32&y=32&a=1&mode=cover")
        compare_status(scen, sa, sb)
        if sa == sb == 200:
            for h in ("content-type", "etag"):
                va = "<volatile>" if ha.get(h) else None
                vb = "<volatile>" if hb.get(h) else None
                if h == "content-type":
                    va, vb = ha.get(h), hb.get(h)
                if va != vb:
                    record(scen, "header", h, va, vb)
            et_a = ha.get("etag") or ""
            et_b = hb.get("etag") or ""
            sa2, _h2, _b2 = req(ORACLE, "GET",
                                f"/index.php/core/preview?fileId={fa}&x=32&y=32&a=1&mode=cover",
                                headers={"If-None-Match": et_a})
            sb2, _h3, _b3 = req(ALLDAV, "GET",
                                f"/index.php/core/preview?fileId={fb}&x=32&y=32&a=1&mode=cover",
                                headers={"If-None-Match": et_b})
            compare_status(scen, sa2, sb2)
    # file= path form (preview.png spelling), PNG and JPEG seeds.
    for fname in ("real.png", "pic.jpg"):
        _preview_pair(scen, f"file= {fname}",
                      f"/index.php/core/preview.png?file=/media/{fname}&x=32&y=32",
                      f"/index.php/core/preview.png?file=/media/{fname}&x=32&y=32")
        _preview_pair(scen, f"file= {fname} mimeFallback",
                      f"/index.php/core/preview.png?file=/media/{fname}&x=32&y=32&mimeFallback=1",
                      f"/index.php/core/preview.png?file=/media/{fname}&x=32&y=32&mimeFallback=1")
    # pic.jpg by fileId: stock GD cannot decode JPEG in the
    # oracle build (EXPECTED covers the status split).
    ja = _preview_fid(ORACLE, "media/pic.jpg")
    jb = _preview_fid(ALLDAV, "media/pic.jpg")
    if ja and jb:
        _preview_pair(scen, "fileId jpg",
                      f"/index.php/core/preview?fileId={ja}&x=32&y=32",
                      f"/index.php/core/preview?fileId={jb}&x=32&y=32")
        _preview_pair(scen, "fileId jpg mimeFallback",
                      f"/index.php/core/preview?fileId={ja}&x=32&y=32&mimeFallback=1",
                      f"/index.php/core/preview?fileId={jb}&x=32&y=32&mimeFallback=1")
    # undecodable target: stock renders a mime icon, alldav 404s
    # (EXPECTED).
    na = _preview_fid(ORACLE, "media/note.txt")
    nb = _preview_fid(ALLDAV, "media/note.txt")
    if na and nb:
        _preview_pair(scen, "fileId text",
                      f"/index.php/core/preview?fileId={na}&x=32&y=32",
                      f"/index.php/core/preview?fileId={nb}&x=32&y=32")
    _preview_pair(scen, "file= text",
                  "/index.php/core/preview.png?file=/media/note.txt&x=32&y=32",
                  "/index.php/core/preview.png?file=/media/note.txt&x=32&y=32")
    # collections 404 on both.
    for coll in ("media", "media/sub"):
        ca = _preview_fid(ORACLE, coll)
        cb = _preview_fid(ALLDAV, coll)
        if ca and cb:
            _preview_pair(scen, f"fileId collection {coll}",
                          f"/index.php/core/preview?fileId={ca}&x=32&y=32",
                          f"/index.php/core/preview?fileId={cb}&x=32&y=32")
    # error shapes: identical statuses, body is the stock []
    # envelope on both sides.
    err_pairs = [
        ("unknown fileId", "/index.php/core/preview?fileId=42424242&x=32&y=32",
         "/index.php/core/preview?fileId=42424242&x=32&y=32"),
        ("missing fileId", "/index.php/core/preview?x=32&y=32",
         "/index.php/core/preview?x=32&y=32"),
    ]
    if fa and fb:
        err_pairs.append(("x=0", f"/index.php/core/preview?fileId={fa}&x=0&y=32",
                          f"/index.php/core/preview?fileId={fb}&x=0&y=32"))
    for label, pa, pb in err_pairs:
        sa, ha, ba = req(ORACLE, "GET", pa)
        sb, hb, bb = req(ALLDAV, "GET", pb)
        compare_status(scen, sa, sb)
        if ba.strip() != bb.strip():
            record(scen, "value", f"{label} body", ba[:40], bb[:40])
    sa, _ha, _ba = req(ORACLE, "POST", "/index.php/core/preview")
    sb, _hb, _bb = req(ALLDAV, "POST", "/index.php/core/preview")
    compare_status(scen, sa, sb)
    compare_headers(scen, _ha, _hb)
    sa, _ha, _ba = req(ORACLE, "GET", "/index.php/core/preview?x=32&y=32", auth=False)
    sb, _hb, _bb = req(ALLDAV, "GET", "/index.php/core/preview?x=32&y=32", auth=False)
    compare_status(scen, sa, sb)


def main():
    scenario_discovery()
    scenario_unified_search()
    scenario_preview()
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
