#!/usr/bin/env python3
"""Fail if the built site (site/dist) has a broken relative link/asset or a host-root absolute link
(other than the 404 page). Keeps the site movable to another domain with one redirect."""
import os, re, sys
# Personal hosts must never appear on the public site (owner rule): guard over EVERY built file and the nginx config.
PERSONAL = re.compile(r"git\.canutethegreat\.com|(?:[a-z0-9-]+\.)*canutethegreat\.(?:com|one)|forgejo\.canutethegreat", re.I)
HERE = os.path.dirname(os.path.abspath(__file__))
# /download/... links have no file in dist: they must match a redirect location in nginx.conf
DL_RE = [re.compile(x.replace("(?<", "(?P<")) for x in
         re.findall(r"location ~ (\^/download/\S+) \{", open(os.path.join(HERE, "nginx.conf")).read())]
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist")
bad = []; pages = 0
for dp, _, fs in os.walk(D):
    for f in fs:
        p = os.path.join(dp, f)
        try: t = open(p, encoding="utf-8").read()
        except UnicodeDecodeError: continue   # binary assets
        for m in PERSONAL.finditer(t):
            bad.append((p, m.group(0), "personal host"))
for f in ("nginx.conf", "Dockerfile", "site.json"):
    for m in PERSONAL.finditer(open(os.path.join(HERE, f), encoding="utf-8").read()):
        bad.append((f, m.group(0), "personal host"))
for dp, _, fs in os.walk(D):
    for f in fs:
        if not f.endswith(".html"):
            continue
        pages += 1
        p = os.path.join(dp, f); t = open(p, encoding="utf-8").read()
        for u in re.findall(r'(?:href|src)="([^"]*)"', t):
            gm = re.match(r"^https://github\.com/CanuteTheGreat/[^/]+/(?:blob|tree)/main/([^#?\"]+)", u)
            if gm and not os.path.exists(os.path.join(os.path.dirname(HERE), gm.group(1).rstrip("/"))):
                bad.append((p, u, "GitHub source link to a repo path that does not exist"))
            if re.match(r"^(?:[a-z][a-z0-9+.-]*:|#|//)", u, re.I):
                continue
            if u.startswith("/") and f != "404.html":
                bad.append((p, u, "host-absolute link")); continue
            path = u.split("#")[0]
            rp = os.path.relpath(os.path.normpath(os.path.join(dp, path)), D) if path else ""
            if rp.startswith("download" + os.sep) or rp == "download":
                if not any(r.match("/" + rp.replace(os.sep, "/")) for r in DL_RE):
                    bad.append((p, u, "download link without nginx redirect"))
                continue
            if not path or f == "404.html":
                continue
            tgt = os.path.normpath(os.path.join(dp, path))
            if os.path.isdir(tgt):
                tgt = os.path.join(tgt, "index.html")
            if not os.path.exists(tgt):
                bad.append((p, u, "missing target"))
# --- shared donation component: give.py + give.css must match give.lock (the same hash in horcrux and patronus) ---
import hashlib
_h = hashlib.sha256()
for _f in ("give.py", "give.css"):
    _h.update(open(os.path.join(HERE, _f), "rb").read())
_lock = open(os.path.join(HERE, "give.lock")).read().split()[0]
if _h.hexdigest() != _lock:
    bad.append(("give.py/give.css", _h.hexdigest(), "shared donation component changed: copy it to BOTH product repos and update give.lock in both"))
_ix = open(os.path.join(D, "index.html"), encoding="utf-8").read() if os.path.exists(os.path.join(D, "index.html")) else ""
if _ix.count('class="wrap givebar"') != 1 or _ix.count('<div class="card">') < 4 or 'id="support"' not in _ix or 'class="give-foot"' not in _ix:
    bad.append(("index.html", "", "donation strip, #support cards or footer line missing"))
for b in bad:
    print("BROKEN", *b, file=sys.stderr)
print(f"checked {pages} pages, {len(bad)} problems")

# --- fault types found by the 2026-12-22 site survey (stale text, wrong titles, unbacked numbers, missing redirects) ---
import json
ARCH = os.path.join("docs", "archive") + os.sep
STALE = [(re.compile(r"\*{0,2}Version\*{0,2}:?\*{0,2}\s*1\.0\.0"), "stale version text (no 1.0.0 exists)"),
         (re.compile(r"Production[ -]Ready", re.I), "'Production Ready' claim"),
         (re.compile(r"yourusername"), "placeholder repository URL"),
         (re.compile(r"Last Updated:\s*2025"), "2025 'Last Updated' stamp"),
         (re.compile("\u00c2|\u00e2\u20ac|\u00c3[\u00a0-\u00bf]"), "mojibake (UTF-8 read as Latin-1)")]
problems = []
pages_html = []
for dp, _, fs in os.walk(D):
    for f in fs:
        if f.endswith(".html"):
            pages_html.append(os.path.join(dp, f))
for p in pages_html:
    t = open(p, encoding="utf-8").read(); rp = os.path.relpath(p, D)
    if rp != "404.html":
        m = re.search(r"<title>([^<]*)</title>", t)
        title = m.group(1) if m else ""
        a, _, b = title.partition(" - ")
        if not title or a.strip() == b.strip():
            problems.append((rp, title, "title missing or repeats itself"))
        if 'property="og:image"' not in t:
            problems.append((rp, "", "no og:image"))
    archived = rp.startswith(ARCH) and rp != os.path.join("docs", "archive", "index.html")
    if archived and 'name="robots" content="noindex"' not in t:
        problems.append((rp, "", "archived page without noindex"))
    in_archive = rp.startswith(ARCH)   # archived pages (and their index) keep the old text behind the warning banner
    for rx, why in STALE:
        if in_archive and not why.startswith(("placeholder", "mojibake")):
            continue
        m = rx.search(t)
        if m:
            problems.append((rp, m.group(0), why))
    if archived and "Outdated page" not in t:
        problems.append((rp, "", "archived page without the warning banner"))
# sitemap lists every indexable page (incl. /security/) and no archived page
sm = open(os.path.join(D, "sitemap.xml"), encoding="utf-8").read()
for p in pages_html:
    rp = os.path.relpath(p, D)
    if rp == "404.html": continue
    url = "/" + rp[:-len("index.html")]
    listed = f"<loc>https://patronus.errant.solutions{url}</loc>" in sm
    arch = rp.startswith(ARCH) and rp != os.path.join("docs", "archive", "index.html")
    if arch and listed: problems.append((rp, "", "archived page in the sitemap"))
    if not arch and not listed: problems.append((rp, "", "page missing from sitemap.xml"))
# the old addresses of archived pages keep answering (301 in nginx.conf)
ngx = open(os.path.join(HERE, "nginx.conf"), encoding="utf-8").read()
for d_ in os.listdir(os.path.join(D, "docs", "archive")):
    if os.path.isdir(os.path.join(D, "docs", "archive", d_)) and d_ not in ngx:
        problems.append((d_, "", "archived page without an nginx redirect from its old address"))
if "charset utf-8" not in ngx:
    problems.append(("nginx.conf", "", "no charset header (pages read as Latin-1 by some clients)"))
# numbers on the site must equal the audit summary (site/audit-summary.json, from the audit's function ledger)
AUD = json.load(open(os.path.join(HERE, "audit-summary.json")))
txt = lambda rel: re.sub(r"<[^>]+>", " ", open(os.path.join(D, rel), encoding="utf-8").read())
kgraw = open(os.path.join(D, "docs", "known-gaps", "index.html"), encoding="utf-8").read()
home = txt("index.html"); kg = txt(os.path.join("docs", "known-gaps", "index.html"))
want_home = f"{AUD['total']} compared, {AUD['works']} work, {AUD['partial']} partial, {AUD['missing']} missing, {AUD['broken']} broken, {AUD['unproven']} unproven"
if want_home not in home:
    problems.append(("index.html", want_home, "audit numbers on the home page do not match site/audit-summary.json"))
for k in ("works", "partial", "missing", "broken", "unproven", "not_applicable"):
    if not re.search(rf"<td>{k.replace('_', ' ').capitalize()}[^<]*</td>\s*<td>{AUD[k]}</td>", kgraw, re.I):
        problems.append(("docs/known-gaps/", k, "audit number does not match site/audit-summary.json"))
if sum(AUD[k] for k in ("works", "partial", "missing", "broken", "unproven", "not_applicable")) != AUD["total"]:
    problems.append(("audit-summary.json", "", "categories do not add up to the total"))
for p_, what, why in problems:
    print(f"PROBLEM {p_}: {what!r} ({why})", file=sys.stderr)
print(f"survey checks: {len(problems)} problems")
bad.extend(problems)

# --- gating unit checks (fake asset lists; no network) ---
sys.path.insert(0, HERE)
import gating, json
_o = "horcrux-server-openrc-daily-x86_64.iso"; _s = "horcrux-server-systemd-daily-x86_64.iso"
_cases = [
    (set(), False), (None, False),
    ({_o, _o + ".sha256"}, False),                 # only OpenRC published
    ({_s}, False), ({_s + ".sha256"}, False),      # incomplete systemd pair: stay hidden
    ({_s, _s + ".sha256"}, True),                  # tested + published
    ({_s.replace("x86_64", "aarch64"), _s.replace("x86_64", "aarch64") + ".sha256"}, False),  # other arch only
]
_fail = [(a, w) for a, w in _cases if gating.systemd_listed(_o, a) != w]
assert gating.systemd_name(_o) == _s
if _fail:
    print("GATING CHECK FAILED", _fail, file=sys.stderr); sys.exit(1)
print(f"gating: {len(_cases)} cases ok")

# --- build date / commit / age (fake documents; no network) ---
import datetime as _d
_h = "ab" * 32
_doc = lambda props, ts="2026-12-23T20:00:00Z", h=_h: json.dumps({"metadata": {"timestamp": ts, "properties": props, "component": {"version": "0123456789abcdef0123456789abcdef01234567", "hashes": [{"alg": "SHA-256", "content": h}]}}})
_ok = gating.parse_image_doc(_doc([{"name": "image:built", "value": "2026-12-23T18:41:10Z"}]), _h + "  x.iso\n")
assert _ok == ("2026-12-23T18:41:10Z", "0123456789abcdef0123456789abcdef01234567", "image"), _ok
assert gating.parse_image_doc(_doc([]), _h)[2] == "sbom"                       # no own build date: the document time, labelled differently
assert gating.parse_image_doc(_doc([]), "cd" * 32) is None                      # another ISO's document: not trusted
assert gating.parse_image_doc(b"not json", _h) is None and gating.parse_image_doc(_doc([]), "") is None
_now = _d.datetime(2026, 12, 24, 3, 0, tzinfo=_d.timezone.utc)
assert gating.age_text("2026-12-23T18:41:10Z", _now) == "8 hours ago"
assert gating.age_text("2026-12-18T14:36:20Z", _now) == "5 days 12 hours ago"
assert not gating.is_stale("2026-12-03T03:00:01Z", _now) and gating.is_stale("2026-12-03T02:59:59Z", _now)
_n = gating.build_note_html({"built": "2026-12-18T14:36:20Z", "commit": "0123456789abcdef", "how": "image"}, _now, "https://github.com/x/y", "2026-12-24 03:00 UTC")
assert "This image is old" not in _n and "5 days 12 hours ago" in _n and "2026-12-18 14:36 UTC" in _n and "/commit/0123456789abcdef" in _n, _n
assert "installation fetches the newest packages" in _n, _n          # every download shows the image date AND that the install updates the packages
_n = gating.build_note_html({"built": "2026-11-20T14:36:20Z", "commit": "", "how": "image"}, _now, "https://github.com/x/y", "x")
assert "This image is old" in _n and "newest packages" in _n, _n
_n = gating.build_note_html({"built": "2026-12-23T18:41:10Z", "commit": "", "how": "upload"}, _now, "https://github.com/x/y", "x")
assert "old" not in _n.replace("hours ago", "") and "uploaded 2026-12-23 18:41 UTC" in _n, _n
assert "build date unknown" in gating.build_note_html(None, _now, "u", "x")
print("build info: ok")
sys.exit(1 if bad else 0)
