#!/usr/bin/env python3
"""Keep the newest N sha-tagged versions of the patronus container package; delete older ones through the Forgejo package API.

usage: prune_images.py CURRENT_SHA [--keep 3] [--dry-run]
env:   REGISTRY_PUSH_TOKEN (the workflow's own package token; never printed), FORGEJO_URL (default https://git.canutethegreat.com)
Only versions named like a full 40-hex commit sha are candidates: :latest, release and every other tag stay.  CURRENT_SHA (the image
just pushed) is never deleted, whatever its age.  Any API problem is a warning, not a failed job: the Forgejo cleanup rule stays as backstop.
"""
import json, os, re, sys, urllib.request, urllib.error

SHA = re.compile(r"^[0-9a-f]{40}$")
OWNER, PKG = "canutethegreat", "patronus"


def to_delete(versions, current, keep=3):
    """versions: [{'version':..., 'created_at':...}] -> list of version names to delete."""
    shas = [v for v in versions if SHA.match(v["version"])]
    shas.sort(key=lambda v: v["created_at"], reverse=True)
    keepers = {v["version"] for v in shas[:keep]} | {current}
    return [v["version"] for v in shas if v["version"] not in keepers]


def api(method, url, token):
    req = urllib.request.Request(url, method=method, headers={"Authorization": "token " + token, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or "null")


def list_versions(base, token):
    out, page = [], 1
    while True:
        chunk = api("GET", f"{base}/api/v1/packages/{OWNER}?type=container&q={PKG}&limit=50&page={page}", token)
        if not chunk:
            return out
        out += [p for p in chunk if p.get("name") == PKG]
        page += 1
        if page > 40:
            return out


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    keep = int(argv[argv.index("--keep") + 1]) if "--keep" in argv else 3
    if "--keep" in argv:
        args.remove(str(keep))
    dry = "--dry-run" in argv
    token = os.environ.get("REGISTRY_PUSH_TOKEN", "")
    if not args or not token:
        print("::warning::image retention skipped (no sha or token)")
        return 0
    base = os.environ.get("FORGEJO_URL", "https://git.canutethegreat.com")
    step = "list"
    try:
        victims = to_delete(list_versions(base, token), args[0], keep)
        step = "delete"
        for v in victims:
            print("retention: removing patronus:%s" % v[:12])
            if not dry:
                api("DELETE", f"{base}/api/v1/packages/{OWNER}/container/{PKG}/{v}", token)
        print("retention: kept newest %d sha tags + current, removed %d" % (keep, len(victims)))
    except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
        code = getattr(e, "code", "-")
        print("::warning::image retention failed at step %s (%s, HTTP %s: 401/403 = the token may not list or delete packages); the Forgejo cleanup rule still applies" % (step, type(e).__name__, code))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
