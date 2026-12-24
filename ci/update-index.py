#!/usr/bin/env python3
"""update-index.py: publish the signed update index the small routers (GL-AX1800, GL-AR750S "Slate") read.

  ci/update-index.py publish --dir OUT --image TAR [--image TAR ...] [options]
  ci/update-index.py verify  --dir OUT [--pubkey keys/release-signing.asc]
  ci/update-index.py show    --dir OUT

OUT is the published state, one flat directory (a Forgejo generic package version holds files, not folders):
  update-index.json        the index (patronus_config::update_policy::Index, schema 1)
  update-index.json.asc    its detached signature by the release key
  <image>.tar, <image>.tar.asc   the signed sysupgrade images the entries point at (relative names)
`publish` loads the existing update-index.json from OUT (if any), adds the entries of the given images, prunes old dailies,
re-signs and checks its own output. Per image everything is read FROM THE IMAGE (its patronus-release): the board, the init
system, the version and whether it is a release or a daily build, so the index cannot disagree with what the device will
report about itself. What it refuses (exit 1, nothing written):
  * an image without a release signature that verifies against the release key (`<image>.asc` next to it is verified, else the
    metadata signature `patronus_sig` of patronus.sha256 is; a foreign key or a missing signature is refused)
  * an image whose build says neither release nor daily (PATRONUS_CHANNEL=unknown): the track would be a guess
  * an image that does not fit its board: the 16 MiB NOR tier is checked with ci/embedded-mips/slate/nor-budget.sh and the
    GL-AX1800 with ci/embedded-aarch64/ax1800/nand-budget.sh (the same numbers CI gates the images with)
Options: --track auto|stable|testing|daily (auto: release -> stable, release candidate -> testing, daily -> daily),
--keep-daily N (3 per board and init), --keep-stable N (3), --supported-series 0.3,0.4 (default: the series of the newest
stable release), --now RFC3339 (tests), --pubkey FILE (default keys/release-signing.asc), --no-budget (never in CI).
The signing key is RELEASE_SIGNING_KEY (armoured secret key, environment only, never a command line); without it the index is
written unsigned only with --no-sign (tests of the publisher itself), otherwise the run fails.
Stdlib + gpg/gpgv + sh.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INDEX = "update-index.json"
VERSION_RE = re.compile(r"^\d+(\.\d+)*(_(alpha|beta|pre|rc)\d*)?(_p\d+)?$")
TRACKS = ("stable", "testing", "daily")
ARCH = {"glinet,gl-ax1800": "aarch64", "glinet,gl-ar750s-nor-nand": "mips", "glinet,gl-ar750s-nor": "mips"}


class Refuse(Exception):
    pass


def run(*a, check=True, **kw):
    r = subprocess.run(a, text=True, capture_output=True, **kw)
    if check and r.returncode:
        raise Refuse(f"{' '.join(a[:3])}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r


# ------------------------------------------------------------------------------------- versions (ported from update_policy.rs)
def vkey(v):
    """Sort key with Portage's order for the forms we publish."""
    m = re.match(r"^(\d+(?:\.\d+)*)(?:_(alpha|beta|pre|rc)(\d*))?(?:_p(\d+))?$", v)
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    pre = (("alpha", "beta", "pre", "rc").index(m.group(2)), int(m.group(3) or 0)) if m.group(2) else (9, 0)
    return (nums, pre, int(m.group(4) or 0))


def series(v):
    n = v.split("_")[0].split(".")
    return f"0.{n[1] if len(n) > 1 else 0}" if int(n[0]) == 0 else str(int(n[0]))


def kind_of(v):
    return "daily" if "_p" in v else ("testing" if re.search(r"_(alpha|beta|pre|rc)", v) else "stable")


def portage_version(rel):
    """The version string the device derives for itself (patronus-update detect_machine) from a patronus-release."""
    v = rel.get("PATRONUS_VERSION", "")
    ch = rel.get("PATRONUS_CHANNEL", "")
    if ch not in ("release", "daily"):
        raise Refuse(f"the image says PATRONUS_CHANNEL={ch or 'nothing'}: neither release nor daily, so its track would be a guess")
    ep = rel.get("PATRONUS_BUILD_EPOCH", "")
    if not v or v == "unknown":
        raise Refuse("the image has no PATRONUS_VERSION")
    m = re.match(r"^(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|pre|rc)[.-]?(\d*))?$", v)
    if not m:
        raise Refuse(f"version {v!r} is not a Patronus version")
    out = m.group(1) + (f"_{m.group(2)}{m.group(3) or 0}" if m.group(2) else "")
    if ch == "daily":
        if not ep.isdigit():
            raise Refuse("a daily image needs PATRONUS_BUILD_EPOCH (its _p stamp)")
        out += "_p" + datetime.datetime.fromtimestamp(int(ep), datetime.timezone.utc).strftime("%Y%m%d%H%M")
    if not VERSION_RE.match(out):
        raise Refuse(f"derived version {out!r} does not parse")
    return out, ch


def parse_release(text):
    d = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"')
    return d


# ---------------------------------------------------------------------------------------------------------- image
def read_image(path):
    """(release dict, kernel/root extracted into a temp dir, metadata) of a sysupgrade tar."""
    tmp = tempfile.mkdtemp(prefix="update-index.")
    try:
        with tarfile.open(path) as t:
            names = t.getnames()
            dirs = {n.split("/")[0] for n in names if "/" in n or n.startswith("sysupgrade-")}
            if len(dirs) != 1:
                raise Refuse(f"{path} is not a Patronus sysupgrade tar (members: {sorted(dirs)})")
            d = dirs.pop()
            for need in ("patronus-release", "kernel", "root", "patronus.sha256"):
                if f"{d}/{need}" not in names:
                    raise Refuse(f"{path} has no {need}")
            for n in ("patronus-release", "kernel", "root", "patronus.sha256"):
                with t.extractfile(f"{d}/{n}") as src, open(os.path.join(tmp, n), "wb") as dst:
                    shutil.copyfileobj(src, dst)
        rel = parse_release(open(os.path.join(tmp, "patronus-release")).read())
        return rel, tmp
    except tarfile.TarError as e:
        shutil.rmtree(tmp, ignore_errors=True)
        raise Refuse(f"{path}: not a tar ({e})")


def fwmeta_sig(path):
    """The patronus_sig bytes from the fwtool metadata trailer, or None."""
    import base64
    import struct
    data = open(path, "rb").read()
    if len(data) < 64 or data[-16:-12] != b"FWx0":
        return None
    size = struct.unpack(">I", data[-4:])[0]
    if not 24 < size < len(data):
        return None
    payload = data[len(data) - size:len(data) - 16][8:]
    try:
        meta = json.loads(payload)
    except ValueError:
        return None
    s = meta.get("patronus_sig")
    return base64.b64decode(s) if s else None


def gpg_verify(sig_path, data_path, pubkey, fpr=None):
    """True when sig is a good signature of data by the key in pubkey (armoured or binary)."""
    home = tempfile.mkdtemp(prefix="update-index-gpg.")
    try:
        os.chmod(home, 0o700)
        run("gpg", "--homedir", home, "--batch", "--quiet", "--import", pubkey)
        ring = os.path.join(home, "ring.gpg")
        with open(ring, "wb") as f:
            f.write(subprocess.run(["gpg", "--homedir", home, "--batch", "--export"], capture_output=True).stdout)
        r = subprocess.run(["gpgv", "--ignore-time-conflict", "--status-fd", "1", "--keyring", ring, sig_path, data_path],
                           text=True, capture_output=True, env={**os.environ, "GNUPGHOME": home})
        st = r.stdout
        if "[GNUPG:] REVKEYSIG " in st or "[GNUPG:] GOODSIG " not in st:
            return False
        m = re.search(r"\[GNUPG:\] VALIDSIG ([0-9A-Fa-f]+) ", st)
        return bool(m) and (fpr is None or m.group(1).upper() == fpr.upper())
    finally:
        shutil.rmtree(home, ignore_errors=True)


def budget(board, tmp):
    """Run the same size budget CI gates the images with; Refuse when it does not fit."""
    root, kernel = os.path.join(tmp, "root"), os.path.join(tmp, "kernel")
    if board == "glinet,gl-ar750s-nor":
        script = os.path.join(ROOT, "ci/embedded-mips/slate/nor-budget.sh")
    elif board == "glinet,gl-ax1800":
        script = os.path.join(ROOT, "ci/embedded-aarch64/ax1800/nand-budget.sh")
    else:
        return "no budget script for this board"
    r = subprocess.run(["sh", script, root, kernel], text=True, capture_output=True)
    last = (r.stdout.strip().splitlines() or [""])[-1]
    if r.returncode != 0:
        raise Refuse(f"does not fit {board}: {' '.join((r.stdout + r.stderr).split())[-300:]}")
    return last


# ---------------------------------------------------------------------------------------------------------- index
def load_index(d):
    p = os.path.join(d, INDEX)
    if not os.path.exists(p):
        return {"schema": 1, "product": "patronus", "generated": "", "supported_series": [], "entries": []}
    i = json.load(open(p))
    if i.get("schema") != 1:
        raise Refuse(f"{p}: schema {i.get('schema')} is not 1")
    return i


def prune(entries, keep_daily, keep_stable):
    """Returns (kept, dropped). Per (board, init): the newest `keep_stable` releases, the release candidates newer than
    the newest release, the newest `keep_daily` dailies. Everything else is dropped (its files are deleted by the upload)."""
    groups = {}
    for e in entries:
        groups.setdefault((e["board"], e["init"], e["arch"], e["tier"]), []).append(e)
    kept, dropped = [], []
    for g in groups.values():
        g.sort(key=lambda e: vkey(e["version"]), reverse=True)
        stable = [e for e in g if e["track"] == "stable"]
        newest_stable = vkey(stable[0]["version"]) if stable else None
        keep = set()
        for e in stable[:keep_stable]:
            keep.add(id(e))
        for e in g:
            if e["track"] == "testing" and (newest_stable is None or vkey(e["version"]) > newest_stable):
                keep.add(id(e))
        for e in [e for e in g if e["track"] == "daily"][:keep_daily]:
            keep.add(id(e))
        for e in g:
            (kept if id(e) in keep else dropped).append(e)
    kept.sort(key=lambda e: (e["board"], e["init"], vkey(e["version"])))
    return kept, dropped


def sign_index(d, key):
    home = tempfile.mkdtemp(prefix="update-index-sign.")
    try:
        os.chmod(home, 0o700)
        p = subprocess.run(["gpg", "--homedir", home, "--batch", "--quiet", "--import"], input=key, text=True, capture_output=True)
        if p.returncode:
            raise Refuse("RELEASE_SIGNING_KEY cannot be imported")
        asc = os.path.join(d, INDEX + ".asc")
        if os.path.exists(asc):
            os.unlink(asc)
        r = subprocess.run(["gpg", "--homedir", home, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "",
                            "--armor", "--detach-sign", "-o", asc, os.path.join(d, INDEX)], capture_output=True, text=True)
        subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        if r.returncode:
            raise Refuse("signing the index failed: " + r.stderr.strip()[-200:])
    finally:
        shutil.rmtree(home, ignore_errors=True)


def cmd_publish(a):
    out = os.path.abspath(a.dir)
    os.makedirs(out, exist_ok=True)
    pub = a.pubkey or os.path.join(ROOT, "keys/release-signing.asc")
    key = os.environ.get("RELEASE_SIGNING_KEY", "")
    if not key and not a.no_sign:
        raise Refuse("RELEASE_SIGNING_KEY is not set: refusing to publish an unsigned index (--no-sign is for tests of this tool)")
    idx = load_index(out)
    staged = []   # (entry, src tar, src asc bytes)
    notes = []
    for img in a.image:
        rel, tmp = read_image(img)
        try:
            board = rel.get("BOARD", "")
            if rel.get("ROOT_PROFILE") == "nor":
                board = "glinet,gl-ar750s-nor"
            if board not in ARCH:
                raise Refuse(f"{img}: board {board!r} is not one the updater serves ({', '.join(ARCH)})")
            init = rel.get("INIT", "")
            if init not in ("openrc", "systemd"):
                raise Refuse(f"{img}: INIT={init!r}")
            version, channel = portage_version(rel)
            track = a.track if a.track != "auto" else kind_of(version)
            if track not in TRACKS:
                raise Refuse(f"track {track}")
            if track == "daily" and kind_of(version) != "daily":
                raise Refuse(f"{img}: a release ({version}) is not published as a daily entry")
            # signature: the .asc beside the image (what assemble.sh writes), else the one inside the metadata. Either must verify.
            asc_side = img + ".asc"
            if os.path.exists(asc_side):
                if not gpg_verify(asc_side, img, pub):
                    raise Refuse(f"{img}: {asc_side} is not a good signature by the release key")
                asc_bytes = open(asc_side, "rb").read()
            else:
                raise Refuse(f"{img}: no {os.path.basename(asc_side)} next to it (assemble.sh writes it when RELEASE_SIGNING_KEY is set): unsigned images are never listed")
            meta_sig = fwmeta_sig(img)
            if meta_sig is None:
                raise Refuse(f"{img}: no patronus_sig in the image metadata: devices would refuse it")
            sigf = os.path.join(tmp, "patronus.sha256.sig")
            open(sigf, "wb").write(meta_sig)
            if not gpg_verify(sigf, os.path.join(tmp, "patronus.sha256"), pub):
                raise Refuse(f"{img}: the signature inside the image does not verify against the release key")
            notes.append(f"{os.path.basename(img)}: " + (budget(board, tmp) if not a.no_budget else "budget not checked"))
            data = open(img, "rb").read()
            epoch = rel.get("PATRONUS_BUILD_EPOCH", "")
            date = (datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%d") if epoch.isdigit()
                    else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))
            name = re.sub(r"[^A-Za-z0-9._+-]", "_", f"patronus-{version}-{board.replace(',', '_')}-{init}-sysupgrade.tar")
            e = {"track": track, "version": version, "date": date, "arch": ARCH[board], "init": init, "tier": "embedded", "board": board,
                 "image": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "sig": name + ".asc"}
            staged.append((e, img, asc_bytes))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    entries = [e for e in idx["entries"]
               if not any((e["board"], e["init"], e["version"], e["track"]) == (s[0]["board"], s[0]["init"], s[0]["version"], s[0]["track"]) for s in staged)]
    entries += [s[0] for s in staged]
    kept, dropped = prune(entries, a.keep_daily, a.keep_stable)
    stable_series = sorted({series(e["version"]) for e in kept if e["track"] == "stable"}, key=lambda s: [int(x) for x in s.split(".")])
    supported = [s for s in a.supported_series.split(",") if s] if a.supported_series else (stable_series[-1:] if stable_series else [])
    now = a.now or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new = {"schema": 1, "product": "patronus", "generated": now, "supported_series": supported, "entries": kept}
    # everything checked: write (images first, index last, so a reader never sees an entry whose file is missing)
    for e, src, asc in staged:
        if any(k is e for k in dropped):
            continue
        shutil.copyfile(src, os.path.join(out, e["image"]))
        open(os.path.join(out, e["sig"]), "wb").write(asc)
    tmpi = os.path.join(out, INDEX + ".new")
    with open(tmpi, "w") as f:
        json.dump(new, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmpi, os.path.join(out, INDEX))
    if key:
        sign_index(out, key)
    for n in notes:
        print("ok:", n)
    removed = sorted(({e["image"] for e in dropped} | {e["sig"] for e in dropped}) - {e["image"] for e in kept} - {e["sig"] for e in kept})
    for r in removed:
        p = os.path.join(out, r)
        if os.path.exists(p):
            os.unlink(p)
        print("removed:", r)
    cmd_verify(argparse.Namespace(dir=out, pubkey=pub, unsigned_ok=a.no_sign and not key, partial=a.partial))
    for e, src, asc in staged:
        if not any(k is e for k in dropped):
            print("upload:", e["image"]); print("upload:", e["sig"])
    print("upload:", INDEX); print("upload:", INDEX + ".asc")
    print(f"published {len(kept)} entries ({len(staged)} added, {len(dropped)} pruned), supported series {supported}")


def cmd_verify(a):
    d = os.path.abspath(a.dir)
    idx = load_index(d)
    if not getattr(a, "unsigned_ok", False):
        pub = a.pubkey or os.path.join(ROOT, "keys/release-signing.asc")
        if not gpg_verify(os.path.join(d, INDEX + ".asc"), os.path.join(d, INDEX), pub):
            raise Refuse("the index signature does not verify against the release key")
    for e in idx["entries"]:
        if e["track"] not in TRACKS or not VERSION_RE.match(e["version"]) or e["track"] != kind_of(e["version"]):
            raise Refuse(f"bad entry {e['track']} {e['version']}")
        p = os.path.join(d, e["image"])
        if getattr(a, "partial", False) and not os.path.exists(p):
            continue   # --partial: files of older entries stay on the host and are not downloaded again
        if not os.path.exists(p) or os.path.getsize(p) != e["size"] or hashlib.sha256(open(p, "rb").read()).hexdigest() != e["sha256"]:
            raise Refuse(f"{e['image']} is missing or does not match its entry (size/sha256)")
        if not os.path.exists(os.path.join(d, e["sig"])) and not (getattr(a, "partial", False) and not os.path.exists(p)):
            raise Refuse(f"{e['sig']} is missing")
    print(f"verify: {len(idx['entries'])} entries, files and signatures consistent")


def cmd_show(a):
    idx = load_index(os.path.abspath(a.dir))
    print(f"generated {idx['generated']} supported {idx['supported_series']}")
    for e in idx["entries"]:
        print(f"{e['track']:8} {e['version']:26} {e['board']:28} {e['init']:8} {e['size']:>9} {e['date']}")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sp = p.add_subparsers(dest="cmd", required=True)
    q = sp.add_parser("publish")
    q.add_argument("--dir", required=True)
    q.add_argument("--image", action="append", required=True)
    q.add_argument("--track", default="auto", choices=("auto",) + TRACKS)
    q.add_argument("--keep-daily", type=int, default=3)
    q.add_argument("--keep-stable", type=int, default=3)
    q.add_argument("--supported-series", default="")
    q.add_argument("--now", default="")
    q.add_argument("--pubkey", default="")
    q.add_argument("--no-budget", action="store_true")
    q.add_argument("--no-sign", action="store_true")
    q.add_argument("--partial", action="store_true", help="OUT holds only the index (and .asc) of the published state, not every old image: "
                   "entries whose file is not there are not re-checked (ci/update-publish.sh downloads only the index)")
    q = sp.add_parser("verify")
    q.add_argument("--dir", required=True)
    q.add_argument("--partial", action="store_true")
    q.add_argument("--pubkey", default="")
    q = sp.add_parser("show")
    q.add_argument("--dir", required=True)
    a = p.parse_args()
    try:
        {"publish": cmd_publish, "verify": cmd_verify, "show": cmd_show}[a.cmd](a)
    except Refuse as e:
        print(f"update-index: REFUSED: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
