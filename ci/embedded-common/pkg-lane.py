#!/usr/bin/env python3
"""pkg-lane.py: take the packages of a board's binhost lane into an image root, and write what the on-device updater (patronus-pkg) needs.

  pkg-lane.py install --root ROOT --lane arm64-ax1800 --chost aarch64-unknown-linux-musl --key keys/ctg-binhost.asc
                      --world "sys-kernel/patronus-kernel-ax1800 net-wireless/hostapd" [--cache DIR] [--extract-out MEMBER=FILE ...]

What it does (docs/embedded-routers.md 14.8): reads the lane's signed index (the home binhost first, the public GitHub mirror second, exactly the
sources and order the device uses, or PKG_LANE_SOURCES), takes the dependency closure of the world atoms from the index, downloads every package,
checks size + SHA1 (index), the gpkg Manifest signature and every member's SHA512, unpacks the images over ROOT, and writes
  ROOT/etc/patronus/pkg/world                           one cat/pn per line: the packages the device keeps current
  ROOT/usr/share/patronus/pkg/base-installed            cat/pn version build   (generation 0 of every package)
  ROOT/usr/share/patronus/pkg/contents/<cat>/<pn>       the files of the package (so a newer version can drop what it no longer has)
so the image and the lane agree on versions and ABI. --extract-out MEMBER=FILE puts one file of a package (a kernel) into FILE instead of ROOT;
it is still listed in contents. If no source can be reached or verified, the build STOPS with the reasons: an image that ships the updater without a
world list would do nothing on the device.  Exit 0 = done, 1 = refused. Standard library + gpg + xz.
"""
import argparse, hashlib, io, os, shutil, re, subprocess, sys, tarfile, tempfile, urllib.parse, urllib.request

PROVIDED = ("sys-libs/musl", "sys-libs/glibc", "virtual/libc", "sys-kernel/linux-headers", "virtual/os-headers", "sys-devel/gcc", "sys-libs/libgcc",
            "sys-libs/libucontext", "virtual/libcrypt", "net-wireless/wireless-regdb", "dev-libs/openssl")  # (openssl: the Alpine userland of the AX1800 has libssl3) what the base image brings itself (not part of any lane)
SKIP_PREFIX = ("acct-user/", "acct-group/", "virtual/tmpfiles", "virtual/udev", "sec-policy/")


def die(msg):
    print("pkg-lane: REFUSED: " + msg, file=sys.stderr); sys.exit(1)


def get(url, tries=3):
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "patronus-image-build"}), timeout=180) as r: return r.read()
        except Exception as e:
            last = e
    raise RuntimeError("%s: %s" % (url, last))


def verify_clearsigned(home, data):
    p = subprocess.run(["gpg", "--homedir", home, "--batch", "--status-fd", "1", "--verify"], input=data, capture_output=True)
    return p.returncode == 0 and b"VALIDSIG" in p.stdout


def parse_index(text):
    paras = [p for p in text.split("\n\n") if p.strip()]
    hdr = dict(l.split(": ", 1) for l in paras[0].split("\n") if ": " in l)
    ents = []
    for p in paras[1:]:
        e = dict(l.split(": ", 1) for l in p.split("\n") if ": " in l)
        if "CPV" in e and "PATH" in e: ents.append(e)
    return hdr, ents


def split_cpv(cpv):
    m = re.match(r"^(.+?)-([0-9][^/]*)$", cpv)
    return m.group(1), m.group(2)


def vkey(v):
    r = re.match(r"^(.*?)(?:-r([0-9]+))?$", v)
    return ([int(x) if x.isdigit() else x for x in re.split(r"[._]", r.group(1))], int(r.group(2) or 0))


def dep_atoms(rdepend):
    out = []
    for tok in rdepend.replace("(", " ").replace(")", " ").split():
        if tok.startswith("!") or tok in ("||",) or tok.endswith("?"): continue
        t = re.sub(r"\[.*\]$", "", tok); t = re.sub(r":.*$", "", t); t = re.sub(r"^[<>=~]+", "", t); t = t.rstrip("*")
        t = re.sub(r"-[0-9][^/]*$", "", t)
        if "/" in t: out.append(t)
    return out


def fallback(a, why, home):
    """The lane does not answer: use the lists stored in the repository, and the kernel tar of the stored kernel version (the file the
    package's ebuild repackages). The other packages are what the image build staged itself (the same sources); the image says so."""
    print("pkg-lane: NOTE: " + why)
    print("pkg-lane: NOTE: using the LISTS STORED IN THE REPOSITORY (%s), not the lane. The image's package lists may be behind the lane." % a.lists_dir)
    root = os.path.abspath(a.root); extract = dict(x.split("=", 1) for x in a.extract_out)
    stored = [l.split() for l in open(os.path.join(a.lists_dir, "base-installed")).read().splitlines() if l.strip()]
    tars = dict(x.split("=", 1) for x in a.fallback_tar)
    for cp, ver, build in stored:
        if cp not in tars: continue
        blob = get(tars[cp].replace("{ver}", ver))
        raw = subprocess.run(["xz", "-dc"], input=blob, check=True, capture_output=True).stdout
        tf = tarfile.open(fileobj=io.BytesIO(raw))
        for m in tf.getmembers():
            n = m.name[2:] if m.name.startswith("./") else m.name
            if not n or n == ".": continue
            if not re.match(r"^(usr|bin|sbin|lib)(/|$)", n) or ".." in n.split("/"): die("%s: path outside /usr /bin /sbin /lib: %s" % (cp, m.name))
            if n in extract: open(extract[n], "wb").write(tf.extractfile(m).read()); continue
            tf.extract(m, root, filter="fully_trusted") if sys.version_info >= (3, 12) else tf.extract(m, root)
        print("pkg-lane: %s %s from its stored kernel tar" % (cp, ver))
    for n, dest in extract.items():
        if not os.path.exists(dest): die("--extract-out %s: not in the stored kernel tar either (%s)" % (n, why))
    os.makedirs(os.path.join(root, "etc/patronus/pkg"), exist_ok=True); os.makedirs(os.path.join(root, "usr/share/patronus/pkg"), exist_ok=True)
    shutil.copy(os.path.join(a.lists_dir, "world"), os.path.join(root, "etc/patronus/pkg/world"))
    shutil.copy(os.path.join(a.lists_dir, "base-installed"), os.path.join(root, "usr/share/patronus/pkg/base-installed"))
    cd = os.path.join(a.lists_dir, "contents")
    if os.path.isdir(cd): shutil.copytree(cd, os.path.join(root, "usr/share/patronus/pkg/contents"), dirs_exist_ok=True)
    open(os.path.join(root, "usr/share/patronus/pkg/lane-source"), "w").write("stored lists of the repository (the lane %s was not reachable at build time: %s)\n" % (a.lane, why[:300]))
    print("pkg-lane: lists from the repository written (the image says so in usr/share/patronus/pkg/lane-source)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install"]); ap.add_argument("--root", required=True); ap.add_argument("--lane", required=True)
    ap.add_argument("--chost", required=True); ap.add_argument("--key", required=True); ap.add_argument("--world", required=True)
    ap.add_argument("--cache"); ap.add_argument("--provided", action="append", default=[]); ap.add_argument("--extract-out", action="append", default=[])
    ap.add_argument("--lists-dir", help="lists stored in the repository (world, base-installed, contents/): used when the lane cannot be read, compared with the lane when it can")
    ap.add_argument("--fallback-tar", action="append", default=[], help="CAT/PN=URL-template ({ver}): the kernel tar that the package's ebuild repackages, used with the stored lists")
    ap.add_argument("--write-lists", action="store_true", help="write the lists of this run into --lists-dir")
    a = ap.parse_args()
    arch, board = a.lane.split("-", 1)
    sources = os.environ.get("PKG_LANE_SOURCES", "").split() or ["https://binhost.errant.solutions/%s/%s" % (arch, board),
              "https://github.com/CanuteTheGreat/ctg-binhost-mirror/releases/download/%s" % a.lane]
    home = tempfile.mkdtemp(prefix="pkg-lane-gpg."); os.chmod(home, 0o700)
    subprocess.run(["gpg", "--homedir", home, "--batch", "--quiet", "--import", a.key], check=True, stderr=subprocess.DEVNULL)
    reasons, idx, base = [], None, None
    for s in sources:
        s = s.rstrip("/")
        try:
            raw = get(s + "/Packages"); asc = get(s + "/Packages.asc")
        except Exception as e:
            reasons.append("%s: %s" % (s, e)); continue
        with tempfile.TemporaryDirectory() as t:
            open(t + "/P", "wb").write(raw); open(t + "/P.asc", "wb").write(asc)
            if subprocess.run(["gpg", "--homedir", home, "--batch", "--verify", t + "/P.asc", t + "/P"], capture_output=True).returncode:
                reasons.append("%s: the index signature is not valid for keys/ctg-binhost.asc" % s); continue
        hdr, ents = parse_index(raw.decode())
        if hdr.get("CHOST") != a.chost:
            reasons.append("%s: the lane is for CHOST %s, this image is %s" % (s, hdr.get("CHOST"), a.chost)); continue
        idx, base = (hdr, ents), s; break
    if idx is None:
        msg = ("the lane %s cannot be read (%s). Reachability: https://binhost.errant.solutions/%s/%s/Packages and the GitHub mirror release %s."
               % (a.lane, "; ".join(reasons), arch, board, a.lane))
        if a.lists_dir and os.path.exists(os.path.join(a.lists_dir, "base-installed")): return fallback(a, msg, home)
        die(msg + " An image built without the lane's packages would ship the package updater with no world list, so it would never update anything. Nothing was built.")
    hdr, ents = idx
    best = {}
    for e in ents:
        cp, v = split_cpv(e["CPV"])
        if cp not in best or (vkey(v), int(e.get("BUILD_ID", "1"))) > (vkey(split_cpv(best[cp]["CPV"])[1]), int(best[cp].get("BUILD_ID", "1"))): best[cp] = e
    world = a.world.split()
    for w in world:
        if w not in best: die("%s is not in the lane %s (source %s)" % (w, a.lane, base))
    closure, todo = [], list(world)
    while todo:
        cp = todo.pop(0)
        if cp in closure: continue
        closure.append(cp)
        for d in dep_atoms(best[cp].get("RDEPEND", "")):
            if d in closure or d in PROVIDED or d in a.provided or d.startswith(SKIP_PREFIX): continue
            if d not in best: die("%s needs %s, which the lane %s does not carry (not redistributable, private or never built)" % (cp, d, a.lane))
            todo.append(d)
    root = os.path.abspath(a.root); cache = a.cache or tempfile.mkdtemp(prefix="pkg-lane-cache.")
    os.makedirs(cache, exist_ok=True)
    extract = dict(x.split("=", 1) for x in a.extract_out)
    base_installed, world_out = [], []
    print("pkg-lane: lane %s from %s (TIMESTAMP %s): %s" % (a.lane, base, hdr.get("TIMESTAMP"), " ".join(sorted(closure))))
    for cp in closure:
        e = best[cp]; ver = split_cpv(e["CPV"])[1]; build = e.get("BUILD_ID", "1")
        blob = get(base + "/" + urllib.parse.unquote(e["PATH"]))
        if len(blob) != int(e["SIZE"]) or hashlib.sha1(blob).hexdigest() != e["SHA1"].lower(): die("%s: size/SHA1 differ from the signed index" % e["CPV"])
        outer = tarfile.open(fileobj=io.BytesIO(blob)); mem = {}
        for m in outer.getmembers():
            if m.isfile(): mem[m.name.split("/", 1)[1]] = outer.extractfile(m).read()
        if "Manifest" not in mem or not verify_clearsigned(home, mem["Manifest"]): die("%s: the Manifest signature is missing or wrong" % e["CPV"])
        for line in mem["Manifest"].decode().splitlines():
            f = line.split()
            if len(f) >= 7 and f[0] == "DATA":
                if f[1] not in mem: die("%s: %s is named by the Manifest but missing" % (e["CPV"], f[1]))
                if hashlib.sha512(mem[f[1]]).hexdigest() != f[f.index("SHA512") + 1]: die("%s: %s differs from the signed Manifest" % (e["CPV"], f[1]))
        img = [n for n in mem if re.match(r"^image\.tar\.[a-z0-9]+$", n)]
        if not img: die("%s: no image in the package" % e["CPV"])
        raw = mem[img[0]]
        if img[0].endswith(".xz"): raw = subprocess.run(["xz", "-dc"], input=raw, check=True, capture_output=True).stdout
        elif img[0].endswith(".zst"): raw = subprocess.run(["zstd", "-dc"], input=raw, check=True, capture_output=True).stdout
        tf = tarfile.open(fileobj=io.BytesIO(raw)); files = []
        for m in tf.getmembers():
            n = m.name[2:] if m.name.startswith("./") else m.name
            n = n[len("image/"):] if n.startswith("image/") else n      # a gpkg's image.tar keeps everything below image/
            if not n or n == "." or n == "image": continue
            if not re.match(r"^(usr|bin|sbin|lib)(/|$)", n) or ".." in n.split("/"): die("%s: path outside /usr /bin /sbin /lib: %s" % (e["CPV"], m.name))
            if m.isfile() or m.issym(): files.append(n)
            if n in extract:
                open(extract[n], "wb").write(tf.extractfile(m).read()); continue
            m.name = n
            tf.extract(m, root, filter="fully_trusted") if sys.version_info >= (3, 12) else tf.extract(m, root)
        pn = cp.split("/")[1]
        d = os.path.join(root, "usr/share/patronus/pkg/contents", cp.split("/")[0]); os.makedirs(d, exist_ok=True)
        open(os.path.join(d, pn), "w").write("\n".join(sorted(files)) + "\n")
        base_installed.append("%s %s %s" % (cp, ver, build)); world_out.append(cp)
        print("pkg-lane: %s %s (build %s): %d files" % (cp, ver, build, len(files)))
    for n, dest in extract.items():
        if not os.path.exists(dest): die("--extract-out %s: no package carries that file" % n)
    os.makedirs(os.path.join(root, "etc/patronus/pkg"), exist_ok=True); os.makedirs(os.path.join(root, "usr/share/patronus/pkg"), exist_ok=True)
    open(os.path.join(root, "etc/patronus/pkg/world"), "w").write("\n".join(sorted(world_out)) + "\n")
    open(os.path.join(root, "usr/share/patronus/pkg/base-installed"), "w").write("\n".join(sorted(base_installed)) + "\n")
    print("pkg-lane: world list (%d packages) and base list written" % len(world_out))
    if a.lists_dir:
        new = {"world": "\n".join(sorted(world_out)) + "\n", "base-installed": "\n".join(sorted(base_installed)) + "\n"}
        if a.write_lists:
            os.makedirs(a.lists_dir, exist_ok=True)
            for k, v in new.items(): open(os.path.join(a.lists_dir, k), "w").write(v)
            shutil.copytree(os.path.join(root, "usr/share/patronus/pkg/contents"), os.path.join(a.lists_dir, "contents"), dirs_exist_ok=True)
            print("pkg-lane: stored lists in %s updated" % a.lists_dir)
        else:
            for k, v in new.items():
                f = os.path.join(a.lists_dir, k)
                if not os.path.exists(f) or open(f).read() != v: print("pkg-lane: NOTE: the stored list %s differs from the lane: commit the lists written by `--write-lists` (%s)" % (k, f))


main()
