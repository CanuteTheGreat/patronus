#!/usr/bin/env python3
"""mkrepo.py: a small Gentoo binhost lane for the patronus-pkg tests, in the real formats (gpkg v1 with a clearsigned Manifest and signed
members, Packages index with a detached armoured signature). Standard library + gpg only.

  mkrepo.py OUT --gnupg HOME --key FPR --timestamp N [--chost C] [--elibc L] [--comp xz|zst]
            [--pkg cat/pn:ver[:build]  --file PATH=TEXT ... --binfile PATH=HOSTFILE ... --meta KEY=VALUE ... --symlink PATH=TARGET ...]...
            [--bad-manifest-key HOME2 --bad-for cat/pn] [--tamper cat/pn] [--escape cat/pn] [--bad-index-key HOME2]

Every --pkg starts a package; the --file/--meta/--symlink options after it belong to it. Layout: OUT/<cat>/<pn>/<pn>-<ver>-<build>.gpkg.tar,
OUT/Packages, OUT/Packages.asc. `--meta` lines go to usr/share/patronus/pkg/<pn>.meta inside the image.
"""
import argparse, hashlib, io, os, subprocess, sys, tarfile, time


def gpg(home, key, *args, data=None):
    cmd = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--yes", "-u", key] + list(args)
    return subprocess.run(cmd, input=data, check=True, capture_output=True).stdout


def comp(data, kind):
    if kind == "xz":
        return subprocess.run(["xz", "-6", "-c"], input=data, check=True, capture_output=True).stdout
    return subprocess.run(["zstd", "-q", "-c"], input=data, check=True, capture_output=True).stdout


def mktar(entries):
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name, kind, payload in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime = 1798000000
            ti.uid = ti.gid = 0
            if kind == "dir":
                ti.type = tarfile.DIRTYPE; ti.mode = 0o755; t.addfile(ti)
            elif kind == "link":
                ti.type = tarfile.SYMTYPE; ti.linkname = payload; ti.mode = 0o777; t.addfile(ti)
            else:
                b = payload.encode() if isinstance(payload, str) else payload
                ti.size = len(b); ti.mode = 0o755 if name.endswith((".sh", "/run")) or "/bin/" in name else 0o644
                t.addfile(ti, io.BytesIO(b))
    return bio.getvalue()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out"); ap.add_argument("--gnupg", required=True); ap.add_argument("--key", required=True)
    ap.add_argument("--timestamp", type=int, default=int(time.time())); ap.add_argument("--chost", default="aarch64-unknown-linux-musl")
    ap.add_argument("--elibc", default="musl"); ap.add_argument("--comp", default="xz")
    ap.add_argument("--bad-manifest-key"); ap.add_argument("--bad-for"); ap.add_argument("--tamper"); ap.add_argument("--escape")
    ap.add_argument("--bad-index-key"); ap.add_argument("--unsigned")
    G = {"--gnupg": "gnupg", "--key": "key", "--timestamp": "timestamp", "--chost": "chost", "--elibc": "elibc", "--comp": "comp",
         "--bad-manifest-key": "bad_manifest_key", "--bad-for": "bad_for", "--tamper": "tamper", "--escape": "escape",
         "--bad-index-key": "bad_index_key", "--unsigned": "unsigned"}
    argv = sys.argv[2:]
    args = ap.parse_args([sys.argv[1], "--gnupg", "x", "--key", "x"])
    for k, v in vars(args).items():
        pass
    pkgs = []
    it = iter(argv); cur = None
    for a in it:
        if a == "--pkg":
            spec = next(it); p = spec.split(":"); cur = {"atom": p[0], "ver": p[1], "build": p[2] if len(p) > 2 else "1", "files": [], "meta": [], "links": [], "bins": [], "rdepend": ""}; pkgs.append(cur)
        elif a in ("--file", "--meta", "--symlink", "--binfile"):
            k, v = next(it).split("=", 1); cur[{"--file": "files", "--meta": "meta", "--symlink": "links", "--binfile": "bins"}[a]].append((k, v))
        elif a == "--rdepend":
            cur["rdepend"] = next(it)
        elif a in G:
            v = next(it); setattr(args, G[a], int(v) if a == "--timestamp" else v)
        else:
            sys.exit("mkrepo: unknown option " + a)
    out = args.out
    os.makedirs(out, exist_ok=True)
    stanzas = []
    for p in pkgs:
        cat, pn = p["atom"].split("/")
        pf = "%s-%s-%s" % (pn, p["ver"], p["build"])
        ents = [("image", "dir", None)]
        seen = set()
        def adddir(path):
            parts = path.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                d = "image/" + "/".join(parts[:i])
                if d not in seen:
                    seen.add(d); ents.append((d, "dir", None))
        for k, v in p["files"]:
            adddir(k); ents.append(("image/" + k, "file", v + "\n"))
        for k, v in p["bins"]:   # --binfile PATH=HOSTFILE: the bytes of a host file (a kernel)
            adddir(k); ents.append(("image/" + k, "file", open(v, "rb").read()))
        for k, v in p["links"]:
            adddir(k); ents.append(("image/" + k, "link", v))
        if p["meta"]:
            mp = "usr/share/patronus/pkg/%s.meta" % pn
            adddir(mp); ents.append(("image/" + mp, "file", "".join("%s=%s\n" % kv for kv in p["meta"])))
        if args.escape == p["atom"]:
            ents.append(("image/etc/shadow", "file", "evil\n"))
        image = comp(mktar(ents), args.comp)
        meta = comp(mktar([("metadata", "dir", None), ("metadata/CATEGORY", "file", cat + "\n"), ("metadata/PF", "file", pn + "-" + p["ver"] + "\n"),
                           ("metadata/CHOST", "file", args.chost + "\n")]), args.comp)
        ext = "xz" if args.comp == "xz" else "zst"
        members = [("gpkg-1", b""), ("metadata.tar." + ext, meta), ("image.tar." + ext, image)]
        sigs = []
        for n, b in members[1:]:
            sigs.append((n + ".sig", gpg(args.gnupg, args.key, "--armor", "--detach-sign", "--output", "-", data=b)))
        files = members + sigs
        man = ""
        for n, b in files:
            man += "DATA %s %d BLAKE2B %s SHA512 %s\n" % (n, len(b), hashlib.blake2b(b).hexdigest(), hashlib.sha512(b).hexdigest())
        mk_home, mk_key = args.gnupg, args.key
        if args.bad_manifest_key and args.bad_for == p["atom"]:
            mk_home = args.bad_manifest_key
            mk_key = subprocess.run(["gpg", "--homedir", mk_home, "--with-colons", "--list-keys"], capture_output=True, text=True).stdout.split("fpr:::::::::")[1].split(":")[0]
        manifest = gpg(mk_home, mk_key, "--clearsign", "--output", "-", data=man.encode())
        if args.unsigned == p["atom"]:
            manifest = man.encode()
        if args.tamper == p["atom"]:
            # change the image after it was signed: same name and size, other bytes
            b = bytearray(image); b[-5] ^= 0xFF; files = [(n, bytes(b) if n.startswith("image.tar.") and not n.endswith(".sig") else d) for n, d in files]
        files.append(("Manifest", manifest))
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode="w", format=tarfile.GNU_FORMAT) as t:
            d = tarfile.TarInfo(pf); d.type = tarfile.DIRTYPE; d.mode = 0o755; t.addfile(d)
            for n, b in files:
                ti = tarfile.TarInfo(pf + "/" + n); ti.size = len(b); ti.mode = 0o644; t.addfile(ti, io.BytesIO(b))
        blob = bio.getvalue()
        rel = "%s/%s/%s.gpkg.tar" % (cat, pn, pf)
        os.makedirs(os.path.join(out, cat, pn), exist_ok=True)
        open(os.path.join(out, rel), "wb").write(blob)
        stanzas.append("CPV: %s/%s-%s\nBUILD_ID: %s\nPATH: %s\nSIZE: %d\nSHA1: %s\nRDEPEND: %s\nUSE: elibc_musl\n\n" % (cat, pn, p["ver"], p["build"], rel, len(blob), hashlib.sha1(blob).hexdigest(), p["rdepend"]))
    hdr = "ARCH: arm64\nCHOST: %s\nELIBC: %s\nPACKAGES: %d\nPROFILE: default/linux/arm64/23.0/musl\nTIMESTAMP: %d\nURI: https://example.invalid/lane\nVERSION: 0\n\n" % (args.chost, args.elibc, len(pkgs), args.timestamp)
    idx = (hdr + "".join(stanzas)).encode()
    open(os.path.join(out, "Packages"), "wb").write(idx)
    ih, ik = args.gnupg, args.key
    if args.bad_index_key:
        ih = args.bad_index_key
        ik = subprocess.run(["gpg", "--homedir", ih, "--with-colons", "--list-keys"], capture_output=True, text=True).stdout.split("fpr:::::::::")[1].split(":")[0]
    open(os.path.join(out, "Packages.asc"), "wb").write(gpg(ih, ik, "--armor", "--detach-sign", "--output", "-", data=idx))


main()
