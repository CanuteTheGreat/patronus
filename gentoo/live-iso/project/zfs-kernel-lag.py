#!/usr/bin/env python3
"""zfs-kernel-lag.py: the lag alarm for root-on-ZFS (Patronus standard/full tiers).

Root on ZFS is the default (owner rule 2026-10-29) and zfs-kmod is rebuilt with every dist-kernel update (USE=dist-kernel). A kernel newer
than the module supports cannot be built, so Portage holds the kernel back and the firewall runs a kernel that lags kernel.org (owner
rule: router kernels must not lag). This checks, daily in CI (.forgejo/workflows/kernel-track.yml, job zfs-lag):

  RED (exit 1)  the newest kernel.org LONGTERM line is newer than `Linux-Maximum` of the newest OpenZFS release this image may use
                (the releases below the `>=sys-fs/zfs-X.Y` mask of project/portage/package.mask/zfs): the module holds the kernel back.
                The message says whether lifting the mask (newest OpenZFS) would fix it.
  INFO          the newest stable (non-LTS) kernel is beyond the module: printed, not an alarm (distribution stable kernels follow LTS).

The installer already falls back to XFS under 8 GB / without a module, that stays. Network replaced by files for the tests:
  KERNEL_RELEASES_URL  kernel.org releases.json (URL or path)      ZFS_TAGS  file with one OpenZFS tag per line (zfs-2.3.6 ...)
  ZFS_META_DIR         directory with <tag>/META                  ZFS_MASK  the package.mask/zfs file
"""
import json, os, re, subprocess, sys, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
MASK = os.environ.get("ZFS_MASK", os.path.join(HERE, "portage", "package.mask", "zfs"))
RELEASES = os.environ.get("KERNEL_RELEASES_URL", "https://www.kernel.org/releases.json")
ZFS_GIT = "https://github.com/openzfs/zfs.git"


def fetch(src):
    if src.startswith("http"):
        with urllib.request.urlopen(src, timeout=60) as r:
            return r.read().decode()
    return open(src).read()


def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def mask_bound(path=MASK):
    """the lowest masked 'X.Y' of sys-fs/zfs (`>=sys-fs/zfs-2.4` -> (2, 4)), or None when nothing is masked"""
    b = None
    if not os.path.exists(path):   # OpenZFS 2.4+ is unmasked (the pair mask was retired with sys-fs/zfs-kmod)
        return None
    for l in open(path):
        m = re.match(r"\s*>=sys-fs/zfs(?:-kmod)?-(\d+(?:\.\d+)*)\s*$", l)
        if m and (b is None or vkey(m.group(1)) < b):
            b = vkey(m.group(1))
    return b


def zfs_tags():
    if os.environ.get("ZFS_TAGS"):
        raw = open(os.environ["ZFS_TAGS"]).read()
    else:
        raw = subprocess.run(["git", "ls-remote", "--tags", ZFS_GIT, "zfs-[0-9]*"], capture_output=True, text=True, check=True, timeout=120).stdout
    tags = set(re.findall(r"refs/tags/(zfs-\d+\.\d+\.\d+)$", raw, re.M)) | set(re.findall(r"^(zfs-\d+\.\d+\.\d+)$", raw, re.M))
    return sorted((t for t in tags if vkey(t)[2] < 90), key=vkey)      # x.y.99 are the development branch markers, not releases


def linux_max(tag):
    d = os.environ.get("ZFS_META_DIR")
    txt = open(os.path.join(d, tag, "META")).read() if d else fetch(f"https://raw.githubusercontent.com/openzfs/zfs/{tag}/META")
    m = re.search(r"^Linux-Maximum:\s*(\d+\.\d+)", txt, re.M)
    if not m:
        sys.exit(f"zfs-kernel-lag: no Linux-Maximum in the META of {tag}")
    return vkey(m.group(1))


def kernels():
    lts = stable = None
    for r in json.loads(fetch(RELEASES))["releases"]:
        v = vkey(r["version"])[:2]
        if r["moniker"] == "longterm" and (lts is None or v > lts):
            lts = v
        if r["moniker"] == "stable" and (stable is None or v > stable):
            stable = v
    if lts is None:
        sys.exit("zfs-kernel-lag: kernel.org lists no longterm line")
    return lts, stable


def fmt(v):
    return ".".join(str(x) for x in v)


def main():
    lts, stable = kernels()
    tags = zfs_tags()
    if not tags:
        sys.exit("zfs-kernel-lag: no OpenZFS release tags")
    bound = mask_bound()
    allowed = [t for t in tags if bound is None or vkey(t)[:len(bound)] < bound]
    if not allowed:
        sys.exit("zfs-kernel-lag: no OpenZFS release below the mask")
    use, newest = allowed[-1], tags[-1]
    umax, nmax = linux_max(use), linux_max(newest)
    print(f"zfs-kernel-lag: image OpenZFS {use} supports Linux <= {fmt(umax)}; newest OpenZFS {newest} supports <= {fmt(nmax)}; "
          f"kernel.org newest LTS {fmt(lts)}, newest stable {fmt(stable) if stable else '-'}")
    if stable and stable > umax:
        print(f"zfs-kernel-lag: info: newest stable kernel {fmt(stable)} is beyond {use} (distribution stable kernels follow LTS)")
    if lts <= umax:
        print(f"zfs-kernel-lag: ok, {use} builds for the newest LTS kernel {fmt(lts)}")
        return 0
    fix = (f"lifting the mask in project/portage/package.mask/zfs ({newest} supports <= {fmt(nmax)}) would fix it" if lts <= nmax
           else f"not even the newest OpenZFS {newest} (<= {fmt(nmax)}) supports it yet")
    print(f"zfs-kernel-lag: LAG newest LTS kernel {fmt(lts)} is beyond the OpenZFS this image may use ({use}, <= {fmt(umax)}): zfs-kmod holds the dist-kernel back; {fix}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
