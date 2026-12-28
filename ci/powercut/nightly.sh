#!/usr/bin/env bash
# nightly.sh: the small power-cut test of the nightly run (workflow powercut-nightly). On the VM-test runner (docker, /dev/kvm):
# the published baseline image installed in a VM, this tree's programs as version X, three power cuts of a real update (Portage, update.safe_swap on) and the
# three bad versions (never boots / no network / self-test fails). One combo a night: systemd, ZFS on odd days of the year, XFS on even ones.
# The full campaign (30 cuts per combo, OpenRC and systemd, ZFS and XFS) is ci/powercut/campaign.py by hand: docs/UPDATE-POLICY.md.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd)
work=${POWERCUT_WORK:-$(mktemp -d /var/tmp/powercut.XXXXXX)}
fs=${POWERCUT_FS:-$([ $(( 10#$(date +%j) % 2 )) = 0 ] && echo xfs || echo zfs)}
cleanup() { docker run --rm -v "$work":/w alpine sh -c 'rm -rf /w/* /w/.[!.]*' >/dev/null 2>&1 || rm -rf "$work"; rmdir "$work" 2>/dev/null || true; }
[ -n "${POWERCUT_KEEP:-}" ] || trap cleanup EXIT
mkdir -p "$work/iso" "$work/payload-pub"
bash "$repo/ci/upgrade-path/fetch-baseline.sh" previous "$work/iso/baseline.iso"
. "$work/iso/baseline.iso.env"
mv "$work/iso/baseline.iso" "$work/iso/$INIT_MODE.iso"
# the newest published payload (guest agent, build info): a fresh empty directory, read with tar only
asset=$(curl -fsSL --proto '=https' https://api.github.com/repos/CanuteTheGreat/patronus/releases/tags/daily \
  | python3 -I -c 'import json,re,sys; a=[x["browser_download_url"] for x in json.load(sys.stdin)["assets"] if re.search(r"patronus-payload-.*-x86_64\.tar\.zst$", x["name"])]; print(sorted(a)[-1])')
curl -fsSL --proto '=https' -o "$work/payload.tar.zst" "$asset"
tar --zstd -xf "$work/payload.tar.zst" -C "$work/payload-pub"
[ -d "$work/payload-pub/bin" ] || { d=$(ls -d "$work"/payload-pub/*/ | head -1); mv "$d"/* "$work/payload-pub/"; }
# this tree's programs
if [ -n "${POWERCUT_PAYLOAD_BUILT:-}" ]; then cp -a "$POWERCUT_PAYLOAD_BUILT" "$work/payload-built"   # (a hand run that has the build already)
else bash "$here/build-payload.sh" "$repo" "$work/payload-built"; fi
docker build -q -t pc-qemu:ci -f "$here/Dockerfile" "$here" >/dev/null
docker run --rm --name "pc-nightly-$$" --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN --cpus 4 --memory 8g \
  -v "$work":/w -v "$repo":/w/src:ro pc-qemu:ci bash /w/src/ci/powercut/nightly-box.sh "$INIT_MODE" "$fs"
