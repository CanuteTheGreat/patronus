#!/usr/bin/env bash
# nightly.sh: the small power-cut test of the nightly run (workflow powercut-nightly). On the VM-test runner (docker, /dev/kvm):
# the published baseline image installed in a VM, this tree's programs as version X, three power cuts of a real update (Portage, update.safe_swap on) and the
# three bad versions (never boots / no network / self-test fails). One combo a night: systemd, ZFS on odd days of the year, XFS on even ones.
# The full campaign (30 cuts per combo, OpenRC and systemd, ZFS and XFS) is ci/powercut/campaign.py by hand: docs/UPDATE-POLICY.md.
set -Eeuo pipefail
# every failing command names itself (line, command): a silent exit 1 of this job (runs 70435, 74213) must not happen again; the box has its own traps
trap 'rc=$?; echo "NIGHTLY-FAIL rc=$rc line=${BASH_LINENO[0]} command: $BASH_COMMAND" >&2' ERR
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/../.." && pwd)
# The job runs in a container of its own: the docker daemon is the host's and cannot see this container's paths. So nothing here is bind-mounted:
# the downloads are made in $work (the job's own disk), then copied into a docker volume that is /w of the box; the evidence comes back with docker cp.
work=${POWERCUT_WORK:-$(mktemp -d /var/tmp/powercut.XXXXXX)}
fs=${POWERCUT_FS:-$([ $(( 10#$(date +%j) % 2 )) = 0 ] && echo xfs || echo zfs)}
tag=pc-${GITHUB_RUN_ID:-$$}-$$
vol=$tag-w; stage=$tag-stage; box=$tag-box
cleanup() {
  trap - EXIT
  # the evidence first (the box may still be there after a stall kill)
  ev=${POWERCUT_EVIDENCE:-$PWD/powercut-evidence}; mkdir -p "$ev"
  # what the box printed (run 70435: 30 silent minutes in the job log and an exit 1; the container's own log is the second copy)
  docker logs "$box" > "$ev/box.log" 2>&1 || true
  echo "::group::box output, last 120 lines"; tail -n 120 "$ev/box.log"; echo "::endgroup::"
  docker cp "$box:/w/out/." "$ev/" >/dev/null 2>&1 || true
  find "$ev" -type f \( -name '*.raw' -o -name '*.qcow2' -o -name '*.img' -o -name '*.fd' -o -size +20M \) -delete 2>/dev/null || true
  docker rm -f -v "$box" "$stage" >/dev/null 2>&1 || true
  docker volume rm -f "$vol" >/dev/null 2>&1 || true
  rm -rf "$work" 2>/dev/null || true
  # the build caches are kept for the next night only while small: a cargo target dir grows without bound
  for v in pc-target pc-cargo; do
    n=$(docker run --rm -v $v:/v alpine du -sm /v 2>/dev/null | cut -f1 || echo 0)
    [ "${n:-0}" -le "${POWERCUT_CACHE_MAX_MB:-12000}" ] || docker volume rm -f $v >/dev/null 2>&1 || true
  done
  docker image prune -f >/dev/null 2>&1 || true
}
[ -n "${POWERCUT_KEEP:-}" ] || { trap cleanup EXIT; trap 'exit 143' TERM INT; }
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
# /w of the box: a volume, filled through a stopped container (docker cp); /w/src is a copy of this tree (no .git, no target)
mkdir -p "$work/src"
tar -C "$repo" --exclude=./.git --exclude=./target -cf - . | tar -C "$work/src" -xf -
docker volume create "$vol" >/dev/null
docker create --name "$stage" -v "$vol":/w pc-qemu:ci true >/dev/null
docker cp "$work/." "$stage:/w/"
rm -rf "$work"/* "$work"/.[!.]* 2>/dev/null || true       # the job's own disk: the copy in the volume is the only one now
docker rm -f "$stage" >/dev/null
rc=0
docker run --name "$box" --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN --cpus 4 --memory 8g --memory-swap 8g \
  -v "$vol":/w pc-qemu:ci bash /w/src/ci/powercut/nightly-box.sh "$INIT_MODE" "$fs" &
wait $! || rc=$?          # (in the background and waited for: a TERM of the stall guard reaches the trap at once and the evidence is saved)
[ $rc = 0 ] || echo "NIGHTLY-FAIL: the box exited with rc=$rc (its own NIGHTLY-BOX-FAIL / NIGHTLY-BOX-EXIT line says where; 137 = killed, 143 = terminated)" >&2
exit $rc
