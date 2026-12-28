#!/bin/bash
# Gentoo live/installer ISO builder: x86_64 (UEFI + BIOS hybrid), aarch64 / riscv64 (UEFI only).
#   ARCH=x86_64|aarch64|riscv64 (default: the host's; per-arch facts in common/arch/<arch>.env)
#   build/live-iso/build.sh [-o OUTDIR] [-n ISO-NAME-SUFFIX]
# Needs docker (BuildKit) only. No privileged containers, no AWS.
# Layers: <project> app image -> gentoo rootfs image -> export -> assemble ISO.
# BuildKit cache mounts keep binpkgs / ccache / cargo target between runs.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT=$REPO/gentoo/iso; SUFFIX=$(date +%Y.%m.%d)
JOBS=${JOBS:-4}
while getopts o:n: o; do case $o in o) OUT=$OPTARG;; n) SUFFIX=$OPTARG;; *) exit 2;; esac; done
. "$HERE/project/project.env"
case $(uname -m) in x86_64|amd64) HOST_ARCH=x86_64;; aarch64|arm64) HOST_ARCH=aarch64;; riscv64) HOST_ARCH=riscv64;; *) HOST_ARCH=$(uname -m);; esac
ARCH=${ARCH:-$HOST_ARCH}
[ -f "$HERE/common/arch/$ARCH.env" ] || { echo "unsupported ARCH=$ARCH (see common/arch/)"; exit 2; }
. "$HERE/common/arch/$ARCH.env"
# Native builds only (x86_64 on rw-man-01..03, aarch64 on rw-man-04/05). A foreign ARCH needs --platform + binfmt
# (qemu-user); the app stage then cannot use the host toolchain images, so it is refused unless forced.
if [ "$ARCH" != "$HOST_ARCH" ] && [ -z "${ALLOW_EMULATED:-}" ]; then echo "ARCH=$ARCH on a $HOST_ARCH host needs emulation: set ALLOW_EMULATED=1 (slow)"; exit 2; fi
PLAT=""; [ "$ARCH" != "$HOST_ARCH" ] && PLAT="--platform $DOCKER_PLATFORM"
# INIT=openrc (default) | systemd: the init system of the image (stage3 flavour, ctg binhost lane, services as OpenRC scripts or units).
# The installed system runs the ISO's init (docs/ISO-INSTALL.md "OpenRC or systemd"). arch/<arch>.env names the OpenRC stage3; the
# systemd one is the same tag with the init swapped (amd64-openrc -> amd64-systemd). Binary packages are cached per arch AND init.
INIT=${INIT:-openrc}
case "$INIT" in openrc|systemd) ;; *) echo "unknown INIT=$INIT (openrc|systemd)"; exit 2;; esac
STAGE3_TAG=${STAGE3_TAG%-openrc}-$INIT
BINPKG_ID=binpkgs-$ARCH; [ "$INIT" = openrc ] || BINPKG_ID=binpkgs-$ARCH-$INIT
ARCHARGS="--build-arg ARCH=$ARCH --build-arg STAGE3_TAG=$STAGE3_TAG --build-arg INIT=$INIT --build-arg BINPKG_ID=$BINPKG_ID --build-arg TREE_DATE=${TREE_DATE:-$(date -u +%Y%m%d)}"
export INIT
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
export DOCKER_BUILDKIT=1
T0=$(date +%s); lap() { echo "== [$(( $(date +%s)-T0 ))s] $*"; }
TAG=${REUSE_ROOTFS:-${BUILD_TAG:-$PROJECT-live-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')}}   # BUILD_TAG + KEEP_IMAGES=1: dev loop, keep the images for REUSE_ROOTFS
cid=
# Always-run cleanup (success, failure, SIGTERM): this build's assembly container (+ its anonymous volumes), the export
# container, the per-build tools image and, unless kept for the dev loop, the app/rootfs images. Layers stay in the
# BuildKit cache, which is capped by the janitor, so a rebuild is still fast.
cleanup_build() {
  docker rm -fv "$TAG-asm" >/dev/null 2>&1 || true
  [ -z "$cid" ] || docker rm -fv "$cid" >/dev/null 2>&1 || true
  docker rmi "$TAG-tools" >/dev/null 2>&1 || true
  [ -n "${REUSE_ROOTFS:-}" ] || [ -n "${KEEP_IMAGES:-}" ] || docker rmi "$TAG-app" "$TAG-rootfs" >/dev/null 2>&1 || true
}
trap cleanup_build EXIT
trap 'exit 143' TERM INT
cd "$HERE"; [ -x project/prepare.sh ] && (cd "$HERE" && sh project/prepare.sh)

if [ -z "${REUSE_ROOTFS:-}" ]; then
lap "stage 1: application (cargo/trunk)"
# the build tells the binaries and the release file what it is (commit and commit time from git, channel only when the workflow says)
. "$REPO/ci/buildinfo.sh"
docker build $PLAT -f project/Dockerfile.app --build-arg JOBS=$JOBS \
    --build-arg PATRONUS_BUILD_COMMIT="${PATRONUS_BUILD_COMMIT:-}" --build-arg PATRONUS_BUILD_EPOCH="${PATRONUS_BUILD_EPOCH:-}" \
    --build-arg PATRONUS_BUILD_CHANNEL="${PATRONUS_BUILD_CHANNEL:-}" -t $TAG-app "$REPO" > "$OUT/app-build.log" 2>&1 \
    || { echo "application build failed (full log: $OUT/app-build.log)"; tail -40 "$OUT/app-build.log"; exit 1; }
lap "stage 2: gentoo rootfs (stage3 + binhost + ccache)"
docker build $PLAT $ARCHARGS -f common/Dockerfile.rootfs --build-arg APP_IMAGE=$TAG-app --build-arg PROJECT=$PROJECT \
    --build-arg ISO_LABEL=$ISO_LABEL --build-arg PROJECT_TITLE="$PROJECT_TITLE" -t $TAG-rootfs . 2>&1 | tee "$OUT/rootfs-build.log" | tail -40
fi
lap "stage 3: assembly toolbox"
# Per-build tag: a shared live-iso-tools:latest could be untagged by the runner disk guard (or replaced by a
# parallel build) between this build and the docker run below (Horcrux run 7066: "pull access denied").
docker build $PLAT $ARCHARGS -q -f common/Dockerfile.tools -t $TAG-tools .
lap "stage 4: export rootfs + assemble ISO (no bind mounts: works from a job container using the host docker)"
. "$HERE/common/image-name.sh"      # IMG=<DE|server>-<init>: <product>-<DE|server>-<init>-<channel>-<arch>.iso (patronus-server-openrc-daily-x86_64.iso)
ISO_NAME=$ISO_PREFIX-$IMG-$SUFFIX-$ARCH.iso
docker rm -f $TAG-asm >/dev/null 2>&1 || true
cid=$(docker create $TAG-rootfs /bin/true)
# Secure Boot signing (common/boot/secureboot-sign.sh): the key travels as an environment variable (no bind mounts here);
# a key FILE on the build host (bring your own key) is read into it. Neither is ever written into the image.
if [ -n "${SECUREBOOT_KEY_FILE:-}" ] && [ -z "${SECUREBOOT_SIGNING_KEY:-}" ]; then SECUREBOOT_SIGNING_KEY=$(cat "$SECUREBOOT_KEY_FILE"); fi
if [ -n "${SECUREBOOT_CERT_FILE:-}" ] && [ -z "${SECUREBOOT_CERT:-}" ]; then SECUREBOOT_CERT=$(cat "$SECUREBOOT_CERT_FILE"); fi
export SECUREBOOT=${SECUREBOOT:-auto} SECUREBOOT_SIGNING_KEY=${SECUREBOOT_SIGNING_KEY:-} SECUREBOOT_CERT=${SECUREBOOT_CERT:-}
docker export "$cid" | docker run -i $PLAT -e ARCH=$ARCH -e SECUREBOOT -e SECUREBOOT_SIGNING_KEY -e SECUREBOOT_CERT --name $TAG-asm --memory=8g --cpus=$JOBS $TAG-tools \
    sh -c "mkdir -p /work/root /out && tar -x -C /work/root --anchored --exclude='dev/*' && assemble-iso.sh /work/root /out/$ISO_NAME '$ISO_LABEL' '$PROJECT_TITLE' '$PROJECT'"
docker rm -v "$cid" >/dev/null; cid=
docker cp $TAG-asm:/out/$ISO_NAME "$OUT/$ISO_NAME"
( cd "$OUT" && sha256sum "$ISO_NAME" > "$ISO_NAME.sha256" && cat "$ISO_NAME.sha256" )
lap "done: $OUT/$ISO_NAME ($(du -h "$OUT/$ISO_NAME" | cut -f1))"
