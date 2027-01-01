#!/bin/bash
# ci-docker.sh up|build|qemu|down <openrc|systemd>: the CI side of the GL-AX1800 image job, run in the job container on
# an arm64 runner whose job containers get the host's docker socket (docker_host: automount). The builder image
# (Dockerfile.builder, tagged by its content hash) and a per-variant cache volume live on the host; the source goes into a
# sibling builder container with `docker cp` (a -v bind of the job's checkout would resolve on the host, not here).
#   up     build/reuse the builder image, start the container, copy the checkout in
#   build  ci-build.sh for this variant: host tests, patronus-cli, (systemd), userland, assemble, NAND budget
#   payload  only the program (stage-patronus.sh): no image, no signing key, no gate; copies patronus-cli to ./ci-out/pack for router-payload.sh (job ax1800-payload)
#   qemu   qemu-gate.sh for this variant (QEMU aarch64 virt; TCG on hosts without KVM)
#   resilience  boot-resilience-gate.sh: two APs booted at once with the router dead / slow / late, power cuts, damaged settings
#   rollback  rollback-gate.sh: the image's boot rollback under a real U-Boot (good image confirms, bad images revert)
#   pkg    pkg-gate.sh (openrc): package updates in the booted root (one package, bad signature, full disk, broken service, downgrade, power cuts)
#   down   copy summaries/results/serial logs and the signed sysupgrade tar (+ .asc: what ci/update-publish.sh publishes) out to ./ci-out, remove the container
set -euo pipefail
CMD=${1:?usage: ci-docker.sh up|build|payload|qemu|resilience|rollback|pkg|down <openrc|systemd>}; V=${2:?variant}
case "$V" in openrc|systemd) ;; *) echo "variant must be openrc or systemd"; exit 2;; esac
H=ci/embedded-aarch64/ax1800
IMG=pembed-ax1800-builder:$(sha256sum "$H/Dockerfile.builder" | cut -c1-12)
C=pax1800-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$V
SHA=${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo local)}
case "$CMD" in
up)
  docker image inspect "$IMG" >/dev/null 2>&1 || docker build -q -t "$IMG" -f "$H/Dockerfile.builder" "$H"
  docker volume create "pembed-ax1800-cache-$V" >/dev/null
  docker rm -f "$C" >/dev/null 2>&1 || true
  docker run -d --name "$C" --memory=6g --memory-swap=6g --cpus=3 -v "pembed-ax1800-cache-$V:/cache" "$IMG" sleep 14400 >/dev/null
  docker exec "$C" mkdir -p /w /out
  tar --exclude=./.git -cf - . | docker exec -i "$C" sh -c 'mkdir -p /w/src && tar -xf - -C /w/src'
  echo "builder $IMG, container $C" ;;
build)
  # the release signing key goes in through stdin into a 0600 file (never on a command line or in the container's env), ci-build.sh
  # reads and deletes it after assemble.sh; no key = assemble.sh refuses to make an unsigned image
  if [ -n "${RELEASE_SIGNING_KEY:-}" ]; then printf '%s\n' "$RELEASE_SIGNING_KEY" | docker exec -i "$C" sh -c 'umask 077; cat > /w/.release-signing-key'; fi
  docker exec -e PKG_LANE_SOURCES="${PKG_LANE_SOURCES:-}" -e VARIANTS="$V" -e SOURCE_REV="$SHA" -e SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD 2>/dev/null || true)" -e PATRONUS_BUILD_CHANNEL="${PATRONUS_BUILD_CHANNEL:-}" -e TAG="ci-$(echo "$SHA" | cut -c1-8)" "$C" bash /w/src/$H/ci-build.sh ;;
payload)   # the program alone, built exactly like `build` builds it (same cache volume, features and build info), nothing else
  docker exec -e SOURCE_REV="$SHA" -e SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD 2>/dev/null || true)" -e PATRONUS_BUILD_CHANNEL="${PATRONUS_BUILD_CHANNEL:-}" "$C" bash -c '
    mkdir -p /out /cache/cargo /cache/target; export CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target
    [ -d /cache/cargo/bin ] || cp -a /root/.cargo/. /cache/cargo/
    export PATH=/cache/cargo/bin:$PATH
    bash /w/src/'"$H"'/stage-patronus.sh || { tail -40 /out/build-patronus-cli.log; exit 1; }
    mkdir -p /out/pack && cp /cache/target/aarch64-unknown-linux-musl/release/patronus-cli /out/pack/'
  mkdir -p ci-out/pack
  docker cp "$C:/out/pack/patronus-cli" ci-out/pack/patronus-cli
  ls -l ci-out/pack/patronus-cli ;;
qemu)
  docker exec -e VIRT_KERNEL=/out/stock/virt-kernel.bin -e UNIT_DIR=/out/unit -e RESULTS=/out/qemu-$V "$C" \
    sh -c "bash /w/src/$H/qemu-gate.sh $V \$(ls -d /out/images/$V/*/ | head -1)" ;;
resilience)
  docker exec -e VIRT_KERNEL=/out/stock/virt-kernel.bin -e UNIT_DIR=/out/unit -e RESULTS=/out/resilience-$V "$C" \
    sh -c "bash /w/src/$H/boot-resilience-gate.sh $V \$(ls -d /out/images/$V/*/ | head -1)" ;;
rollback)
  docker exec -e VIRT_KERNEL=/out/stock/virt-kernel.bin -e UNIT_DIR=/out/unit -e RESULTS=/out/rb-$V "$C" \
    sh -c "bash /w/src/$H/rollback-gate.sh $V \$(ls -d /out/images/$V/*/ | head -1)" ;;
pkg)
  docker exec -e VIRT_KERNEL=/out/stock/virt-kernel.bin -e UNIT_DIR=/out/unit -e RESULTS=/out/pkg-$V "$C" \
    sh -c "bash /w/src/$H/pkg-gate.sh $V \$(ls -d /out/images/$V/*/ | head -1)" ;;
lane)   # the LIVE lane (not part of the nightly: it needs the internet and an image one version older than the lane): service update, GitHub fallback
  docker exec -e VIRT_KERNEL=/out/stock/virt-kernel.bin -e UNIT_DIR=/out/unit -e RESULTS=/out/lane-$V "$C" \
    sh -c "bash /w/src/$H/lane-gate.sh $V \$(ls -d /out/images/$V/*/ | head -1)" ;;
lanekernel)   # the kernel package of the LIVE lane under the real U-Boot (LIVE_KVER: the kver of the lane's kernel package; LIVE_HOSTS: lines for the guest's /etc/hosts)
  docker exec -e LIVE=1 -e LIVE_KVER="${LIVE_KVER:?LIVE_KVER}" -e LIVE_HOSTS="${LIVE_HOSTS:-}" -e LIVE_EXPECT_SOURCE="${LIVE_EXPECT_SOURCE:-}" -e VIRT_KERNEL=/out/stock/virt-kernel.bin -e UNIT_DIR=/out/unit -e RESULTS=/out/rb-live-$V "$C" \
    sh -c "bash /w/src/$H/rollback-gate.sh $V \$(ls -d /out/images/$V/*/ | head -1)" ;;
down)
  mkdir -p ci-out
  docker exec "$C" sh -c 'cd /out && tar cf - summary.txt images/*/*/sizes.txt images/*/*/nand-budget.txt images/*/*/sha256sums images/*/*/sha256sums.asc images/*/*/patronus-*-sysupgrade.tar images/*/*/patronus-*-sysupgrade.tar.asc pack/patronus-cli qemu-* resilience-*/results.txt resilience-*/*/serial-* resilience-*/*/hub.log rb-*/results.txt rb-*/serial-* build-patronus-cli.log 2>/dev/null' | tar xf - -C ci-out 2>/dev/null || true
  docker rm -f "$C" >/dev/null 2>&1 || true
  ls -R ci-out | head -40 ;;
*) echo "unknown command $CMD"; exit 2 ;;
esac
