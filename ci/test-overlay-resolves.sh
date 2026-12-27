#!/usr/bin/env bash
# A plain `emerge -avuUND @world` must resolve for Patronus on EVERY update track, from every state an installed system is in, also right
# after a rollback (run 61729, 2026-12-26: stable/testing hid every published daily build, and Portage took the plain release
# ebuild patronus-0.2.0 instead: REQUIRED_USE failure, or a silent source-build downgrade once that was fixed).
# Real Portage in the CI base image (Gentoo tree), the REAL patronus-cli writing the track's Portage files, the real ebuilds of gentoo/.
#
# Usage: ci/test-overlay-resolves.sh PATH-TO-patronus-cli [base-image]      (docker; the image needs a Portage tree, otherwise SKIP)
#        OVERLAY=/path/to/patronus-overlay-checkout ci/test-overlay-resolves.sh ...   # the published overlay instead of gentoo/
set -euo pipefail
cd "$(dirname "$0")/.."
CLI=${1:?usage: ci/test-overlay-resolves.sh PATH-TO-patronus-cli [base-image]}
IMG=${2:-${BASE_IMAGE:-git.canutethegreat.com/canutethegreat/patronus-ci-base:latest}}
cid=$(docker create --memory 3g "$IMG" sleep infinity)
trap 'docker rm -fv "$cid" >/dev/null 2>&1 || true' EXIT
docker start "$cid" >/dev/null
docker exec "$cid" mkdir -p /src/bin
tar cf - gentoo ci/test-overlay-resolves-inner.sh ci/overlay-aliases.py ci/published-builds.txt docs/UPDATE-POLICY.md RELEASE-NOTES.md | docker cp - "$cid":/src
docker cp "$CLI" "$cid":/src/bin/patronus-cli
if [ -n "${OVERLAY:-}" ]; then tar cf - -C "$OVERLAY" net-firewall metadata profiles 2>/dev/null | docker exec -i "$cid" sh -c 'mkdir -p /src/overlay && tar xf - -C /src/overlay'; fi
docker exec "$cid" bash /src/ci/test-overlay-resolves-inner.sh
