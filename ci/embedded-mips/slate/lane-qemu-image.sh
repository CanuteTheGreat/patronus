#!/bin/bash
# lane-qemu-image.sh: build Dockerfile.lane-qemu and push it to the registry (once per change of the Dockerfile; the tag is the Dockerfile's hash).
# Needs `docker login git.canutethegreat.com` (or REGISTRY_PUSH_TOKEN in the environment). Prints the image name.
set -euo pipefail
H=$(cd "$(dirname "$0")" && pwd)
T=$(sha256sum "$H/Dockerfile.lane-qemu" | cut -c1-12); IMG=git.canutethegreat.com/canutethegreat/patronus-lane-qemu:$T
if docker manifest inspect "$IMG" >/dev/null 2>&1; then echo "$IMG (already in the registry)"; exit 0; fi
[ -z "${REGISTRY_PUSH_TOKEN:-}" ] || printf '%s' "$REGISTRY_PUSH_TOKEN" | docker login git.canutethegreat.com -u CanuteTheGreat --password-stdin >/dev/null
docker build --cpu-shares 64 -t "$IMG" -f "$H/Dockerfile.lane-qemu" "$H"
docker push "$IMG" >/dev/null
echo "$IMG"
