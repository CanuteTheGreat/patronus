#!/usr/bin/env bash
# ci/netlab/netlab-image.sh [--pull-only]
# Prints the name of the prebuilt netlab base image on stdout (all logs go to stderr). Pulls it; when the tag is
# missing and --pull-only is not given, builds it from netlab-base.Dockerfile and pushes it. With --pull-only and no
# image it prints nothing and exits 0: run.sh then installs the dependencies in the container, as it always did.
set -euo pipefail
cd "$(dirname "$0")"
REG=git.canutethegreat.com/canutethegreat/patronus-netlab-base
HASH=$(cat netlab-base.Dockerfile netlab-deps.sh | sha256sum | cut -c1-12)
IMAGE=$REG:$HASH
LOGGED_IN=
if [ -n "${REGISTRY_PUSH_TOKEN:-}" ] && echo "$REGISTRY_PUSH_TOKEN" | \
     docker login git.canutethegreat.com -u CanuteTheGreat --password-stdin >/dev/null 2>&1; then
  LOGGED_IN=1
fi
logout() { [ -n "$LOGGED_IN" ] && { docker logout git.canutethegreat.com >/dev/null 2>&1 || true; }; return 0; }
trap logout EXIT
if docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "--- netlab base image present: $IMAGE" >&2
elif docker pull "$IMAGE" >&2; then
  echo "--- pulled $IMAGE" >&2
elif [ "${1:-}" = --pull-only ]; then
  echo "::warning::netlab base image $IMAGE not available; the scenarios install their packages themselves" >&2
  exit 0
else
  echo "--- building $IMAGE" >&2
  n=1
  until docker build -t "$IMAGE" -f netlab-base.Dockerfile . >&2; do
    [ $n -ge 3 ] && { echo "netlab base image build failed" >&2; exit 1; }
    n=$((n+1)); sleep 20
  done
  if [ -n "$LOGGED_IN" ]; then
    docker push "$IMAGE" >&2 || echo "::warning::push of $IMAGE failed (next run rebuilds)" >&2
  fi
fi
echo "$IMAGE"
