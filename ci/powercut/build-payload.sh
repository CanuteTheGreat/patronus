#!/bin/bash
# build-payload.sh SRC OUT : release build of the patronus binaries from tree SRC in a warm rust:1-bookworm container
# (x86-64-v2, like Dockerfile.app) and a payload directory OUT in the layout of the published payloads:
# OUT/bin/{patronus-cli,patronus-web,patronus-install}, OUT/files (the package's files/), OUT/buildinfo.
# The published daily payload (BASE_PAYLOAD) supplies the rest (guest-agent). For the power-cut tests: no CI publishes a package with a
# newer tree than today's dailies, so the tests build the packages they update between from the branch.
set -euo pipefail
src=$(realpath "$1"); out=$(realpath -m "$2")
img=pc-rustbuild:1
if ! docker image inspect $img >/dev/null 2>&1; then
  printf 'FROM rust:1-bookworm\nRUN apt-get update && apt-get install -y --no-install-recommends build-essential clang libmnl-dev libnftnl-dev libssl-dev pkg-config libelf-dev zlib1g-dev protobuf-compiler libdbus-1-dev python3 && rm -rf /var/lib/apt/lists/*\n' | docker build -q -t $img - >/dev/null
fi
docker volume create pc-target >/dev/null; docker volume create pc-cargo >/dev/null
rm -rf "$out"; mkdir -p "$out"
# The job may itself run in a container whose paths the docker daemon (the host's) cannot see: no bind mount of $src or $out.
# The tree goes in with docker cp (a tar stream), the programs come out with docker cp.
cid=$(docker create --memory=11g --memory-swap=11g --cpus=4 -e CARGO_BUILD_JOBS=3 \
  -e CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=x86-64-v2" -e CARGO_TARGET_DIR=/cache/target \
  -v pc-target:/cache/target -v pc-cargo:/usr/local/cargo/registry -w /src $img bash -c '
    set -e
    cargo build --release -p patronus-cli -p patronus-web -p patronus-installer
    mkdir -p /out/bin /out/files
    cp /cache/target/release/patronus-cli /cache/target/release/patronus-web /cache/target/release/patronus-install /out/bin/
    python3 gentoo/live-iso/common/check-cpu-baseline.py /out/bin/patronus-cli /out/bin/patronus-web /out/bin/patronus-install
    cp -a gentoo/net-firewall/patronus/files/. /out/files/
    chmod -R a+rX /out')
trap 'docker rm -f -v "$cid" >/dev/null 2>&1 || true' EXIT
tar -C "$src" --exclude=./.git --exclude=./target -cf - . | docker cp - "$cid:/src"
docker start -a "$cid"
docker cp "$cid:/out/." "$out/"
echo built "$out"
