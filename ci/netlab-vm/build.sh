#!/usr/bin/env bash
# builds patronus-cli from src2/ in a rust:1.100-bookworm container on rw-man-03 (pattern of ../build-test.sh), strips it
set -euo pipefail
cd "$(dirname "$0")"
W=$(cat w3.path)
rsync -rlptz --checksum --no-g --no-o --exclude target --exclude .git --exclude Cargo.lock src2/ rw-man-03:$W/pat/
ssh rw-man-03 "cat > $W/cmd.sh" <<'IN'
cargo build -p patronus-cli 2>&1 | grep -E "^error|Finished" -A6
cp target/debug/patronus-cli /w/patronus-cli && strip /w/patronus-cli && ls -l /w/patronus-cli
IN
ssh rw-man-03 "docker rm -f pvr-build >/dev/null 2>&1 || true; docker run --rm --name pvr-build --memory=11g --memory-swap=11g --cpus=4 -e CARGO_BUILD_JOBS=2 -v $W/pat:/src -v $W:/w -v $W/cargo:/usr/local/cargo/registry -w /src rust:1.100-bookworm bash -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null && apt-get install -y -qq libmnl-dev libnftnl-dev libelf-dev zlib1g-dev pkg-config clang cmake protobuf-compiler libdbus-1-dev >/dev/null 2>&1; bash /w/cmd.sh'"
