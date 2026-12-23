#!/usr/bin/env bash
# settings-payload.sh TREE BINDIR OUT.tgz: the payload tarball settings-guest.sh installs (release binaries + the tree's files/ +
# the image ebuild template). BINDIR holds patronus-cli and patronus-web (release, x86-64-v2).
set -euo pipefail
tree=$(realpath "$1"); bins=$(realpath "$2"); out=$3
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/payload/bin" "$t/repo/net-firewall/patronus"
cp "$bins/patronus-cli" "$bins/patronus-web" "$t/payload/bin/"
cp -a "$tree/gentoo/net-firewall/patronus/files" "$t/payload/files"
cp "$tree/gentoo/live-iso/project/image/patronus-image.ebuild" "$t/repo/net-firewall/patronus/patronus-image.ebuild"
tar czf "$out" -C "$t" payload repo
