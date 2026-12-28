#!/bin/bash
# mkpkg.sh BINDIR OUT.tar [COMMIT]   Assemble the payload of the package under test, from the binaries built from COMMIT (default HEAD) and that commit's own
# gentoo/net-firewall/patronus/files. Layout = what gentoo/live-iso/project/image/patronus-image.ebuild installs (bin/, files/, buildinfo).
# Used by tools/vmtest/scenarios/habench_base.py (via ci/habench/lab/mkbase.sh); never copies anything by hand into an image.
# Prints the version stamp (0.2.0_p<commit date YYYYMMDDHHMM>) of the package to merge.
set -euo pipefail
BIN=${1:?bindir with patronus-cli and patronus-web}; OUT=${2:?out.tar}; C=${3:-HEAD}
cd "$(git rev-parse --show-toplevel)"
sha=$(git rev-parse "$C"); stamp=$(git log -1 --format=%cd --date=format:%Y%m%d%H%M "$sha")
for b in patronus-cli patronus-web; do [[ -x $BIN/$b ]] || { echo "no $BIN/$b" >&2; exit 1; }; done
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/files"
for b in patronus-cli patronus-web patronus-install; do [[ -x $BIN/$b ]] && install -m755 "$BIN/$b" "$T/bin/$b"; done
git archive "$sha" gentoo/net-firewall/patronus/files | tar -C "$T/files" --strip-components=4 -xf -
printf 'PATRONUS_VERSION=0.2.0\nPATRONUS_CHANNEL=habench\nPATRONUS_COMMIT=%s\nPATRONUS_BUILD_EPOCH=%s\nPATRONUS_BUILD_TIME="%s"\n' "$sha" "$(git log -1 --format=%ct "$sha")" "$(git log -1 --format=%cI "$sha")" >"$T/buildinfo"
tar -C "$T" -cf "$OUT" .
echo "0.2.0_p$stamp"
