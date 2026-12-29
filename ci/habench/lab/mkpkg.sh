#!/bin/bash
# mkpkg.sh BINDIR OUT.tar [COMMIT]   Assemble the payload of the package under test, from the binaries built from COMMIT (default HEAD) and that commit's own
# gentoo/net-firewall/patronus/files. Layout = what gentoo/live-iso/project/image/patronus-image.ebuild installs (bin/, files/, buildinfo).
# Used by tools/vmtest/scenarios/habench_base.py (via ci/habench/lab/mkbase.sh); never copies anything by hand into an image.
# Prints the version stamp (0.2.0_p<commit date YYYYMMDDHHMM>) of the package to merge.
set -euo pipefail
BIN=${1:?bindir with patronus-cli and patronus-web}; OUT=${2:?out.tar}; C=${3:-HEAD}
cd "$(git rev-parse --show-toplevel)"
sha=$(git rev-parse "$C"); stamp=$(git log -1 --format=%cd --date=format:%Y%m%d%H%M "$sha")
# The files may come from an artifact download (actions/download-artifact does not keep the mode bits: run 65490 "no /tmp/payload/patronus-cli" with the
# file present but not executable). Only existence and size are required here; install -m755 below sets the mode in the payload.
for b in patronus-cli patronus-web; do
    [[ -s $BIN/$b ]] || { echo "mkpkg: $BIN/$b is missing or empty. $BIN holds:" >&2; ls -la "$BIN" >&2 || true; exit 1; }
done
echo "mkpkg: using $(for b in patronus-cli patronus-web patronus-install; do [[ -s $BIN/$b ]] && stat -c '%n (%s bytes, mode %a)' "$BIN/$b"; done | paste -sd, -)" >&2
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/files"
for b in patronus-cli patronus-web patronus-install; do [[ -s $BIN/$b ]] && install -m755 "$BIN/$b" "$T/bin/$b"; done
git archive "$sha" gentoo/net-firewall/patronus/files | tar -C "$T/files" --strip-components=4 -xf -
# the accounts the package's own ebuild needs (a published image older than the commit lacks the newest one, e.g. patronus-ha): their ebuilds, from the same commit
mkdir -p "$T/acct"; git archive "$sha" gentoo/acct-user gentoo/acct-group | tar -C "$T/acct" --strip-components=1 -xf -
printf 'PATRONUS_VERSION=0.2.0\nPATRONUS_CHANNEL=habench\nPATRONUS_COMMIT=%s\nPATRONUS_BUILD_EPOCH=%s\nPATRONUS_BUILD_TIME="%s"\n' "$sha" "$(git log -1 --format=%ct "$sha")" "$(git log -1 --format=%cI "$sha")" >"$T/buildinfo"
tar -C "$T" -cf "$OUT" .
echo "0.2.0_p$stamp"
