#!/bin/bash
# make_payloads.sh BASE_PUBLISHED_PAYLOAD BUILT_PAYLOAD OUTDIR : the two packages the tests update between, from one build.
#   OUTDIR/payload-X   the published payload (guest agent etc.) with the programs and files of the build: the version installed in the baseline
#   OUTDIR/payload-Y   the same with one byte appended to patronus-web and another build time: the version it is updated to
set -euo pipefail
base=$1; built=$2; out=$3
rm -rf "$out/payload-X" "$out/payload-Y"; mkdir -p "$out"
cp -a "$base" "$out/payload-X"
chmod -R u+w "$out/payload-X"
cp -a "$built"/bin/. "$out/payload-X/bin/"
rm -rf "$out/payload-X/files"; cp -a "$built/files" "$out/payload-X/files"
sed -i 's/^PATRONUS_COMMIT=.*/PATRONUS_COMMIT=xxxxxxxxx/' "$out/payload-X/buildinfo"
cp -a "$out/payload-X" "$out/payload-Y"
printf 'Y-build' >> "$out/payload-Y/bin/patronus-web"
sed -i -e 's/^PATRONUS_COMMIT=.*/PATRONUS_COMMIT=yyyyyyyyy/' -e 's/^PATRONUS_BUILD_TIME=.*/PATRONUS_BUILD_TIME="2026-12-26 21:00 PST"/' "$out/payload-Y/buildinfo"
chmod -R a+rX "$out"
