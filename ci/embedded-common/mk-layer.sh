#!/bin/sh
# mk-layer.sh: build a signed patronus-pkg layer (CI / release host; needs gpg, tar, xz, sha256sum).
#   mk-layer.sh -o out.tar.xz -n NAME -v VERSION -b BOARD [-i INIT] [-r "svc svc|reboot"] [-R baseroot] [-N /abs/needfile]...
#               [-G pkg.gpkg.tar]... [-F] [STAGEDIR]
# STAGEDIR holds the replacement files at their image paths (usr/bin/patronus-cli, usr/libexec/patronus/ap, ...). With -R (the
# unpacked image root the layer is built for) every file must exist there and every -N file is hashed from it: that hash is the
# drift check the box repeats at install and at every boot (dynamic libraries the new binary was linked against, for instance).
# -G adds the image of a Gentoo binary package (gpkg, `BINPKG_FORMAT=gpkg BINPKG_COMPRESS=xz`, from the tier's binhost or quickpkg;
# its Manifest hash is checked); -F then keeps only the files the image root (-R) already has, since a layer replaces files and
# cannot add them (the rest is listed on stderr). Apk-built tiers (GL-AX1800) stage the files from the build output instead.
# The signing key comes from RELEASE_SIGNING_KEY (a file holding the armoured secret key, never on a command line) or, for tests,
# GNUPGHOME_SIGN (an existing gpg home with one secret key).
set -e
out=; name=; ver=; board=; init=any; restart=; base=; needs=; gp=; filt=
while getopts o:n:v:b:i:r:R:N:G:F o; do case $o in o) out=$OPTARG;; n) name=$OPTARG;; v) ver=$OPTARG;; b) board=$OPTARG;; i) init=$OPTARG;; r) restart=$OPTARG;; R) base=$OPTARG;; N) needs="$needs $OPTARG";; G) gp="$gp $OPTARG";; F) filt=1;; *) exit 2;; esac; done
shift $((OPTIND-1)); SD=${1:-}
[ -n "$SD" ] || [ -n "$gp" ] || { echo "mk-layer: a stage dir or -G is required" >&2; exit 2; }
[ -n "$out" ] && [ -n "$name" ] && [ -n "$ver" ] && [ -n "$board" ] || { echo "mk-layer: -o -n -v -b are required" >&2; exit 2; }
W=$(mktemp -d "${TMPDIR:-/tmp}/mklayer.XXXXXX"); trap 'rm -rf "$W"' EXIT; mkdir -p "$W/t/files"
[ -z "$SD" ] || cp -a "$SD/." "$W/t/files/"
for g in $gp; do mkdir -p "$W/g" && rm -rf "$W/g"/* "$W/gi" && mkdir -p "$W/gi"; tar -xf "$g" -C "$W/g"
  i=$(ls "$W/g"/*/image.tar.xz) || { echo "mk-layer: $g has no image.tar.xz (build the binpkg with BINPKG_COMPRESS=xz)" >&2; exit 1; }
  want=$(awk -v n="image.tar.xz" '$1=="DATA" && $2==n {for(k=3;k<=NF;k++) if($k=="SHA512") print $(k+1)}' "$W"/g/*/Manifest)
  [ -n "$want" ] && [ "$(sha512sum "$i" | cut -d' ' -f1)" = "$want" ] || { echo "mk-layer: $g: image.tar.xz does not match its Manifest" >&2; exit 1; }
  xz -dc "$i" | tar -x -C "$W/gi"; src=$(ls -d "$W/gi"/image 2>/dev/null || echo "$W/gi")
  (cd "$src" && find . \( -type f -o -type l \)) | while read -r f; do p=${f#.}
    if [ -n "$filt" ] && { [ -z "$base" ] || [ ! -f "$base$p" ] || [ -L "$src$p" ] || ! sh "$(dirname "$0")/patronus-pkg" path-ok "$p"; }; then echo "mk-layer: not layered (no such regular file in the image, or a path layers may not touch): $p" >&2; continue; fi
    mkdir -p "$W/t/files$(dirname "$p")"; cp "$src$p" "$W/t/files$p"; done; done
find "$W/t/files" ! -type f ! -type d | grep . >/dev/null && { echo "mk-layer: only regular files" >&2; exit 1; } || true
id="$name-$ver"
{ echo "patronus-layer 1"; echo "id $id"; echo "name $name"; echo "version $ver"; echo "board $board"; echo "init $init"
  [ -z "$restart" ] || echo "restart $restart"
  for n in $needs; do [ -n "$base" ] || { echo "mk-layer: -N needs -R" >&2; exit 2; }; echo "need $(sha256sum "$base$n" | cut -d' ' -f1) $n"; done
  (cd "$W/t/files" && find . -type f | sort) | while read -r f; do p=${f#.}
    [ -z "$base" ] || [ -e "$base$p" ] || { echo "mk-layer: $p is not in the image root: a layer cannot add files" >&2; exit 1; }
    m=$(stat -c %a "$W/t/files$p"); echo "file $m $(sha256sum "$W/t/files$p" | cut -d' ' -f1) $(wc -c < "$W/t/files$p") $p"; done
} > "$W/t/manifest"
if [ -n "${GNUPGHOME_SIGN:-}" ]; then H=$GNUPGHOME_SIGN
else [ -s "${RELEASE_SIGNING_KEY:-}" ] || { echo "mk-layer: no RELEASE_SIGNING_KEY (a layer is never built unsigned)" >&2; exit 1; }
  H=$W/gnupg; mkdir -m700 "$H"; gpg --homedir "$H" --batch --import "$RELEASE_SIGNING_KEY" >/dev/null 2>&1; fi
gpg --homedir "$H" --batch --pinentry-mode loopback --passphrase '' --detach-sign --output "$W/t/manifest.sig" "$W/t/manifest"
(cd "$W/t" && tar -cf - manifest manifest.sig files) | xz -9e > "$out"
echo "mk-layer: $out $(wc -c < "$out") bytes, $id"
