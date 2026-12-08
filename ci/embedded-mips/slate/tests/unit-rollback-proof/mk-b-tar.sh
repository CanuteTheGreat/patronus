#!/bin/sh
# mk-b-tar.sh <B.sq> <patronus-release of the image under test> <out-dir>: make B.tar for proof.sh, a sysupgrade tar of the stand-in root B.sq signed
# with a THROWAWAY key (<out-dir>/keyring.gpg is the matching keyring; proof.sh runs patronus-flash with FW_KEYRING pointing at it). The unit-side
# checks are the image's own (its busybox, its gpgv); only the key differs from a release, because a release-signed tar cannot carry a stand-in root.
# Needs gpg, python3 and GNU tar on the build host. Run it where the unit's files are staged (step 2 of the README), never on the unit.
set -eu
SQ=$1; REL=$2; O=$3; D=$(cd "$(dirname "$0")/.." && pwd)/..; mkdir -p "$O"
BRD=$(sed -n 's/^BOARD=//p' "$REL" | head -n 1); [ -n "$BRD" ] || { echo "no BOARD= in $REL"; exit 1; }
G=$(mktemp -d); chmod 700 "$G"; u=$G/sysupgrade-$(echo "$BRD" | tr ',' '_')
gpg --homedir "$G" --batch --quiet --pinentry-mode loopback --passphrase '' --quick-gen-key 'slate-proof <proof@example.test>' ed25519 sign never 2>/dev/null
gpg --homedir "$G" --export > "$O/keyring.gpg"
mkdir -p "$u"; printf '\047\005\031\126proof-kernel' > "$u/kernel"; cp "$SQ" "$u/root"; echo CONTROL > "$u/CONTROL"; cp "$REL" "$u/patronus-release"
(cd "$u" && sha256sum kernel root patronus-release > patronus.sha256)
gpg --homedir "$G" --batch --quiet --pinentry-mode loopback --passphrase '' --detach-sign -o "$G/sig" "$u/patronus.sha256"
tar cf "$O/B.tar" -C "$G" --sort=name "$(basename "$u")"
python3 "$D/fwmeta.py" add "$O/B.tar" "$BRD" --version proof --sig "$G/sig"
gpgconf --homedir "$G" --kill all >/dev/null 2>&1 || true; rm -rf "$G"; echo "wrote $O/B.tar and $O/keyring.gpg"
