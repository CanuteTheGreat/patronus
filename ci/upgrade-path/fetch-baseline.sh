#!/usr/bin/env bash
# fetch-baseline.sh NAME OUTFILE : download the baseline image NAME from baselines.json and prove it is the published one.
# Writes OUTFILE.env (INIT_MODE=openrc|systemd, UPGRADE_MEDIA=usb|cdrom) to be sourced by the caller. Needs curl, python3, gpg.
set -euo pipefail
name=${1:?usage: fetch-baseline.sh previous|oldest OUTFILE}
out=${2:?usage: fetch-baseline.sh previous|oldest OUTFILE}
here=$(cd "$(dirname "$0")" && pwd)
key=$here/../../keys/release-signing.asc
# the release key fingerprint is part of the contract: a replaced keys/ file must not vouch for itself
FPR=5439354939B9C0552A68E9BBE323A6A3AC0A6506
get() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]].get(sys.argv[3], ""))' "$here/baselines.json" "$name" "$1"; }
url=$(get url); pin=$(get sha256); init=$(get init); media=$(get media); media=${media:-usb}; sigsha_url=$(get signed_sha256_url); sig_url=$(get signature_url)
# exit 3 = the published file is unusable (corrupt, or replaced after signing) AND the entry says it may be skipped while its owner
# repairs it: the workflow reports a skip with the reason, it does not call that a pass of this baseline
bad=1; [[ $(get skip_if_unpublishable) == True ]] && bad=3
[[ $url == https://* && $pin =~ ^[0-9a-f]{64}$ && $init =~ ^(openrc|systemd)$ ]] || { echo "baselines.json: bad entry $name" >&2; exit 2; }
curl --proto '=https' --proto-redir '=https' -fsSL --retry 5 -o "$out" "$url"
got=$(sha256sum "$out" | cut -d' ' -f1)
if [[ $got == "$pin" ]]; then
    echo "baseline $name: $(basename "$url") matches the pinned sha256 $pin" >&2
else
    [[ -n $sigsha_url && -n $sig_url ]] || { echo "baseline $name: sha256 $got is not the pinned $pin" >&2; exit "$bad"; }
    t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 5 -o "$t/sha" "$sigsha_url"
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 5 -o "$t/sig" "$sig_url"
    export GNUPGHOME=$t/gh; mkdir -m700 "$GNUPGHOME"
    gpg --batch -q --import "$key"
    [[ $(gpg --batch --with-colons --fingerprint | awk -F: '/^fpr/ {print $10; exit}') == "$FPR" ]] \
        || { echo "keys/release-signing.asc is not the release key $FPR" >&2; exit 1; }
    status=$(gpg --batch --status-fd 1 --verify "$t/sig" "$t/sha" 2>/dev/null || true)
    [[ $status == *"[GNUPG:] VALIDSIG $FPR"* ]] \
        || { echo "baseline $name: sha256 $got is not the pin and its published sha256 file has no valid release signature" >&2; exit "$bad"; }
    signed=$(awk '{print $1}' "$t/sha")
    [[ $got == "$signed" ]] \
        || { echo "baseline $name: the file ($got) differs from the signed sha256 ($signed): replaced after signing" >&2; exit "$bad"; }
    echo "::warning::baseline $name: the rolling asset moved on from the pin ($pin); accepted because the release key signed $got. Update baselines.json" >&2
fi
# a file that is not an ISO 9660 image (a truncated or zero-filled upload) must fail here, in two minutes, not after a ZFS install attempt
magic=$(dd if="$out" bs=1 skip=32769 count=5 2>/dev/null | tr -d '\000' || true)
[[ $magic == CD001 ]] || { echo "baseline $name: $(basename "$url") is not an ISO image (no CD001 at sector 16): the published file is corrupt" >&2; exit "$bad"; }
printf "INIT_MODE=%s\nUPGRADE_MEDIA=%s\n" "$init" "$media" > "$out.env"
