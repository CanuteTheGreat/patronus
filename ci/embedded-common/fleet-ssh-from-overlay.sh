#!/bin/sh
# fleet-ssh-from-overlay.sh <ctg-infrastructure checkout> <out dir>
# Extract the owner's SSH CA trust for an image build (assemble.sh FLEET_SSH_DIR) straight from the managed source: the private overlay's
# net-misc/ctg-ssh-ca-fleet/files (the very files the full tier installs: etc/ctg-ssh-ca/user_ca.pub, etc/ssh/sshd_config.d/30-ctg-user-ca.conf).
# `git archive` of the committed tree (not the working copy): nothing is typed or copied by hand, and the commit is printed for the build record.
set -eu
R=${1:?usage: fleet-ssh-from-overlay.sh <ctg-infrastructure checkout> <out dir>}; O=${2:?out dir}
P=packaging/ctg-private-overlay/net-misc/ctg-ssh-ca-fleet/files
rm -rf "$O"; mkdir -p "$O"
git -C "$R" archive HEAD "$P/etc/ctg-ssh-ca/user_ca.pub" "$P/etc/ssh/sshd_config.d/30-ctg-user-ca.conf" | tar x -C "$O" --strip-components=5
[ -s "$O/etc/ctg-ssh-ca/user_ca.pub" ] && [ -s "$O/etc/ssh/sshd_config.d/30-ctg-user-ca.conf" ] || { echo "fleet-ssh-from-overlay: files missing under $P" >&2; exit 1; }
echo "fleet ssh trust from $(git -C "$R" rev-parse --short HEAD) ($(ssh-keygen -l -f "$O/etc/ctg-ssh-ca/user_ca.pub" | cut -d' ' -f2))" >&2
