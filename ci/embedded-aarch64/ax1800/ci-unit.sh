#!/bin/sh
# ci-unit.sh <dir>: a throwaway per-unit directory for CI/QEMU builds (assemble.sh UNIT_DIR): root password disabled ('*': OpenSSH without PAM refuses '!'), a
# fresh CI ssh key (<dir>/ci_ed25519, its .pub as authorized_keys), fresh dropbear host keys, no ap.env (Wi-Fi off).
# Real units take these files from their private directory, never from the repository or CI.
set -eu
D=${1:?usage: ci-unit.sh <dir>}
mkdir -p "$D"; chmod 700 "$D"
echo 'root:*:20000:0:99999:7:::' > "$D/shadow-root"
rm -f "$D/ci_ed25519" "$D/ci_ed25519.pub"
ssh-keygen -q -t ed25519 -N '' -C patronus-ci -f "$D/ci_ed25519"
cp "$D/ci_ed25519.pub" "$D/authorized_keys"
for t in ed25519 ecdsa rsa; do rm -f "$D/dropbear_${t}_host_key"; dropbearkey -t $t -f "$D/dropbear_${t}_host_key" >/dev/null 2>&1; done
# throwaway SSH user CA (the fleet CA of real units comes from the ctg-ssh-ca-fleet package, FLEET_SSH_DIR): fleet tree + a user cert for the tests
rm -rf "$D/fleet" "$D/ci_ca" "$D/ci_ca.pub" "$D/ci_cert_ed25519" "$D/ci_cert_ed25519.pub" "$D/ci_cert_ed25519-cert.pub" "$D/ci_nocert_ed25519" "$D/ci_nocert_ed25519.pub"
ssh-keygen -q -t ed25519 -N '' -C ci-user-ca -f "$D/ci_ca"
mkdir -p "$D/fleet/etc/ctg-ssh-ca" "$D/fleet/etc/ssh/sshd_config.d"
cp "$D/ci_ca.pub" "$D/fleet/etc/ctg-ssh-ca/user_ca.pub"
printf 'TrustedUserCAKeys /etc/ctg-ssh-ca/user_ca.pub\nRevokedKeys /var/lib/ctg-ssh-ca/krl\n' > "$D/fleet/etc/ssh/sshd_config.d/30-ctg-user-ca.conf"
ssh-keygen -q -t ed25519 -N '' -C patronus-ci-cert -f "$D/ci_cert_ed25519"
ssh-keygen -q -s "$D/ci_ca" -I ci-cert -n root -V always:forever "$D/ci_cert_ed25519.pub"      # certificate for root, NOT in authorized_keys
ssh-keygen -q -t ed25519 -N '' -C patronus-ci-nocert -f "$D/ci_nocert_ed25519"      # plain key: in neither place
ls "$D"
