#!/bin/bash
# hostkey-reference-test.sh [GATE]: the AX1800 QEMU gate must never keep an empty host-key reference and must not call a slow
# guest "host keys changed" (runs 63554 / 64471). Loads live_fp / hostkey_identity / hostkey_persisted from the gate with stubbed
# ssh-keyscan / R / dropbear, so it needs no guest.
set -u
GATE=${1:-$(dirname "$0")/qemu-gate.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"
# the functions under test, nothing else of the gate
sed -n '/^live_fp() {/,/^sshd_health() {/p' "$GATE" | sed '$d' > "$T/fn.sh"
grep -q hostkey_persisted "$T/fn.sh" || { echo "FAIL: functions not found in $GATE"; exit 1; }
cat > "$T/bin/ssh-keyscan" <<'S'
#!/bin/bash
# prints a key only from the Nth call on (a slow guest); N in $KS_FROM, calls counted in $KS_COUNT file; KS_FROM=never = silent
n=$(( $(cat "$KS_COUNT" 2>/dev/null || echo 0) + 1 )); echo $n > "$KS_COUNT"
[ "$KS_FROM" = never ] && exit 0
[ $n -ge "$KS_FROM" ] && echo "127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderKeyPlaceholderKeyPlaceholderKey00"
exit 0
S
cat > "$T/bin/ssh-keygen" <<'S'
#!/bin/bash
[ -n "$(cat)" ] && echo "256 SHA256:fakefingerprint root@host (ED25519)"; exit 0
S
cat > "$T/bin/sleep" <<'S'
#!/bin/bash
exit 0
S
chmod +x "$T/bin/"*
fail=0; ok() { echo "PASS: $1"; }; bad() { echo "FAIL: $1"; fail=1; }
run() { # run FROM-CALL FUNCTION [prefill-file-content]
  ( export PATH="$T/bin:$PATH" KS_FROM=$1 KS_COUNT="$T/count"; rm -f "$T/count"; W=$T/w; rm -rf "$W"; mkdir -p "$W"; RP=2222; UNITD=$T
    [ -n "${3+x}" ] && printf '%s' "$3" > "$W/hostfp"
    dropbear_fp() { echo SHA256:fakefingerprint; }
    R() { return 0; }
    source "$T/fn.sh"; "$2"; echo "rc=$?" ) 2>&1
}
# 1. a guest that answers the third scan: identity passes and stores a non-empty reference
o=$(run 3 hostkey_identity); case "$o" in *rc=0*) ok "slow guest (answers on scan 3): identity passes";; *) bad "slow guest: $o";; esac
# 2. the reference file is non-empty after it
W2=$T/w; [ -s "$W2/hostfp" ] && ok "reference file is not empty" || bad "reference file empty"
# 3. sshd never answers: a clear message that names the cause, no empty file kept as 'the key'
o=$(run never hostkey_identity); case "$o" in *rc=1*"did not answer ssh-keyscan"*|*"did not answer ssh-keyscan"*rc=1*) ok "silent guest: says so";; *) bad "silent guest: $o";; esac
# 4. boot 2 with an EMPTY reference: fails clearly and does NOT claim the key changed
o=$(run 1 hostkey_persisted ""); case "$o" in *"no reference host key"*rc=1*) ok "empty reference fails clearly";; *) bad "empty reference: $o";; esac
case "$o" in *"host key changed"*) bad "empty reference reported as a change";; *) ok "empty reference is not reported as 'host key changed'";; esac
# 5. boot 2, silent guest, good reference: cannot compare, not 'changed'
o=$(run never hostkey_persisted "SHA256:fakefingerprint"); case "$o" in *"did not answer ssh-keyscan"*rc=1*) ok "silent guest after reboot is not a key change";; *) bad "silent after reboot: $o";; esac
# 6. same key: passes; different key: reports the change
o=$(run 1 hostkey_persisted "SHA256:fakefingerprint"); case "$o" in *rc=0*) ok "same key passes";; *) bad "same key: $o";; esac
o=$(run 1 hostkey_persisted "SHA256:otherkey"); case "$o" in *"host key changed"*rc=1*) ok "a really changed key is still reported";; *) bad "changed key: $o";; esac
exit $fail
