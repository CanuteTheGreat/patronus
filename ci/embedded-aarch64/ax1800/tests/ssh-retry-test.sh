#!/bin/bash
# unit test of ssh_settled / RT from rollback-gate.sh (fake R): transport resets (rc 255) are retried, real failures (rc 1) are not.
set -u
G=$(dirname "$0")/../rollback-gate.sh
eval "$(sed -n '/^# --- ssh-retry/,/^# --- end ssh-retry/p' "$G")"
QP=$$; RT_GAP=0; SETTLE_GAP=0; SETTLE_TMO=5; fails=0
chk() { [ "$2" = "$3" ] && echo "ok   $1" || { echo "FAIL $1: got '$2' want '$3'"; fails=1; }; }
C=$(mktemp); trap 'rm -f $C' EXIT
R() { n=$(cat $C); echo $((n+1)) > $C; [ "$n" -lt "$FAILN" ] && { echo "Connection to 127.0.0.1 closed by remote host."; return 255; }; echo "$RESULT"; return "$RC"; }
echo 0 > $C; FAILN=3 RESULT=fine RC=0; out=$(RT x); chk "retries 255 then succeeds" "$out/$?" "fine/0"
echo 0 > $C; FAILN=0 RESULT=bad RC=1; out=$(RT x); r=$?; chk "rc 1 is not retried" "$out/$r/$(cat $C)" "bad/1/1"
echo 0 > $C; FAILN=99 RC=0; RT_TRIES=3; out=$(RT x >/dev/null); r=$?; chk "gives up with 255" "$r/$(cat $C)" "255/3"
echo 0 > $C; FAILN=4 RC=0 RESULT=x; ssh_settled; chk "ssh_settled needs 3 clean in a row" "$?/$(cat $C)" "0/7"
exit $fails
