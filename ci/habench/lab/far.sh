#!/bin/bash
# far.sh up|down   (runs INSIDE the lab namespace, as root; labctl.sh calls it through nsenter)
# far side services on every FAR address (all on lo): HTTP 8000, sshd 2200 (user $FAR_SSH_USER, key lab/far/probe_key, forced command `echo ok`),
# UDP echo 5004, DNS 53, WireGuard peer 198.51.100.1:51820 (tunnel 10.99.0.1 / fd99::1) with one peer per client in lab/wg/peers.
set -u
W=$1; MODE=$2; L=$W/lab; . $L/lab.env; F=$L/far; mkdir -p $F $L/wg
case $MODE in
 up)
  [[ -f $F/probe_key ]] || ssh-keygen -q -t ed25519 -N '' -C habench-probe -f $F/probe_key
  [[ -f $F/host_key ]] || ssh-keygen -q -t ed25519 -N '' -f $F/host_key
  chmod 600 $F/probe_key 2>/dev/null; cp $F/probe_key.pub $F/authorized_keys; chmod 644 $F/authorized_keys $F/probe_key.pub; chmod 644 $F/probe_key   # lab-only throw-away key, readable by every client namespace
  cat >$F/sshd_config <<S
Port $FAR_SSH_PORT
ListenAddress 0.0.0.0
ListenAddress ::
HostKey $F/host_key
PidFile $F/sshd.pid
AuthorizedKeysFile $F/authorized_keys
PasswordAuthentication no
UsePAM no
StrictModes no
ForceCommand sh -c 'case "\$SSH_ORIGINAL_COMMAND" in "while :; do date +%s.%N; sleep 0.5; done") exec sh -c "\$SSH_ORIGINAL_COMMAND";; *) echo ok;; esac'
AllowUsers $FAR_SSH_USER
LogLevel ERROR
S
  chmod 600 $F/host_key
  mkdir -p /run/sshd
  pgrep -f "[s]shd -f $F/sshd_config" >/dev/null || /usr/sbin/sshd -f $F/sshd_config >/dev/null 2>&1 </dev/null
  pgrep -f "[f]ar.py all" >/dev/null || (setsid nohup python3 -u $L/far.py all >$F/far.log 2>&1 </dev/null &)
  # WireGuard far peer
  WG=$L/bin/wg
  [[ -f $F/wg.key ]] || { $WG genkey >$F/wg.key; $WG pubkey <$F/wg.key >$F/wg.pub; chmod 600 $F/wg.key; }
  ip link show wgfar >/dev/null 2>&1 || ip link add wgfar type wireguard
  $WG set wgfar listen-port $WG_PORT private-key $F/wg.key
  ip addr replace $WG_FAR4/24 dev wgfar; ip -6 addr replace $WG_FAR6/64 dev wgfar nodad; ip link set wgfar up
  for p in $L/wg/peers/*.pub; do [[ -f $p ]] || continue; n=$(basename $p .pub); i=$(cat $L/wg/peers/$n.idx)
    $WG set wgfar peer "$(cat $p)" allowed-ips 10.99.0.$i/32,fd99::$i/128; done
  echo "far up" ;;
 down)
  pkill -f "[f]ar.py all"; pkill -f "[s]shd -f $F/sshd_config"; ip link del wgfar 2>/dev/null; echo "far down" ;;
esac
