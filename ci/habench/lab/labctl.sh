#!/bin/bash
# labctl.sh - the habench lab control. Runs on the KVM host (rw-man-06); bench.py calls it over ssh.  Op list: README.md
#   up [--no-ha] [--no-clients] [--fresh] | down | reset | status | mkbase | ha enable|handoff|handback | update a|b
#   vm start|kill|pause|resume|crash|powerdown|reboot|alive|state a|b      link down|up a|b lan|wan|sync      netem a|b lan|wan|sync loss=PCT delay=MS | clear      partition on|off
#   guest a|b diskfull|rofs on|off | guest a|b clock +S|-S | guest a|b exec CMD...      modem silent on|off | nak | resetleases | delay4 S | delay6 S | ra A B
#   owner start DIR | stop        client list|exec NAME CMD...|view NAME|up|down
#   legacy ops used by the r16 kit (house-deploy.sh, lab-parity.sh): nsx CMD | sshto IP CMD | ssh a|b CMD | initfix a|b | cap start|stop DIR | vm stop|cont|linkdown|linkup a|b
set -uo pipefail
H=$(cd "$(dirname "$0")" && pwd); L=$H; W=${W:-$(dirname "$H")}; export W; . "$L/lab.env"
RUN=$W/run; IMG=$W/img; mkdir -p "$RUN" "$W/results"
nspid(){ cat "$L/ns.pid" 2>/dev/null; }
ns_alive(){ local p; p=$(nspid) && [[ -n $p ]] && sudo kill -0 "$p" 2>/dev/null; }
ns(){ sudo nsenter -t "$(nspid)" -n -m --wd="$L" -- "$@"; }
say(){ printf '%s %s\n' "$(date +%T)" "$*" >&2; }
sshopts=(-F /dev/null -i "$L/labkey" -p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o LogLevel=ERROR)
sshto(){ local ip=$1; shift; ns ssh "${sshopts[@]}" "root@$ip" "$@"; }
mem_ips(){ if [[ $1 = a ]]; then echo "$ALPHA_LAN_IP $ALPHA_LAN_IP_PRE"; else echo "$BRAVO_LAN_IP"; fi; }
msh(){ local x=$1 ip rc; shift; for ip in $(mem_ips $x); do ns ssh "${sshopts[@]}" -o ConnectTimeout=4 "root@$ip" "$@"; rc=$?; [[ $rc != 255 ]] && return $rc; done; return 255; }
tap_of(){ local v=TAP_${1}_$2; echo "${!v}"; }
mac_of(){ local v; case $2 in lan) v=${1^^}; v=$([[ $1 = a ]] && echo $ALPHA_LAN_MAC || echo $BRAVO_LAN_MAC);; wan) v=$([[ $1 = a ]] && echo $ALPHA_WAN_MAC || echo $BRAVO_WAN_MAC);; sync) v=$([[ $1 = a ]] && echo $ALPHA_SYNC_MAC || echo $BRAVO_SYNC_MAC);; esac; echo "$v"; }
qmp(){ sudo python3 "$L/qmp.py" "$RUN/$1.qmp" "${@:2}"; }
vm_pid(){ local p; p=$(sudo cat "$RUN/$1.pid" 2>/dev/null) || return 1; [[ -n $p ]] && sudo kill -0 "$p" 2>/dev/null && echo "$p"; }
vm_state(){ vm_pid "$1" >/dev/null || { echo stopped; return; }; local st; st=$(qmp "$1" query-status 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin)["status"])' 2>/dev/null)
  case $st in running) echo running;; paused|prelaunch|suspended) echo paused;; *) echo "${st:-stopped}";; esac; }

# ---- namespace, far side, modem ------------------------------------------------------------------------------------------------------
ns_up(){ ns_alive && return 0; rm -f "$L/ns.pid"
  sudo bash -c "cd $L && W=$W setsid nohup unshare --net --mount $L/labns.sh $W >$RUN/ns.out 2>&1 </dev/null &"
  for i in $(seq 1 50); do ns_alive && [[ -s $L/ns.pid ]] && break; sleep 0.2; done
  ns_alive || { echo "namespace did not start"; cat "$RUN/ns.out"; return 1; }
  ns sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 net.bridge.bridge-nf-call-arptables=0 2>/dev/null; true; }
ns_killall(){ local p n self; n=$(nspid); [[ -n $n ]] || return 0; self=$(sudo readlink /proc/$n/ns/net) || return 0
  for p in $(ls /proc | grep -E '^[0-9]+$'); do [[ $p = "$n" || $p = $$ ]] && continue; [[ $(sudo readlink /proc/$p/ns/net 2>/dev/null) = "$self" ]] && sudo kill -9 "$p" 2>/dev/null; done; sudo kill -9 "$n" 2>/dev/null; rm -f "$L/ns.pid"; true; }
far_up(){ ns bash "$L/far.sh" "$W" up; }
modem_stop(){ [[ -s $L/modem.pid ]] && ns kill "$(cat "$L/modem.pid")" 2>/dev/null; rm -f "$L/modem.pid"; true; }
modem_start(){ modem_stop; : >"$L/modem.ctl"
  ns bash -c "cd $L && PD_STICKY=${PD_STICKY:-0} MODEM_CTL=$L/modem.ctl DHCP4_DELAY=${DHCP4_DELAY:-1.5} DHCP6_DELAY=${DHCP6_DELAY:-2.5} RA_MIN=${RA_MIN:-3.0} RA_MAX=${RA_MAX:-4.0} setsid nohup python3 -u modem.py $MODEM_DEV $SHARED_WAN_MAC $L/modem.log >/dev/null 2>&1 </dev/null & echo \$! >$L/modem.pid"; }
modem_ctl(){ echo "$*" >>"$L/modem.ctl"; sleep 0.8; }
modem_op(){ case $1 in
   silent) if [[ ${2:-} = on ]]; then modem_ctl silent on
       ns nft -f - <<N
table inet hb_modem_silent {
	chain f { type filter hook forward priority -150; policy accept; iifname "$MODEM_DEV" drop; oifname "$MODEM_DEV" drop; }
	chain i { type filter hook input priority -150; policy accept; iifname "$MODEM_DEV" udp dport { 67, 547 } drop; }
}
N
     else ns nft delete table inet hb_modem_silent 2>/dev/null; modem_ctl silent off; fi;;
   nak) modem_ctl nak-next;;
   resetleases) modem_ctl reset-leases;;
   delay4|delay6|ra) modem_ctl "$@";;
   *) echo "modem: silent on|off | nak | resetleases | delay4 S | delay6 S | ra A B"; return 2;;
  esac; }

# ---- VMs -----------------------------------------------------------------------------------------------------------------------------
mk_overlay(){ local m=$1 base; base=$IMG/base-$1.qcow2; [[ -s $IMG/prep-$m.qcow2 ]] && base=$IMG/prep-$m.qcow2
  rm -f "$RUN/$m.qcow2" "$RUN/$m.vars.fd"; sudo qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$RUN/$m.qcow2" && sudo chown "$(id -un)" "$RUN/$m.qcow2"
  cp /usr/share/OVMF/OVMF_VARS_4M.fd "$RUN/$m.vars.fd"; }
vm_start(){ local m=$1; [[ $(vm_state $m) = running ]] && return 0
  [[ -s $RUN/$m.qcow2 ]] || mk_overlay $m
  [[ -s $RUN/$m.vars.fd ]] || cp /usr/share/OVMF/OVMF_VARS_4M.fd "$RUN/$m.vars.fd"
  sudo rm -f "$RUN/$m.pid" "$RUN/$m.qmp"
  # the host caps user.slice (everything started from an ssh session) at 2 GB: run the VM as a system.slice unit (as the E1 lane does), not daemonized
  sudo systemd-run -q --unit=hb-vm-$m --collect --slice=system.slice nsenter -t "$(nspid)" -n -m --wd="$L" -- qemu-system-x86_64 -name hb-$m -machine q35,accel=kvm -cpu host -smp 2 -m 2048 -display none -pidfile "$RUN/$m.pid" \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file="$RUN/$m.vars.fd" \
    -drive file="$RUN/$m.qcow2",if=virtio,format=qcow2,cache=writeback \
    -netdev tap,id=n0,ifname=$(tap_of $m lan),script=no,downscript=no -device virtio-net-pci,netdev=n0,mac=$(mac_of $m lan) \
    -netdev tap,id=n1,ifname=$(tap_of $m wan),script=no,downscript=no -device virtio-net-pci,netdev=n1,mac=$(mac_of $m wan) \
    -netdev tap,id=n2,ifname=$(tap_of $m sync),script=no,downscript=no -device virtio-net-pci,netdev=n2,mac=$(mac_of $m sync) \
    -device virtio-rng-pci -qmp unix:"$RUN/$m.qmp",server,nowait -serial file:"$RUN/$m.serial.log" -monitor none || return 1
  for i in $(seq 1 30); do [[ -S $RUN/$m.qmp ]] && break; sleep 0.3; done; true; }
vm_kill(){ local p; p=$(vm_pid $1) && sudo kill -9 "$p"; for i in 1 2 3 4 5 6 7 8; do vm_pid $1 >/dev/null || break; sleep 0.3; done; true; }
vm_op(){ local op=$1 m=${2:-}
  case $op in
   start) vm_start $m;;
   kill) vm_kill $m;;
   pause|stop) qmp $m stop >/dev/null;;
   resume|cont) qmp $m cont >/dev/null;;
   crash) msh $m 'echo 1 >/proc/sys/kernel/sysrq; (sleep 1; echo c >/proc/sysrq-trigger) >/dev/null 2>&1 &'; true;;
   powerdown) msh $m 'poweroff' >/dev/null 2>&1; true;;
   reboot) msh $m 'reboot' >/dev/null 2>&1; true;;
   alive) [[ $(vm_state $m) = running ]];;
   state) vm_state $m;;
   linkdown) link_op down $m lan; link_op down $m wan; link_op down $m sync;;    # legacy kit: every NIC of the member
   linkup) link_op up $m lan; link_op up $m wan; link_op up $m sync;;
   *) echo "vm: unknown op $op"; return 2;;
  esac; }
link_op(){ local op=$1 m=$2 l=$3 t; t=$(tap_of $m $l); local tbl=hb_cut_${m}_$l
  if [[ $op = down ]]; then ns nft delete table bridge $tbl 2>/dev/null
    ns nft -f - <<N
table bridge $tbl {
	chain fwd { type filter hook forward priority -310; policy accept; iifname "$t" drop; oifname "$t" drop; }
	chain inp { type filter hook input priority -310; policy accept; iifname "$t" drop; }
	chain out { type filter hook output priority -310; policy accept; oifname "$t" drop; }
}
N
  else ns nft delete table bridge $tbl 2>/dev/null; true; fi; }
netem_op(){ local m=$1 l=$2 t; t=$(tap_of $m $l); shift 2; local ifb=ifb_${m}_$l
  ns tc qdisc del dev $t root 2>/dev/null; ns tc qdisc del dev $t ingress 2>/dev/null; ns ip link del $ifb 2>/dev/null
  [[ ${1:-clear} = clear ]] && return 0
  local loss=0 delay=0 a; for a in "$@"; do case $a in loss=*) loss=${a#loss=};; delay=*) delay=${a#delay=};; esac; done
  local args="loss ${loss}%"; [[ $delay != 0 ]] && args="delay ${delay}ms $args"
  ns tc qdisc add dev $t root netem $args || return 1                          # bridge -> guest
  ns ip link add $ifb type ifb && ns ip link set $ifb up && ns tc qdisc add dev $t ingress && \
   ns tc filter add dev $t parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev $ifb && ns tc qdisc add dev $ifb root netem $args; }   # guest -> bridge
partition(){ local op=down m l; [[ $1 = off ]] && op=up; for m in a b; do for l in lan wan sync; do link_op $op $m $l; done; done; }
guest_op(){ local m=$1 op=$2; shift 2
  case $op in
   diskfull) if [[ $1 = on ]]; then msh $m 'f=/var/hb-fill; av=$(df -B1 --output=avail / | tail -1); fallocate -l $((av - 4096)) $f 2>/dev/null || dd if=/dev/zero of=$f bs=1M 2>/dev/null; sync; df -h / | tail -1'
             else msh $m 'rm -f /var/hb-fill; sync; df -h / | tail -1'; fi;;
   rofs) if [[ $1 = on ]]; then msh $m 'sync; mount -o remount,ro /'; else msh $m 'mount -o remount,rw /'; fi;;
   clock) msh $m "date -s @\$((\$(date +%s) $1))" >/dev/null;;
   exec) msh $m "$@";;
   *) echo "guest: unknown op $op"; return 2;;
  esac; }

# ---- HA ------------------------------------------------------------------------------------------------------------------------------
phase(){ local o i; [[ $(vm_state $1) = running ]] || { echo "?"; return; }; for i in 1 2 3; do o=$(msh $1 'patronus ha-fence status 2>/dev/null | head -1' 2>/dev/null | tr -d '\r' | awk '{print $1}'); [[ -n $o ]] && break; sleep 1; done; echo "${o:-?}"; }
owner_now(){ local pa pb; pa=$(phase a); pb=$(phase b); if [[ $pa = owner && $pb = owner ]]; then echo both; elif [[ $pa = owner ]]; then echo a; elif [[ $pb = owner ]]; then echo b; else echo none; fi; }
ha_op(){ case $1 in
   handoff) local o t out; o=$(owner_now); [[ $o = a || $o = b ]] || { echo "no single owner ($o)"; return 1; }
     for t in $(seq 1 15); do out=$(msh $o 'patronus ha-sync maintenance on' 2>&1) && break; grep -q "maintenance refused" <<<"$out" || { echo "$out"; return 1; }; sleep 2; done
     for t in $(seq 1 60); do [[ $(owner_now) != "$o" && $(owner_now) != none ]] && break; sleep 1; done; echo "owner=$(owner_now) (was $o)";;
   handback) local x t out; for x in a b; do for t in $(seq 1 10); do out=$(msh $x 'patronus ha-sync maintenance off' 2>&1) && break; grep -q "maintenance refused" <<<"$out" || break; sleep 2; done; done; sleep 2; echo "owner=$(owner_now)";;
   enable) ha_enable;;
   *) echo "ha: handoff|handback|enable"; return 2;;
  esac; }
status_json(){ python3 - "$(vm_state a)" "$(vm_state b)" "$(phase a)" "$(phase b)" "$(owner_now)" <<'PY'
import sys, json, subprocess, os
va, vb, pa, pb, owner = sys.argv[1:6]
def kad(m, ph):
    return ph
print(json.dumps({"vms": {"a": va, "b": vb}, "ha_phase": {"a": pa, "b": pb}, "owner": owner}))
PY
}
ha_enable(){ local K=$W/kit RES=$W/results/ha-enable-$(date +%m%d-%H%M%S); mkdir -p "$RES"
  [[ -x $K/house-deploy.sh ]] || { echo "kit missing in $K (run sync.sh)"; return 2; }
  ns bash "$L/guard.sh" del 2>/dev/null; ns bash "$L/guard.sh" add "$(tap_of b wan)"
  ( cd "$K" && W=$W STOP_AFTER=${STOP_AFTER:-guard-off} DEADMAN_MIN=600 DEADMAN_RISK_MIN=600 SUBST=$K/lab-substitutions.env BINDINGS=$K/lab-bindings.env LOG=$RES/deploy.log ST=$RES/state ./house-deploy.sh run ) >"$RES/deploy.out" 2>&1; local rc=$?
  echo "deploy rc=$rc log=$RES/deploy.log"; tail -3 "$RES/deploy.out"
  # the kit's azkaban guard watcher (kx-guard-watch.sh, GUARD_WATCH_S=900) would put the bridge guard back on bravo's WAN 15 minutes after the enable step and cut the owner off: kill it, drop the guard
  sudo pkill -f '[k]x-guard-watch' 2>/dev/null; ns pkill -f '[k]x-guard-watch' 2>/dev/null; ns bash "$L/guard.sh" del 2>/dev/null
  # the dead-man rollback timers (house safety net) would roll the pair back during a long run: cancel them
  for x in a b; do msh $x 'rm -f /run/ha-rollback.token; touch /run/ha-rollback.cancel; rm -f /root/ha-peer.key /root/ha-peer.addr /root/ha-peer.port; sed -i "/ha-rollback-peer/d" /root/.ssh/authorized_keys' >/dev/null 2>&1; done
  return $rc; }

# ---- member prep (image) --------------------------------------------------------------------------------------------------------------
wait_ssh(){ local x=$1 t=${2:-180} e=$((SECONDS+${2:-180})); while ((SECONDS<e)); do msh $x true 2>/dev/null && return 0; sleep 3; done; return 1; }
step0_guest(){ # the guest half of the house's step 0: the third card becomes ens20 and is pinned (the card is there from the first boot in this lab)
  local x=$1 mac=$(mac_of $1 sync); msh $x "n=\$(for d in /sys/class/net/*; do [ \"\$(cat \$d/address)\" = $mac ] && basename \$d; done); [ -n \"\$n\" ] || exit 7
    if [ \"\$n\" != ens20 ]; then ip link set \$n down; ip link set \$n name ens20; patronus nic-identity unpin \$n 2>/dev/null; fi
    patronus nic-identity pin ens20; ip link set ens20 up; cat /sys/class/net/ens20/address"; }
mkbase(){ ns_up || return 1; modem_start; far_up
  for m in a b; do vm_kill $m; rm -f "$IMG/prep-$m.qcow2"; mk_overlay $m; vm_start $m || return 1; done
  for m in a b; do wait_ssh $m 240 || { echo "member $m did not boot"; return 1; }; done
  for m in a b; do say "parity $m"; K=$W/kit L=$L "$W/kit/lab-parity.sh" $m || return 1; step0_guest $m || return 1
    msh $m 'rm -f /etc/resolv.conf; resolvconf -u; true'; done
  msh b "echo name_servers=$LANP.1 >>/etc/resolvconf.conf; resolvconf -u; true"
  for m in a b; do msh $m 'sync; poweroff' >/dev/null 2>&1; done
  for i in $(seq 1 60); do [[ $(vm_state a) = stopped && $(vm_state b) = stopped ]] && break; sleep 2; done; vm_kill a; vm_kill b
  for m in a b; do sudo qemu-img convert -O qcow2 "$RUN/$m.qcow2" "$IMG/prep-$m.qcow2" && sudo chown "$(id -un)" "$IMG/prep-$m.qcow2"; done; ls -la "$IMG"; }

# ---- update (one member, the way the current product updates) ----------------------------------------------------------------------------
update_op(){ local m=$1 v; v=$(msh $m 'qlist -Iv net-firewall/patronus | head -1' | tr -d '\r'); say "update $m: re-install the staged package (from ::kx-local) and restart the product daemons"
  msh $m 'set -e; v=$(sed -n "s/^PKG_ATOM=.*patronus-\(.*\)::.*/\1/p" /dev/null); emerge --oneshot --nodeps --getbinpkg=n --usepkg=n --quiet-build=y $(ls -d /var/db/repos/kx-local/net-firewall/patronus/patronus-*.ebuild | sed "s#.*/\(patronus-.*\)\.ebuild#=net-firewall/\1::kx-local#" | tail -1) >/root/update.log 2>&1; for s in patronus-applyd patronus-web patronus-ha-fence; do rc-service $s restart >/dev/null 2>&1 || true; done; qlist -Iv net-firewall/patronus | head -1'; }

# ---- up / down -------------------------------------------------------------------------------------------------------------------------
up(){ local noha=0 noclients=0 fresh=0 a
  for a in "$@"; do case $a in --no-ha) noha=1;; --no-clients) noclients=1;; --fresh) fresh=1;; --pre-ha) ;; esac; done
  ns_up || return 1; modem_start; far_up
  if [[ $fresh = 1 || ! -s $RUN/a.qcow2 || ! -s $RUN/b.qcow2 ]]; then vm_kill a; vm_kill b; mk_overlay a; mk_overlay b; fi
  vm_start b; vm_start a
  for m in a b; do wait_ssh $m 240 || { echo "member $m did not boot"; return 1; }; done
  for m in a b; do msh $m 'ip link show ens20 >/dev/null 2>&1' || step0_guest $m >/dev/null; done
  sleep 20
  ns bash "$L/guard.sh" add "$(tap_of b wan)" 2>/dev/null
  ns sh -c "ip netns exec client sh -c 'ip route show default | grep . >/dev/null || ip route add default via $LANP.1'"
  [[ $noclients = 0 ]] && { "$L/clients.sh" up || say "clients: some did not start"; sleep 20; }
  say "waiting for v4 and v6 internet through the single router"; local e0=$((SECONDS+240)); while ((SECONDS<e0)); do ns ip netns exec client sh -c 'ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && ping -6 -c1 -W2 2606:4700:4700::1111 >/dev/null 2>&1' && break; sleep 3; done
  [[ $noha = 1 ]] && return 0
  ha_enable || return 1
  say "waiting for one owner + standby"; local e=$((SECONDS+180)); while ((SECONDS<e)); do [[ $(owner_now) = a && $(phase b) != owner ]] && break; sleep 3; done
  echo "owner=$(owner_now)"; }
down(){ "$L/clients.sh" down 2>/dev/null; owner_stop 2>/dev/null; vm_kill a; vm_kill b; modem_stop; ns_alive && ns bash "$L/far.sh" "$W" down 2>/dev/null; ns_killall; echo down; }
reset(){ vm_kill a; vm_kill b; mk_overlay a; mk_overlay b; echo "overlays reset (members stopped)"; }

# ---- owner tap, capture ------------------------------------------------------------------------------------------------------------------
owner_start(){ local d=$1; mkdir -p "$d"; owner_stop
  ns bash -c "setsid nohup python3 -u $L/ownertap.py $d $SHARED_WAN_MAC $(tap_of a wan) $(tap_of b wan) >$d/ownertap.err 2>&1 </dev/null & echo \$! >$RUN/ownertap.pid"; sleep 1; echo "owner tap -> $d/owner.log"; }
owner_stop(){ [[ -s $RUN/ownertap.pid ]] && { ns pkill -P "$(cat "$RUN/ownertap.pid")" tcpdump 2>/dev/null; ns kill "$(cat "$RUN/ownertap.pid")" 2>/dev/null; }; rm -f "$RUN/ownertap.pid"; true; }
cap_op(){ case $1 in
   start) mkdir -p "$2"; ns bash -c "tcpdump -U -nn -Q in -i $(tap_of a wan) -w $2/wa.pcap >/dev/null 2>&1 & echo \$! >$2/capa.pid; tcpdump -U -nn -Q in -i $(tap_of b wan) -w $2/wb.pcap >/dev/null 2>&1 & echo \$! >$2/capb.pid
      tcpdump -U -nn -i $BR_LAN -w $2/lan.pcap 'ip proto 112 or port 3781 or (icmp6 and ip6[40] != 128 and ip6[40] != 129)' >/dev/null 2>&1 & echo \$! >$2/caplan.pid"; sleep .5;;
   stop) for f in "$2"/cap*.pid; do ns kill "$(cat "$f")" 2>/dev/null; done; sleep .5;;
  esac; }

# ---- status ---------------------------------------------------------------------------------------------------------------------------
status(){ python3 - "$L/labctl.sh" <<'PY'
import subprocess, json, sys, re
ctl = sys.argv[1]
def run(*a):
    r = subprocess.run([ctl, *a], capture_output=True, text=True); return r.stdout.strip()
vms = {m: run('vm', 'state', m) for m in 'ab'}
out = {"vms": vms, "ha": {}, "own_ll": {}}
owner = None
ph = {}
for m in 'ab':
    if vms[m] != 'running': ph[m] = '?'; out["ha"][m] = '?'; out["own_ll"][m] = ''; continue
    o = run('guest', m, 'exec', "patronus ha-fence status 2>/dev/null | head -1 | cut -d' ' -f1; echo ===; cat /run/patronus/ha-state 2>/dev/null; echo ===; ip -6 -o addr show dev ens18 scope link 2>/dev/null | awk '{print $4}'")
    parts = o.split('===')
    ph[m] = parts[0].strip() or '?'
    st = parts[1].upper() if len(parts) > 1 else ''
    out["ha"][m] = next((k for k in ('MASTER', 'BACKUP', 'FAULT') if k in st), '?')
    lls = [x.strip().split('/')[0] for x in (parts[2] if len(parts) > 2 else '').split() if x.strip()]
    import ipaddress
    mac = {'a': 'ca:23:83:2f:bb:47', 'b': '7a:c8:34:62:13:8a'}[m]; b = bytearray(bytes.fromhex(mac.replace(':', ''))); b[0] ^= 2
    eui = ipaddress.IPv6Address(bytes.fromhex('fe80000000000000') + bytes([b[0], b[1], b[2], 0xff, 0xfe, b[3], b[4], b[5]]))
    own = [x for x in lls if ipaddress.IPv6Address(x) == eui]
    out["own_ll"][m] = own[0] if own else ''
    out.setdefault('_lls', {})[m] = lls
pa, pb = ph['a'], ph['b']
out["owner"] = 'both' if pa == pb == 'owner' else 'a' if pa == 'owner' else 'b' if pb == 'owner' else 'none'
shared = ''
for m in 'ab':
    for x in out.get('_lls', {}).get(m, []):
        if x != out["own_ll"][m]: shared = x
out["shared_ll"] = shared
out.pop('_lls', None)
out["modem"] = {"silent": subprocess.run([ctl, 'modem-state'], capture_output=True, text=True).stdout.strip() == 'silent'}
print(json.dumps(out))
PY
}

# ---- dispatch ------------------------------------------------------------------------------------------------------------------------------
op=${1:-}; shift || true
case $op in
 up) up "$@";;
 down) down;;
 reset) reset;;
 mkbase) mkbase;;
 status) ns_alive || { echo '{"vms":{"a":"stopped","b":"stopped"},"ha":{"a":"?","b":"?"},"owner":"none","shared_ll":"","own_ll":{"a":"","b":""},"modem":{"silent":false}}'; exit 0; }; status;;
 modem-state) ns nft list table inet hb_modem_silent >/dev/null 2>&1 && echo silent || echo normal;;
 vm) vm_op "$@";;
 link) link_op "$@";;
 netem) netem_op "$@";;
 partition) partition "$@";;
 guest) guest_op "$@";;
 modem) modem_op "$@";;
 owner) case ${1:-} in start) owner_start "$2";; stop) owner_stop;; *) echo "owner start DIR|stop"; exit 2;; esac;;
 client) "$L/clients.sh" "$@";;
 ha) ha_op "$@";;
 update) update_op "$@";;
 nsx) ns "$@";;
 sshto) sshto "$@";;
 ssh) x=$1; shift; msh "$x" "$@";;
 initfix) x=$1; tar -C "$L/initfix" -cf - . | msh "$x" 'd=$(mktemp -d); tar -C $d -xf -; install -m755 $d/keepalived.init /etc/init.d/keepalived; install -m644 $d/keepalived.conf.d /etc/conf.d/keepalived; install -m755 $d/conntrackd.init /etc/init.d/conntrackd; install -m644 $d/conntrackd.conf.d /etc/conf.d/conntrackd; rm -rf $d';;
 cap) cap_op "$@";;
 *) sed -n 2,8p "$0"; exit 2;;
esac
