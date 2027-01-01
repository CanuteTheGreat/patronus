#!/bin/bash
# labctl.sh - the habench lab control. Runs on the KVM host (rw-man-06); bench.py calls it over ssh.  Op list: README.md
#   up [--no-ha] [--no-clients] [--fresh] | down | reset | status | ha enable|handoff|handback | update a|b   (HA v2; the base image: mkbase.sh)
#   vm start|kill|pause|resume|crash|powerdown|reboot|alive|state a|b      link down|up a|b lan|wan|sync      netem a|b lan|wan|sync loss=PCT delay=MS | clear      partition on|off
#   guest a|b diskfull|rofs on|off | guest a|b clock +S|-S | guest a|b exec CMD...      modem silent on|off | nak | resetleases | delay4 S | delay6 S | ra A B
#   owner start DIR | stop        client list|exec NAME CMD...|view NAME|up|down
#   other: nsx CMD | sshto IP CMD | ssh a|b CMD | cap start|stop DIR | vm stop|cont|linkdown|linkup a|b
set -uo pipefail
H=$(cd "$(dirname "$0")" && pwd); L=$H; W=${W:-$(dirname "$H")}; export W; . "$L/lab.env"
export GW_VIP4 SHARED_LL
RUN=$W/run; IMG=$W/img; mkdir -p "$RUN" "$W/results"
# HA_MODE v2 (default) = the new failover; v1 = the OLD failover (ha.v2 off), only for the controls. Fixed by `up` (HA_MODE=v1 labctl.sh up), remembered in $RUN/ha-mode.
HA_MODE=${HA_MODE:-$(cat "$RUN/ha-mode" 2>/dev/null || echo v2)}; export HA_MODE; [[ $HA_MODE = v1 ]] && SHARED_LL=fe80::200:5eff:fe00:234
nspid(){ cat "$L/ns.pid" 2>/dev/null; }
ns_alive(){ local p; p=$(nspid) && [[ -n $p ]] && sudo kill -0 "$p" 2>/dev/null; }
ns(){ sudo nsenter -t "$(nspid)" -n -m --wd="$L" -- "$@"; }
say(){ printf '%s %s\n' "$(date +%T)" "$*" >&2; }
sshopts=(-F /dev/null -i "$L/labkey" -p 22 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o LogLevel=ERROR)
sshto(){ local ip=$1; shift; ns ssh "${sshopts[@]}" "root@$ip" "$@"; }
mem_ips(){ if [[ $1 = a ]]; then echo "$ALPHA_LAN_IP"; else echo "$BRAVO_LAN_IP"; fi; }
msh(){ local x=$1 ip rc; shift; for ip in $(mem_ips $x); do ns ssh "${sshopts[@]}" -o ConnectTimeout=4 "root@$ip" "$@"; rc=$?; [[ $rc != 255 ]] && return $rc; done; return 255; }
tap_of(){ local v=TAP_${1}_$2; echo "${!v}"; }
mac_of(){ local v; case $2 in lan) v=${1^^}; v=$([[ $1 = a ]] && echo $ALPHA_LAN_MAC || echo $BRAVO_LAN_MAC);; wan) v=$([[ $1 = a ]] && echo $ALPHA_WAN_MAC || echo $BRAVO_WAN_MAC);; sync) v=$([[ $1 = a ]] && echo $ALPHA_SYNC_MAC || echo $BRAVO_SYNC_MAC);; esac; echo "$v"; }
qmp(){ sudo python3 "$L/qmp.py" "$RUN/$1.qmp" "${@:2}"; }
vm_pid(){ local p; p=$(sudo cat "$RUN/$1.pid" 2>/dev/null) || return 1; [[ -n $p ]] && sudo kill -0 "$p" 2>/dev/null && echo "$p"; }
vm_state(){ vm_pid "$1" >/dev/null || { echo stopped; return; }; local st; st=$(qmp "$1" query-status 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin)["status"])' 2>/dev/null)
  case $st in running) echo running;; paused|prelaunch|suspended) echo paused;; *) echo "${st:-stopped}";; esac; }

# ---- host tools (nothing hand-made on the host: the tools image is built from Dockerfile.tools, `wg` is taken from it) -----------------------------
ensure_tools(){ mkdir -p "$L/wg/peers" "$L/far" "$L/clients"   # made as the lab user: far.sh (root, in the namespace) would otherwise create wg/ as root
  [[ -x $L/bin/wg ]] && return 0; mkdir -p "$L/bin"
  docker image inspect habench-tools:1 >/dev/null 2>&1 || { say "building habench-tools:1"; docker build -q -t habench-tools:1 -f "$L/Dockerfile.tools" "$L" >/dev/null || return 1; }
  docker rm -f hb-keep >/dev/null 2>&1; docker create --name hb-keep habench-tools:1 >/dev/null && docker cp hb-keep:/usr/bin/wg "$L/bin/wg" && chmod +x "$L/bin/wg"; }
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
mk_overlay(){ local m=$1 base; base=$IMG/base.qcow2
  rm -f "$RUN/$m.qcow2" "$RUN/$m.vars.fd"; sudo qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$RUN/$m.qcow2" && sudo chown "$(id -un)" "$RUN/$m.qcow2"
  cp /usr/share/OVMF/OVMF_VARS_4M.fd "$RUN/$m.vars.fd"; }
vm_start(){ local m=$1; [[ $(vm_state $m) = running ]] && return 0
  [[ -s $RUN/$m.qcow2 ]] || mk_overlay $m
  [[ -s $RUN/$m.vars.fd ]] || cp /usr/share/OVMF/OVMF_VARS_4M.fd "$RUN/$m.vars.fd"
  sudo rm -f "$RUN/$m.pid" "$RUN/$m.qmp"
  # the host caps user.slice (everything started from an ssh session) at 2 GB: run the VM as a system.slice unit (as the E1 lane does), not daemonized
  # own cores per member (HB_CPUS_a / HB_CPUS_b, e.g. "4-5" / "6-7": cgroup cpuset of the unit), low IO weight and a write cap, as the colo lab rule asks
  local cpuvar=HB_CPUS_$m; local props=(-p Nice=-10 -p IOWeight=100); [[ -n ${!cpuvar:-} ]] && props+=(-p "AllowedCPUs=${!cpuvar}")
  local dsk; dsk=$(lsblk -no pkname "$(df --output=source "$RUN" | tail -1)" 2>/dev/null | head -1); [[ -n $dsk ]] && props+=(-p "IOWriteBandwidthMax=/dev/$dsk ${HB_IO_WRITE_MAX:-60M}")
  sudo systemd-run -q --unit=hb-vm-$m --collect --slice=system.slice "${props[@]}" nsenter -t "$(nspid)" -n -m --wd="$L" -- qemu-system-x86_64 -name hb-$m -machine q35,accel=kvm -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16 -smp 2 -m 2048 -display none -vga none -pidfile "$RUN/$m.pid" \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file="$RUN/$m.vars.fd" \
    -drive file="$RUN/$m.qcow2",if=none,id=hd0,format=qcow2,cache=writeback -device virtio-blk-pci,drive=hd0,bootindex=0,bus=pcie.0,addr=0x5 \
    -netdev tap,id=n0,ifname=$(tap_of $m wan),script=no,downscript=no -device virtio-net-pci,netdev=n0,mac=$(mac_of $m wan),bus=pcie.0,addr=0x1 \
    -netdev tap,id=n1,ifname=$(tap_of $m lan),script=no,downscript=no -device virtio-net-pci,netdev=n1,mac=$(mac_of $m lan),bus=pcie.0,addr=0x2 \
    -netdev tap,id=n2,ifname=$(tap_of $m sync),script=no,downscript=no -device virtio-net-pci,netdev=n2,mac=$(mac_of $m sync),bus=pcie.0,addr=0x3 \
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

# ---- HA v2 ------------------------------------------------------------------------------------------------------------------------------
# A member's role is what keepalived last told the notify script (/run/patronus/ha-v2-notify.log) AND the virtual IPv4 address being on it: `owner`.
# (The old failover's `patronus ha-fence status` does not exist for ha.v2.)  Modem-side owner counts come from ownertap.py, not from here.
V2LOG=/run/patronus/ha-v2-notify.log
phase(){ local o i; [[ $(vm_state $1) = running ]] || { echo "?"; return; }
  if [[ $HA_MODE = v1 ]]; then for i in 1 2 3; do o=$(msh $1 'patronus ha-fence status 2>/dev/null | head -1' 2>/dev/null | tr -d '\r' | awk '{print $1}'); [[ -n $o ]] && break; sleep 1; done; echo "${o:-?}"; return; fi
  for i in 1 2 3; do o=$(msh $1 "s=\$(tail -n1 $V2LOG 2>/dev/null | awk '{print \$2}'); v=\$(ip -4 -o addr show 2>/dev/null | grep -c ' $GW_VIP4/'); case \"\$s:\$v\" in master:[1-9]*) echo owner;; :*) echo none;; master:0) echo master-novip;; *) echo \"\$s\";; esac" 2>/dev/null | tr -d '\r' | tail -1); [[ -n $o ]] && break; sleep 1; done; echo "${o:-?}"; }
owner_now(){ local pa pb; pa=$(phase a); pb=$(phase b); if [[ $pa = owner && $pb = owner ]]; then echo both; elif [[ $pa = owner ]]; then echo a; elif [[ $pb = owner ]]; then echo b; else echo none; fi; }
ha_op(){ case $1 in
   handoff) local o t out; o=$(owner_now); [[ $o = a || $o = b ]] || { echo "no single owner ($o)"; return 1; }
     if [[ $HA_MODE = v2 ]]; then   # HA v2 is nopreempt: maintenance mode (priority 1) does not move the owner (seen in the lab, Dec 31). The planned switch of v2 is the graceful stop
       # of the owner's keepalived (priority-0 advert) and gate, exactly what ci/ha-v2/series.sh `planned` does (SIGTERM of both)
       msh $o 'rc-service keepalived stop >/dev/null 2>&1 & rc-service patronus-ha-gate stop >/dev/null 2>&1 & wait; true'
       for t in $(seq 1 60); do [[ $(owner_now) != "$o" && $(owner_now) != none ]] && break; sleep 1; done; echo "owner=$(owner_now) (was $o)"; return 0; fi
     # the planned hand-off of the product: maintenance mode of the owner (docs/HA-MAINTENANCE.md)
     for t in $(seq 1 15); do out=$(msh $o 'patronus ha-sync maintenance on' 2>&1) && break; grep -q "maintenance refused" <<<"$out" || { echo "$out"; return 1; }; sleep 2; done
     for t in $(seq 1 60); do [[ $(owner_now) != "$o" && $(owner_now) != none ]] && break; sleep 1; done; echo "owner=$(owner_now) (was $o)";;
   handback) local x t out
     if [[ $HA_MODE = v2 ]]; then for x in a b; do msh $x 'rc-service patronus-ha-gate start >/dev/null 2>&1; rc-service keepalived start >/dev/null 2>&1; true'; done; sleep 4; echo "owner=$(owner_now)"; return 0; fi
     for x in a b; do for t in $(seq 1 10); do out=$(msh $x 'patronus ha-sync maintenance off' 2>&1) && break; grep -q "maintenance refused" <<<"$out" || break; sleep 2; done; done; sleep 2; echo "owner=$(owner_now)";;
   enable) ha_enable;;
   *) echo "ha: handoff|handback|enable"; return 2;;
  esac; }
pair_secrets(){ [[ -s $RUN/pair.secret ]] || { head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | head -c 40 >"$RUN/pair.secret"; head -c 24 /dev/urandom | base64 | tr -d '/+=\n' | head -c 8 >"$RUN/vrrp.pass"; }; }
member_env(){ # the lab.env facts mkspec.py needs, exported
  export LANP LAN_DEV WAN_DEV SYNC_DEV ALPHA_LAN_IP BRAVO_LAN_IP SYNC_ALPHA SYNC_BRAVO GW_VIP4 GW_VIP6 WAN_DUID WAN_IAID SHARED_WAN_MAC MEMBER_NAME_A MEMBER_NAME_B ADVERT_MS ALPHA_LAN_MAC BRAVO_LAN_MAC
  PAIR_SECRET=$(cat "$RUN/pair.secret"); export PAIR_SECRET; }
# prep_member a|b: a fresh member answers at the image's own LAN address; give it its lab name and configuration (typed store functions + the ha.v2 settings),
# apply detached (the apply moves the LAN address), then follow it to its new address.
prep_member(){ local x=$1 n; n=MEMBER_NAME_${x^^}; pair_secrets; member_env
  local first=(ns ssh "${sshopts[@]}" -o ConnectTimeout=4 "root@$FIRST_CONTACT_IP")
  if msh $x true 2>/dev/null; then say "member $x is already at its lab address"; return 0; fi
  local e=$((SECONDS+240)); until "${first[@]}" true 2>/dev/null; do ((SECONDS<e)) || { echo "member $x: no answer at $FIRST_CONTACT_IP"; return 1; }; sleep 3; done
  local have; have=$("${first[@]}" "for d in $LAN_DEV $WAN_DEV $SYNC_DEV; do [ -e /sys/class/net/\$d ] || echo missing \$d; done; cat /sys/class/net/$LAN_DEV/address" 2>&1 | tr '\n' ' ')
  [[ $have = "$(mac_of $x lan) " ]] || { echo "member $x: NIC names are not what lab.env says ($have)"; return 1; }
  # SINGLE=1: a router whose failover was never on (a single router): the same interfaces, nothing of HA
  python3 "$L/mkspec.py" spec $x | { if [[ ${SINGLE:-0} = 1 ]]; then python3 -c 'import json,sys; s=json.load(sys.stdin); [s.pop(k,None) for k in ("vips","ha")]; [i.pop("mac",None) for i in s["interfaces"]]; print(json.dumps(s))'; else cat; fi; } | "${first[@]}" 'cat >/root/ha-spec.json && chmod 600 /root/ha-spec.json' || return 1
  local sqlcmd=true
  if [[ $HA_MODE = v1 && ${SINGLE:-0} != 1 ]]; then   # the old controller: site file and the WAN hooks
    python3 "$L/mkspec.py" v1site $x | "${first[@]}" 'mkdir -p /etc/patronus && install -m 0600 /dev/stdin /etc/patronus/ha-fence.site' || return 1
    python3 "$L/mkspec.py" v1wanup $x | "${first[@]}" 'install -m 0700 /dev/stdin /etc/patronus/ha-wan-up.sh' || return 1
    python3 "$L/mkspec.py" v1wandown $x | "${first[@]}" 'install -m 0700 /dev/stdin /etc/patronus/ha-wan-down.sh' || return 1
  fi
  # v2: the gate keys and the DHCP pool; v1: the DHCP pool only (cl_nd and cl_nm ask for DHCPv4 in both modes)
  python3 "$L/mkspec.py" sql $x | "${first[@]}" 'cat >/root/ha-v2.sql && chmod 600 /root/ha-v2.sql' || return 1; sqlcmd='sqlite3 /var/lib/patronus/config.db </root/ha-v2.sql'
  "${first[@]}" "echo ${!n} >/etc/hostname; hostname ${!n}; patronus ha-sync configure --spec /root/ha-spec.json --password-stdin && $sqlcmd" <"$RUN/vrrp.pass" || { echo "member $x: configure failed"; return 1; }
  "${first[@]}" 'setsid nohup sh -c "timeout 300 patronus apply >/var/log/patronus-ha-enable.log 2>&1" >/dev/null 2>&1 </dev/null &' || true
  wait_ssh $x 180 || { echo "member $x did not come back at its lab address"; return 1; }
  say "member $x prepared: $(msh $x 'hostname; qlist -Iv net-firewall/patronus | head -1' | tr '\n' ' ')"; }
# `ha enable`: both members are prepared and HA v2 runs from the first apply; here: wait for exactly one owner and a standby, and take down the lab-only safety nets
ha_enable(){ local x e=$((SECONDS+240)); for x in a b; do prep_member $x || return 1; done
  while ((SECONDS<e)); do [[ $(owner_now) = a && $(phase b) != owner ]] && break; sleep 3; done
  echo "owner=$(owner_now)  a=$(phase a) b=$(phase b)"; [[ $(owner_now) = a || $(owner_now) = b ]]; }

# pair_again a|b: a member that ran the OLD failover, was switched off and updated is paired again on the new version: the v2 configuration of
# prep_member (typed store functions + the ha.v2 / ha.gate settings) put onto the running member, applied detached.
pair_again(){ local x=$1 n; n=MEMBER_NAME_${x^^}; pair_secrets; member_env; export HA_MODE=v2
  python3 "$L/mkspec.py" spec $x | msh $x 'cat >/root/ha-spec.json && chmod 600 /root/ha-spec.json' || return 1
  python3 "$L/mkspec.py" sql $x | msh $x 'cat >/root/ha-v2.sql && chmod 600 /root/ha-v2.sql' || return 1
  msh $x 'patronus ha-sync configure --spec /root/ha-spec.json --password-stdin && sqlite3 -cmd ".timeout 30000" /var/lib/patronus/config.db </root/ha-v2.sql' <"$RUN/vrrp.pass" || { echo "member $x: configure failed"; return 1; }
  msh $x 'setsid nohup sh -c "timeout 300 patronus apply >/var/log/patronus-ha-enable.log 2>&1" >/dev/null 2>&1 </dev/null &' || true; }

# ---- member image -----------------------------------------------------------------------------------------------------------------------
wait_ssh(){ local x=$1 t=${2:-180} e=$((SECONDS+${2:-180})); while ((SECONDS<e)); do msh $x true 2>/dev/null && return 0; sleep 3; done; return 1; }
# the base image ($IMG/base.qcow2) is made by mkbase.sh from the published image and the package of the commit under test; there is nothing to prepare per run
update_op(){ local m=$1; msh $m 'qlist -Iv net-firewall/patronus | head -1; cat /usr/lib/patronus-release | grep -E "COMMIT|PACKAGE"'; }

# ---- up / down -------------------------------------------------------------------------------------------------------------------------
up(){ local noha=0 noclients=0 fresh=0 single=0 a
  for a in "$@"; do case $a in --no-ha) noha=1;; --no-clients) noclients=1;; --fresh) fresh=1;; --single) single=1;; esac; done
  echo "${HA_MODE:-v2}" >"$RUN/ha-mode"
  [[ -s $IMG/base.qcow2 ]] || { echo "no base image $IMG/base.qcow2: run mkbase.sh"; return 1; }
  ensure_tools || return 1
  ns_up || return 1; modem_start; far_up
  if [[ $fresh = 1 || ! -s $RUN/a.qcow2 || ! -s $RUN/b.qcow2 ]]; then vm_kill a; vm_kill b; mk_overlay a; mk_overlay b; fi
  pair_secrets
  # --single: ONE router whose failover was never on (interfaces and WAN by DHCP, no virtual IP, no HA setting, no site file)
  if [[ $single = 1 ]]; then vm_start a; SINGLE=1 prep_member a || return 1; modem_op resetleases; msh a "rc-service patronus-dhcpc.$WAN_DEV restart >/dev/null 2>&1; true" >/dev/null 2>&1; return 0; fi
  if [[ $noha = 1 ]]; then vm_start a; vm_start b; for m in a b; do wait_ssh $m 240 || { echo "member $m did not boot"; return 1; }; done; return 0; fi
  # one member at a time: a fresh member answers at the image's own LAN address until prep_member has moved it
  vm_start a; prep_member a || return 1
  vm_start b; prep_member b || return 1
  # the modem binds the first identity it sees (the image's default DUID, from the first boot): forget it, the pair's shared identity is the one that counts
  modem_op resetleases
  [[ $noclients = 0 ]] && { "$L/clients.sh" up || say "clients: some did not start"; sleep 20; }
  say "waiting for one owner + standby"; local e=$((SECONDS+240)); while ((SECONDS<e)); do [[ $(owner_now) = a && $(phase b) != owner ]] && break; sleep 3; done
  # the provider stand-in binds the FIRST identity that speaks after the reset, and a member that is still being applied may speak before its gate is closed:
  # with both settled, forget the bindings again and let the owner (the only member allowed on the line) take them
  say "owner and standby settled: reset the provider bindings, the owner asks again"; modem_op resetleases; sleep 2
  msh a "rc-service patronus-dhcpc.$WAN_DEV restart >/dev/null 2>&1; true" >/dev/null 2>&1
  say "waiting for v4 and v6 internet through the pair"; local e0=$((SECONDS+240)); while ((SECONDS<e0)); do ns ip netns exec client sh -c 'ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && ping -6 -c1 -W2 2606:4700:4700::1111 >/dev/null 2>&1' && break; sleep 3; done
  echo "owner=$(owner_now)"; }
down(){ "$L/clients.sh" down 2>/dev/null; owner_stop 2>/dev/null; vm_kill a; vm_kill b; modem_stop; ns_alive && ns bash "$L/far.sh" "$W" down 2>/dev/null; ns_killall; echo down; }
reset(){ vm_kill a; vm_kill b; mk_overlay a; mk_overlay b; rm -f "$RUN/pair.secret" "$RUN/vrrp.pass"; echo "overlays reset (members stopped)"; }

# ---- owner tap, capture ------------------------------------------------------------------------------------------------------------------
owner_start(){ local d=$1; mkdir -p "$d"; owner_stop
  ns bash -c "setsid nohup python3 -u $L/ownertap.py $d $SHARED_WAN_MAC $(tap_of a wan) $(tap_of b wan) >$d/ownertap.err 2>&1 </dev/null & echo \$! >$RUN/ownertap.pid"; sleep 1; echo "owner tap -> $d/owner.log"; }
owner_stop(){ [[ -s $RUN/ownertap.pid ]] && { ns pkill -P "$(cat "$RUN/ownertap.pid")" tcpdump 2>/dev/null; ns kill "$(cat "$RUN/ownertap.pid")" 2>/dev/null; }; rm -f "$RUN/ownertap.pid"; true; }
load_op(){ # one JSON line: host CPU pressure (cumulative 'some' stall, us) + each member's steal/total jiffies (from /proc/stat), for the void check
  local psi m a="" j=""; psi=$(sed -n 's/^some .*total=\([0-9]*\).*/\1/p' /proc/pressure/cpu)
  for m in a b; do j=$(msh $m "head -1 /proc/stat" 2>/dev/null | awk '{t=0; for(i=2;i<=NF;i++) t+=$i; print $9, t}'); a="$a\"$m\": {\"steal\": ${j%% *}, \"total\": ${j##* }},"; done
  echo "{\"psi_some_us\": ${psi:-0}, \"members\": {${a%,}}}"; }
probe_op(){ # probe start|fetch DIR : both members sample the gate's owner set every 250 ms for 90 s (two forks per sample: a probe that costs CPU in a 2-vCPU member disturbs what it measures); the standby-side capture of frames from the shared MAC (evidence only)
  local m
  case $1 in
   start) for m in a b; do msh $m "rm -f /tmp/hbprobe.nft /tmp/hbprobe.pcap; (setsid nohup sh -c 'i=0; n=0; while [ \$n -lt 360 ]; do echo T \$(date +%s.%N); if [ \$((i % 40)) = 0 ]; then echo TABLES \$(nft list tables 2>&1); fi; nft list set netdev patronus_ha_gate owner 2>&1; i=\$((i+1)); n=\$((n+1)); sleep 0.25; done' >/tmp/hbprobe.nft 2>&1 </dev/null &); command -v tcpdump >/dev/null && (setsid nohup timeout 90 tcpdump -Q in -e -nn -i $WAN_DEV -w /tmp/hbprobe.pcap ether src $SHARED_WAN_MAC >/dev/null 2>&1 </dev/null &); rm -f /tmp/hbtcp.pcap; command -v tcpdump >/dev/null && (setsid nohup timeout 100 tcpdump -i any -s 96 -nn -w /tmp/hbtcp.pcap 'tcp port 8000 or tcp port 2200 or arp or icmp6' >/dev/null 2>&1 </dev/null &); true" >/dev/null 2>&1 & done; wait;;
   fetch) mkdir -p "$2"; for m in a b; do msh $m 'cat /tmp/hbprobe.nft' > "$2/nft-owner-$m.txt" 2>/dev/null; msh $m 'cat /tmp/hbprobe.pcap 2>/dev/null' > "$2/shared-mac-in-$m.pcap" 2>/dev/null; msh $m 'cat /tmp/hbtcp.pcap 2>/dev/null' > "$2/tcp-$m.pcap" 2>/dev/null
     msh $m 'echo now $(date +%s.%N); echo boot $(uptime -s); echo uptime_s $(cut -d. -f1 /proc/uptime); rc-status -a 2>&1 | grep -E "gate|keepalived|firewall|identity|dhcpc|ha-wan|started|stopped|crashed" | head -30; echo == gate.log; tail -60 /var/log/patronus/ha-gate.log 2>&1; echo == notify.log; tail -30 /run/patronus/ha-v2-notify.log 2>&1; echo == wan-watch.log; tail -20 /run/patronus/ha-wan-watch.log 2>&1; echo == boot-apply.log; tail -20 /var/log/patronus/boot-apply.log 2>&1; echo == tables; nft list tables 2>&1; echo == messages; tail -60 /var/log/messages 2>&1' > "$2/units-$m.txt" 2>&1; done;;
   *) echo "probe start|fetch DIR"; exit 2;;
  esac; }
capture_op(){ # capture TAG DIR : the connection-table / invalid-drop / role evidence of BOTH members and the client side at one moment (TAG = pre | thaw | end).
  # A counting rule in its own table (hbcount, after conntrack, before the product's filter chains) counts and logs (rate limited, "hbinv") the packets the product's
  # `ct state invalid drop` sees: the product's rule has no counter. Evidence only; it never decides a fault.
  local m c tag=$1 dir=$2; mkdir -p "$dir"
  if [[ $tag == t* ]]; then   # light capture (thaw + n seconds): only the TCP flows of the probes, the counters and the gate / role files
    for m in a b; do ( msh $m "echo now \$(date +%s.%N); echo == hbcount; nft list table inet hbcount 2>&1 | grep -E 'packets'; echo == conntrack -S; conntrack -S 2>&1 | head -2; echo == tcp flows 8000/2200; conntrack -L -p tcp 2>/dev/null | grep -E 'dport=(8000|2200) ' | grep -v -E 'TIME_WAIT|CLOSE '; echo == addresses; ip -o -4 addr show | grep -E 'hav4|enp0s1' | cut -c1-90; echo == gate owner set; nft list set netdev patronus_ha_gate owner 2>&1 | head -8; echo == gate want/status; cat /run/patronus-ha/gate/want /run/patronus-ha/gate/status 2>&1 | head -4; echo == notify tail; tail -3 /run/patronus/ha-v2-notify.log; echo == resync tail; tail -2 /run/patronus/ha-ct-resync.log; echo == tcp_loose; cat /proc/sys/net/netfilter/nf_conntrack_tcp_loose" > "$dir/ct-$tag-$m.txt" 2>&1 ) & done; wait; return; fi
  for m in a b; do ( msh $m "echo now \$(date +%s.%N); nft list table inet hbcount >/dev/null 2>&1 || nft -f - <<'E'
table inet hbcount {
 chain pre { type filter hook prerouting priority -190; policy accept; ct state invalid limit rate 50/second counter log prefix \"hbinv \" flags all comment \"hb-invalid-limited\"; ct state invalid counter comment \"hb-invalid\"; }
}
E
echo == hbcount; nft list table inet hbcount 2>&1; echo == nft invalid rules; nft list ruleset 2>&1 | grep -n 'ct state invalid'; echo == conntrack -S; conntrack -S 2>&1; echo == stat; cat /proc/net/stat/nf_conntrack 2>&1; echo == conntrack -C; conntrack -C 2>&1; echo == tcp entries; conntrack -L -p tcp 2>&1; echo == conntrackd -s; conntrackd -s 2>&1; echo == conntrackd -s network; conntrackd -s network 2>&1; echo == resync.log; cat /run/patronus/ha-ct-resync.log 2>&1; echo == notify.log; tail -25 /run/patronus/ha-v2-notify.log 2>&1; echo == gate.log; tail -40 /var/log/patronus/ha-gate.log 2>&1; echo == messages keepalived/hbinv; grep -E 'Keepalived|VRRP|hbinv|conntrackd' /var/log/messages 2>&1 | tail -80" > "$dir/ct-$tag-$m.txt" 2>&1 ) & done
  for c in cl_k cl_nd cl_nm cl_nmra; do ( "$L/clients.sh" exec $c sh -c "echo now \$(date +%s.%N); echo == route4; ip -4 route; echo == route6; ip -6 route; echo == neigh4; ip -4 neigh; echo == neigh6; ip -6 neigh; echo == ss; ss -tin 2>&1; echo == nstat; nstat -az TcpRetransSegs TcpExtTCPTimeouts TcpExtTCPLostRetransmit TcpAttemptFails TcpEstabResets 2>&1" > "$dir/client-$tag-$c.txt" 2>&1 ) & done
  wait; }
cap_op(){ # router advertisements and the modem side: control traffic only (RA/ND, DHCP, ARP, VRRP, gate beacons), never the probe bulk. Rotating files (200 MB x 40 per capture).
  local CTRL="arp or ether proto 0x88b5 or ip proto 112 or udp port 67 or udp port 68 or udp port 546 or udp port 547 or (icmp6 and ip6[40] != 128 and ip6[40] != 129)"
  case $1 in
   start) mkdir -p "$2"; ns bash -c "tcpdump -Z root -U -nn -e -Q in -i $(tap_of a wan) -C 200 -W 40 -w $2/wa.pcap '$CTRL' >/dev/null 2>&1 & echo \$! >$2/capa.pid; tcpdump -Z root -U -nn -e -Q in -i $(tap_of b wan) -C 200 -W 40 -w $2/wb.pcap '$CTRL' >/dev/null 2>&1 & echo \$! >$2/capb.pid
      tcpdump -Z root -U -nn -e -i $BR_LAN -C 200 -W 40 -w $2/lan.pcap '$CTRL' >/dev/null 2>&1 & echo \$! >$2/caplan.pid
      tcpdump -Z root -U -nn -e -i $MODEM_DEV -C 200 -W 40 -w $2/modem.pcap '$CTRL' >/dev/null 2>&1 & echo \$! >$2/capmdm.pid"; sleep .5;;
   stop) for f in "$2"/cap*.pid; do ns kill "$(cat "$f")" 2>/dev/null; done; sleep .5;;
  esac; }

# ---- status ---------------------------------------------------------------------------------------------------------------------------
status(){ python3 - "$L/labctl.sh" <<'PY'
import subprocess, json, sys, re, os
ctl = sys.argv[1]
def run(*a):
    r = subprocess.run([ctl, *a], capture_output=True, text=True); return r.stdout.strip()
vms = {m: run('vm', 'state', m) for m in 'ab'}
out = {"vms": vms, "ha": {}, "own_ll": {}}
owner = None
ph = {}
for m in 'ab':
    if vms[m] != 'running': ph[m] = '?'; out["ha"][m] = '?'; out["own_ll"][m] = ''; continue
    if os.environ.get('HA_MODE') == 'v1':     # the old controller: `ha-fence status` words and /run/patronus/ha-state
        o = run('guest', m, 'exec', "patronus ha-fence status 2>/dev/null | head -1 | cut -d' ' -f1; echo ===; cat /run/patronus/ha-state 2>/dev/null; echo ===; ip -6 -o addr show scope link 2>/dev/null | awk '{print $4}'")
    else:
      o = run('guest', m, 'exec', "s=$(tail -n1 /run/patronus/ha-v2-notify.log 2>/dev/null | awk '{print $2}'); v=$(ip -4 -o addr show 2>/dev/null | grep -c ' $GW_VIP4/'); case \"$s:$v\" in master:[1-9]*) echo owner;; :*) echo none;; *) echo \"$s\";; esac; echo ===; echo $s; echo ===; ip -6 -o addr show scope link 2>/dev/null | awk '{print $4}'".replace('$GW_VIP4', os.environ['GW_VIP4']))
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
        if x == os.environ.get('SHARED_LL', 'fe80::1'): shared = x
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
 mkbase) echo 'run ci/habench/lab/mkbase.sh (the base image is built from the published image)'; exit 2;;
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
 pair) pair_again "$@";;
 update) update_op "$@";;
 nsx) ns "$@";;
 sshto) sshto "$@";;
 ssh) x=$1; shift; msh "$x" "$@";;
 initfix) x=$1; tar -C "$L/initfix" -cf - . | msh "$x" 'd=$(mktemp -d); tar -C $d -xf -; install -m755 $d/keepalived.init /etc/init.d/keepalived; install -m644 $d/keepalived.conf.d /etc/conf.d/keepalived; install -m755 $d/conntrackd.init /etc/init.d/conntrackd; install -m644 $d/conntrackd.conf.d /etc/conf.d/conntrackd; rm -rf $d';;
 cap) cap_op "$@";;
 probe) probe_op "$@";;
 capture) capture_op "$@";;
 load) load_op;;
 *) sed -n 2,8p "$0"; exit 2;;
esac
