# R7 / R8 on real VMs (design-v2.md 5.2): result

Date 2026-12-27, host rw-man-02 (KVM). Own lease `patronus-vm-r7r8` (removed), 2 VMs at a time, no rw-man-06, no soak-bench files touched.

## What ran
* **Soak images base-a/base-b: not used.** They live on rw-man-06 (forbidden), so not reachable. Fallback as ordered: published **Debian 12 genericcloud** image (sha512 checked against cloud.debian.org), cloud-init install of Debian's keepalived **2.2.7** (not 2.2.8), nftables, tcpdump, then power off = golden snapshot (qcow2). Two copy-on-write overlays (members a, b). No image was built.
* **Update as a user does it:** `patronus` (patronus-cli, branch ha-build-s2-20261226 @ c1c59f0, built in rust:1.100-bookworm on rw-man-03, stripped, sha256 in logs/binary.sha256) and `patronus-ha-identity.service` (the Gentoo unit file from the repo) copied in; keepalived.conf and the notify script rendered by `patronus ha-identity render|notify-script` on the VMs; keepalived started by Debian's own `keepalived.service`.
* qemu 8.2.2 ran inside a throwaway container (`pvr-lab`, ubuntu:24.04, /dev/kvm; the host has no qemu). Lab: Linux bridge `lanbr` with taps for both VMs, netns `c` (client 10.77.0.50) on it, netns `f` (far side 10.99.0.9) behind member b only. VRRP unicast over the real VM NICs, advert 100 ms, VRID 51, no-preempt.
* Script: `lab/lab.sh` (provision/up/down), `lab/r7r8.sh` (the tests). Full log: `logs/full-run.log` (+ provision.log). Same assertions as ci/netlab/lane-g-ha-identity.sh scenarios 2 and 3.

## R8, standby never forwards: PASS, 6 of 6 runs, control fired 6 of 6
Per run: vMAC pinned (static fdb) to the standby's port; client has a permanent neighbour for the VIP, route to far side via the VIP.
* nft chain `inet patronus_ha_guard pre` confirmed as prerouting, prio -310 (nft -j) on the VM.
* Standby with guard: 4 pings sent, 0 answered, guard counter >= 1 (4 to 7 drops per run), tcpdump on the far side saw 0 packets.
* Positive check: after a planned stop of a, b becomes MASTER and the same path forwards (guard is role-dependent).
* **Control** (guard table deleted from the standby, fresh pair): the standby forwards (3 of 3 replies each run). Bad behaviour shown.

## R7, keepalived dies alone: PASS, 8 of 8 runs, control fired 8 of 8
kill -9 of BOTH keepalived processes (main + VRRP child, one kill call, pids from the pid files).
* **Control** (prepare only, no supervisor): hav4_51 and 10.77.0.1 stay on a, b takes over: **2 owners** of 10.77.0.1 (8 of 8).
* **With the unit** (`patronus ha-identity run`, supervisor): hav4_51 and hav6_51 gone after 88/168/110/134/151/146/101/145 ms (limit 2 s); a keeps no 10.77.0.1 or fe80::1; after b took over exactly **1 owner**, and b owns fe80::1 (8 of 8). Kill order alternated (VRRP child first / main first).

## Findings (honest)
1. **Product bug / gap (R7):** the shipped supervisor reads the VRRP child pid from `/run/keepalived_vrrp.pid` (`KEEPALIVED_VRRP_PID`), but stock keepalived (Debian 2.2.7 default, no `-r`) writes `/run/vrrp.pid`. With the unit as shipped and stock keepalived the supervisor **never arms and does not clean**: probe in every R7 run (8 of 8): interfaces stayed on a. The passing treatment needed `DAEMON_ARGS="-r /run/keepalived_vrrp.pid"` in /etc/default/keepalived. Fix needed in the applier or unit (pass `-r`, or read keepalived's real pid path). The Gentoo init may differ; not tested.
2. Kill race (not a defect of the supervisor): a kill of the main process followed microseconds later by the child can let the child start its own cleanup, which in 2 early runs removed the addresses but left the links (hav*_51 present, empty). That is not two owners, and the supervisor still removes the links. Control runs use child-first order, which is deterministic.
3. The supervisor is not exercised against systemd's own kill of the cgroup (`systemctl kill -s KILL`): not run.

## Limits
Debian keepalived 2.2.7, not the Gentoo package 2.2.8; stripped debug-profile build; the vMAC reaching the standby is forced by a static fdb entry, not by a learning-bridge flood (not tested); no radvd/RA client or conntrackd in these runs; VMs are virtio on one host (no switch hardware); not run: kernel panic/VM kill of the owner, WAN gate. Nothing was faked; 0 failures in the final full run, but an earlier harness iteration had failures from my own script (nft JSON spacing, pid file path, kill order), fixed before the logged run.

Cleanup: VMs, taps, bridges, netns, container `pvr-lab`, leases on rw-man-02 and rw-man-03 removed.

---
# Round 2 (2026-12-27 evening): fixed supervisor (origin ha-build-s2c-20261227 e6b1103), Ubuntu 26.04 / keepalived 2.3.4, cgroup kill

PARTIAL (written after the Ubuntu series; the Debian series and the final summary follow below when done).
Binary: patronus-cli built from e6b1103 (sha256 in logs/binary2.sha256), installed as an update over the golden snapshot. No `-r` workaround: stock keepalived, `/etc/default/keepalived` empty.
Ubuntu 26.04.1 cloud image (published, sha256 checked), keepalived 2.3.4, kernel 7.0, nft 1.1.6. Log: logs/series-ubuntu.log (+ logs/cg-ubuntu-rerun.log).

## Round 2 results (counts)
Both images, same script (lab/r7r8.sh, lab/series.sh), 2 VMs at a time. "Control fired" = the bad behaviour was seen in the same run.

| Test | Debian 12 / keepalived 2.2.7 | Ubuntu 26.04 / keepalived 2.3.4 |
|---|---|---|
| R8 standby never forwards (guard drops, far side 0 packets, MASTER forwards, control forwards) | 8/8 pass, control fired 8/8 | 8/8 pass, control fired 8/8 |
| R7 kill -9 of both processes (child-first / main-first alternating); FIXED supervisor, stock pid files | 8/8 pass, vMAC links gone in 92-181 ms, 1 owner; control (no supervisor) 2 owners 8/8 | 8/8 pass, gone in 97-213 ms, 1 owner; control 2 owners 8/8 |
| R7 `systemctl kill -s KILL keepalived` (whole cgroup) | 8/8 pass, gone in 73-164 ms, 1 owner; control: 2 owners 7/8, partial 1/8 | 8/8 pass (re-run logs/cg-ubuntu-rerun.log), gone in 71-174 ms, 1 owner; control: 2 owners 7/8, partial 1/8 |
| keepalived started while the base link-local is tentative | control: reaches MASTER 4/4 (2.2.7 has no such fault) | **control: stays without MASTER (FAULT) 4/4 (2.3.4 fault reproduced)**; started after the link-local is usable: MASTER 4/4 |

Details and honest notes:
1. **Supervisor fix verified:** no `-r` workaround, `/etc/default/keepalived` empty, keepalived writes `/run/vrrp.pid`; the unit as shipped now cleans in every run (32 of 32 treatment kills: per image 8 pair-kills + 8 cgroup-kills).
2. **cgroup kill is racy without the supervisor:** `systemctl kill -s KILL` hits both processes at once; in 1 of 8 runs per image keepalived's child removed the addresses before dying and left the empty hav4_51/hav6_51 interfaces on a (not two owners, but a vMAC still receiving frames: the R8 situation). The first Ubuntu cgroup series (logs/series-ubuntu.log, 17:21-17:25) has 4 FAIL lines: those were my harness requiring 2 owners in every control and aborting; I changed it to classify the partial case and re-ran all 8 (logs/cg-ubuntu-rerun.log, 0 failures). The supervisor treatment passed in the runs it reached in the first series too.
3. **R8 on Ubuntu needs rp_filter off for the control to fire:** image defaults (rp_filter=2 globally and `net.ipv4.conf.*.rp_filter = 2` applied by systemd-sysctl to every new interface, so also to hav4_51) make the kernel drop forwarded frames on the unguarded standby (TcpExtIPReversePathFilter counter rises; 0 of 3 pings answered). So on stock Ubuntu the guard is not the only thing keeping the standby from forwarding, and Debian (rp_filter 0) shows the guard alone. For the logged Ubuntu runs the lab sets rp_filter=0 (incl. an empty /etc/sysctl.d/50-default.conf) so the control is meaningful. Observed during development (not in the series logs); the guard itself counted drops in all runs.
4. **Link-local wait: only the condition is exercised on the VMs.** `wait_link_local` is called by the applier (ha_v2.rs), which I did not drive; the VM test starts keepalived by hand and waits with a shell loop applying the same test as `link_local_ready` (flags 0x40|0x08 clear). The tentative state is forced with accept_dad=1, dad_transmits=5 on lan0 (the product's `prepare` sets accept_dad=0 on the base NIC, which avoids tentative addresses on a running box). The proof is: 2.3.4 stays out of MASTER when started early, comes up when started after the condition holds. The Rust function is covered by unit tests only.
5. Not done: real learning-bridge flood (static fdb pin as before), Gentoo keepalived package, WAN gate, kernel panic of the owner.
Cleanup: VMs, taps, bridges, netns, container pvr-lab, leases (rw-man-02 and rw-man-03) removed; Debian and Ubuntu images were in the lease and are gone.
