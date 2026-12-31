# HA WAN gate (design 2.2.E / 2.2.F, step 7)

Status: landed, **not wired in**. Nothing in a Patronus binary, unit or applier calls these modules; a
current user sees no change. The old controller (`ha_fence_ctl.rs`, `ha_standby.rs`) is untouched and is
deleted later, when the rest of the redesign has proven itself.

Files: `crates/patronus-network/src/ha_gate.rs` (pure core), `ha_gate_run.rs` (refresher, listener, nft
driver), `ha_gate_sim.rs` (property tests), `examples/ha_gate.rs` (hand-started binary), `ci/ha-gate/`
(real-namespace tests, run by hand, not part of CI).

## The question it answers

Two members share one WAN MAC and one provider lease. Exactly one may put frames on the modem at any
time. "Which one" is decided by keepalived (VRRP) and by health; this process only decides whether the
member that wants the line **may open it now**, and shuts it by itself when it can no longer prove it
should.

## How (and why not messages)

The old controller opened the WAN on a peer message ("released", "dead on every path"). A message can be
late, duplicated or from a previous life, so no rule on messages alone can be safe. Here the safety
argument uses only things that cannot lie about the line itself:

1. **Kernel lease.** The WAN device has an nft `netdev` egress table (policy drop). Beacons always pass;
   everything else passes only while the set element `owner` (= the shared MAC) lives. The element has a
   400 ms timeout and the refresher renews it every 100 ms. A hung, stopped or dead process cannot renew:
   egress ends within 400 ms with nobody doing anything. The renewal is one nfnetlink batch (flush +
   add element, one transaction) on an open socket (`ha_gate_nl.rs`), not a spawned `nft`.
2. **Beacons.** While open the owner sends a signed beacon at every refresh (ethertype 0x88b5, dst
   `03:00:00:48:47:01`, source = the member's own MAC, never the shared one, so the modem bridge never
   relearns the shared MAC onto the standby's port). The standby keeps its link up with the gate closed and
   listens.
3. **Open rule.** A member opens only after (a) 200 ms (rank 0) or 1.2 s (rank 1) without foreign
   activity, then (b) a 750 ms probe window in which it sends probe beacons itself and still hears
   nothing, and (c) it heard the modem within the last 5 s (its listener demonstrably works). Foreign
   activity = any beacon of the peer or any frame from the shared MAC that it did not send. Any of it
   during listen or probe aborts.
4. **Proof sketch** (full text in the module header of `ha_gate.rs`): two members that both complete a
   probe window cannot do so unless one of them failed to hear the other's continuous emission, which
   `probe_ms >= window + 2 tau + refresh + exec_lag` rules out; a vanished owner's lease is shorter than any probe
   window. The rank stagger only decides who wins a collision, never whether two can win.
   `Config::validate` enforces the timing relations.
5. **Messages** (`HGT1`, UDP over the sync link and the LAN, 10 Hz, signed) are hints: whether the peer is
   healthy enough to take over when I have a local fault (a sick owner whose peer is also sick stays
   owner: "if both are full, stays"). They are deduplicated by (boot id, sequence). Loss, delay,
   duplication or reordering of them can only delay or prevent a hand-off, never create a second owner.

Other rules in the core: carrier loss closes the gate at once and re-qualifies from silence; a gap
between ticks longer than the lease, a wall-clock jump or a pause flushes and re-qualifies (reusing
`ha_fence::Watchdog`); a lease that lapsed is never revived (found by the simulator, regression-tested);
an owner that hears a foreign owner frame closes (belt and braces); upstream (provider) reachability is an
input that is deliberately never read; takeovers are damped (one per 60 s, doubling to 15 min, decaying
after 10 min), a member resuming its own ownership after a blink is not damped; an owner marker found at
boot is a previous life (`ha_fence::State::after_boot`).

## The WAN MAC (what the provider sees)

The provider binds its lease to ONE client MAC (a real modem does; the bench's stand-in does too). So the member that owns the
line must present that MAC, and only the owner may: `ha.gate.shared_mac` is the provider-bound MAC, every member keeps its own
MAC while it is not the owner. The notify script moves it with the role (`ha-identity wan-mac`): MASTER takes the shared MAC
before the gate may open and starts the WAN client again (the old lease belongs to the old MAC); every other state gives it back
after the gate was told to close. A member's own MAC is the NIC's address while it is not the shared one, remembered in
`/var/lib/patronus-ha/wan-own-mac` (a NIC that only ever had the shared MAC, e.g. both members configured with the interface's
MAC field, keeps it: that setup works too, the standby is silent anyway). The gate's beacons never use the shared MAC as source:
they come from the member's own MAC, or a stable per-node `02:48:47:xx:xx:xx` when it has none (`ha_v2::beacon_mac`). A beacon
is foreign by its signed node name, not by its MAC. The lane test (`lane-g-ha-identity.sh`) runs a modem that answers one MAC.

A restarted member never inherits ownership: `ha-identity prepare` (identity unit start) and the supervisor's "keepalived died
alone" path write `want=0` for the gate (a `want=1` left in `/run` by a killed previous life opened the gate next to the peer
that had taken over: the "double owner" events of the bench). On MASTER a watcher (`ha-identity wan-watch`, `ha_wanwatch.rs`)
restarts the WAN client until the WAN has an IPv4 address and a default route.

## Stale decisions (the one that bit)

A process can be stopped (SIGSTOP, a paused VM, a starved scheduler) after it decided to renew and before the
kernel saw the renewal, and then run the old decision when it wakes up, seconds later, while the peer owns the
line. The first namespace runs with a spawned `nft` (a fork+exec is milliseconds wide) had 17 double-owner events
in 80 SIGSTOP-only sequences (15 sequences), always at the instant of the resume; the same seeds with the fix: 0.
The fixes, all in the runtime: (1) the renewal goes through an open netlink socket, so the window between
"check the age of the decision" and "the kernel has it" is a few instructions; (2) a renewal older than
`exec_lag_ms` (2 tau = 100 ms) at execution time is dropped and the member closes and starts again from silence;
(3) the age is checked again right after the call and a renewal that turned stale in between is undone at
once; (4) the main loop reads the WAN socket itself and processes every queued frame before each decision, so a
stall can never let a decision overtake the beacons that arrived meanwhile. A kernel BPF filter keeps that
socket to beacons and shared-MAC frames only. What remains is the instructions between the first age check and
the `send`: a stop landing exactly there is not excluded (the old design's notes call the same limit "a freeze
can occur after the last software check and before submission"); the exposure is then the flush that follows
the second check, tens of microseconds, and never more than one lease.

## A frozen virtual router wakes up (open limit, measured)

What it means for a user: a virtual router that was frozen by its host (a paused or snapshotted virtual machine) may send the
packets that were queued in it for some hundredths of a second (10 to 40 ms measured) after it wakes, before its gate has heard
that the other router took over. The standby is already the owner by then, so for that moment both routers send on the WAN.

Why it cannot be closed from inside the guest: the gate's permission is a set element with a 400 ms timeout that runs on the
guest's clock, and no clock inside a paused guest sees the pause (measured: a 10.7 s host pause moved the guest's uptime and wall
clock by 0.64 s; the guest has no `/dev/ptp*`). The frames queued during the freeze are forwarded by the kernel before any
user-space gate code runs. Only a signal from outside, the peer's beacons, closes the gate, and it does within 10 to 40 ms.
Measured effect: a burst of 140 to 190 forwarded client frames (mostly UDP, a few TCP segments, one DHCPv6 renewal, a few
neighbour advertisements); the provider's switch learns the shared MAC on the old owner's port for the length of the burst. A
bare-metal router does not freeze like this (a stalled process is a different case: the gate refuses stale renewals, see "Stale
decisions"). The bench (`ci/habench/judge.py`) still reports every episode in the results; it counts as a pass only for the
whole-VM pause fault (a hypervisor freeze of the active router), one episode per thaw, at most 150 ms (PM decision 2026-12-30; measured 5 to
111 ms). The episode must not cost any TCP or ssh connection. A guest that was paused cannot act before it is scheduled again, so no
software inside it can shorten this. Anywhere else a double owner is a violation.

### Proof for the active router that wakes up after a pause (fault 17), and the steal rule

When the member that was frozen wakes up, it throws its old connection table away, asks its peer for the current one
(conntrackd bulk request, commit) and only then takes the role; if the peer does not answer within 400 ms it takes the role with an
empty table. The rule that drops invalid packets is unchanged.

The bench normally throws a run away ("void") when a member's virtual CPU lost more than 3 % of its time to the host (steal) or the
host is under CPU pressure above 10 %, because a slow host says nothing about the product. For this one fault that is too strict:
a pass on a slow host is stronger proof, not weaker. So, for the pause fault only (`--pause-conn-steal 10` in `bench.py` and `idx.py`,
`judge.pause_steal_rule`):

1. Connections: a run counts at any member steal up to 10 %. A lost TCP or ssh connection is a failure at any steal, never void.
2. Times (the double-owner episode of at most 150 ms, client gaps, recovery time) are judged only in runs with steal of 3 % or less.
   Above 3 % the times are written into a table of their own (`ci/habench/pause_proof.py` prints it); an episode over 150 ms there is
   listed, not a failure.
3. The proof is 60 counted runs without a lost connection, among them at least 10 with steal of 3 % or less that also pass the time
   rule. Stored results of earlier runs may be judged again by this rule; runs without complete results (no load numbers or no client
   data) may not.

Every other fault keeps the 3 % rule.

## The gate beat (`ha.gate_beat_ms`, 20 to 100 ms, default 100)

The active router renews its right to the WAN (the owner set element) and sends a beacon at every beat; the standby listens for them.
The beat is one setting for both: the HA page ("Gate beat in milliseconds"), `patronus ha-sync gate-beat [MS]` and the store key
`ha.gate_beat_ms` (also reachable through `patronus ha-sync configure`). It is written to the gate's `refresh_ms` and `probe_period_ms`.
Only a pair runs a gate: a single router has no gate settings, no gate unit and no refresh at all. The timing rules of `Config::validate`
hold for every value in the range (probe window, three refreshes in the 400 ms lease); a shorter beat also shortens the listen time before
a take-over.

What it costs (60 s on the owner member, idle; lab members are 2-vCPU KVM guests on x86, the ARM line is a native gate in a network
namespace on a Neoverse V2 server core, release build):

| beat | x86 guest CPU | frames sent | ARM CPU |
|---|---|---|---|
| 100 ms | 0.66 to 0.93 s (1.1 to 1.5 %) | 9.8 per second | 0.20 s (0.3 %) |
| 50 ms | 1.28 s (2.1 %) | 19.4 per second | 0.37 s (0.6 %) |
| 25 ms | 2.13 s (3.6 %) | 38 per second | 0.70 s (1.2 %) |

On a small router (an AX1800-class ARM core is several times slower than this server core) expect the figures to scale with the
core: measure with `ci/habench` or watch the gate process in `top` before shortening the beat there.

Why the default is still 100 ms. The idea was that the beat bounds the moment of two owners after a frozen virtual router wakes (see
"A frozen virtual router wakes up"). Measured on a quiet host (pause faults 23 and 17, valid runs only: no host pressure above 10 %,
no steal above 3 %): at 100 ms 11 to 111 ms (r19 to r25), at 50 ms 8, 11, 28, 66 ms (4 valid runs of r27), at 25 ms 5, 13, 14, 14,
16, 17, 23, 35 and 53 ms (9 valid runs of r28). The tail does not shrink with the beat (66 ms at 50, 53 ms at 25) and the episode does
not correlate with member steal (0.07 and 0.14). The packet trace of the 53 ms episode shows the woken member sending its queue in
waves (several guest scheduling slices, 22 ms apart) rather than the peer's beacons arriving late: the period is not the main cause.
The product therefore keeps 100 ms and the setting exists for sites that want to trade processor time for a shorter median.

## Assumptions the proof needs (state them to whoever wires it in)

* The two WAN ports and the modem are one L2 segment: no port isolation or MAC-limit that hides the
  members' beacons from each other. A cable pulled on one member is fine (carrier loss closes it); a
  switch that isolates the two ports while keeping both up is **not** covered.
* Medium delay plus listener scheduling stays under `tau_ms` (50 ms); no run of lost beacons longer than a
  probe window.
* The monotonic clock never runs backwards; nft element timeouts keep counting while a guest is paused
  (jiffies catch up on resume). If a hypervisor froze them, the overlap after a resume is bounded by the
  remaining lease (at most 400 ms) and the time to the first tick; the simulator shows it, KVM has not
  been tried.
* The closed gate table must exist before the WAN link comes up and before the process starts (`ha_gate
  install <wan>` in the boot sequence). It is replaced atomically (add + delete + define in one nft
  transaction); two separate calls leaked a frame in the first namespace run.
* Beacons use a locally administered multicast destination and an unregistered ethertype. A provider
  device that filters them breaks the probe's ability to hear a live owner (the member then never opens:
  fail closed), it cannot make two owners.

## Tests

* `cargo test -p patronus-network --features ha --lib ha_gate` : unit tests plus the simulator
  (`HA_GATE_SIM_N` = schedules per property, default 600). The simulator runs two real `Gate` cores in a
  1 ms world with lossy, delayed, duplicated and reordered messages, both members told to own all the time,
  pauses and kills at any instant, wall-clock jumps, carrier flaps, modem silence, both booting together,
  1 % clock-rate differences, tick jitter and stalls. The property is checked at every millisecond: the
  kernel gates of both members are never open together. Negative controls (probe shorter than the lease,
  lease longer than the probe) must produce violations, so the harness is known to see them.
* `ci/ha-gate/netns_test.py` : real network namespaces (members, modem bridge, sync and LAN links), the
  real process, a sniffer on both modem-side ports and a constant 200 pps load from both members. Modes
  `deadman` (SIGSTOP), `partitions` (each path, all paths, carrier, owner alive/killed/hung) and `random`
  (N seeded fault sequences). A double-owner event = ownership frames from both ports within one 20 ms
  window.

### Results of the final run (code of commit 25fb94dd; this file is the only later change)

* Simulator, `HA_GATE_SIM_N=3000`: 33 tests pass. chaos, no-restart-flush, 8 % message loss and slow-medium:
  3000 schedules each, 0 double-owner milliseconds, a single owner for at least 70 % of the last 10 s in all.
  Both-boot: 0 doubles, 399 of 400 ended with exactly one owner (the other fenced itself after a modelled CPU
  stall near the end and had a single owner for 9.2 s of the last 10 s). Negative controls fire (long lease 5/400,
  short probe 2/400, stale execution without the age check 8/1500, with it 0). Frozen kernel timer during a
  guest pause (simulated only): worst overlap 6 ms.
* Namespaces: `deadman` 30 reps, SIGSTOP of user space stops WAN egress after 307 to 395 ms (limit 400 ms), no
  frame afterwards; `partitions` 12 of 12 expectations met, 0 doubles; `random` 500 sequences, 0 doubles, 500
  of 500 with one owner at the end.
* Earlier history kept on purpose: the first 500-sequence run (spawned `nft` renewals) had 5 doubles and a
  SIGSTOP-only storm 17; that is the stale-decision hole described above.
* Not tried: the frozen-kernel-timer case on KVM, port isolation of the two WAN ports.
