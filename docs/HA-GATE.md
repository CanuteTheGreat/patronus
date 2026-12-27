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
   egress ends within 400 ms with nobody doing anything.
2. **Beacons.** While open the owner sends a signed beacon at every refresh (ethertype 0x88b5, dst
   `03:00:00:48:47:01`, source = the member's own MAC, never the shared one, so the modem bridge never
   relearns the shared MAC onto the standby's port). The standby keeps its link up with the gate closed and
   listens.
3. **Open rule.** A member opens only after (a) 200 ms (rank 0) or 1.1 s (rank 1) without foreign
   activity, then (b) a 700 ms probe window in which it sends probe beacons itself and still hears
   nothing, and (c) it heard the modem within the last 5 s (its listener demonstrably works). Foreign
   activity = any beacon of the peer or any frame from the shared MAC that it did not send. Any of it
   during listen or probe aborts.
4. **Proof sketch** (full text in the module header of `ha_gate.rs`): two members that both complete a
   probe window cannot do so unless one of them failed to hear the other's continuous emission, which
   `probe_ms >= window + 2 tau + refresh` rules out; a vanished owner's lease is shorter than any probe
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
