# E2 lab: can the second router take over the internet address without asking the provider again?

Lab only. No product code, nothing here is wired into a CI workflow, nothing changes for a current user.
Design reference: `design.md` section 2.2.C (WAN lease replicated and adopted), 1.1 rows 4-7 and 10, 6.3 step 2.

    ci/ha-lab/e2-wan/run.sh [--quick] [--runs N] [--workers N] [--out DIR]

Needs docker (or `E2_NATIVE=1` on a host that already has iproute2, nftables, conntrack, conntrackd, dhcpcd, tcpdump, python3) and
the capabilities NET_ADMIN, NET_RAW, SYS_ADMIN (network namespaces). Exit 0 = "holds", 3 = "disproved", 2 = harness failure.
`--quick` is a 3-runs-per-arm smoke test (about 15 minutes), its verdict is not evidence. The full run is 50 runs per arm.

## What it does
* `lib/modem.py` fake provider modem: DHCPv4, DHCPv6 (IA_NA + IA_PD), router advertisements, and a gate that only forwards what it has bound.
  Variants: `slow-ok`, `refuse-until-confirm`, `nak`, `new-address`, `mac-lock`, `rare-ra`, `forget-pd` (see `lib/e2lab.py` VARIANTS).
* `lib/member.py` member B: `adopt` (design 2.2.C) against `current` (dhcpcd started at takeover, as today's controller does) and negative controls.
* `lib/e2lab.py` builds the namespaces (`lib/lab.py`), runs the matrix, measures link-up to first forwarded packet and to stable traffic, v4 and v6.
* `lib/unnat.py` row 10: real conntrackd between the members, a stateful firewall, flows (UDP, ICMP, one long TCP) and eleven takeover orderings.
* `lib/extras.py` three kernel/daemon facts (dhcpcd raises a down link, link-local readiness after link-up, addresses over link down).
* `criteria.json` the pass/fail rules, written before the 50-run data existed. `lib/judge.py` applies them and writes `verdict.json`, `tables.md`.

## Honest limits
The modem is a model. The r16 captures contain no real modem frames, so "as slow as the real one" could not be done: the slow profile
(DHCPv4 reply about 1.5 s, DHCPv6 about 2.5 s, RS answered after 3 s) is an assumption and the effect of other values is in result.md.
Whether a real provider keeps a lease across a link flap and accepts traffic before a confirm is only testable on the real line (design step 10).

## Post-hoc note (2026-12-26)
`lib/member.py` closes the confirm sockets (UDP 68/546) before a fallback dhcpcd starts. Without it, a v4 NAK followed
by a v6 failure left port 546 bound and the second dhcpcd had no DHCPv6 (2 of 100 adopt-v2 runs never recovered v6).
The 800 verdict runs used the code before this change; 100 post-fix adopt-v2 runs (nak, forget-pd) had 0 such failures.
