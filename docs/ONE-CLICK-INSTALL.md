# Optional programs: shipped, or installed in one click

A page must never end in "X is not installed" as an HTTP 500. Every program behind an optional page is either part of
the image or installable from the page in one click, from signed binary packages, with progress and a clear result.

## What ships, what installs

| Job | Program | Image |
|---|---|---|
| High availability (VRRP) | keepalived (built with `json`: the HA page's counters need it) | shipped (`project/packages.txt`) |
| State sync | conntrackd (conntrack-tools) | shipped |
| Remote logging | rsyslog | shipped |
| IPsec | strongSwan (`swanctl`) | one click |
| OpenVPN | openvpn | one click |
| FRR, Suricata, HAProxy, Squid, Kea, radvd, chrony, gpsd, ... | see `packages::CATALOG` | one click |

IPsec and OpenVPN stay out of the image because most routers use neither (WireGuard ships) and strongSwan pulls a long
dependency list. "One click" is not a compile: the packages come from the signed ctg binhost
(`config/sets/06-router-addons.txt`, `91-heavy-router-addons.txt` in `gentoo-binhost`; the signing key is trusted at image
build time by `ctg-binhost-setup.sh`) and fall back to the official Gentoo binhost. `gentoo/live-iso/project/portage/package.accept_keywords/patronus-addons`
and the binhost's `30-estate` carry the same keyword lines, so binary packages and the router agree on what to install.

## How a page fails, and what the user sees

1. An applier that finds a program missing returns `Error::missing_program(<component>, msg)` (or `.tag_missing("<component>")`
   on an existing error). The component id is one of `packages::CATALOG`. `crates/patronus-network/tests/missing_program_tags.rs`
   fails the build if any "not installed" error is left untagged or names a component that is not in the catalog.
2. `routes::missing_program_reply` (outermost API layer) turns any tagged 4xx/5xx into
   `424 {error, code: "missing_program", component, title, installable, install: {method, url}}`. API clients get the same
   answer; `installable` is false on a host without Portage.
3. `base.html` wraps `fetch`: a 424 from a change (POST/PUT/DELETE) opens one dialog: what is missing, **Install now**, a live
   progress line and the tail of the install log, the real result, then the request that failed is repeated. A button with
   `data-install-component="<id>"` opens the same dialog (the IPsec page shows one when strongSwan is absent). Reads (GET)
   never open the dialog; the page shows the message.
4. `GET /api/packages/jobs/<id>` is the progress feed: `status` (running/ok/failed), `result` text, `installed`, log `tail`.

## Proof

- `ci/service-pages-sweep.py BASE_URL [--install]` loads every service page and its API, tries to switch it on, and fails on
  any 5xx or any "not installed" without the 424 offer. With `--install` it takes the offer, waits for the job and repeats.
- `ci/oneclick-install-scenario.py BASE_URL [rsyslog keepalived openvpn strongswan]` runs the four blockers end to end in a
  `gentoo/stage3` container with the signed binhost: 424 first, install job to `ok`, the same action succeeds, and the effect
  is observed (a log line reaching a collector, keepalived config check, OpenVPN process, `swanctl --list-conns`).

## Measured (arm64 lab, rw-man-04, stock Gentoo stage3 + the signed binhost, 2026-12-22)

| Click | Time | Source |
|---|---|---|
| rsyslog | 12 s | binary package |
| OpenVPN | 27 s | binary package |
| keepalived | 87 s | compiled (no binary package existed yet) |
| strongSwan | 466 s | compiled (no binary package existed yet; it also pulled the kernel sources, a build-time dependency a binary install skips) |

keepalived and strongSwan were compiled because the binhost had no package for them; `gentoo-binhost` now builds them
(`config/sets/06-router-addons.txt`), after which both are a binary install like the first two.
Lab notes: the container needs `--init` (OpenRC's `stop` waits for a zombie forever without PID 1), a writable
`/sys/fs/cgroup` and `/run/openrc/softlevel` for OpenRC to start services, and the init scripts of the package.
