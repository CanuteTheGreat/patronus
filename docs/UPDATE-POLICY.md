# Versions, updates and rollback

This page is the policy for how Patronus is versioned, which versions get fixes, how a device is
updated and how to go back when an update goes wrong. The release history is in
[CHANGELOG.md](../CHANGELOG.md). Patronus is pre-1.0: see [ROADMAP.md](ROADMAP.md) for what is still
open before a stable release, and the sections below for what exists today and what does not.

## Version numbers

Patronus uses [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`, tagged in git as
`vMAJOR.MINOR.PATCH` (pre-releases: `v1.0.0-rc.1`). The workspace version in `Cargo.toml`, the tag
and the CHANGELOG entry always match; CI refuses a release tag where they don't.

| Change | Before 1.0 (now) | From 1.0 on |
|---|---|---|
| API, CLI or configuration-format change that breaks existing callers or needs manual edits; removed feature or USE flag | minor (`0.x` -> `0.x+1`) | major |
| New feature, new API endpoint, new USE flag, additive configuration-store migration | minor or patch | minor |
| Bug fix, security fix, packaging fix | patch | patch |

Before 1.0 a minor release may break compatibility; the CHANGELOG says so under that release. The
configuration store of an older release is migrated in place when the new version starts (migrations
only add tables or columns unless the CHANGELOG marks the release as breaking); the nightly CI run
`netlab-deep` boots a store written by the previous release with the new code.

## Supported versions

Only the newest release and the current daily build get fixes. There are no long-term-support
branches before 1.0.

| Version | Fixes | Notes |
|---|---|---|
| `main` / daily build / live ebuild (`9999`) | yes, fixes land here first | Rolling test builds, not releases |
| Newest tagged release (`v0.2.x`) | security and data-loss fixes as patch releases | |
| Older tagged releases (`v0.1.x`) | no | update to the newest release |

Security fix targets (best effort, one maintainer, not a contract):

| Severity | Fix on `main` | Patch release |
|---|---|---|
| Critical: remote code execution, authentication bypass, a firewall that fails open | within 72 hours of confirmation | within 7 days, or sooner when ready |
| High: privilege escalation, data exposure, denial of service by an unauthenticated peer | within 14 days | with the next patch release |
| Moderate and low | next release | next minor release |

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md); do not open a public issue for
them. Fixes are named in the CHANGELOG under "Security" once a release carries them.

## Which build is this?

Every place that shows the version shows the real build, not only the number: the version, whether it is a
**release** or a **daily** build, when it was built and from which commit. `patronus --version` prints
`patronus 0.3.0 (release, built 2026-12-23 19:04 PST, commit 0123abcd)`; the same facts are in
`patronus status`, System > About and the side bar of the web UI (the time in your browser's own zone),
`GET /api/system/build`, support bundles, `/etc/patronus-release` on every tier (standard, container and the
embedded images) and the device report to Rustinion. The build fills them in (CI, the ebuild, the image build; one
source, `crates/patronus-core/build.rs`, fed by `ci/buildinfo.sh`). A value the build did not supply reads
`unknown`; nothing is guessed, and the same source built twice gives the same binary.

Version numbers: a release is `X.Y.Z`. A daily build of main is named after the release it follows plus a stamp
(`X.Y.Z_pYYYYMMDDHHMM` as a Gentoo version), so it sorts above that release and below the next one: a system on a daily
build updates to the next release without a downgrade, and a system on a release is never offered a daily build
unless it chose the daily channel.

## Track and update policy (the two settings)

Two independent settings, the same names and order in Patronus and Horcrux (web page System > Updates, `patronus update`,
the API, the first-run wizard and the configuration export). They live in the configuration store
(`update.track`, `update.policy`, `update.window_start`, `update.window_end`); changing them needs an administrator and is logged.

**Track**: picked from the tracks that are really available for this machine, read from the published index by
product, architecture, init system and tier (never a fixed list, never an empty track). Today: **Stable** (releases),
**Testing** (release candidates), **Daily** (the newest build of main). Each shows its newest version and date. A track is
offered only when it carries something of its own: Testing while a release candidate is ahead of the newest release,
Daily while a daily build is. The old channel `development` is **Daily** now; stored values migrate and nobody changes
track by updating.

**Updates**:

| Policy | What happens |
|---|---|
| **None** | Nothing is installed and nothing is checked automatically. The manual Check and Update buttons keep working. The page says plainly: "Security fixes will not arrive." |
| **In-series** | Only updates inside the installed series. The series is the major number from 1.0 on (1.2 -> 1.5, not 2.0); before 1.0 it is `0.MINOR` (0.3.1 -> 0.3.4, not 0.4.0), because before 1.0 a minor release may break compatibility. A newer series is shown, never installed. When the installed series gets no more fixes the page says so. |
| **All** | Also moves to a new series. |

Defaults: a new install gets **Stable** and **In-series** (asked once in the installer and in the first-run wizard, preselected as "Default"). An existing system keeps
what it does today: it stays manual (**None**) until its owner chooses; an update brings the setting, not a new behaviour.

**A default install must really get updates (2026-12-31).** The default (Stable, In-series, chosen by nobody) used to leave two kinds of machine
where they were, silently: one made from a DAILY image (`0.2.0_p<stamp>`, which sits above the release 0.2.0, so Stable never had anything newer) and one
whose Stable track had no entry for its board or tier (the embedded index is per board). Now:

* **A track with no build for this machine is not silence.** `Index::pick_for` follows the nearest track that has one (Stable -> Testing -> Daily), says so in
  one plain line on the page and in `patronus update status` ("Stable has no release yet for this machine; following Daily until it has one."; JSON
  `effective_track`, `track_note`), and the series rule does not hold the update back while that lasts (0.2.x -> 0.3.x must come). What a person
  chose stays: **None stays None**, and a track that has builds keeps its series rule (Daily + In-series never crosses a series).
* **An install made from a daily image follows Daily by default** until a Stable release NEWER than its own build exists; then Stable applies as documented
  (In-series: the newest release of the installed series installs, a newer series is shown). This is a rule on the settings, not a rewrite of them:
  `update.origin` is `default` for what the installer (or the first-run wizard's preselected "Default") wrote, and `user` as soon as a person changes the
  track or the policy on the page, in `patronus update set` / `channel --set` or the API. **What a person chose is never changed.**
* **The installer shows the choice and preselects it.** The installer's update step lists "Default - Stable releases" first (on a daily image it says "this
  image is a daily build (...), so it follows Daily until a Stable release newer than it exists"), then Stable, Testing, Daily. It writes
  `/etc/patronus/autoupdate.conf.d/10-installer.conf` (`TRACK=stable`, `UPDATES=in-series`, `ORIGIN=default`, or `ORIGIN=user` for any other pick), which the installed
  system imports into its database on first read (a value set by hand before that is never overwritten). The first-run wizard preselects the same "Default".
* **Existing installs heal with their next normal update.** The package's `pkg_postinst` runs `patronus-cli update configure`: it settles `update.origin`
  (Stable + In-series + chosen = `default`; anything else = `user`, left exactly as it is), renews the Portage masks for the rule above and prints, in
  one line, what the machine follows. It never downgrades (the floor mask `patronus-floor` stays). An install that still has the OLD masks (Stable
  hides every `_p` build) cannot be reached by a daily ebuild until ONE update brings this package: that is the next Stable release newer than its build, or
  a hand-run `emerge -1 net-firewall/patronus` / Update-now on Daily; the page says what is waiting either way.
* **Newest on each track, what is installed, and why a newer one is not installed: always said.** System > Updates (Status card) and `patronus update status`
  show the newest version on every track ("none (Stable has no release yet)" where a track has nothing), the installed version, the track really followed and
  one sentence for the newest build that exists for this machine: "Version X is available and will be installed by the next update run", "... not
  installed: Updates is None", "... is a new series ...", "Version X exists on the Daily track; this machine follows Stable ...", "Staying on X until this track
  passes it (no downgrade)" or "Up to date". JSON: `pending.text` / `pending.reason` (`next-run`, `updates-none`, `series`, `track`, `behind`, `up-to-date`) and `why_not_installed`.
* **Small routers** use the same rule in `update-pick.awk` (same vectors: `decide|...` lines in `ci/embedded-common/tests/update-vectors.tsv`); `patronus update-settings` passes
  `UPDATE_ORIGIN` to the updater. A few awk lines, no new file on the image.
* **Release alarm.** `ci/check-default-install-updates.py` installs, with the REAL `patronus-cli`, every build a published image can carry as a default install
  (ORIGIN=default) and requires that the next update run takes the newest published build that applies: for every published image flavour (server openrc/systemd x x86_64/aarch64,
  from the published overlay) and every board of the published update index. Red = the published builds do not reach the machines. It runs on every push (rust-ci, against
  `gentoo/` of the tree and a fixture index) and daily against the published overlay and the published index (`overlay-resolves-daily.yml`). No published index = the
  embedded boards cannot be checked; the run says so.

**No downgrade.** Changing to a track whose newest version is older than the installed one never downgrades: the machine
stays where it is until that track passes the installed version, and the page says so.

**No downgrade, also in Portage itself.** The track's masks never hide the installed version and a floor
(`/etc/portage/package.mask/patronus-floor`) hides everything older than it, so a hand-run `emerge -avuUND @world` on a track that
offers nothing newer leaves Patronus where it is. Without the floor Portage takes an older ebuild of the overlay (its USE flags differ from
the image's own ebuild, so `--newuse` wants it) and plans a downgrade, or stops on that ebuild's REQUIRED_USE (run 61729, 2026-12-26). The track hides
builds by release series with version wildcards (`=net-firewall/patronus-0.2.0_p*`), and a hook Portage runs after every sync of the overlay
(`/etc/portage/repo.postsync.d/50-patronus-channel`) renews the files, so a build a hand-run `emerge --sync` brings in is
covered at once. The automatic rollback unmasks the one saved version for the length of its merge (`package.unmask/patronus-rollback`).
`ci/check-overlay-resolves.py` (every ebuild of the overlay holds its REQUIRED_USE with the image's USE on every track) and
`ci/test-overlay-resolves.sh` (real Portage and the real `patronus-cli`: every track from every installed state resolves, never a downgrade) keep this true.

**The installed version needs an ebuild to stay visible (run 63170, 2026-12-26).** An unmask acts on an ebuild. An image merges its product from
an image-local repository that the image deletes, so on `stable` and `testing` (which hide every `_p*` build) the world entry
`net-firewall/patronus` had no visible ebuild left, and a plain `emerge -avuUND @world` ended with "Problems have been detected with your world
file ... masked or don't exist: net-firewall/patronus". Hence the overlay carries one **image-build alias** ebuild per day,
`net-firewall/patronus/patronus-<ver>_p<YYYYMMDD>.ebuild` (the version `Dockerfile.app` gives an image built that day): a copy of the image
template (same IUSE and dependencies, so nothing is rebuilt) without payload, whose `pkg_pretend` refuses an install. `ci/overlay-aliases.py`
creates the missing days and tomorrow, `ci/overlay-tree.sh` (overlay-sync.yml, hourly) and `ci/payload-publish.sh` both call it and **refuse to
publish** an overlay with a day missing; an existing alias is carried over unchanged and never pruned (published 12-digit builds are pruned to
the newest 3). The CLI writes the unmask of the installed version whether or not the track hides it. `ci/test-overlay-aliases.sh` tests the
generator and the gate; `ci/test-overlay-resolves.sh` reads Portage's world-file report as a failure.
**A pruned build is kept too (hole B, 2026-12-27).** Only the newest 3 published builds (`_p<12-digit stamp>`) stay in the overlay. A router
that updated on the daily track to a build that was pruned later, and then moved to stable or testing, has a version installed with no
ebuild left: the same state as an image without an alias. So `ci/payload-publish.sh` turns a build it prunes into an alias ebuild (the same file
as the image-build alias, never deleted, not counted among the newest 3), and `ci/published-builds.txt` lists the builds pruned before that
existed, taken from the overlay's history. `ci/overlay-aliases.py check` (both publication paths) refuses an overlay that lost one.

**Known gap, with ONE manual step (images built 2026-12-24 to the morning of 2026-12-26).** The `patronus-cli` of those images writes its mask
list right after a sync, only when the web page's Updates > Check does the sync (a plain `emerge --sync` on the command line never writes it). The list names every `_p*` ebuild of the
overlay, so it masks the alias of the image's own version too, and nothing the overlay publishes can unmask it: Portage's
`emerge -avuUND @world` then stops with "masked or don't exist: net-firewall/patronus". It was tried and cannot be healed from the overlay: an
alias cannot avoid the name pattern (the version is in the file name), a repository-wide `profiles/package.unmask` also unmasks the aliases of
other days on every track (stable systems would be offered a package that refuses to install), a post-sync hook of another package runs
before the CLI writes its list, and the old web page and CLI are the ones installed on the machine. **The step:**

```
rm -f /etc/portage/package.mask/patronus-channel-prerelease
emerge --sync && emerge -avuUND --with-bdeps=y @world
```

That update installs the newest published build, whose CLI keeps the alias visible (it unmasks the installed version itself) and the
problem does not come back. Until then `emerge --update --exclude net-firewall/patronus @world` updates everything else. Affected: only
images from that window on which somebody used Updates > Check before the first update. `ci/test-overlay-resolves.sh` runs this exact step and fails if the step stops working or
if this page stops naming it.

**The policy holds in Portage itself.** On the standard tier the setting is written as masks
(`/etc/portage/package.mask/patronus-policy`, marked "managed by Patronus"): In-series masks every version from the next
series up, None masks everything newer than the installed version, so a hand-run `emerge -uDN @world` respects the setting
too. The manual Check and Update buttons lift the mask for that one run. A system whose owner never chose gets no mask.
Other Gentoo packages on the machine are updated by the automatic update with In-series and All, and left alone with None.

**Also shown on the page**: last check, last result, next run, and whether a reboot (or, on a small router, a restart)
is needed. The version order is Portage's: `0.4.0_rc1` < `0.4.0`, a daily build `0.3.1_p<stamp>` sits above `0.3.1` and below
`0.3.2`.

## Automatic updates (full routers)

Full routers (the Gentoo / standard tier) can update themselves once a night. It is off until the owner chooses a policy
other than **None**; with **None** the hourly trigger returns at once, locks nothing, writes nothing and contacts nothing.

**When.** An hourly trigger (systemd `patronus-autoupdate.timer`, OpenRC `/etc/cron.hourly/patronus-autoupdate`) starts
`patronus autoupdate run` as root. The program, not the timer, decides: only inside the window (default 03:00 to 05:00 local, settings
`update.window_start` / `update.window_end`), only after this device's start (window start plus the random offset
`update.offset_min`, drawn once per device so a fleet does not all start at 03:00), at most **one attempt per local night**
(`last_attempt_day`), never while a hold file exists (`/run/patronus-autoupdate.hold`, `/etc/patronus/autoupdate.hold`; a number inside
is "until that epoch") and never while another `emerge` runs. `patronus update auto plan` shows what it would do now and changes nothing.

**What, in this order.**

1. *Snapshot possible?* A ZFS root and `patronus-be` are needed. **No snapshot, no automatic update**: the page says
   "skipped" with the reason, before any network contact.
2. Sync the Patronus overlay (`emaint sync -r patronus`; a failed sync is retried twice, 2 minutes apart).
3. Decide from the overlay's `net-firewall/patronus-*.ebuild` names with the track and the policy (the rules above:
   In-series stays inside the series, a newer series is shown, nothing is ever downgraded). Nothing allowed = "up to date" with the
   note for the page.
4. HA pair: see below. 5. Disk: refuse ("skipped", nothing changed) when the root file system has less than 1 GiB plus twice the installed
   package free, or the build area (`/var/tmp/portage`) less than 2 GiB.
6. Take the boot-environment snapshot (`patronus-be snapshot pre-upgrade-autoupdate-<time>`).
7. Measure **health before**: the default route and a ping of its gateway (WAN), a DNS lookup through the local resolver, the DHCP
   server process, the nft table `inet patronus` loaded and its rule count, each enabled WireGuard interface and IPsec tunnel,
   the web page answering. Something that cannot be measured (tool missing, not configured) is *unknown*, never a failure.
8. Make the way back: `quickpkg` of the installed package (with its configuration) and a consistent copy of the configuration store.
9. `emerge =net-firewall/patronus-<allowed version>`: only that version. Then the Patronus services are restarted (never a reboot).
10. Measure **health after**, retried for about two minutes. If anything that worked before is worse (a WAN that was already down is not),
    the previous version is put back by itself from the `quickpkg` (`emerge --usepkgonly`, no reboot), the store copy is restored if a
    migration ran, the services restart and the health is measured again. The page shows **rolled back**, what got worse and why.
11. Other packages (policy In-series and All; with None the program never gets here): `emerge --update --changed-use --newuse --deep
    --with-bdeps=y @world --exclude net-firewall/patronus`. If something gets worse only after these, they cannot be put back by
    themselves: the page says so and names the snapshot to boot from.
12. A kernel, firmware or another package that needs a reboot is recorded (`reboot needed`, with the reason, also `/run/reboot-required`);
    nothing is rebooted.

**Power cut or crash in the middle.** Before every step that changes the machine a journal (`/var/lib/patronus/autoupdate/run.json`)
is written. The lock is a kernel `flock`, so a dead run leaves no stale lock. The next hourly trigger (any hour, not only in the
window) finds the journal and looks at what Portage left: nothing installed yet = nothing to undo, the night stays open; a half merge
(`-MERGING-` directory, two versions recorded) = the previous version is put back; the new version installed whole = it is measured
and kept or rolled back like above; an interrupted rollback is done again.

**Two nodes (HA).** One node at a time. The **backup** node updates first; the active node only after the peer reports that it
runs the new version and has been **healthy for 30 minutes** (store key `update.ha_soak_min`), and it hands its addresses over first
(the same confirmed hand-off as the HA page). Never both at once: a node that is updating says so in its mark. A node that cannot read its peer
does **nothing** automatic. If the peer's update was rolled back, this node does not follow. The mark of each node
(`update.ha_mark`: version, state, healthy since) is served at `GET /api/ha/update-mark` and read by the peer with an operator API key made on
the peer and stored here as `update.ha_peer_key`, over HTTPS with the peer's key pinned like the HA configuration sync.

**Least privilege.** The service runs as root because emerge, quickpkg, `zfs` (through `patronus-be`) and the service restarts need it.
It is a one-shot with no listening socket, a capability bounding set limited to what those need, `PrivateTmp`, `ProtectHome`,
`ProtectKernelModules`, `ProtectControlGroups`; `NoNewPrivileges` and `ProtectSystem` are not set because the package manager's job is
writing the system (PRIVILEGES.md names every unit).

## Release cadence

A weekly job (Tuesday morning, Pacific; `ci/release-job.py`) cuts a patch release when something a user would notice
changed since the last release, main is green and the upgrade gate passes. A bigger feature makes it a minor release
(a `Release: minor` commit trailer, a `feat:` subject, or a `minor:` line in `RELEASE-NOTES.md`). Otherwise it skips and
says why. Every release comes with a short plain list of changes (`docs/release-notes/X.Y.Z.md`). Daily builds go on
every night and are marked daily.

## Release channels

| Channel | What it is | When |
|---|---|---|
| Tagged release `vX.Y.Z` | Release archives (`patronus-web`, `patronus-cli`) for x86_64 and aarch64 with detached OpenPGP signatures, the third-party license list, release notes from the CHANGELOG, and a stable live ISO when the criteria in [ISO-INSTALL.md](ISO-INSTALL.md#stable-iso-criteria) pass | When a maintainer cuts a release from a green `main` with `ci/release.sh` |
| Daily | Rolling ISOs of `main` (OpenRC and, once published, systemd; x86_64 and aarch64), replaced in place, published only after the QEMU boot, install, reboot and web tests passed | After each passing daily build |
| Live ebuild | `net-firewall/patronus-9999`, built from `main` | Every commit |

A daily build is a test build, not a release. A paid or delayed stable update stream is planned after 1.0; it does not exist and nothing is for sale.

## How a device is updated

Verify the file you download against its `.sha256` and `.asc` signature ("Verify your download" on the
product site's download section; the signing key is `keys/release-signing.asc` in the repository).

### Standard tier (x86_64 / aarch64 installs, Gentoo packages)

* **Update channel and mirror** (System > Updates, `GET/PUT /api/system/updates/channel`, settings
  `update.channel`, `update.overlay_uri`, `update.binhost_uri`, `update.repo_location`, also `[update]` in
  `/etc/patronus/patronus.toml`; carried by export/plan/apply and backups like every other setting):

  | Channel | Gets |
  |---|---|
  | `stable` (default) | tagged releases only: pre-release ebuilds (`_alpha`, `_beta`, `_pre`, `_rc`), daily builds (`_p<stamp>`) and the live ebuild are masked |
  | `testing` | tagged releases and release candidates (daily builds are masked) |
  | `daily` | the published daily builds (`X.Y.Z_pSTAMP`) and every release; test builds, chosen on purpose |
  | `development` | the live ebuild `net-firewall/patronus-9999`, built from `main` at every update |

  Updates come from the Patronus overlay, published by CI from the `gentoo/` directory of this repository
  (`.forgejo/workflows/overlay-sync.yml`, repository `patronus-overlay`; default mirror
  `https://github.com/CanuteTheGreat/patronus-overlay.git`). The mirror can be any git (`https://`, `ssh://`,
  `git://`, `file:///`) or `rsync://` URL, for example a local copy on an offline network. The optional binary
  package host is added as a Portage binrepo; without one Patronus is built from source on the device. Saving the
  card (and every check/apply) writes `repos.conf/patronus.conf`, `package.accept_keywords/patronus-channel`,
  `package.mask/patronus-channel(-prerelease)`, `package.mask/patronus-floor`, `package.unmask/patronus-channel`,
  `repo.postsync.d/50-patronus-channel` and `binrepos.conf/patronus.conf` under `/etc/portage`, each
  marked "managed by Patronus"; nothing else in `/etc/portage` is changed.
* With the update policy **None** (the default of an existing system) Patronus never updates itself on a timer and never
  contacts a Patronus server on its own (see [PRIVACY.md](PRIVACY.md)): only **Check** syncs the overlay mirror. With another policy a full
  router updates itself once a night, see "Automatic updates (full routers)" above. The administrator can always click **Check** and
  **Update** (or run Portage by hand, `emaint sync -r patronus && emerge -uDN @world`), or reinstall from a newer ISO and import
  the exported configuration.
* The Packages page of the web UI installs and updates the optional daemons only (it runs `emerge` with
  binary packages on an administrator's click).
* On a ZFS root (the installer's default), an `emerge` run first takes a boot-environment snapshot
  `pre-upgrade-<date>-<time>` (at most one per 30 minutes). Updates never reboot the
  device; reboot when it suits you. Restart `patronus-web` (and `patronus applyd`) after updating the
  package so the new version runs.
* An in-place upgrade-then-rollback test of an installed appliance does not exist yet; it is exit
  criterion 2 of the roadmap.

### Router tier (embedded images, A/B slots)

Router-tier boards (for example the GL-AR750S) keep the system twice, in slots A and B, and the
configuration store on its own partition that every update keeps ([embedded-routers.md](embedded-routers.md)).
A new image is written to the inactive slot and the boot loader switches to it for a trial boot. If the new
slot does not mark itself good (a configuration apply and a reachability probe) before the boot counter
runs out, the boot loader returns to the previous slot by itself. Firmware images carry an OpenPGP
signature and a device refuses an unsigned or wrongly signed image. Which board has the A/B layout, and
which does not (some boards have no automatic rollback), is listed per board in that document; the System
page shows what the device in front of you offers.

<!-- BEGIN small routers (lane SMALL): GL-AX1800 and GL-AR750S. Facts: docs/embedded-routers.md section 13 -->
## Small routers (GL-AX1800 "Flint", GL-AR750S "Slate")

The small routers update from a **signed index** with `patronus-update` (a shell script plus `update-pick.awk`, in both
images, OpenRC and systemd). It applies the same rules as the rest of this page: tracks, policy, series, the owner's window
and the per-device offset. The decision code is a line-for-line port of `patronus_config::update_policy`, and both are
tested against the **same vector file** (`ci/embedded-common/tests/update-vectors.tsv`), so they cannot drift.

**What it contacts.** One host, the index host, with plain `GET` requests: `update-index.json`, `update-index.json.asc`
and, only when an update is going to be installed, the image and its `.asc`. No identifier, no query string, no cookie,
no body. The host sees an address, the user agent and which files were asked for. The default index is the project's anonymous
`patronus-update` download package (its address is the `UPDATE_INDEX_URL` default in `/etc/patronus/update.env`, and the
host name is shown on the System > Updates page); an image URL on any other host is refused. **Policy None makes no request at all**; the Check button still works.

**When.** A small service runs `patronus-update auto` every 5 minutes. It does nothing unless the policy is In-series or
All, the local time is inside the owner's window at or after this device's offset, and tonight's attempt has not been made
(one attempt per local day). A device without a time source (no RTC, date still 1970) skips the run.

**What protects an update** (each step fails closed, a refusal changes nothing):

1. the index is verified with `gpgv` against the release key shipped in the image (fingerprint pinned; a revoked key is refused);
2. the entry must name this board, architecture, init system and tier; the version must be newer than the running one on the
   chosen track and allowed by the policy; a track that is behind the installed version never downgrades;
3. free space (memory disk and `/data`, and on the Slate the flash beside the running and the previous root) is checked
   **before** the download ("full disk refused"); the download is cut at the signed size;
4. size and sha256 from the signed index, the image's own `.asc`, `patronus-flash check` (the signature inside the image, board,
   hashes, layout), then `patronus-flash sysupgrade`, which writes only the slot that is not running;
5. the restart happens only when the owner allowed it (`update.restart_in_window`) and the time is inside the window; otherwise
   nothing is staged and the page says **"Update available, needs a restart"**;
6. the board's own guard decides whether the new image stays. The updater does not duplicate that: `boot-report` only tells
   the page what happened (kept, or "put the old image back by itself").

| | GL-AX1800 | GL-AR750S, NAND variant | GL-AR750S, 16 MiB NOR variant |
|---|---|---|---|
| Automatic updates | yes | yes | **not offered** |
| Second copy of the system | `kernel_prev` / `rootfs_prev` | `rootfs_prev` (UBI volume kept) | none: no room for a second root |
| Install | staged in `/data/.upgrade`, installed at the next boot | `rootfs_new` volume, then an atomic UBI rename | |
| Judged by | U-Boot trial boot + hardware watchdog | `patronus-guard`, 600 s grace | |
| Put back by | the boot loader after N failed boots | the guard (`rollback-prev` by hand) | |
| Index signature checked on the device | `gpgv` | `gpgv` | **no `gpgv` in the image** |

On the NOR variant the updater only **shows** the newer version, flagged "unverified, informational", and never installs
anything. It reports: "Automatic updates are not offered on the 16 MiB NOR router: there is no room for a second root image
to write beside the running one, and no signature checker. Install a new image by hand."

**Output for the web page.** `/var/lib/patronus/update/status.json` (RunStatus, plus `next_run` and `unverified`) and
`/var/lib/patronus/update/index.json` (the index that was checked; parse it with `Index::parse`). The updater never writes
the settings store. Settings arrive through `patronus update-settings` (read only) over `/etc/patronus/update.env`.

**Publishing.** `ci/update-index.py` builds and signs the index from release-signed images and refuses what does not belong
(a foreign or missing signature, an image whose build says neither release nor daily, a NOR image that does not fit
`nor-budget.sh`, an AX1800 image over `nand-budget.sh`); `ci/update-publish.sh` uploads it. The nightly image workflow
publishes a gated image after its QEMU and rollback gates (when the `UPDATE_PUBLISH_TOKEN` secret exists); dispatching it
with `channel=release` on a release tag lists the image on the **stable** track. Generic CI images carry a throwaway unit
identity, so a house device with a baked per-unit identity stays on policy None and is updated by hand.

Details, the privacy statement and what is and is not proven: [embedded-routers.md section 13](embedded-routers.md).
**Package lanes (what is published, what is not).** The packages `patronus-pkg` updates come from two signed binhost lanes, `arm64/ax1800` and `mips/ar750s`
(home binhost first, the GitHub mirror releases `arm64-ax1800` / `mips-ar750s` second). A lane holds the board kernel package, hostapd with the Patronus patch, the libraries
hostapd needs that the image does not bring, and the Patronus program itself (`net-firewall/patronus`, built from the same cross build as the image, version = the payload version). The program
package appears in a lane once a payload has been published (`only=ax1800-payload,ar750s-payload`, or with the weekly image workflow); it is signed by the release key and the lane takes it only with that signature, so the publishing token alone cannot put code on a router. A lane never holds a
unit's calibration data, the private packages (`etphonehome-bin`, `rustinion-agent`) or anything that may not be redistributed. A device updates only what is in its world list, which the image
build writes from the lane. The lanes are proven against QEMU images of both boards (AR750S: kernel step through the U-Boot simulator, not a real Slate).
Details: [embedded-routers.md section 14.8](embedded-routers.md).
<!-- END small routers -->

## Updates that can always be undone (`update.safe_swap`, off by default)

Without it nothing changes: a router without a ZFS root is not updated automatically ("no snapshot, no automatic update"),
and with ZFS a boot environment is made before the update and the run goes back to it when the update fails.

With `update.safe_swap = on` (store key, system settings):

- **With ZFS** as before, plus: when the kept files and Portage cannot put the old version back, the engine selects the boot
  environment (`patronus-be rollback`) and restarts the machine.
- **Without ZFS** the update is still done, and the old version is never removed before the replacement is proven: the
  binary package is fetched, Portage resolves it as installable here (`emerge --pretend --usepkgonly`), the files of the old
  version (every file in its `CONTENTS`) and its package database entry are kept in
  `/var/lib/patronus/autoupdate/rollback/` (tar archives synced to disk, with a SHA-256 record), and only then is the merge
  started (from the proven binary package).
- **The way back uses the kept files first** (with or without ZFS): the files are extracted after the checksum is verified,
  the files only the new version installed are removed, and the package database entry of the old version comes back with
  the checksums of the pristine files, so a file the owner edited under `/etc` is still "modified" for the next update and
  is not overwritten. (A reinstall from the quickpkg records the owner's edits as the package's own: measured by the power-cut
  campaign, the next update replaced `/etc/patronus/patronus.toml`.) Portage is the fallback when there are no kept files.
- **A power cut does not blame the version.** A run that was cut and is rolled back (or finished) at the next start does not
  put the version on the "rolled back, not tried again" list; only a version measured bad, or one that did not come up,
  is held back.
- **Whole files, not only a whole record.** After the merge the engine syncs the disk and checks the files against the
  checksums Portage recorded (files under `/etc` excepted); the same check decides whether an interrupted run that
  "installed the new version" really did. Empty or short programs behind a complete package database entry are a rollback.
- **At start-up, before the Patronus services**, the unit `patronus-update-recover` (OpenRC: init script, same name) runs
  `patronus autoupdate recover --boot`: it finishes or undoes an update a power cut interrupted, so the machine does not run
  half-merged programs until the next hourly trigger. If the `patronus` program itself was cut, the script copies the one
  from the kept files to `/run` and runs that. The script, the units and the watchdog are written by the engine into
  `/var/lib/patronus/autoupdate/` and `/etc`, outside the package, so a cut merge cannot damage what repairs it.
- **A new version is on trial until the machine has started healthy once** (`trial.json`, at most 2 starts and 14 days).
  `patronus-update-confirm` measures after the Patronus services are up, with the measurements the update itself used: healthy
  ends the trial only when it stays healthy for 90 seconds (a port that goes down 20 seconds after the boot apply passes a
  single measurement); worse than before the update for 5 minutes takes the previous version back (and holds the new one
  back). A start that hangs is restarted by the trial watchdog (a sysrq reboot after 15 minutes, no hardware watchdog needed);
  the third start takes the version back before the services start (and, under systemd, makes systemd read the restored unit
  files again before it starts them). This is for faults the update's own check cannot see: a boot-only hang, a boot that
  comes up without network.
- **A rollback leaves the machine as it was**: the services that are enabled are started again (a new version whose service
  would not start must not leave it down), the unit files are read again.
- **A damaged overlay checkout** (a power cut in the middle of the `git` sync leaves `/var/db/repos/patronus` broken, rc 128)
  is put aside and fetched again; the next update works.
- **The other packages** (`@world`) are not covered by the kept files: a cut there leaves them for the next run, which now
  finishes the same `@world` update (`emerge --update ... @world` is idempotent) instead of answering "up to date" and
  leaving them half done. Only ZFS boot environments undo them.
- **Standby self-test.** On an HA standby with sync v2 on, a failed required self-test after the install (see HA-MAINTENANCE.md)
  counts as a regression: the update is rolled back. The "configuration equals" check is left out of this gate, because an
  update's migrations change the store.

Proof: `crates/patronus-cli/tests/autoupdate_harness.rs` (the real engine, killed at every step, fake Portage) and
`ci/netlab/update-undo-test.sh` (the engine under the real OpenRC / systemd, killed from outside in the middle of the merge)
are process-level power cuts: everything the engine started dies at once and none of its clean-up runs, but the disk and
its caches are not cut. `ci/powercut/` pulls the plug for real: QEMU is killed (kill -9) on a disk that loses what the guest
never flushed, at random moments of a real Portage update in a VM installed from the published image (OpenRC and systemd,
ZFS and XFS), and then checks that nobody has to touch the machine (`ci/powercut/README.md`). A small version runs every
night (`.forgejo/workflows/powercut-nightly.yml`).

### Can `update.safe_swap` become the default?

Not yet. What the real power-cut campaign (December 2026) shows: on OpenRC and systemd, with ZFS and with XFS, 32 plugs pulled per
combination (128 in all: preparing, merge, post-install, verification, `@world`, shutdown, firmware / boot loader / kernel, first boot),
each followed by a machine nobody touched that booted, routed, let the web page log in, kept its configuration, sat on the old or the
new version complete and took the next update; and three bad versions (hangs at boot, boots without network, fails its own self-test)
each taken back by itself on all four combinations. With the fixes listed in `ci/powercut/README.md`; before them the same campaign
found nine faults, so the number is a lower bound on what is left, not a proof of none.

What is missing before it is the default:

1. **A published package with the engine.** The proof updates between two builds of this tree served from the test's own signed binary
   host (no published package has the safe-swap engine yet; the baseline image, Portage, the init systems and the file systems are the
   published ones). It has to be repeated published-to-published once a release carries the engine; the nightly
   (`powercut-nightly`) then does it every night.
2. **A cut in the middle of a store migration.** The updates tested change no database schema. The engine backs the store up and
   restores it, but a plug pulled while the new version migrates has not been tested for real.
3. **A kernel or boot loader that does not start.** The bad versions here are a userspace hang and a lost network port; a hang before
   the first unit is only recovered by a hardware watchdog or the boot loader's fallback entry, neither of which exists on the images.
4. **The other packages (`@world`)** have no kept files: a failed or cut `@world` update is finished, not undone (only a ZFS boot
   environment undoes it). A cut there is survived (24 of the 128 cuts are inside it), a bad other package is not rolled back.
5. **A fresh install.** The engine syncs the Patronus overlay only; the Gentoo tree of a new image is empty until someone runs
   `emerge --sync`, which the test did before the baseline. Whether a freshly installed machine updates `@world` by itself was not
   tested.
6. **An HA pair, a disk that lies about flushes, bit rot**: not covered.

Until 1 to 3 are done, `safe_swap` is right for a machine without ZFS that would otherwise get no automatic update at all, and not
yet a default for everyone.

## Rolling back

### Configuration

Every configuration change is kept in the history. Roll back with `patronus config revisions` and
`patronus config rollback <id>`, or from the System page. An import that does not apply is reverted
automatically.

### Whole system on ZFS: boot environments

Before an update the root file system is snapshotted, so the system as it was can be booted again:

* `patronus-be rollback` (the previous version) or `patronus-be rollback <name>`, then reboot;
* `patronus-be snapshot|create|activate` manage boot environments by hand; the GRUB menu lists them.

User data datasets (`home`, `var/log`, `var/lib/*`) are separate from the boot environment and are not
rolled back. Without ZFS (the XFS fallback or a manual ext4 choice) there are no boot environments: export
the configuration before updating and roll back by reinstalling the previous package or ISO.

### Router tier

Power-cycle the device when the new slot does not come up: the previous slot returns by itself after the
trial boots. To go back deliberately after a good update, install the previous image through the same
firmware page; the configuration store is kept.

## Cutting a release (maintainers)

```
ci/release.sh 0.3.0        # on an up-to-date main whose rust-ci.yml run is green
git push origin main v0.3.0
```

`ci/release.sh` sets the workspace version, regenerates `CHANGELOG.md` from the commits since the last
tag (`ci/changelog.py`), commits `release: v0.3.0` and creates the annotated tag, signed with the release key and checked
against the published key ([RELEASE-KEY.md](RELEASE-KEY.md)). The tag push runs
`release.yml`, which checks that the tag is signed by the release key and that the tag, `Cargo.toml` and the CHANGELOG agree, builds the release
archives for both architectures, signs them, generates `THIRD-PARTY-LICENSES.txt` and publishes
everything with the CHANGELOG section as release notes. Never create a `v*` tag by hand.
