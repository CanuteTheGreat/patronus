# Power cut in the middle of an update, for real

`ci/powercut/` pulls the plug on a real Patronus VM while the real update engine (`patronus autoupdate run`, Portage, `update.safe_swap` on) is working,
and looks at what a machine nobody touches does afterwards.

## What a "power cut" is here

`kill -9` of QEMU alone loses nothing: what the guest wrote is already in the host's page cache. So the disk of the VM is `lossy_nbd.py`, an NBD server that
keeps every guest write **volatile until the guest flushes** (FLUSH or FUA), like the write cache of a disk. On a cut QEMU is killed and the volatile writes are
resolved the way a disk does when the power goes: none kept, a random prefix kept, or a random subset of the 4 KiB sectors kept (reordered, torn). The next QEMU
attaches to what is left. `Box` (`pcvm.py`) is one such disk + VM; disks are `base.raw[+layer...]` (a layer is a sparse file holding the blocks a step changed).

## The checks after every cut (`campaign.py`)

Nobody touches the machine. It must: boot by itself; (right after the boot, before the hourly update trigger) have its services up, the web page answering, a
LAN client's traffic routed (NAT + firewall of the box); then, after the hourly trigger (`patronus autoupdate run`, as cron does): have the **same
configuration** (settings, routing and rules, the saved firewall rule), be on the old (X) or the new (Y) version **complete** (`qcheck` clean, one package
database entry, no `-MERGING-` directory), healthy; and the next `patronus autoupdate run --now` must work (Y installed).

Cuts are anchored to the update engine's own journal (`phase:preparing|installing|verifying|world`), to a line of Portage's log (the ZFS merge of the `@world`
update) or to the moment of the reboot command (shutdown, firmware, boot loader, kernel, first boot).

## Pieces

| file | what |
|---|---|
| `lossy_nbd.py`, `pcvm.py` | the lossy disk, the VM, ssh, the LAN tap |
| `prep_combo.sh`, `mkbase.py`, `mkbase3.py`, `reinstall_x.py`, `mklayer.py` | from an installed disk to the baselines: X installed with real Portage, settings, mirrors, binary-package key, `@world` updated (base3) |
| `make_payloads.sh`, `build-payload.sh`, `build_binpkg.py`, `mk_overlays.sh`, `serve_new.sh` | the two packages the test updates between (X installed, Y offered), signed with a test key, from the branch build |
| `campaign.py COMBO N [--world] [--only SEGMENTS]` | N cuts, `summary.json` and `cut-NN.json` per cut |
| `refresh.sh`, `full_combo.sh`, `run_combo.sh`, `collect.py` | by hand: bring the four baselines and packages to a new engine build; the whole proof of one combo (32 cuts, three bad versions); the numbers (`python3 -I collect.py OUT --json proof.json`) |
| `make_bad_payload.sh`, `scenarios.py` | a version that never boots / boots without network / fails its own self-test |
| `nightly.sh`, `nightly-box.sh`, `nightly-mirrors.sh`, `Dockerfile` | the small nightly version (`.forgejo/workflows/powercut-nightly.yml`) |

## What the hand campaign found (all fixed, in `autoupdate.rs`)

Each of these was found by a cut or a bad version, not by reading the code: a power cut blamed the version (so the next update refused it);
after a cut during the merge on XFS the services stayed broken until the hourly trigger (boot-time recovery); a cut in the `@world` update left the other
packages half done and the next run said "up to date" (the run is finished now); a rollback through Portage made the next update overwrite the owner's edited
`/etc/patronus/patronus.toml` (kept files first); a rollback left `patronus-web` stopped and systemd with the unit files of the version just taken back
(services of the old version are started, systemd reads the files again, also at boot); a start-up confirmation that called one healthy measurement
"confirmed" while the WAN port went down 20 s later (the measurements must stay good 90 s); a cut in the middle of the `git` sync broke the overlay checkout
for good (put aside and fetched again); OpenRC showed the one-shot confirmation job as "crashed" (plain background job, no pidfile).

## Limits (honest)

* The mirrors are the test's own: no published package contains the safe-swap engine yet, so X (installed) and Y (offered) are built from the tree under test.
  The baseline image, Portage, the tree, the init system and the file systems are the real, published ones.
* A cut loses the disk's volatile cache; it does not model a disk that lies about FLUSH, or bit rot.
* The VM has no hardware watchdog; the trial watchdog of a hung boot is software (sysrq reboot).
* The cuts are anchored to the engine's phases and Portage's log, so the same update is cut at many points, but it is one update (X to Y, a one-byte
  difference in `patronus-web`): no store (database) migration runs in it, and a cut in the middle of a migration is not tested here.
* The new version that "never boots" is a hang of the boot apply (and a WAN port that goes down), not a kernel or boot-loader fault; the machine comes back
  because of the trial watchdog (a sysrq reboot). A kernel that does not start, or a hang before the first userspace unit, needs a hardware watchdog or the
  boot loader's fallback entry, which this does not test.
* A busy host starves the guests (soft lockups, a QEMU the host killed): the harness takes a restart it did not plan for one more power cut and goes on;
  `extra_unplanned_restarts` in `collect.py` counts them.
* One machine, no HA pair.
