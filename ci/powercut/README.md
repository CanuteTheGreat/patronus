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
| `make_bad_payload.sh`, `scenarios.py` | a version that never boots / boots without network / fails its own self-test |
| `nightly.sh`, `nightly-box.sh`, `nightly-mirrors.sh`, `Dockerfile` | the small nightly version (`.forgejo/workflows/powercut-nightly.yml`) |

## Limits (honest)

* The mirrors are the test's own: no published package contains the safe-swap engine yet, so X (installed) and Y (offered) are built from the tree under test.
  The baseline image, Portage, the tree, the init system and the file systems are the real, published ones.
* A cut loses the disk's volatile cache; it does not model a disk that lies about FLUSH, or bit rot.
* The VM has no hardware watchdog; the trial watchdog of a hung boot is software (sysrq reboot).
