# ci/embedded-openwrt: the embedded tier's kernel tracks its LTS line

The GL-AX1800 / GL-AR750S images boot **OpenWrt's kernel byte for byte** (no Patronus kernel patches: the Wi-Fi/board fixes
are userland and rebuilt modules). OpenWrt's release branch lags kernel.org's LTS point releases, so the kernel (and the kmods
that must match its vermagic) is rebuilt from the pinned OpenWrt tag with **only the kernel version and tarball hash changed**.

| file | role |
|---|---|
| `kernel.pin` | `OWRT_TAG`, `KERNEL_LINE` (the LTS line; configuration, not code), `KERNEL_PATCH`, `KERNEL_SHA256` |
| `kernel-track.sh` | `--print` / `--check` (red when the pin lags kernel.org by more than `MAX_LAG_DAYS`, default 3) / `--bump` (rewrites the two pin lines) |
| `build-owrt.sh <ax1800\|virt\|slate> <out>` | builds OpenWrt from the tag with the pinned kernel in a throwaway debian:trixie container on an x86_64 host; output: images, kmod apks, SDK |
| `kmods-*.list` | the kmod packages each target's image needs (the `kmods.pin` closure) |
| `patches/<line>.<patch>/` | OpenWrt patches refreshed for exactly that kernel (stable moved a context the tag did not know) |
| `tests/run.sh` | host tests of the tracker (CI, no network) |
| `tests/prep-check.sh` | container test: prepares the pinned tree per target (`PREP_ONLY=1`) and proves every kernel patch applies (`patch-survey.sh`), minutes instead of a 1-2 h build; run it first when a bump fails |

## Chain (automatic, daily)
Detection is the CI workflow `.forgejo/workflows/kernel-track.yml` (daily 09:23 UTC plus every push to this directory): it runs the tracker tests and
`kernel-track.sh --check`, red = the pin lags kernel.org by more than 3 days (**LAG**) or a recent OpenWrt release carries a newer LTS line (**LINE-BEHIND**;
`LINE-GAP` is the green "no OpenWrt release carries it yet" state, see `kernel.pin` "What current means").

The remedy is the project's **`kernel-track` job**: a daily ctg-job on the agent host (`ctg-job@kernel-track`, it replaced the old `kernel-track` cron) that runs `kernel-track.sh --bump` and, when kernel.org has a newer patch, queues one work item for the agent work queue. The work item does:
1. `kernel-track.sh --bump` on a fresh clone; no output = current = stop. Otherwise branch `kernel-bump-<ver>`.
2. `tests/prep-check.sh ax1800 virt slate` in a debian:trixie container on an rw-man x86_64 host (minutes; shows every OpenWrt kernel patch that no longer
   applies), then `build-owrt.sh` for the three targets (one container per target, rw-man hosts, never on the agent host itself).
3. Wi-Fi kmods in the ax1800 build tree (`wifi-kmods/build-kmods.sh`), `publish-pins.py --version <kver>-1 ...` (Forgejo generic packages + all pins), trial assemble.
4. Push the branch, Forgejo CI green (embedded-aarch64 + embedded-router-guards gates: QEMU virt, rollback, nandsim), `ff-merge-when-green.sh`, delete the branch. No PR.
5. Per-unit signed AP images from the merged sha, then **flash promptly, no fixed time window**: every kernel bump is a security update (owner: "they likely have
   security fixes"), so it is not parked for a night window. One AP at a time, the other AP keeps serving, the rollback armed (`patronus-flash`, the guard reverts by itself),
   a full post-flash check (DHCP/gateway/DNS on every BSS and both bands, a real power-save phone, no firmware assert, again after an AP restart) before the next unit.
   Order: the lower-addressed AP (.10) first, .11 only after .10 has been clean for 30 minutes. (The Slate is separate, see below.)
kingscross (the house router VM) installs and boots its own kernel through its own kernel job; it needs nothing from this chain.

## When a patch no longer applies
`build-owrt.sh` stops in `toolchain/kernel-headers` with `Patch failed! Please fix .../backport-6.12/NNN-...patch`. Take the failing
hunk's reject (`<build_dir>/linux-<ver>/**/*.rej`), adapt the patch to the new context (keep the upstream change, never drop
the patch), save it as `patches/<line>.<patch>/<same name>`; the next build overlays it. 6.12.118 needed `623-v6.18-pppoe-remove-rwlock-usage.patch`
(stable changed `__delete_item()`/`delete_item()` to take the socket).

## Not covered
The Slate (GL-AR750S) keeps OpenWrt's kernel in NOR; moving it needs a flash whose rollback is proven (docs/embedded-routers.md,
"Kernel tracking"). Its image is built (`slate`) but not flashed by this chain (owner order: the Slate is flashed FIRST, separately, only with written recovery steps).
