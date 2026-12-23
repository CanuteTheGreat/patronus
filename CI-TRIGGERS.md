# CI triggers (patronus)

CI work runs **when its inputs change**, not on a clock (owner principle 2026-11-06: "if there is something to do, do it").

- ISO builds (live-iso-*) run ONCE A DAY in `live-iso-nightly.yml` (cron 30 10 * * * UTC, all variants, main HEAD; Ron 2026-12-07), never per push; the per-variant `live-iso-*.yml` are v* tag + dispatch only. See `docs/ISO-BUILDS.md`.
- Router/AP firmware and tier IMAGE builds (GL-AX1800 openrc+systemd, NOR tier) run ONCE A DAY in `embedded-images-nightly.yml` (cron 45 10 * * * UTC, main HEAD, all variants,
  queued behind the ISO nightly through the shared `patronus-nightly-heavy-sched` concurrency group), never per push. Pushes get only the cheap guards
  (`embedded-aarch64.yml` / `embedded-router-guards.yml` tooling, hwsim and router-feature jobs, `iso-guard.yml` policy checks). On demand: dispatch
  `embedded-images-nightly.yml` on a branch (input `only` = ax1800-openrc,ax1800-systemd,slate-nor): a green run on a sha is the proof an image of that sha may be rolled out.
  A red nightly blocks releases (`ci/iso-nightly-gate.sh images`) and AP rollouts, not ordinary merges. Policy test: `ci/check-image-triggers.py`.
- Other heavy workflows (nightly-*, mutation, test-depth, ...) trigger on a push to `main` with `paths:` filters naming what they build or test.
  Docs/README/site-only pushes start none of them.
- Bursts coalesce: they use a `replace:` concurrency group, so the ci-supersede-sweeper keeps every started run and only the NEWEST unstarted one.
  A started run is never cancelled by a push.
- A cron stays only where the thing it checks has no change signal (upstream package trees/base images, external services, elapsed time).
  Each such cron has a comment in its workflow saying why. Priority (not the clock) handles contention: heavy workflows are matched by file name
  in the sweeper's -20 class (ctg-infrastructure, ci-supersede-sweeper).
- File names such as `nightly-*.yml` are kept on purpose (the sweeper's priority rule matches them); they are not nightly any more.

| workflow file | name | triggers |
|---|---|---|
| `build-ci-base.yml` | Build Patronus CI base image | push main (paths: 2 filters); cron 0 6 * * 0 (safety net, see comment in file); dispatch |
| `deploy-site.yml` | Deploy Patronus site | push main (paths: 4 filters); dispatch |
| `live-iso-server-openrc-aarch64.yml` | Live ISO (server-openrc-aarch64) | push `v*` tags (release ISO); dispatch |
| `live-iso-server-openrc-x86_64.yml` | Live ISO (server-openrc-x86_64) | push `v*` tags (release ISO); dispatch |
| `live-iso-nightly.yml` | Live ISO nightly (all variants) | cron 30 10 * * * (once a day); dispatch |
| `embedded-images-nightly.yml` | Embedded images nightly (router/AP firmware + tier images) | cron 45 10 * * * (once a day); dispatch (on-demand image of one sha) |
| `embedded-aarch64.yml` | Embedded tier aarch64 (cheap guards) | push (paths: 14 filters, tooling + hwsim only); dispatch |
| `embedded-router-guards.yml` | Embedded tier (cheap guards) | push (paths: 10 filters, tooling + router feature set); dispatch |
| `iso-guard.yml` | ISO guard | push (ISO-affecting paths, all branches); dispatch |
| `live-iso.yml` | Live ISO (moved) | dispatch |
| `nightly-firewall-traffic-test.yml` | Nightly Firewall / SD-WAN Live Traffic Test | push main (paths: 7 filters); dispatch |
| `nightly-realistic-installer-test.yml` | Nightly Realistic Installer Test | push main (paths: 8 filters); dispatch |
| `upgrade-path.yml` | Patronus Full update and rollback (published image -> `emerge @world`, settings kept, failed-update rollback) | cron 37 5 * * * (once a day, schedule only); dispatch |
| `nightly-test-depth.yml` | Nightly test depth (mutation baseline, deep netlab, upgrade) | push main (paths: 7 filters); dispatch |
| `release.yml` | Release | push  tags (all paths); dispatch |
| `rust-ci.yml` | Rust CI | push main (all paths); pull_request; cron 30 22 * * 1 (safety net, see comment in file); dispatch |
| `windows-check.yml` | windows-check | dispatch |
