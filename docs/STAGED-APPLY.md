# Staged apply and firewall truth (lane B, backend)

API shapes for the UI: the agent-run file `api-staged.md` (kept in the repo's design notes by the UI lanes). This page is how it works and what is proven.

## Staged apply
1. A page sends its normal firewall call with `X-Stage: 1`. `stage_layer` (routes/api/staged.rs) stores method, path and body in `staged_changes` (migration 0125, not configuration) for the signed-in person and answers 202.
2. `POST /api/staged/review` replays the set against a **scratch store** (`state::staged::shadow_run`): a second `AppState` on an in-memory copy of the configuration, a no-op firewall applier and the `patronus_core::dryrun` scope, which switches off every applier (`DryGuard`, also around the appliers `RemoteApplier` hands out), every `nft` call that is not a listing, and the applyd broker. The difference is `gendiff` of the two documents plus a unified text diff; a conflict is another person's change to the same `(table, key)` rows since the item was staged.
3. `POST /api/staged/apply`: refuse without a running applyd; snapshot; **`arm_pending` before the first change** (the deadline and the way back are in the store before anything moves); replay every item through the real router with the caller's cookie inside one `BATCH` scope (all managers' snapshots collapse into one generation) and the dry-run scope (nothing reaches the kernel); then one `apply_all`; `finish_armed` seals the generation and names it; the checks run and are compared with the same checks taken before; a check that passed before and fails now triggers `revert_now` inside the request.
4. If the web service dies anywhere after step 3's arming, the store holds `pending`; `patronus applyd`'s timer reverts at the deadline and the boot (`resolve_pending_at_boot`) resolves it before the web UI starts.

"Could this cut my connection?" (`state::staged::risk`) uses the session's real path: the connection's peer address, `ip route get`, the VPN device kinds, and the live trace of that flow; the rule that decides it today is named, and deleting, editing or disabling it is a `yes`. Only firewall calls can be staged (`is_stageable`); other areas need their own dry-run proof first.

Debug builds only: `PATRONUS_STAGED_FAILPOINT=mid_replay|before_apply|after_apply|after_arm` aborts the web service at that point (netlab proves the timer recovers).

## Firewall truth
- Counters: `render_filter_rule` adds `counter` and the `#r<id>` tag to rules with an id; NAT `#n<id>` / `#n<id>f`; default policy `#d-input` / `#d-forward`. `state::fwhits` samples every 5 s into `fw_hits` (cumulative, restart-safe).
- `patronus_firewall::trace` is a model of the nft engine over `nft -j list ruleset`; unknown expressions make the answer `complete:false`.
- Default-deny logging is on by default with `limit rate` (default 5/s, burst 4x); the collector keeps 400 lines/s and 20,000 lines.
- `fw_rule_expiry` (migration 0126) holds rule timers; `state::fwexpiry` removes due rules as generations named `Rule N 'name' expired`.

## Proof
`ci/netlab/lane-b-staged-lockout.sh` (8 recovered lockouts + Keep + failed check + crash cases), `lane-b-trace.sh` (36 real packets compared), `lane-b-logflood.sh`, and the router-level tests in `routes/staged_tests.rs`. `ci/netlab/bench-b-cost.sh` measures CPU, memory and loss at 0, 60 and 1,000 rules (by hand, not CI).

Netlab text listings of the router's ruleset hide the counters and tags (`nl_nft_clean` in `lib.sh`), so every other lane still asserts on a rule as written.
