# Web page and command line stay in step

Project rule (2026-12-29): whatever a person can do on the web page, he can do with the command line, and the
other way round, **where both make sense**. Names, allowed values, defaults and words come from one source. A
check on every branch is red when one side changes alone. The old gaps are listed with a priority and their
number only goes down. The same standard applies to all our projects (cli-web-parity.md in the infrastructure repo); Horcrux
has the same mechanism (`docs/FEATURE-SYNC.md` there).

## What is in `surface/`

One small file per feature, `surface/<feature>.toml` (fields and rules: `ci/parity/core.py`):

```toml
feature   = "get-api-firewall-rules"
text      = "Show the firewall rules"            # the command's help line (one source for the words)
api       = ["GET /api/firewall/rules"]
page      = ["templates/firewall.html", "ui2/js/fw-rules.js"]
command   = ["firewall rule list"]
privilege = "firewall"                           # RBAC area of the route, as in rbac.rs
status    = "both"                               # both | page-only | cli-only | api-only | none-needed
priority  = ""                                   # P1 | P2 | P3, only for an open gap
reason    = ""                                   # only for none-needed
review_by = ""                                   # only for none-needed: YYYY-MM-DD, the check is red after it
```

A feature is one method of one route of the router (`get-api-firewall-rules`, `delete-api-firewall-rules-by`), so
"list" and "delete" are separate gaps; one command that has no route (`cmd-firewall-flush`); or, for the generic
`/api/svc/:slug` routes, one service slug (`svc-igmp`, `svc-wol`, ...).

**Generated, never typed** (by `ci/feature-sync.py --write`): `api` and `privilege` (from the pinned
`route-table.txt` and `route-areas.txt`), `page` (the page sources that call the path), `text`, and `status`
(page and command present: `both`). **Written by a person:** `command` (which command does what this route
does: a link, checked), `priority`, `reason`, `review_by`.

| status | meaning |
|---|---|
| both | a page uses the route and a command does the same |
| page-only / cli-only | an **open gap**: needs `priority`; counted by the ratchet |
| api-only | no page and no command was found for the route (scripts and the API only); not counted |
| none-needed | needs no other side; a `reason` a user would accept and a `review_by` date |

## What the check does (`ci/feature-sync.py`, lint lane `feature-sync`, every branch, seconds, no build)

It reads only committed files: `crates/patronus-web/tests/golden/route-table.txt` (pinned by
`route_table_is_unchanged`), `route-areas.txt` (pinned by `route_areas_are_unchanged`),
`crates/patronus-cli/tests/golden/cli-surface.txt` (pinned by `cli_surface_is_unchanged`) and the page sources.
It is red when

1. a route or command exists and has no file (new on one side), or a file has no route or command any more;
2. a generated field differs from the code: a page began to call a route, a route lost its page, a command
   was added, renamed or removed (`command = [...]` names a command that does not exist);
3. an open gap has no priority, or the number of open gaps of a priority is above its ceiling (`surface/ratchet/<area>`, one small file per area, or the tree-wide total in `surface/RATCHET`, which the area ceilings may not exceed);
4. a `none-needed` file has no reason, no `review_by`, or the date has passed.

`python3 ci/test-feature-sync.py` is the proof: eight cases (a route alone, a command alone, a page alone,
a removed command, a new gap without a priority, the ratchet, an expired exception, both sides together, two
branches that merge without a conflict). It is in the same lane.

The old command names (`ha-sync`, `import-xml`, `autoupdate`, ...) are not features of their own: they are the
hidden names kept by `canonical()` in `crates/patronus-cli/tests/truthful.rs`, which the check reads. The rule "a
command that says done must have changed something" is that test (`truthful.txt`), not this check.

## Adding or changing a feature (the short way)

1. Add the API route, the page control **and** the command together; take allowed values and defaults from the
   shared code (patronus-config / patronus-network), not typed twice. Help words are the page's words.
2. Regenerate the pins: `UPDATE_GOLDEN=1 cargo test -p patronus-web --lib route_table route_areas` and
   `UPDATE_GOLDEN=1 cargo test -p patronus-cli --bin patronus-cli surface`.
3. `python3 ci/feature-sync.py --write`. It stops on a new feature that has only one side:
   give the other side, or `--open FEATURE=P1|P2|P3` after looking at it (a **new** gap raises the count above
   the ratchet, so it is red until the ceiling is raised on purpose with a reason in the commit), or set
   `status = "none-needed"` with `reason` and `review_by`.
4. Put the new command in `command = [...]` of the route's file and run `--write` again: the status turns to
   `both`. When gaps went down, lower your area's ceiling: `python3 ci/feature-sync.py --ratchet` (it writes only `surface/ratchet/`, so slices in different areas never conflict; the tree-wide total in `surface/RATCHET` is lowered by `--ratchet --total` when a round of work is done; a new gap in a new area needs a new area file and a higher total, on purpose).

`python3 ci/feature-sync.py --gaps` lists the open gaps by priority.

Priorities: **P1** daily work or recovery when locked out (firewall rules, NAT, interfaces, DHCP, routes,
WireGuard, accounts, API keys, web and host settings, importing another router); **P3** diagnostics, logs and
history views; **P2** the rest.

## Defaults of the forms against the commands (checked, `surface/DEFAULTS`)

For every feature that has a page and a command, the check reads the default of each option of the linked
command (clap's `[default: x]` line in `cli-surface.txt`) and the value the page form starts with (an input's
`value="x"`, the `selected` option of a select, a `checked` checkbox, in the templates and scripts) and compares
them by field name (`--lease-time` is `lease_time`). A difference is red: decide by what the shared code really
does and correct the other side. A placeholder is a hint, not a default; a name that two forms of one page fill
with different values is not compared; a default only mentioned in an option's help sentence is not a parser
default. `--write` regenerates `surface/DEFAULTS` (feature, command, option, both defaults, page file) so a
reviewer sees what was compared; a list that is out of date is only a note (so two branches that each add a default merge green), every difference is red. Forms that build their fields in
script (not as `name=` tags) are not seen: the scan only covers what it can read.

## What the scan cannot see

* The link route -> command is a decision kept in the file; the check proves that both ends exist and that
  neither changed alone, not that the command really does what the route does (the truthful test and the
  command tests do that).
* A page that builds its URL in a way the scan does not read (a variable path, a helper with another prefix)
  shows its route as `api-only` instead of page-only. 50 routes are `api-only` today; they are listed in
  `surface/` and are not counted as gaps.
* Defaults and allowed values: for a command that has an API partner, both must read the same constant
  (patronus-config). The check also compares the defaults itself (next section). Where the page reads them from
  the API (the service pages, `/api/svc/:slug`) this is the same source and needs no comparison.
* The SD-WAN dashboard (`frontend/`, GraphQL) is not part of the surface yet.

## Differences between the two sides that are known (Dec 29 audit, status 2026-12-30)

Defaults, allowed values and words that both sides use come from one constant in the shared crates
(`patronus_config`, `patronus_network`, `patronus_firewall`): the firewall rule and NAT values, interface modes,
DHCP backends and lease limits, route families and gateway monitor defaults, web account roles, API key scopes,
web UI ports. The web handlers, the page selects and the clap `value_parser`/`default_value` read them. What is
**not** one source yet:

| # | Difference | Status |
|---|---|---|
| 1 | `patronus web` (plain HTTP 0.0.0.0:8080, `FOREGROUND_ADDR`) against the service `patronus-web` (HTTPS 443, HTTP 80 redirect) | the help of `patronus web` now says so; the default is one constant; the behaviour is unchanged |
| 2-5 | `--config` (YAML) against `--db`; `daemon`, `site`, `tunnel`, `policy` | those commands are removed (they exit 2 and name the page); `--config` is only read by `web` |
| 6 | role spelling `admin` (command, store) against `"Admin"` (web JSON) | the enum is one; the web JSON spelling stays, tests pin it: open |
| 7 | update policy field `updates` / `policy`, channel `development` / `daily` | open |
| 8 | two histories on the page (System > History and Generations) | open |
| 9 | `/api/interfaces/*` and `/api/network/interfaces/*` | the old family is a dated exception in `surface/` (review 2027-06-30) |
| 10, 11, 12 | anti-lockout ports in the export, two logins (dashboard), installer `--tui`/`--disk` | open, not part of the web and command line surface |
| 13 | `import-pfsense` and `import xml --flavor pfsense`, four spellings of the update settings | the old names are hidden aliases; the update commands are open |
| new | the page's own forms still carry some defaults in the template or script (`@lan`, `86400` lease, the DHCP daemon list) | open: the page should read them from the API |

## Share with Horcrux

`ci/parity/core.py` knows nothing about Patronus (file format, judging, exceptions, ratchet); the scanners in
`ci/feature-sync.py` are Patronus-specific. The plan in the standard is to move `core.py` to
the shared infrastructure repo (`ci/cli-web-parity/`) and let Horcrux use it (it keeps its JSON files in `docs/features` until
then; the rules are the same).

## The shared rules

`ci/parity/core.py` is not ours alone: the canonical copy is `ctg-infrastructure/ci/cli-web-parity/core.py` (with its own tests). This repo
holds a byte-for-byte copy pinned by `ci/parity/CORE-SHA256`; `ci/test-core-pin.py` (in the `feature-sync` lane) is red when the copy was edited
here. To change the rules, change them in ctg-infrastructure and run `ci/cli-web-parity/sync.sh <this repo>`.
