# Where a setting lives

Owner rule (2026-12-23): the config file is bare bones; everything that can be is in the database. Files are for what the
router needs **before** its database opens (which port, which user, where the database is), and for the way back in when the
database is damaged.

## In the database (`system_config`, registry in `patronus-config/src/settings.rs`)

| key | default | page / API |
|---|---|---|
| `web.listen`, `web.https_port`, `web.http_redirect_port`, `web.extra_https_ports`, `web.tls_cert`, `web.tls_key` | built-in (443, 80) | System page, `/api/system/web` (checks the combination, moves the anti-lockout rule) |
| `update.channel`, `update.overlay_uri`, `update.binhost_uri`, `update.repo_location` | stable, project overlay | Updates card, `/api/system/updates/channel` |
| `auth.admin_groups` (never empty), `auth.operator_groups`, `auth.readonly_groups`, `auth.allow_root`, `auth.legacy_local_login` | `patronus-admin,wheel`, none, none, false, true | `/api/system/settings` |
| `ui.default` | old UI | `/api/system/settings` |

`GET /api/system/settings` lists them with value, default, source (`database` or `default`), who changed it last and when.
`GET /api/system/settings/<key>/history` shows every change (who, when, old and new value, source `api`/`import`/`revert`, the newest
100 per key). `POST /api/system/settings/<key>/revert {"id": N}` puts the key back to what it was before change N (not set = the default).
Edits need an administrator, take a configuration snapshot first and write an audit entry. Validation is the registry's
(`auth.admin_groups` refuses an empty list). Backups, config export/import and GitOps carry the values and the history
(`setting_history` is part of the export).

## In the files (stay)

* `patronus.toml`: `[network]` / `[firstboot]` (first-boot seed, applied once, the store owns it afterwards), `[provisioning]` (zero-touch fetch before
  anything exists), `[gitops]` (the repository that rewrites the store; its address must not live inside what it overwrites).
* Unit environment (`embedded.env`, `/etc/conf.d/patronus`, systemd drop-ins): database path, TLS dir, the user to run as,
  boot retries, `PATRONUS_*_PORT` unit defaults (below the database), paths and test seams. Secrets (first-run code, initial password,
  PPPoE password, GitOps password) stay in these protected files, never in a plain database column.
* Generated, never an input: `ha-fence.conf`, `ha-fence.site`, `syslogd-remote.conf`, `/etc/rsyslog.d/50-patronus.conf` (rendered from the
  store by the appliers), `ap.env` / `device.env` / `boot-guard.conf` (embedded tier: the boot scripts read them before the web service exists).

The full list with file:line of every reader is in the run's `inventory.md`.

## Upgrade, the one-time import

1. The package's configuration merge (`patronus-cli config merge`, run by the ebuild's `pkg_postinst`) first copies the old files' values
   into the database (`import_all`), then merges. If the database exists but cannot be opened or written, the merge leaves the files exactly as they are.
2. A start without that step does the same import (`ensure_imported`) the first time `[web]`/`[update]`/sign-in settings are read.
3. A key that already has a value in the database is never overwritten. Each group is marked (`settings.imported.<group>`), a later edit
   of the file does nothing. The old keys stay in the file (rollback to the previous version still reads them) and are ignored with one
   log line per start; `[system]`, `[firewall]`, `[dns]`, `[dhcp]`, `[vpn.*]`, `[monitoring]`, `[logging]` were never read by any version and are removed
   from the shipped file (one line "not used by this version").
4. Rollback to the previous release: the old binary reads the same `web.*` / `update.*` rows and the same files (it ignores the new
   tables and keys). Values changed on the new version's pages after the upgrade (`auth.*`, `ui.default`) are not seen by the old binary.

## A damaged or empty database

The web service resolves its settings in this order: database, the last-good snapshot (`last-good-settings.json`, 0600, next to the
database, rewritten after every change and at start), the old file, the built-in defaults. The sign-in groups never end up empty:
the strict built-in `patronus-admin, wheel` apply, so the box can always be reached to repair it. The anti-lockout rule follows the
effective web ports on every render.
