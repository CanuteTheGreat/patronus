# UI v2, System section (lane F): where every old function went

The old `/system` page was 5,483 px of 18 forms. In UI v2 (`ui_v2` switch on) it is the **System** rail item with the tabs below. With the switch off every old page is served unchanged. Each v2 page is drawn by the server frame (`src/ui2/lanes/f_system.rs`) and filled by a script (`ui2/js/sys-*.js`) that reads the existing `/api/*`.

| Old place | New place |
|---|---|
| `/system` Uptime, Disk, Memory, Patronus tiles | System > General > "What it runs on" |
| `/system` General (hostname, domain, time zone) | System > General > "This router" |
| `/system` Services | System > General > Services (start, stop, restart, and a link to the service's log) |
| `/system` Events and notifications, Notification channels | System > General > Events and notifications (channels; "Send a test" asks first) |
| `/system` Packet steering | System > General > Tuning |
| `/system` About, Not available on this device | System > General > About |
| `/system` Updates (Portage), Online update check | System > Updates (check, what a check found, install Patronus, update everything, channel, mirrors, live job log) |
| `/system` Configuration files after an update | System > Updates > Configuration files after an update |
| `/system` Firmware, Boot rollback | System > Updates > Firmware (only where `/api/system/firmware` says it is available) |
| `/system` Configuration history | System > Backups & history > History (readable difference, go back) |
| `/system` Configuration backups | System > Backups & history > Backup files (make, download, compare, restore, delete) and "Restore from a file" |
| `/system` Remote backups | System > Backups & history > Remote copies |
| `/system` Web accounts, Groups and privileges | System > Users & access > Accounts, Groups |
| `/system` Your account, Two-factor login (TOTP) | System > Users & access > Your account (any role turns on its own two-factor sign-in and changes its own password) |
| `/system` External login (RADIUS), API keys | System > Users & access > External login, API keys |
| `/system` SSH server | System > Users & access > SSH |
| `/system` Web UI addresses and ports | System > Users & access > Web interface (and its certificate files under System > Certificates) |
| `/system` Packet capture, `/diagnostics` | System > Diagnostics (Can it reach?, Ping & trace, DNS lookup, Packet capture with .pcap, Speed test, Tables, This router) |
| `/activity` | System > Diagnostics > This router |
| `/logs` | System > Logs (System, Events, links to Firewall log and Intrusion detection) |
| `/svc/ids` | System > Intrusion detection |
| `/ha` | System > High availability |
| `/packages` | System > Packages |
| `/system` Power (reboot, shut down, factory reset) | System > Power |
| Certificates | System > Certificates (the web interface certificate only, until the certificate manager lands) |
| `/system` Hardware settings, embedded `/device` | Embedded tiers do not build `ui-v2`; they keep their old pages |

Connections (the states table) stay under Firewall (lane B).

## What the v2 pages do not have, and say so

- No update that installs itself on a schedule and rolls back: an update installs only when someone presses the button. The page says it.
- No certificate manager or ACME yet: the Certificates page shows the web interface certificate and nothing it cannot read.
- Restoring a remote copy: the target is listed and runs on its schedule, but there is no browse-and-restore from it; fetch the file and use "Restore from a file".
- `/api/staged` and `/api/system/generations` do not exist in this tree, so a save applies at once and the toast says so.

## Backend added (all in `f_system.rs`)

- `GET /api/v1/ui/system/facts`, `GET /api/v1/ui/system/web-cert`
- `GET /api/v1/ui/system/diff/{revision/:id,backup/:name}`, `POST /api/v1/ui/system/diff/upload`: "what would change", in words, with secrets hidden.
- `POST /api/v1/ui/system/capture.pcap`: the capture as a file Wireshark opens.
