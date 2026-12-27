# Custom DHCP options (per pool)

Every DHCPv4 pool (`/dhcp`, `POST/PUT /api/dhcp/pools`) carries an `options` list. The same stored list is
rendered for both servers: dnsmasq (`dhcp-option-force=tag:pN,CODE,VALUE`) and Kea (`option-data` entries with
`csv-format: false` and hex data, `always-send`). Code: `crates/patronus-network/src/dhcp_options.rs`; stored as JSON
in `dhcp_pools.custom_options` (migration 0377), so exports, config generations and HA sync carry it.

An entry is `{name?, code?, type?, value, vendor?}`:

| name (shortcut)    | code | value                                                    |
|--------------------|------|----------------------------------------------------------|
| `tftp-server`      | 66   | host name or address                                     |
| `boot-file`        | 67   | file name                                                |
| `wins`             | 44   | one or more IPv4 addresses                               |
| `domain-search`    | 119  | domains separated by space or comma                      |
| `classless-routes` | 121  | `10.9.0.0/16 via 192.168.1.2; 0.0.0.0/0 via 192.168.1.1` |

Clients that get option 121 ignore the router option (RFC 3442): include the default route in the list.
Other codes use `code` + `type` (`ip`, `ip-list`, `string`, `hex`, `uint`/`uint32`, `uint16`, `uint8`), for
example `{"code":252,"type":"string","value":"http://wpad.lan/wpad.dat"}`. `"vendor": true` makes the entry a
sub-option (code 1-254) that is folded into option 43; option 43 can instead be set directly as `hex`.

Refused (HTTP 400, nothing saved): codes outside 1-254; codes the server or pool fields manage (1, 3, 6, 12, 15,
42, 50-61, 82, 255); a code set twice; more than 32 options; values over 255 bytes encoded; control characters
(newlines) in strings; bad addresses, numbers, hex or domain names. Values are encoded to bytes once and rendered
as hex, so nothing a user types can add a line to dnsmasq.conf or a key to the Kea JSON.

UI: the "Custom options" box of the pool form, one option per line: `NAME VALUE`, `CODE [TYPE] VALUE` or
`vendor CODE [TYPE] VALUE`.

Proof on an installed system: `tools/vmtest/scenarios/installed_dhcp_options.py` (a LAN client's `udhcpc` requests
66/67/44/119/121/252/43 and the options it received are checked), CI lane `dhcp-options` in `vmtest.yml`.
