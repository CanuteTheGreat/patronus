# IPv6 allow (SY-038)

Claim C2860. pfSense: System > Advanced > Networking > "Allow IPv6". Patronus: setting `firewall.ipv6_allow`
(default on), API `GET|PUT /api/firewall/ipv6` with `{"enabled": bool}`, code `crates/patronus-firewall/src/ipv6.rs`,
installed-system test `tools/vmtest/scenarios/installed_ipv6_allow.py`.

* **Off**: own table `inet patronus_v6` at priority -30 drops every IPv6 packet that is not loopback in input, forward and
  output. The table is part of the same atomic nft transaction as the main ruleset (also in the lockdown set at boot), so it
  survives every re-apply and IPv4 is never matched or reloaded: open IPv4 sessions, including the admin's, keep flowing.
* **On**: the same transaction removes the table; the rules decide again.
* **The admin who switches it off**: a request that arrives over IPv6 is refused with HTTP 409 and a sentence
  (it would cut the admin's own session). Switch it off over IPv4 or from the console. Switching on is always allowed.
* The router does not use IPv6 for anything while it is off (neighbour discovery, DHCPv6 and RA are dropped too), as with pfSense.
