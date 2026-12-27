# What only real devices can show, and the shortest test for each

The bench (QEMU routers, a fake modem, Linux client stacks) cannot answer these. Each line names what the bench misses and the smallest test that settles it.
All tests are measured at the CLIENT, as in `probe.py`; "handoff" = `maintenance on` on the owner, "pull" = unplug the owner's power. Each needs the owner's approval for the house; none is run by this lane.

| # | Only a real device shows | Why the bench cannot | Shortest test |
|---|---|---|---|
| 1 | The real provider modem: lease binding after a link flap, NAK behaviour, RA interval, whether it accepts an adopted lease (design step 10) | the fake modem imitates the captured timing, not the policy | alpha only, no HA: one controlled WAN bounce with a static adopt + confirm; capture on the modem side (`tcpdump` on the bridge port); ~15 min in a quiet window |
| 2 | Phone Wi-Fi power save (ARP/NS offload while the screen is off) | no radio, no real sleep logic | phone idle in a pocket 30 min on Wi-Fi, handoff, then open a page: success + time to first byte; repeat 3x |
| 3 | iOS and macOS RA / NUD / captive-probe handling | cannot be run in the lab | iPhone and Mac ping a v6 and a v4 host during 3 handoffs; Mac `netstat -rn -f inet6` + `ndp -an` before and after (must be identical) |
| 4 | Android IpClient "provisioning lost" on a gateway change; real Wi-Fi stack | the emulator has the Linux stack but not the Wi-Fi driver or power logic | a phone on Wi-Fi + `adb logcat -s IpClient`; 3 handoffs; no "provisioning lost", `ip -6 route` the same |
| 5 | Windows default-router list, neighbour cache, temporary addresses | no Windows image in the lab (the Windows CI VM is on the colo, off limits) | a laptop: `Get-NetRoute -AddressFamily IPv6`, `Get-NetNeighbor` before/after 3 handoffs, `ping -t` to a v4 and a v6 host |
| 6 | IoT stacks (lwIP/ESP32, Chromecast, smart plugs, Home Assistant hub, TV stick) | vendor firmware quirks (5 min ARP cache, no v6, own DHCP) | one device of each kind polled every 1 s (ping or its own API) across 3 handoffs and 1 pull |
| 7 | More than one SSID/AP and the L2 differences between them (multicast conversion, client isolation, roaming) | the lab has one flat bridge | a client on each AP of the house, same ping set, 3 handoffs |
| 8 | A real switch: MAC learning timers, port security / MAC moves, IGMP/MLD snooping for VRRP's 224.0.0.18, storm control | a Linux bridge learns instantly and forwards everything | handoff with the cloned MAC moving from owner to standby port: the first frame after it must arrive; count `show mac address-table` flaps |
| 9 | Hours-old client state (RAs and neighbours that are many hours old) | the lab clients start minutes before a fault | leave the 6 client kinds up for 6 h without touching them, then one handoff; compare `ip -6 route`/neighbours before/after |
| 10 | Real NIC and driver behaviour with a changed MAC (ixgbe, igc, r8169), offloads, link-up time | virtio ignores all of it | on the real box: `ip link set dev X address ...` + link bounce 20x, time from carrier to first forwarded packet |
| 11 | A real power cut: file system and ZFS/SQLite after a hard cut, BIOS/UEFI boot time, watchdog | `kill -9` of qemu is not a cut of power | pull the owner's power 5x at random moments of a config write; the box boots, the store opens, the standby owned in time |
| 12 | The ISP's IPv6 over days (DHCPv6-PD renew, route retention on the first link-local) | the fake modem has no history | 72 h with one planned handoff every 12 h, `probe.py` on a house client |

Bench note: for the NetworkManager client the DHCP probe does NOT run `nmcli con up` every 10 s (that re-activates the connection and flaps v4+v6 for ~3 s each time, found Dec 27 2026 - a bench artifact). NM renews on its own T1 timer; the probe only measures a fresh DISCOVER/OFFER with a private chaddr.
