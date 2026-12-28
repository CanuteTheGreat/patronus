# habench lab: two router VMs (the CURRENT product), a slow fake modem, a far side, four client stacks

Runs on one KVM host (rw-man-06) in a private network namespace; every VM is a `system.slice` unit (the host caps ssh sessions at 2 GB).
`sync.sh` copies this directory to the work dir named in `~/.habench.path` on the host. `mkbase.sh BINDIR` makes the ONE base image there (see "The base image"). `labctl.sh` is the only interface:

    up [--no-ha] [--no-clients] [--fresh]   namespace, modem, far side, VMs from copy-on-write overlays of img/base.qcow2, member by member configured (HA v2 on), clients (alpha owner)
                                            HA_MODE=v1 labctl.sh up = the OLD failover (ha.v2 off), only for the bench controls
    down | reset | status                   status = JSON: vms, ha (MASTER/BACKUP per member), owner, shared_ll, own_ll
    vm start|kill|pause|resume|crash|powerdown|reboot|alive|state a|b      link down|up a|b lan|wan|sync      netem a|b lan|wan|sync loss=PCT delay=MS|clear
    partition on|off      guest a|b diskfull|rofs on|off | clock +S|-S | exec CMD...      update a|b      ha enable|handoff|handback
    modem silent on|off | nak | resetleases | delay4 S | delay6 S | ra A B       (modem.py, knobs in lab.env / modem.ctl; shared with the E2 lane)
    owner start DIR | stop      client list|exec NAME CMD...|view NAME|restart NAME

Clients: `cl_k` kernel RA, `cl_nd` real systemd-networkd (own udev + dbus in a private mount namespace), `cl_nm` real NetworkManager in a container,
`cl_nmra` libndp-style emulation (`nmra.py`). `cl_and` (Android) and `cl_win` (Windows) are missing: no image exists off the colo; they are not built here.
## The base image (nothing hand-made)
`mkbase.sh BINDIR` (BINDIR = patronus-cli and patronus-web built from the commit under test) does, on the KVM host, in one vmtest scenario (`tools/vmtest/scenarios/habench_base.py`):
the published OpenRC image (GitHub release `daily`, sha256 from its `.sha256` file, recorded in `img/base.info`) is installed unattended (the recipe of every vmtest lane); radvd, the one HA
dependency the image does not carry, comes from the Gentoo binhost; the package of the commit under test (`mkpkg.sh`: its binaries + its own `gentoo/net-firewall/patronus/files`)
is merged through the image's own ebuild template (USE=ha, the way an update reaches an installed router); the Portage tree used for that is deleted again. The scenario ends with a start test
(boots again, keepalived/radvd/conntrackd present, `patronus ha-gate`/`ha-identity` exist, web login page answers). Result: `img/base.qcow2` (+ `lab/labkey`, the root key the image accepts).
A new commit under test = a new `mkbase.sh` run (about 20 min), never an edit of a running member. Members are overlays of it (`mk_overlay`); a member's first contact is the image's own LAN address
(10.77.0.1, lab.env FIRST_CONTACT_IP) until `prep_member` has given it its lab name, addresses, virtual IPs, router advertisements and the `ha.*` settings (`mkspec.py`).
NIC order of a member: wan (0x1, enp0s1), lan (0x2, enp0s2), sync (0x3, enp0s3).
Not in git and not needed: images, keys (both are made by mkbase.sh / far.sh), the tools image `habench-tools:1` (built from Dockerfile.tools, `wg` is copied out of it).
