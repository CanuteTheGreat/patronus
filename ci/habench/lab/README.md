# habench lab: two router VMs (the CURRENT product), a slow fake modem, a far side, four client stacks

Runs on one KVM host (rw-man-06) in a private network namespace; every VM is a `system.slice` unit (the host caps ssh sessions at 2 GB).
`sync.sh` copies this directory and the r16 kit to the work dir named in `~/.habench.path` on the host. `labctl.sh` is the only interface:

    up [--no-ha] [--no-clients] [--fresh]   namespace, modem, far side, VMs from copy-on-write overlays, clients, then HA enabled with the r16 kit (alpha owner)
    down | reset | status                   status = JSON: vms, ha (MASTER/BACKUP per member), owner, shared_ll, own_ll
    vm start|kill|pause|resume|crash|powerdown|reboot|alive|state a|b      link down|up a|b lan|wan|sync      netem a|b lan|wan|sync loss=PCT delay=MS|clear
    partition on|off      guest a|b diskfull|rofs on|off | clock +S|-S | exec CMD...      update a|b      ha enable|handoff|handback
    modem silent on|off | nak | resetleases | delay4 S | delay6 S | ra A B       (modem.py, knobs in lab.env / modem.ctl; shared with the E2 lane)
    owner start DIR | stop      client list|exec NAME CMD...|view NAME|restart NAME

Clients: `cl_k` kernel RA, `cl_nd` real systemd-networkd (own udev + dbus in a private mount namespace), `cl_nm` real NetworkManager in a container,
`cl_nmra` libndp-style emulation (`nmra.py`). `cl_and` (Android) and `cl_win` (Windows) are missing: no image exists off the colo; they are not built here.
Images: base-a/base-b = r16 lab parity images (package 0.2.0_p202612212128, updated by the kit to 0.2.0_p202612261416 = main at the time). Not in git: images, keys, the qemu-ga binary.
The kit's `kx-guard-watch.sh` re-adds a bridge guard on bravo's WAN 900 s after `guard-off`: `ha enable` kills it.
