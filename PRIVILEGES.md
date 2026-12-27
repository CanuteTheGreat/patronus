# PRIVILEGES

Least privilege is the default here. Anything that runs as root, keeps broad
capabilities or a broad token must be named below, with the reason and what
limits it. CI (`ci/privgate.py`, workflow `privgate`) refuses a new or changed
unit, init script, ebuild, Dockerfile, compose file, sudo rule or workflow token
that is not named.

Line format (fields separated by `|`):

    - path-or-glob | justified | why it needs this | what limits it
    - path-or-glob | open      | why it is like this today | owner or lane

`justified` needs both a reason and a real limit. `open` is an existing gap, listed
honestly, not approved; it never covers a file added later or a new kind of
privilege on an existing file. Audit of 2026-12-22 (lane least-privilege-20261222).

## Entries

- .forgejo/workflows/build-ci-base.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/coverage-check.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/deploy-site.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/embedded-aarch64.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/embedded-boot-logs-proof.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/embedded-images-nightly.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/embedded-router-guards.yml | open | job container is privileged / mounts the runtime socket / host namespace; no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/iso-guard.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/kernel-track.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/live-iso-nightly.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/live-iso-server-openrc-aarch64.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/live-iso-server-openrc-x86_64.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/live-iso-server-systemd-aarch64.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/live-iso-server-systemd-x86_64.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/live-iso.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/nightly-firewall-traffic-test.yml | open | job container is privileged / mounts the runtime socket / host namespace; no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/nightly-realistic-installer-test.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/nightly-test-depth.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/overlay-sync.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/payload-nightly.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/release.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/rust-ci.yml | open | job container is privileged / mounts the runtime socket / host namespace; no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/update-check.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/upgrade-path.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/vmtest.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- .forgejo/workflows/windows-check.yml | open | no top-level permissions: block (default token scope) (existing, not yet narrowed) | lane: least-privilege-20261222
- Dockerfile.ci-base | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/Dockerfile.builder | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/hostapd/hostapd.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/chronyd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/patronus-apply | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/patronus-applyd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/patronus-board | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/patronus-etph | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/patronus-klogd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/patronus-syslogd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/patronus-web | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-openrc/etc/init.d/sshd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/chronyd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-apply.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-applyd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-etph.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-klogd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-network.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-restart.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-sshd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-syslogd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/overlay-systemd/etc/systemd/system/patronus-web.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/tests/boot-resilience/fixture/gate-fixture.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-aarch64/ax1800/tests/wdog/fakewdt.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/boot-logs.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/boot-logs.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/health.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/health.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/motd.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/motd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/rustinion-agent.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/rustinion-agent.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/dropbear | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-apply | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-applyd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-board | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-etph | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-klogd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-ntpd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-syslogd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-web | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-openrc/etc/init.d/patronus-wifi-follow | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-apply.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-applyd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-dropbear.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-etph.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-klogd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-network.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-ntpd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-syslogd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-web.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-mips/slate/overlay-systemd/etc/systemd/system/patronus-wifi-follow.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/ha-lab/e2-wan/Dockerfile | justified[root] | the E2 WAN lab builds network namespaces, veth pairs, nftables rules and conntrack/conntrackd state inside the container and runs tcpdump and dhcpcd there, which needs root with CAP_NET_ADMIN, CAP_NET_RAW and CAP_SYS_ADMIN (a USER line cannot work: namespace and nft setup fail without root) | CI-only lab image, never shipped or deployed; run.sh starts it with --rm and only those three capabilities (not --privileged; AppArmor and systempaths are relaxed so nft and /proc/sys work in the namespaces), the harness mounted read-only, no product tree and no secrets inside, on ephemeral runner hosts
- ci/netlab/gentoo-lan.Dockerfile | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/netlab/netlab-base.Dockerfile | justified[root] | netlab shards create network namespaces, veth pairs and nftables rules inside the container, which needs root/CAP_NET_ADMIN; the image only pre-installs what netlab-deps.sh installs | CI-only sibling container image, never shipped or deployed; runs on ephemeral runner hosts, tag is the hash of the Dockerfile + netlab-deps.sh
- ci/ui2-net-lab/Dockerfile | justified[root] | the Network e2e starts dnsmasq/unbound and applies nftables/iproute2 config inside the container (no init, binds ports 53/67, needs CAP_NET_ADMIN), which needs root | CI-only lab image for the web UI Network e2e, never shipped or deployed; runs on ephemeral runner hosts
- docker-compose.ha.yml | open | compose service user is root (existing, not yet narrowed) | lane: least-privilege-20261222
- docker-compose.monitoring.yml | open | bind mounts a broad host path: /proc; bind mounts a broad host path: /sys (existing, not yet narrowed) | lane: least-privilege-20261222
- docker-compose.yml | open | cap_add ALL; cap_add NET_ADMIN; cap_add NET_RAW (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/catalyst/fsscript-livecd.sh | open | script installs a passwordless sudo rule (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/docker/Dockerfile.iso-builder | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/Dockerfile.private | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/Dockerfile.profile | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/Dockerfile.rootfs | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/Dockerfile.tools | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/etc/init.d/live-forensic | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/etc/init.d/live-installer | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/etc/init.d/live-netfix | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/etc/init.d/live-persist | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/etc/init.d/live-product | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/etc/init.d/live-serial | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/etc/init.d/zram-swap | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/lib/systemd/system/live-forensic.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/lib/systemd/system/live-installer.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/lib/systemd/system/live-netfix.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/lib/systemd/system/live-persist.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/lib/systemd/system/live-product.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/lib/systemd/system/live-serial.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/lib/systemd/system/zram-swap.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/share/live-installer/test-machine/horcrux-test-watchdog.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/common/overlay/usr/share/live-installer/test-machine/horcrux-test-watchdog.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/project/Dockerfile.app | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/live-iso/project/overlay/usr/lib/systemd/system/patronus-qga.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus-motd/files/motd.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus-motd/files/motd.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus-motd/files/net/live-netfix.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus-motd/files/net/live-netfix.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-autoupdate.service | justified | the automatic update must run emerge and quickpkg (they write /usr, /etc, /var and /boot and drop to the portage user inside user/mount/net sandboxes), `patronus-be snapshot` (zfs, mounts /boot), ping of the gateway (CAP_NET_RAW) and restarts of the Patronus services, so it runs as root; NoNewPrivileges and ProtectSystem cannot be set because Portage's ebuild phases and the package merge itself need to write the system | a oneshot with no listening socket (RestrictAddressFamilies has no AF_PACKET), CapabilityBoundingSet is the list in the unit (no SYS_MODULE, SYS_BOOT, SYS_RAWIO, SYS_TIME, MAC_ADMIN, BPF), PrivateTmp, ProtectHome, ProtectKernelModules, ProtectControlGroups, LockPersonality; it does nothing unless the update policy is not None, the time is inside the window, once per night, and it never reboots
- gentoo/net-firewall/patronus/files/patronus-autoupdate.initd | justified | OpenRC has no User= for a one-shot run of emerge/zfs/quickpkg, which need root (see the systemd unit above for the list); this script is the manual twin of the hourly cron job | no daemon stays running (start() runs `patronus autoupdate run` once), not added to any runlevel, the program does nothing unless the update policy is not None and it is the device's night, never reboots
- gentoo/net-firewall/patronus/files/patronus-autoupdate.cron | justified | the hourly trigger on OpenRC runs as root for the same reason as the unit (emerge, quickpkg, zfs, service restarts) | only starts `patronus autoupdate run` under nice/ionice; the program itself returns at once when the policy is None, outside the window or after tonight's attempt; no network contact in those cases
- gentoo/net-firewall/patronus/files/patronus-applyd.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-applyd.service | open | systemd service runs as root (root) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-daemon.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-daemon@.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-dhcpc.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-dhcpc@.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-firewall.service | open | systemd service runs as root (root) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-gitops.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-gitops.service | open | systemd service runs as root (root) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-ha-fence.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-ha-fence.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-hostapd.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-hostapd@.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-nic-names.service | open | systemd service runs as root (root) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-pppoe.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-pppoe@.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-services.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-services.service | open | systemd service runs as root (root) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-wifi-chan.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-wifi-chan@.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-wifi-events.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-wifi-events@.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-wpa.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-wpa@.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-ztp.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-firewall/patronus/files/patronus-ztp.service | open | systemd service runs as root (root) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-misc/etphonehome-bin/files/etphonehome.initd | open | OpenRC service runs as root (no command_user) (existing, not yet narrowed) | lane: least-privilege-20261222
- gentoo/net-misc/etphonehome-bin/files/etphonehome.service | open | systemd service runs as root (no User=) (existing, not yet narrowed) | lane: least-privilege-20261222
- site/Dockerfile | open | container image runs as root (no USER in final stage) (existing, not yet narrowed) | lane: least-privilege-20261222
- ci/embedded-common/update.initd | justified | the small routers' updater writes the next system image (patronus-flash sysupgrade: UBI volumes / staged kernel+root in /data) and may restart the router, which only root can do | acts only inside the owner's update window and only under policy In-series/All (policy None, the default, makes no network request at all); one GET-only index host; installs only an image whose index entry and image carry the pinned release key's gpgv signature, whose size and sha256 match, that patronus-flash check accepts; the board's own guard (U-Boot trial / patronus-guard) puts the old image back
- ci/embedded-common/update.service | justified | same as update.initd: the systemd form of the updater needs root to write the next system image and restart the router | same limits as update.initd: owner's window, policy None = no request, signed index + signed image + size/sha256, board guard reverts a bad image
- ci/ha-lab/e2-wan/Dockerfile | justified[root] | the E2 lab builds network namespaces, veth pairs and nftables/conntrackd/dhcpcd state inside the container, which needs root with CAP_NET_ADMIN/NET_RAW/SYS_ADMIN (run.sh adds them to the container) | lab-only image built and run by hand by ci/ha-lab/e2-wan/run.sh, not wired into any workflow, never shipped or deployed
