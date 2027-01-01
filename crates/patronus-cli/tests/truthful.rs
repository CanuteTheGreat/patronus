//! No command says "done" when it did nothing.
//!
//! Every command of `patronus` is listed in `tests/golden/truthful.txt` with one kind:
//!
//!   read      only shows something (not run here)
//!   service   runs until stopped, started by the init system (not run here)
//!   removed   a command of the first prototype: it must exit 2 and say what to use instead
//!   change    it changes the store, a file or the system: it is RUN here, against a real, fresh
//!             store, and must either fail (exit code not 0) or leave a difference behind
//!             (store, files, nftables rules, addresses, routes). Success without any change is a lie.
//!
//! A command that is new (in `cli-surface.txt`, which `surface_tests.rs` pins to the real command
//! tree) but not in `truthful.txt` turns this test red; so does a `change` without an entry in
//! `SCENARIOS` below. Aliases (`ha-sync`, `import-xml`, `autoupdate`, `ap-wifi`, `wifi-chan`) are
//! run with the arguments of the command they stand for.
//!
//! The scenarios run the real binary and may write to the system, so they only run inside a
//! container (or with PATRONUS_TRUTHFUL_HOST_OK=1); CI runs the test in its build container. Outside
//! one the registry checks still run and the scenarios are skipped with a message.
//!
//! The test also runs in builds with fewer features (embedded-router-guards.yml): a command that is
//! not part of the build does not exist there and is skipped; every other one is judged the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_patronus-cli");

fn golden(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(name),
    )
    .unwrap()
}

/// Every command path (no `help` pseudo-commands) that has no sub-command.
fn leaves() -> BTreeSet<String> {
    let mut all = Vec::new();
    for l in golden("cli-surface.txt").lines() {
        if let Some(rest) = l.strip_prefix("=== patronus") {
            let p = rest.split(" hidden=").next().unwrap().trim().to_string();
            if !p.is_empty() {
                all.push(p);
            }
        }
    }
    all.iter()
        .filter(|p| !p.split(' ').any(|w| w == "help"))
        .filter(|p| !all.iter().any(|q| q.starts_with(&format!("{p} "))))
        .cloned()
        .collect()
}

fn registry() -> BTreeMap<String, String> {
    golden("truthful.txt")
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (p, k) = l
                .split_once('\t')
                .unwrap_or_else(|| panic!("bad line: {l}"));
            (p.to_string(), k.trim().to_string())
        })
        .collect()
}

/// Old name -> the command it stands for.
fn canonical(path: &str) -> String {
    for (old, new) in [
        ("ha-sync", "ha sync"),
        ("ha-fence", "ha fence"),
        ("ha-identity", "ha identity"),
        ("ha-gate", "ha gate"),
        ("ha-link", "ha link"),
        ("import-", "import "),
        ("autoupdate", "update auto"),
        ("ap-wifi", "wifi ap"),
        ("wifi-chan", "wifi channel"),
    ] {
        if let Some(rest) = path.strip_prefix(old) {
            return format!("{new}{rest}");
        }
    }
    path.to_string()
}

#[test]
fn every_command_is_classified() {
    let leaves = leaves();
    let reg = registry();
    assert!(
        leaves.len() >= 180,
        "the command tree looks too small: {}",
        leaves.len()
    );
    let missing: Vec<_> = leaves.iter().filter(|p| !reg.contains_key(*p)).collect();
    assert!(
        missing.is_empty(),
        "new command(s) without a line in crates/patronus-cli/tests/golden/truthful.txt: {missing:?}\n\
         Add one line `<command path><TAB><kind>` each, kind = read | service | change, for example\n  {}\tchange\n\
         A `change` also needs a scenario in crates/patronus-cli/tests/truthful.rs that runs it against a real \
         store and proves it changed something (or failed). (ci/check-command-registry.py says the same in seconds.)",
        missing.first().map(|s| s.as_str()).unwrap_or("ha sync gate-beat")
    );
    let gone: Vec<_> = reg.keys().filter(|p| !leaves.contains(*p)).collect();
    assert!(
        gone.is_empty(),
        "truthful.txt lists commands that do not exist: {gone:?}"
    );
    for (p, k) in &reg {
        assert!(
            ["read", "service", "removed", "change"].contains(&k.as_str()),
            "{p}: unknown kind {k}"
        );
    }
}

/// Arguments after the command path; `{DIR}` = the scratch dir, `{EXPORT}` = a configuration export
/// of another store, `{XML}` = a small pfSense file, `{UCI}` = an OpenWrt backup directory.
/// `setup` commands run first (full command lines after the program name, path included).
struct Sc {
    path: &'static str,
    args: &'static [&'static str],
    setup: &'static [&'static str],
    /// the command must succeed AND change something (proves the real store works, not just honesty)
    must_change: bool,
    /// a command may succeed without a change only when its own output says so, with this phrase
    /// (e.g. "nothing is waiting for confirmation"): a silent or "done" success is a lie
    says: &'static str,
}

const fn sc(path: &'static str, args: &'static [&'static str]) -> Sc {
    Sc {
        path,
        args,
        setup: &[],
        must_change: false,
        says: "",
    }
}
const fn sc_after(
    path: &'static str,
    setup: &'static [&'static str],
    args: &'static [&'static str],
) -> Sc {
    Sc {
        path,
        args,
        setup,
        must_change: false,
        says: "",
    }
}
const fn says(path: &'static str, args: &'static [&'static str], says: &'static str) -> Sc {
    Sc {
        path,
        args,
        setup: &[],
        must_change: false,
        says,
    }
}
const fn ok(path: &'static str, args: &'static [&'static str]) -> Sc {
    Sc {
        path,
        args,
        setup: &[],
        must_change: true,
        says: "",
    }
}
const fn ok_after(
    path: &'static str,
    setup: &'static [&'static str],
    args: &'static [&'static str],
) -> Sc {
    Sc {
        path,
        args,
        setup,
        must_change: true,
        says: "",
    }
}

/// Two runs of a read-only command leave the same snapshot (else this test would call noise a change).
#[test]
fn a_read_only_command_leaves_the_snapshot_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let db = dir.join("config.db");
    let first = run(
        dir,
        &db,
        &["config".into(), "generations".into()],
        Duration::from_secs(60),
    );
    assert_eq!(first.code, Some(0), "{}", first.err);
    let a = snapshot(dir);
    let again = run(dir, &db, &["status".into()], Duration::from_secs(60));
    let _ = again;
    let r = run(
        dir,
        &db,
        &["config".into(), "generations".into()],
        Duration::from_secs(60),
    );
    assert_eq!(r.code, Some(0), "{}", r.err);
    let b = snapshot(dir);
    let diff: Vec<&str> = a
        .lines()
        .zip(b.lines())
        .filter(|(x, y)| x != y)
        .map(|(x, _)| x)
        .collect();
    assert!(a == b, "opening the store changes the snapshot: the comparison would be noise; first differing lines: {diff:?}");
}

const SCENARIOS: &[Sc] = &[
    sc("apply", &[]),
    says("nic-identity restore", &[], "every pinned NIC has its name"),
    sc("nic-identity pin", &["nosuchnic0"]),
    sc("nic-identity unpin", &["nosuchnic0"]),
    // the extra services: the real command on a fresh store changes the store, or fails and says why
    ok("service add", &["wol", "hosts", "name=desk", "mac=aa:bb:cc:00:00:01"]),
    ok_after(
        "service change",
        &["service add wol hosts name=desk mac=aa:bb:cc:00:00:01"],
        &["wol", "hosts", "1", "name=desk2"],
    ),
    ok_after(
        "service remove",
        &["service add wol hosts name=desk mac=aa:bb:cc:00:00:01"],
        &["wol", "hosts", "1"],
    ),
    sc("service set", &["netflow", "collector=10.0.0.9", "version=9"]),
    sc("service on", &["upnp"]),
    says("service off", &["upnp"], "already off"),
    sc("service action", &["wol", "wake", "id=99"]),
    sc("offload set", &["nosuchnic0", "tso", "off"]),
    sc("offload unset", &["nosuchnic0", "tso"]),
    says("offload apply", &[], "nothing set"),
    ok("import xml", &["{XML}", "--stage"]),
    ok("import pfsense", &["{XML}", "--stage"]),
    sc("import opnsense", &["{XML}", "--stage"]),
    sc("import uci", &["{UCI}"]),
    sc("wifi channel recheck", &["nosuchnet"]),
    ok(
        "relay set",
        &[
            "--mode",
            "always",
            "--interface",
            "wg-relay",
            "--public-address",
            "203.0.113.5",
        ],
    ),
    sc("relay host-config", &[]),
    sc("ipdb update", &[]),
    sc("update set", &["--track", "bogus"]),
    sc("update configure", &[]),
    sc("update apply", &[]),
    says("update auto run", &[], "nothing done"),
    says("update auto recover", &[], "nothing done"),
    says("update auto confirm", &[], "nothing done"),
    sc("config deploy", &["{DIR}/absent.json"]),
    sc("config rollback", &["99999"]),
    sc("config pin", &["99999"]),
    says("config confirm", &[], "nothing is waiting"),
    says("config revert-now", &[], "nothing is waiting"),
    // applies to the system: in a container the sysctls are read-only, so it ends with an honest failure
    sc("config import", &["{EXPORT}"]),
    sc("config merge", &["{EXPORT}"]),
    sc("gitops sync", &[]),
    ok("plugin keygen", &["--out", "{DIR}/plugkey"]),
    ok_after(
        "plugin pack",
        &["plugin keygen --out {DIR}/pk"],
        &[
            "--key",
            "{DIR}/pk.key",
            "--out",
            "{DIR}/b.bundle",
            "{DIR}/plugsrc",
        ],
    ),
    sc("wifi ap apply", &["{DIR}/absent.toml"]),
    sc("users reset-2fa", &["nobody"]),
    // web accounts: the password comes from stdin (the test feeds one)
    ok("users add", &["truthful-alice", "--role", "operator"]),
    ok_after(
        "users enable",
        &["users add truthful-bob", "users disable truthful-bob"],
        &["truthful-bob"],
    ),
    ok_after(
        "users disable",
        &["users add truthful-bob"],
        &["truthful-bob"],
    ),
    ok_after(
        "users delete",
        &["users add truthful-bob"],
        &["truthful-bob"],
    ),
    ok_after(
        "users role",
        &["users add truthful-bob"],
        &["truthful-bob", "operator"],
    ),
    ok_after(
        "users set-password",
        &["users add truthful-bob"],
        &["truthful-bob"],
    ),
    sc("users group", &["nobody", "nogroup"]),
    ok("api-key create", &["truthful-key", "--scope", "operator"]),
    ok_after(
        "api-key revoke",
        &["api-key create truthful-key"],
        &["truthful-key"],
    ),
    // the host name and time zone are written to the real files: in the container as root
    sc("host set", &["--timezone", "UTC"]),
    // the firewall follows the ports: without nftables (the test container) the change is undone and fails
    sc(
        "web-settings set",
        &["--https-port", "8443", "--http-redirect-port", "0"],
    ),
    sc("web-settings reset", &[]),
    // applying WireGuard needs root and wg: without them the change is undone and the command fails
    sc(
        "vpn wireguard tunnel add",
        &["wg0", "--addresses", "10.99.0.1/24"],
    ),
    sc("vpn wireguard tunnel edit", &["wg0", "--mtu", "1400"]),
    sc("vpn wireguard tunnel delete", &["wg0"]),
    sc("vpn wireguard peer add", &["laptop", "--tunnel", "wg0"]),
    sc("vpn wireguard peer edit", &["1", "--keepalive", "25"]),
    sc("vpn wireguard peer delete", &["1"]),
    ok("users add-local-account", &["alice"]),
    // the guest network needs a LAN port with a device, which only the web page can set up: without one
    // the commands must fail (honestly), so the setup steps may fail too
    sc_after("guest set", &["import xml {XML}"], &["ssid=truthful-guest"]),
    sc_after("guest enable", &["import xml {XML}"], &[]),
    sc_after("guest disable", &["import xml {XML}", "guest enable"], &[]),
    sc_after("guest open", &["import xml {XML}", "guest enable"], &["5"]),
    sc_after(
        "guest close",
        &["import xml {XML}", "guest enable", "guest open 5"],
        &[],
    ),
    sc_after("guest new-password", &["import xml {XML}"], &[]),
    sc_after("guest voucher", &["import xml {XML}"], &[]),
    sc("guest voucher-delete", &["99999"]),
    // the DHCP server, routes and gateways: the store changes and the daemons / kernel are applied; in a
    // container the apply may be refused, which undoes the change and fails honestly (a bad id always fails)
    sc(
        "dhcp pool add",
        &[
            "--range-start",
            "192.168.77.100",
            "--range-end",
            "192.168.77.199",
        ],
    ),
    sc("dhcp pool delete", &["99999"]),
    sc_after(
        "dhcp static add",
        &["dhcp pool add --range-start 192.168.77.100 --range-end 192.168.77.199"],
        &[
            "--pool",
            "1",
            "--mac",
            "aa:bb:cc:dd:ee:ff",
            "--ip",
            "192.168.77.50",
        ],
    ),
    sc("dhcp static delete", &["99999"]),
    sc("dhcp pool edit", &["99999", "--lease-time", "7200"]),
    sc("dhcp static edit", &["99999", "--hostname", "x"]),
    sc(
        "dhcp v6 add",
        &["--range-start", "fd00:77::100", "--range-end", "fd00:77::1ff"],
    ),
    sc("dhcp v6 edit", &["99999", "--lease-time", "7200"]),
    sc("dhcp v6 delete", &["99999"]),
    sc("dhcp ra add", &["--mode", "slaac"]),
    sc("dhcp ra edit", &["99999", "--mode", "managed"]),
    sc("dhcp ra delete", &["99999"]),
    sc(
        "dhcp relay add",
        &["--interface", "@opt1", "--servers", "192.168.77.9"],
    ),
    sc("dhcp relay delete", &["99999"]),
    sc("dhcp settings set", &["--backend", "dnsmasq"]),
    // device groups: the store changes and the appliers run; in a container the apply may be refused, which undoes
    // the change and fails honestly (an unknown id always fails)
    sc("segmentation segment set", &["@lan", "--enabled", "true", "--no-adopt"]),
    sc("segmentation group add", &["kids", "--internet", "deny"]),
    sc_after("segmentation group edit", &["segmentation group add kids"], &["3", "--internet", "deny"]),
    sc_after("segmentation group delete", &["segmentation group add kids"], &["3"]),
    sc("segmentation link add", &["home", "quarantine"]),
    sc("segmentation link delete", &["99999"]),
    sc(
        "segmentation service add",
        &["print", "--from", "group:home", "--to", "group:quarantine", "--proto", "tcp", "--ports", "631"],
    ),
    sc("segmentation service delete", &["99999"]),
    sc(
        "segmentation device add",
        &["tv", "--mac", "02:aa:bb:cc:dd:01"],
    ),
    sc_after(
        "segmentation device edit",
        &["segmentation device add tv --mac 02:aa:bb:cc:dd:01"],
        &["1", "--note", "living room"],
    ),
    sc_after(
        "segmentation device revoke",
        &["segmentation device add tv --mac 02:aa:bb:cc:dd:01"],
        &["1"],
    ),
    sc_after(
        "segmentation device delete",
        &["segmentation device add tv --mac 02:aa:bb:cc:dd:01"],
        &["1"],
    ),
    sc("segmentation device adopt", &["02:aa:bb:cc:dd:09"]),
    sc("segmentation device bonus", &["99999", "30"]),
    sc("segmentation dns policy add", &["--name", "kids", "--family", "true"]),
    sc("segmentation dns policy edit", &["99999", "--family", "true"]),
    sc("segmentation dns policy delete", &["99999"]),
    sc("segmentation dns rule add", &["99999", "block", "ads.example.com"]),
    sc("segmentation dns rule delete", &["99999", "99999"]),
    sc("segmentation dns assign", &["group", "99999", "--none"]),
    says("segmentation dns log-clear", &["--device", "99999"], "already empty"),
    sc(
        "segmentation time policy add",
        &["--name", "school", "--daily-limit-minutes", "90", "--window", "mon,tue@15:00-19:00"],
    ),
    sc("segmentation time policy edit", &["99999", "--daily-limit-minutes", "60"]),
    sc("segmentation time policy delete", &["99999"]),
    sc("segmentation time assign", &["group", "99999", "--none"]),
    sc(
        "segmentation wifi network add",
        &["--name", "home", "--interface", "wlan0", "--ssid", "HomeNet"],
    ),
    sc("segmentation wifi network edit", &["99999", "--band", "5g"]),
    sc("segmentation wifi network delete", &["99999"]),
    sc("segmentation wifi network recheck-channel", &["99999"]),
    sc("segmentation wifi network enrol-secret reveal", &["99999", "--show"]),
    sc("segmentation wifi network enrol-secret rotate", &["99999"]),
    sc("segmentation wifi device add", &["phone", "--network", "nothere"]),
    sc("segmentation wifi device rotate", &["99999"]),
    sc("segmentation wifi credential revoke", &["99999"]),
    sc("segmentation wifi credential reveal", &["99999", "--show"]),
    sc(
        "gateway add",
        &["WAN_GW", "--interface", "@wan", "--address", "203.0.113.1"],
    ),
    sc("gateway delete", &["nothere"]),
    sc("gateway edit", &["nothere", "--interval", "5"]),
    sc_after(
        "gateway default set",
        &["gateway add WAN_GW --interface @wan --address 203.0.113.1"],
        &["--ipv4", "WAN_GW"],
    ),
    sc("route add", &["10.20.0.0/16", "--gateway", "192.168.77.2"]),
    sc("route delete", &["99999"]),
    sc("route edit", &["99999", "--metric", "5"]),
    sc(
        "route group add",
        &["WAN_FAILOVER", "--members", "WAN_GW:1,BACKUP_GW:2"],
    ),
    sc("route group edit", &["nothere", "--trigger", "loss"]),
    sc("route group delete", &["nothere"]),
    // cron jobs need cronie on the machine: without it the command must fail, which it does
    sc("cron add", &["nightly", "0 3 * * *", "true"]),
    sc("cron remove", &["nightly"]),
    sc("cron enable", &["nightly"]),
    sc("cron disable", &["nightly"]),
    says("edge sync", &[], "nothing synced"),
    ok("ha sync accept", &["on"]),
    ok("ha sync maintenance", &["on"]),
    sc("ha sync standby", &["on"]),
    ok("ha sync make-key", &[]),
    sc(
        "ha sync peer",
        &["--url", "https://192.0.2.1:8443", "--pin", "00"],
    ),
    sc("ha sync push", &["on"]),
    sc("ha sync configure", &["--spec", "{}"]),
    sc("ha sync push-now", &[]),
    ok("ha sync gate-beat", &["50"]),
    says("ha sync retire-v1", &[], "no old failover"),
    // the updater's check of the new kernel; a machine without one cannot pass it, and must say so
    says(
        "update auto post-update",
        &[],
        "no kernel package is installed",
    ),
    says(
        "ha fence withdraw-ra",
        &["--dev", "nosuchnic0"],
        "withdrawn: 0",
    ),
    sc(
        "ha fence wan-quiet",
        &["--dev", "nosuchnic0", "--mac", "02:00:00:00:00:01"],
    ),
    sc(
        "ha identity wan-mac",
        &["--wan", "nosuchnic0", "--shared", "02:00:00:00:00:01"],
    ),
    sc(
        "ha identity prepare",
        &["--base", "nosuchnic0", "--vrid", "1"],
    ),
    sc("ha identity announce", &["nosuchnic0", "192.0.2.1"]),
    says("ha identity ra-now", &[], "signalled 0"),
    ok("cert ca-create", &["testca"]),
    // the apply steps need a running system; the checks before them must refuse and leave the store alone
    sc("cert use-set", &["web", "--cert", "nosuchcert"]),
    sc("cert acme issue", &["site", "--domain", "example.com", "--challenge", "dns-01", "--provider", "nosuchprovider"]),
    sc("cert acme renew", &["nosuchcert"]),
    sc("service openvpn-export", &["nosuchuser", "--file", "{DIR}/out.ovpn"]),
    ok_after(
        "cert issue",
        &["cert ca-create testca"],
        &["--ca", "testca", "host1"],
    ),
    sc("cert revoke", &["99999"]),
    ok("cert settings", &["--warn-days", "21"]),
    ok("cert acme settings set", &["--email", "admin@example.com"]),
    sc("cert acme provider set", &["cf", "--kind", "cloudflare", "--secret-file", "{DIR}/absent.pw"]),
    ok("cert csr create", &["web", "--cn", "router.lan"]),
    sc("cert csr sign", &["99999", "--ca", "nothere"]),
    sc("cert csr complete", &["99999", "--cert-file", "{DIR}/absent.pem"]),
    sc("cert sign", &["{DIR}/absent.csr", "--ca", "nothere"]),
    sc("cert import", &["web", "--pem-file", "{DIR}/absent.pem"]),
    sc(
        "bgp peer",
        &[
            "--address",
            "192.0.2.1",
            "--asn",
            "65001",
            "--router-id",
            "192.0.2.2",
        ],
    ),
    sc("firewall apply", &[]),
    // the rules are stored and loaded into nftables: in a container the load may fail, and then the
    // command must undo the store change and say so (an honest failure); otherwise the rule is there
    sc(
        "firewall rule add",
        &["--name", "truthful", "--action", "drop", "--chain", "forward", "--protocol", "tcp", "--port", "80"],
    ),
    sc_after(
        "firewall rule edit",
        &["firewall rule add --name t --action drop --chain forward --protocol tcp --port 80"],
        &["1", "--port", "8080"],
    ),
    sc_after(
        "firewall rule delete",
        &["firewall rule add --name t --action drop --chain forward --protocol tcp --port 80"],
        &["1"],
    ),
    sc_after(
        "firewall rule move",
        &[
            "firewall rule add --name a --action drop --chain forward --protocol tcp --port 80",
            "firewall rule add --name b --action drop --chain forward --protocol tcp --port 81",
        ],
        &["2", "top"],
    ),
    sc_after(
        "firewall rule allow-above",
        &["firewall rule add --name t --action drop --chain forward --protocol tcp --port 80"],
        &["1", "--source", "192.0.2.5"],
    ),
    sc(
        "firewall nat add",
        &["--type", "DNAT", "--interface", "@wan", "--protocol", "tcp", "--external-port", "8022", "--target", "192.0.2.5:22"],
    ),
    sc_after(
        "firewall nat delete",
        &["firewall nat add --type DNAT --interface @wan --protocol tcp --external-port 8022 --target 192.0.2.5:22"],
        &["1"],
    ),
    sc_after(
        "firewall nat edit",
        &["firewall nat add --type DNAT --interface @wan --protocol tcp --external-port 8022 --target 192.0.2.5:22"],
        &["1", "--target", "192.0.2.6:22"],
    ),
    sc("firewall nat outbound set", &["manual"]),
    sc("firewall alias add", &["printers", "--entries", "192.0.2.20,192.0.2.21"]),
    sc_after(
        "firewall alias edit",
        &["firewall alias add printers --entries 192.0.2.20"],
        &["printers", "--entries", "192.0.2.30"],
    ),
    sc_after(
        "firewall alias delete",
        &["firewall alias add printers --entries 192.0.2.20"],
        &["printers"],
    ),
    sc("firewall schedule add", &["workdays", "--days", "mon,tue", "--start", "08:00", "--end", "18:00"]),
    sc_after(
        "firewall schedule edit",
        &["firewall schedule add workdays --days mon --start 08:00 --end 18:00"],
        &["workdays", "--days", "tue", "--start", "09:00", "--end", "17:00"],
    ),
    sc_after(
        "firewall schedule delete",
        &["firewall schedule add workdays --days mon --start 08:00 --end 18:00"],
        &["workdays"],
    ),
    sc("firewall group add", &["inside", "--members", "@lan"]),
    sc_after(
        "firewall group edit",
        &["firewall group add inside --members @lan"],
        &["inside", "--members", "@lan,@opt1"],
    ),
    sc_after(
        "firewall group delete",
        &["firewall group add inside --members @lan"],
        &["inside"],
    ),
    sc("firewall mgmt-only set", &["off"]),
    // a system image needs the router firmware's helpers; elsewhere each must refuse and change nothing
    sc("firmware upload", &["{DIR}/absent.img"]),
    sc("firmware install", &["--restart"]),
    sc("firmware discard", &[]),
    sc("firmware rollback", &["--restart"]),
    sc("firmware confirm", &[]),
    sc("firmware boot-guard set", &["--attempts", "3"]),
    sc("wifi kick", &["--interface", "nosuchwlan0", "--mac", "aa:bb:cc:dd:ee:ff"]),
    sc("wifi block", &["aa:bb:cc:dd:ee:ff"]),
    // the unit's own settings need the router firmware's helpers; elsewhere each must refuse and change nothing
    sc("device leds set", &["off"]),
    sc("device restart-schedule set", &["weekly", "--day", "mon", "--time", "03:15"]),
    sc("device ssh-key add", &["nosuchaccount", "--key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test"]),
    sc("device ssh-key delete", &["root", "SHA256:nosuchkey"]),
    sc("device address set", &["static", "--address", "192.0.2.10/24", "--gateway", "192.0.2.1"]),
    sc("device address confirm", &["--host", "192.0.2.10"]),
    // backup files and remote copies (the System page): made, or refused for a reason
    ok("backup create", &[]),
    sc("backup download", &["patronus-config-19990101-0000.json"]),
    sc("backup delete", &["patronus-config-19990101-0000.json"]),
    sc("backup restore", &["patronus-config-19990101-0000.json"]),
    sc("backup restore-file", &["{EXPORT}"]),
    ok("backup target add", &["nas", "sftp://127.0.0.1:1/backups/"]),
    sc("backup target delete", &["99"]),
    sc("backup target run", &["99"]),
    sc("factory-reset", &["--confirm", "RESET"]),
    // the System page: services, groups, login servers, stored settings
    sc("system service start", &["nosuchservice"]),
    sc("system service stop", &["nosuchservice"]),
    sc("system service restart", &["nosuchservice"]),
    ok("system group add", &["helpdesk", "--privilege", "dashboard=read"]),
    sc("system group delete", &["99"]),
    ok("system auth-server add", &["corp", "radius.example.net", "--secret-file", "{XML}"]),
    sc("system auth-server delete", &["99"]),
    ok("system setting set", &["ui.default", "v2"]),
    sc("system setting revert", &["ui.default", "99"]),
    // IPsec tunnels and remote access (the VPN page): made, or refused for a reason (no strongSwan on a build box)
    sc("ipsec connection add", &["branch", "--remote", "203.0.113.9", "--local-ts", "192.168.1.0/24", "--remote-ts", "10.5.0.0/16"]),
    sc("ipsec connection edit", &["nosuchtunnel", "--disable"]),
    sc("ipsec connection delete", &["nosuchtunnel"]),
    sc("ipsec roadwarrior export", &["99", "sswan", "--out", "{DIR}/x.sswan"]),
    sc("ipsec roadwarrior profile add", &["staff", "--server-id", "vpn.example.net", "--pool", "10.20.0.0/24"]),
    sc("ipsec roadwarrior profile delete", &["99"]),
    sc("ipsec roadwarrior user add", &["99", "alice"]),
    sc("ipsec roadwarrior user delete", &["99"]),
    // the Packages page: optional programs and signed plugins (refused here: no such program, file, plugin or key)
    sc("packages install", &["nosuchprogram"]),
    sc("packages update", &["nosuchprogram"]),
    sc("packages remove", &["nosuchprogram"]),
    sc("packages repair", &[]),
    sc("plugin install", &["{DIR}/nosuch.bundle"]),
    sc("plugin enable", &["nosuchplugin"]),
    sc("plugin disable", &["nosuchplugin"]),
    sc("plugin remove", &["nosuchplugin"]),
    sc("plugin settings set", &["nosuchplugin", "--set", "a=b"]),
    sc("plugin key add", &["lab", "--pub", "{DIR}/nosuch.pub"]),
    sc("plugin key delete", &["nosuchkey"]),
    // the HA, Routing, Wi-Fi uplink and firewall-list pages (refused here: nothing given, no such id or device)
    sc("ha vip add", &[]),
    sc("ha vip edit", &["--id", "99", "--vrid", "5"]),
    sc("ha vip delete", &["99"]),
    sc("ha maintenance", &["on"]),
    ok("ha selftest run", &[]),
    sc("wifi uplink set", &["wlan9", "--ssid", "Backup"]),
    sc("wifi uplink delete", &["wlan9"]),
    says("firewall alias refresh", &[], "nothing to refresh"),
    sc("firewall wan-guard set", &["--block-private", "on"]),
    sc("firewall hardening set", &["--inbound-action", "reject"]),
    sc("firewall geoip set", &["--refresh-days", "14"]),
    sc("firewall threat set", &["my_feed", "--url", "https://192.0.2.1/list.txt", "--enabled", "on"]),
    sc_after(
        "firewall threat delete",
        &["firewall threat set my_feed --url https://192.0.2.1/list.txt --enabled on"],
        &["my_feed"],
    ),
    sc("firewall threat budget", &["500000"]),
    // a port that does not exist: the command must refuse and say which ports there are
    sc("interface set", &["nosuchnic0", "--role", "lan"]),
    sc("interface up", &["nosuchnic0"]),
    sc("interface down", &["nosuchnic0"]),
    // the virtual ports: a parent that does not exist, a name that is not there; the kernel in a
    // fresh test store has no such port, so each must refuse and leave the store as it was
    sc("interface vlan add", &["nosuchnic0", "--vlan-id", "20"]),
    sc("interface vlan remove", &["nosuchvlan0"]),
    sc("interface bond add", &["bond0", "--port", "nosuchnic0"]),
    sc("interface bond remove", &["nosuchbond0"]),
    sc("interface bridge add", &["br0", "--port", "nosuchnic0"]),
    sc("interface bridge remove", &["nosuchbr0"]),
    sc("interface overlay add", &["gre0", "--kind", "gre", "--remote", "not-an-address"]),
    sc("interface overlay remove", &["nosuchgre0"]),
    sc("interface pppoe set", &["ppp0", "--port", "nosuchnic0", "--username", "u", "--password-file", "{DIR}/absent.pw"]),
    sc("interface pppoe remove", &["nosuchppp0"]),
    // these two change the store: the scenario sees the difference
    sc("interface dhcp-client", &["udhcpc"]),
    sc("interface installer-network", &["leave"]),
    says("firewall flush", &[], "nothing to flush"),
    sc("deploy", &["{DIR}/absent.json"]),
    // names, time and traffic: the store changes and the daemons are applied; a bad id or value always fails
    sc("dns set", &["--cache-size", "500"]),
    sc("dns host add", &["--hostname", "nas", "--domain", "home.lan", "--address", "192.168.1.20"]),
    sc("dns host delete", &["99999"]),
    sc("dns domain add", &["corp.example", "--server", "10.0.0.53"]),
    sc("dns domain delete", &["99999"]),
    sc("dns block add", &["ads.example"]),
    sc("dns block delete", &["99999"]),
    sc("dns filter list add", &["--catalog", "no-such-list"]),
    sc("dns filter list set", &["99999", "--enabled", "false"]),
    sc("dns filter list delete", &["99999"]),
    sc("dns filter allow add", &["--kind", "domain", "example.com"]),
    sc("dns filter allow delete", &["99999"]),
    sc("dns filter refresh", &["99999"]),
    sc("dns filter settings", &["--refresh-hours", "12"]),
    says("dns filter log clear", &[], "already empty"),
    sc("dns policy default", &["99999"]),
    sc("ddns add", &["--provider", "duckdns", "--hostname", "home.duckdns.org", "--password-file", "{DIR}/ddns.pw"]),
    sc("ddns set", &["99999", "--enabled", "false"]),
    sc("ddns delete", &["99999"]),
    sc("ddns update", &[]),
    sc("ntp set", &["--servers", "0.pool.ntp.org"]),
    ok("qos add", &["--interface", "@wan", "--mode", "cake", "--rate-kbit", "90000"]),
    sc("qos set", &["99999", "--rate-kbit", "50000"]),
    sc("qos delete", &["99999"]),
];

fn scenario_for(canon: &str) -> Option<&'static Sc> {
    SCENARIOS.iter().find(|s| s.path == canon)
}

#[test]
fn every_changing_command_has_a_scenario() {
    let reg = registry();
    let mut missing = Vec::new();
    for (p, k) in &reg {
        if k == "change" && scenario_for(&canonical(p)).is_none() {
            missing.push(p.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "`change` commands without a scenario in tests/truthful.rs: {missing:?}"
    );
    for s in SCENARIOS {
        assert_eq!(
            reg.get(s.path).map(String::as_str),
            Some("change"),
            "scenario for `{}` but it is not a `change` command in truthful.txt",
            s.path
        );
    }
}

struct Run {
    code: Option<i32>,
    out: String,
    err: String,
}

/// A command with no CPU time and no read/write for this long is stuck, whatever the disk does.
const STALL_FLOOR: Duration = Duration::from_secs(120);
/// The last resort for a command that keeps making progress for ever.
const HARD_CAP: Duration = Duration::from_secs(30 * 60);

/// What a process has used so far: CPU ticks plus bytes read and written (Linux `/proc`). It changes
/// while the process works, also on a slow disk; where `/proc` is not there it is `None` for ever,
/// which leaves only [`HARD_CAP`].
fn progress_marker(pid: u32) -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = after.split_whitespace().collect();
    let cpu = f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?;
    let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap_or_default();
    let bytes = io
        .lines()
        .filter(|l| l.starts_with("rchar:") || l.starts_with("wchar:"))
        .filter_map(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        .sum();
    Some((cpu, bytes))
}

fn run(dir: &Path, db: &Path, line: &[String], timeout: Duration) -> Run {
    let _ = std::fs::create_dir_all(dir.join("auth-etc"));
    let mut cmd = Command::new(BIN);
    cmd.arg("--db").arg(db).args(line);
    cmd.env("HOME", dir)
        .env("PATRONUS_DB", db)
        .env("PATRONUS_AUTH_ETC", dir.join("auth-etc"))
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "warn")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn patronus-cli");
    {
        // commands that ask for a password read it from stdin
        use std::io::Write;
        let mut si = child.stdin.take().unwrap();
        let _ = si.write_all(b"truthful-test-password-123\n");
    }
    // The event is the process ending. A fixed time cut healthy commands on a busy build host (a
    // first open of the store took longer than 60 s there, rust-ci run 70583), so the command is
    // only given up on when it STALLS: `timeout` (at least STALL_FLOOR) without any CPU time or
    // read/write by it, or when it runs past HARD_CAP. The product has its own bounded waits
    // (store busy timeout 20 s, PATRONUS_STORE_LOCK_WAIT_SECS 60 s) and then says so in words.
    let stall_limit = timeout.max(STALL_FLOOR);
    let t0 = Instant::now();
    let mut last_progress = (progress_marker(child.id()), Instant::now());
    let mut killed = false;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        let now = progress_marker(child.id());
        if now != last_progress.0 {
            last_progress = (now, Instant::now());
        }
        if last_progress.1.elapsed() > stall_limit || t0.elapsed() > HARD_CAP {
            let _ = child.kill();
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let o = child.wait_with_output().unwrap();
    Run {
        code: if killed { None } else { status.code() },
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn walk(dir: &Path, out: &mut Vec<String>) {
    let mut ents: Vec<_> = match std::fs::read_dir(dir) {
        Ok(r) => r.filter_map(|e| e.ok()).collect(),
        Err(_) => return,
    };
    ents.sort_by_key(|e| e.file_name());
    for e in ents {
        let p = e.path();
        let md = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.is_dir() {
            walk(&p, out);
        } else {
            let bytes = std::fs::read(&p).unwrap_or_default();
            let mut h: u64 = 1469598103934665603;
            for b in bytes {
                h = (h ^ b as u64).wrapping_mul(1099511628211);
            }
            out.push(format!("{} {} {h:x}", p.display(), md.len()));
        }
    }
}

fn host_state(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Everything a command may change: the scratch dir (store, keys, config files) and the host's
/// firewall rules, addresses and routes.
fn snapshot(dir: &Path) -> String {
    let mut v = Vec::new();
    walk(dir, &mut v);
    // what the commands write outside the scratch dir when they run as root in a container
    for d in [
        "/etc/patronus",
        "/var/lib/patronus",
        "/run/patronus",
        "/var/run/patronus",
    ] {
        walk(Path::new(d), &mut v);
    }
    // the database is compared by its content, not by bytes: its file, write-ahead log and index
    // change on every open and close
    v.retain(|l| !l.contains("config.db"));
    let mut dump = String::new();
    for f in ["config.db", "other-store/config.db"] {
        let p = dir.join(f);
        if p.exists() {
            dump.push_str(&db_dump(&p));
        }
    }
    format!(
        "{}\n--db--\n{dump}\n--nft--\n{}\n--addr--\n{}\n--route--\n{}",
        v.join("\n"),
        host_state("nft", &["list", "ruleset"]),
        host_state("ip", &["-o", "addr"]),
        host_state("ip", &["route"])
    )
}

/// Every row of every table of a SQLite store, as text (read through sqlx, no sqlite3 program needed).
fn db_dump(path: &Path) -> String {
    use sqlx::ConnectOptions;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut conn = match patronus_config::db::connect_options(path)
            .create_if_missing(false)
            .read_only(true)
            .connect()
            .await
        {
            Ok(c) => c,
            Err(e) => return format!("cannot open {}: {e}", path.display()),
        };
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap_or_default();
        let mut out = String::new();
        for t in tables {
            let cols: Vec<String> =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT name FROM pragma_table_info('{t}')")))
                    .fetch_all(&mut conn)
                    .await
                    .unwrap_or_default();
            if cols.is_empty() {
                continue;
            }
            let expr = cols
                .iter()
                .map(|c| format!("quote(\"{c}\")"))
                .collect::<Vec<_>>()
                .join("||'|'||");
            let rows: Vec<String> =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {expr} FROM \"{t}\" ORDER BY 1")))
                    .fetch_all(&mut conn)
                    .await
                    .unwrap_or_default();
            out.push_str(&format!("[{t}]\n{}\n", rows.join("\n")));
        }
        out
    })
}

/// Is this command part of this build? A build without the feature has no such command (or says so and
/// fails); that is as honest as it gets, so the scenario is skipped there.
fn built_in(dir: &Path, db: &Path, path: &str) -> bool {
    let mut line: Vec<String> = path.split(' ').map(String::from).collect();
    line.push("--help".into());
    let r = run(dir, db, &line, Duration::from_secs(30));
    !(r.code != Some(0) && r.err.contains("is not a command"))
}

fn in_container() -> bool {
    std::env::var_os("PATRONUS_TRUTHFUL_HOST_OK").is_some()
        || Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
}

fn shell_split(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut cur, mut q, mut any) = (String::new(), None::<char>, false);
    for c in s.chars() {
        match (c, q) {
            ('\'' | '"', None) => {
                q = Some(c);
                any = true;
            }
            (c2, Some(qq)) if c2 == qq => q = None,
            (' ', None) => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            _ => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

const PFSENSE_XML: &str = r#"<?xml version="1.0"?>
<pfsense><version>22.5</version><system><hostname>fw</hostname><domain>example.test</domain></system>
<interfaces><wan><if>em0</if><descr>WAN</descr><ipaddr>dhcp</ipaddr></wan><lan><if>em1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>
<filter><rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source><any/></source><destination><any/></destination><descr>truthful test rule</descr></rule></filter>
</pfsense>
"#;

fn prepare(dir: &Path) -> BTreeMap<&'static str, String> {
    let mut m = BTreeMap::new();
    m.insert("{DIR}", dir.display().to_string());
    let xml = dir.join("config.xml");
    std::fs::write(&xml, PFSENSE_XML).unwrap();
    m.insert("{XML}", xml.display().to_string());
    // a spec that turns HA on (a pair that is switched on)
    std::fs::write(
        dir.join("ha-spec.json"),
        r#"{"ha": {"enabled": true, "priority": 150}}"#,
    )
    .unwrap();
    m.insert(
        "{UCI}",
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../patronus-import/tests/fixtures/uci-x86-router")
            .display()
            .to_string(),
    );
    std::fs::write(dir.join("ddns.pw"), "a-token\n").unwrap();
    std::fs::create_dir_all(dir.join("plugsrc")).unwrap();
    std::fs::write(
        dir.join("plugsrc/plugin.json"),
        r#"{"name":"truthful","version":"1.0.0"}"#,
    )
    .unwrap();
    // an export of another store that has the rows of the pfSense file than an empty one
    let other = dir.join("other-store");
    std::fs::create_dir_all(&other).unwrap();
    let odb = other.join("config.db");
    let r = run(
        &other,
        &odb,
        &[
            "import".into(),
            "xml".into(),
            xml.display().to_string(),
            "--stage".into(),
        ],
        Duration::from_secs(30),
    );
    let _ = r; // without the importer (smaller build) the export is of an empty store
    let e = run(
        &other,
        &odb,
        &["config".into(), "export".into()],
        Duration::from_secs(30),
    );
    assert_eq!(e.code, Some(0), "cannot export: {}", e.err);
    let ef = dir.join("export.json");
    std::fs::write(&ef, e.out).unwrap();
    m.insert("{EXPORT}", ef.display().to_string());
    m
}

fn expand(s: &str, m: &BTreeMap<&'static str, String>) -> String {
    let mut s = s.to_string();
    for (k, v) in m {
        s = s.replace(k, v);
    }
    s
}

fn command_line(path: &str, args: &[&str], m: &BTreeMap<&'static str, String>) -> Vec<String> {
    let mut v: Vec<String> = path.split(' ').map(String::from).collect();
    v.extend(args.iter().map(|a| expand(a, m)));
    v
}

#[test]
fn removed_commands_refuse_and_say_what_to_use() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("config.db");
    for (p, k) in registry() {
        if k != "removed" || !built_in(dir.path(), &db, &p) {
            continue;
        }
        let args: Vec<&str> = match p.as_str() {
            "site create" | "tunnel create" => vec![
                "x",
                "--location",
                "l",
                "--address",
                "10.0.0.1",
                "--source",
                "a",
                "--destination",
                "b",
            ],
            "policy create" => vec![
                "x",
                "--source",
                "a",
                "--destination",
                "b",
                "--action",
                "allow",
            ],
            "init" => vec!["--name", "x"],
            "site show" | "site delete" => vec!["x"],
            "tunnel show" | "tunnel start" | "tunnel stop" | "tunnel delete" => vec!["x"],
            "policy show" | "policy delete" => vec!["x"],
            _ => vec![],
        };
        // site/tunnel create take different option names: try both option sets, the one clap accepts
        let line = command_line(&p, &args, &BTreeMap::new());
        let r = run(dir.path(), &db, &line, Duration::from_secs(20));
        if r.code == Some(2) && !r.err.contains("removed") {
            // clap refused the arguments: retry with only the positional name
            let line = command_line(&p, &["x"], &BTreeMap::new());
            let r2 = run(dir.path(), &db, &line, Duration::from_secs(20));
            assert!(
                r2.err.contains("removed") || r2.code == Some(2),
                "{p}: {}{}",
                r2.out,
                r2.err
            );
            continue;
        }
        assert_eq!(r.code, Some(2), "`{p}` must exit 2: {}{}", r.out, r.err);
        assert!(
            r.err.contains("was removed"),
            "`{p}` must say it was removed: {}",
            r.err
        );
        assert!(!r.out.contains('✓'), "`{p}` printed a success mark");
    }
}

#[test]
fn changing_commands_never_report_success_without_a_change() {
    if !in_container() {
        eprintln!(
            "SKIP: not in a container; set PATRONUS_TRUTHFUL_HOST_OK=1 to run the scenarios here"
        );
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must run the truthfulness scenarios in its build container"
        );
        return;
    }
    let reg = registry();
    let mut lies = Vec::new();
    let mut ran = 0;
    let mut skipped = 0;
    for (p, k) in &reg {
        if k != "change" {
            continue;
        }
        let canon = canonical(p);
        let s = scenario_for(&canon).expect("scenario");
        let tmp = tempfile::tempdir().unwrap();
        let dir: PathBuf = tmp.path().to_path_buf();
        let m = prepare(&dir);
        let db = dir.join("config.db");
        if !built_in(&dir, &db, p) {
            skipped += 1;
            continue;
        }
        // open (and migrate) the store once, so the first open is not the change
        let base = run(
            &dir,
            &db,
            &["config".into(), "generations".into()],
            Duration::from_secs(60),
        );
        assert_eq!(
            base.code,
            Some(0),
            "cannot open a fresh store: {}{}",
            base.out,
            base.err
        );
        for setup in s.setup {
            let line: Vec<String> = shell_split(&expand(setup, &m));
            let r = run(&dir, &db, &line, Duration::from_secs(60));
            // a setup step that cannot work on this machine leaves the state as it is; the command
            // under test then has to fail honestly instead of pretending
            if r.code != Some(0) {
                eprintln!(
                    "note: setup `{setup}` for `{p}` failed ({}), continuing",
                    r.err.trim()
                );
            }
        }
        // an alias runs with the old name in front and the canonical arguments
        let line = {
            let mut v: Vec<String> = p.split(' ').map(String::from).collect();
            v.extend(s.args.iter().map(|a| expand(a, &m)));
            v
        };
        let before = snapshot(&dir);
        let r = run(&dir, &db, &line, Duration::from_secs(60));
        let after = snapshot(&dir);
        ran += 1;
        let changed = before != after;
        let shown = format!("`patronus {}` -> exit {:?}", line.join(" "), r.code);
        let says_nothing = !s.says.is_empty() && format!("{}{}", r.out, r.err).contains(s.says);
        if r.code == Some(0) && !changed && !says_nothing {
            lies.push(format!(
                "{shown}: reported success and changed nothing\n  stdout: {}\n  stderr: {}",
                r.out.trim(),
                r.err.trim()
            ));
        }
        if s.must_change && !(r.code == Some(0) && changed) {
            lies.push(format!("{shown}: this scenario must succeed and change the store (changed: {changed})\n  stdout: {}\n  stderr: {}", r.out.trim(), r.err.trim()));
        }
        if r.code != Some(0) {
            assert!(
                !r.err.trim().is_empty() || !r.out.trim().is_empty(),
                "{shown}: failed without saying why"
            );
        }
    }
    eprintln!("{ran} changing commands run, {skipped} not part of this build");
    let full = cfg!(all(
        feature = "web",
        feature = "ha",
        feature = "guest",
        feature = "gitops",
        feature = "certs",
        feature = "plugins",
        feature = "uci-import",
        feature = "wifi-ap"
    ));
    assert!(
        ran >= if full { 90 } else { 10 },
        "only {ran} changing commands ran"
    );
    assert!(
        lies.is_empty(),
        "commands that say done and did nothing:\n{}",
        lies.join("\n")
    );
}

#[test]
fn unknown_names_are_errors() {
    // the audit found `tunnel start nothere` and `site show nothere` exiting 0; the same for the
    // commands that look a thing up by name
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("config.db");
    let first = run(
        dir.path(),
        &db,
        &["config".into(), "generations".into()],
        Duration::from_secs(60),
    );
    assert_eq!(first.code, Some(0), "{}", first.err);
    for line in [
        "cron remove nothere",
        "cron enable nothere",
        "cron disable nothere",
        "cron show nothere",
        "cert issue --ca nothere host",
        "config show 99999",
        "guest voucher-delete 99999",
        "dhcp pool delete 99999",
        "dhcp static delete 99999",
        "dhcp pool edit 99999 --lease-time 7200",
        "dhcp static edit 99999 --hostname x",
        "dhcp v6 edit 99999 --lease-time 7200",
        "dhcp v6 delete 99999",
        "dhcp ra edit 99999 --mode managed",
        "dhcp ra delete 99999",
        "dhcp relay delete 99999",
        "segmentation group delete 99999",
        "segmentation link delete 99999",
        "segmentation service delete 99999",
        "segmentation device revoke 99999",
        "segmentation device delete 99999",
        "segmentation device edit 99999 --note x",
        "segmentation time policy delete 99999",
        "segmentation dns policy delete 99999",
        "gateway edit nothere --interval 5",
        "route edit 99999 --metric 5",
        "route group edit nothere --trigger loss",
        "route group delete nothere",
        "gateway delete nothere",
        "route delete 99999",
        "update set --track bogus",
    ] {
        if !built_in(dir.path(), &db, line.split(' ').next().unwrap()) {
            continue;
        }
        let r = run(dir.path(), &db, &shell_split(line), Duration::from_secs(30));
        assert_ne!(
            r.code,
            Some(0),
            "`patronus {line}` must fail: {}{}",
            r.out,
            r.err
        );
        assert!(
            !r.err.trim().is_empty(),
            "`patronus {line}` failed without a message"
        );
    }
}
