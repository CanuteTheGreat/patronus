use super::*;
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// fakes
// ---------------------------------------------------------------------------

/// Answers `ip -j ...` reads from canned JSON and records every call.
#[derive(Default)]
struct FakeCmd {
    links: String,
    addrs: String,
    /// `ip -j -4|-6 route show default` (every protocol)
    defaults4: String,
    defaults6: String,
    /// our routes, by (family flag, proto)
    owned: BTreeMap<(String, String), String>,
    calls: Mutex<Vec<String>>,
    fail_on: Option<String>,
    /// Emulate the kernel's policy-rule table (`ip rule show|add|del`):
    /// `Some(pause)` = stateful, with a pause after each read to widen
    /// the read-then-write window the way a loaded host does.
    kernel_rules: Option<std::time::Duration>,
    rule_table: Mutex<Vec<String>>,
}

#[async_trait]
impl Cmd for FakeCmd {
    async fn run(&self, prog: &str, args: &[String]) -> Result<String> {
        let line = format!("{prog} {}", args.join(" "));
        self.calls.lock().unwrap().push(line.clone());
        if let Some(f) = &self.fail_on {
            if line.contains(f.as_str()) {
                return Err(Error::Network(format!(
                    "`{line}` failed: Nexthop has invalid gateway"
                )));
            }
        }
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        if let Some(pause) = self.kernel_rules {
            match a.as_slice() {
                ["-j", fam, "rule", "show"] => {
                    let out = self.kernel_rule_listing(fam);
                    tokio::time::sleep(pause).await;
                    return Ok(out);
                }
                [fam, "rule", "add", rest @ ..] => {
                    let key = format!("{fam} {}", rest.join(" "));
                    let mut t = self.rule_table.lock().unwrap();
                    if t.contains(&key) {
                        return Err(Error::Network(format!(
                            "`{line}` failed: RTNETLINK answers: File exists"
                        )));
                    }
                    t.push(key);
                    return Ok(String::new());
                }
                [fam, "rule", "del", "pref", p] => {
                    let mut t = self.rule_table.lock().unwrap();
                    let pre = format!("{fam} pref {p} ");
                    match t.iter().position(|r| r.starts_with(&pre)) {
                        Some(i) => {
                            t.remove(i);
                            return Ok(String::new());
                        }
                        None => {
                            return Err(Error::Network(format!(
                                "`{line}` failed: RTNETLINK answers: No such file or directory"
                            )))
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(match a.as_slice() {
            ["-j", "-d", "-s", "link", "show"] => self.links.clone(),
            ["-j", "addr", "show"] => self.addrs.clone(),
            ["-j", "-4", "route", "show", "default"] => self.defaults4.clone(),
            ["-j", "-6", "route", "show", "default"] => self.defaults6.clone(),
            ["-j", fam, "route", "show", "table", t, "proto", p] => {
                match self.owned.get(&(fam.to_string(), p.to_string())) {
                    Some(o) => o.clone(),
                    // iproute2 6.x: listing a table nothing created yet fails
                    None if t.parse::<u32>().is_ok() => {
                        return Err(Error::Network(format!(
                            "`{line}` failed: Error: ipv4: FIB table does not exist."
                        )))
                    }
                    None => "[]".into(),
                }
            }
            _ => String::new(),
        })
    }
}

impl FakeCmd {
    /// `ip -j <fam> rule show` of the emulated table.
    fn kernel_rule_listing(&self, fam: &str) -> String {
        let rows: Vec<String> = self
            .rule_table
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.starts_with(&format!("{fam} ")))
            .map(|r| {
                // "-4 pref 31100 fwmark 0x10002 lookup 65538 [suppress_prefixlength 0]"
                let w: Vec<&str> = r.split(' ').collect();
                let val = |k: &str| w.iter().position(|x| *x == k).map(|i| w[i + 1]);
                let mut j = format!(
                    r#"{{"priority":{},"src":"all","table":"{}""#,
                    val("pref").unwrap(),
                    val("lookup").unwrap()
                );
                if let Some(m) = val("fwmark") {
                    j.push_str(&format!(r#","fwmark":"{m}""#));
                }
                if let Some(sp) = val("suppress_prefixlength") {
                    j.push_str(&format!(r#","suppress_prefixlen":{sp}"#));
                }
                j.push('}');
                j
            })
            .collect();
        format!("[{}]", rows.join(","))
    }

    fn writes(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.contains(" replace ") || c.contains(" del ") || c.contains(" rule add "))
            .cloned()
            .collect()
    }
}

const LINKS: &str = r#"[
 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback"},
 {"ifindex":2,"ifname":"wan1","flags":["UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:01"},
 {"ifindex":3,"ifname":"wan2","flags":["UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:02"},
 {"ifindex":4,"ifname":"lan0","flags":["UP","LOWER_UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"02:00:00:00:00:03"},
 {"ifindex":5,"ifname":"ppp0","flags":["UP","LOWER_UP"],"mtu":1492,"operstate":"UNKNOWN","link_type":"ppp"},
 {"ifindex":6,"ifname":"wan3","flags":["UP"],"mtu":1500,"operstate":"LOWERLAYERDOWN","link_type":"ether","address":"02:00:00:00:00:04"}
]"#;

/// wan1 got 198.51.100.1 by DHCP; wan2 has a static interface gateway
/// (proto 250); ppp0 is point to point; an old Patronus default (253)
/// must never be "learned".
const DEFAULTS4: &str = r#"[
 {"dst":"default","gateway":"198.51.100.1","dev":"wan1","protocol":"dhcp","metric":100,"flags":[]},
 {"dst":"default","gateway":"203.0.113.1","dev":"wan2","protocol":250,"metric":201,"flags":[]},
 {"dst":"default","dev":"ppp0","protocol":"boot","scope":"link","flags":[]},
 {"dst":"default","gateway":"192.0.2.99","dev":"wan2","protocol":253,"metric":1,"flags":[]}
]"#;

fn kernel() -> KernelState {
    let mut k = KernelState::parse(LINKS, "[]").unwrap();
    k.default_routes = crate::linkstate::parse_routes(DEFAULTS4, false).unwrap();
    k
}

fn gw(name: &str, iface: &str, addr: Option<&str>) -> Gateway {
    Gateway {
        name: name.into(),
        interface: iface.into(),
        family: Family::Inet,
        address: addr.map(|a| a.parse().unwrap()),
        monitor_ip: None,
        monitor_ips: vec![],
        monitor_reliability: 1,
        monitor_interval: 1,
        monitor_down: DOWN_AFTER as u32,
        monitor_up: 1,
        monitor_enabled: true,
        loss_threshold: 20,
        latency_threshold: 500,
        failback_delay: 0,
        failback_ramp: 0,
        description: None,
    }
}

fn st(state: GwState) -> GwStatus {
    GwStatus {
        state,
        loss_pct: 0,
        rtt_ms: None,
        samples: 10,
        detail: None,
        since: 0,
        recovered_at: None,
        ramp_secs: 0,
        probes: Vec::new(),
    }
}

fn resolved_up(dev: &str, addr: &str) -> Resolved {
    Resolved {
        dev: Some(dev.into()),
        address: Some(addr.parse().unwrap()),
        ptp: false,
        link_up: true,
        problem: None,
    }
}

fn window(v: &[Option<f64>]) -> VecDeque<Option<f64>> {
    v.iter().copied().collect()
}

// ---------------------------------------------------------------------------
// monitor evaluation
// ---------------------------------------------------------------------------

#[test]
fn probe_windows_become_online_loss_latency_or_down() {
    let g = gw("A", "@wan", None);
    assert_eq!(evaluate(&window(&[]), &g).0, GwState::Pending);
    assert_eq!(
        evaluate(&window(&[Some(1.0), Some(1.0)]), &g).0,
        GwState::Pending
    );
    let (s, loss, rtt) = evaluate(&window(&[Some(1.0), Some(3.0), Some(2.0)]), &g);
    assert_eq!((s, loss, rtt), (GwState::Online, 0, Some(2.0)));
    // 2 of 10 lost = 20 % = the threshold
    let mut w = vec![Some(1.0); 8];
    w.insert(2, None);
    w.insert(5, None);
    assert_eq!(evaluate(&window(&w), &g).0, GwState::Loss);
    // 1 of 10 lost is below it
    let mut w = vec![Some(1.0); 9];
    w.insert(4, None);
    assert_eq!(evaluate(&window(&w), &g).0, GwState::Online);
    // slow but answering
    assert_eq!(
        evaluate(&window(&[Some(600.0), Some(700.0), Some(450.0)]), &g).0,
        GwState::Latency
    );
    // the last five lost = down, whatever came before
    let w = [
        Some(1.0),
        Some(1.0),
        Some(1.0),
        Some(1.0),
        Some(1.0),
        None,
        None,
        None,
        None,
        None,
    ];
    assert_eq!(evaluate(&window(&w), &g).0, GwState::Down);
    // only four lost in a row: still up (with loss)
    let w = [
        Some(1.0),
        Some(1.0),
        Some(1.0),
        Some(1.0),
        Some(1.0),
        Some(1.0),
        None,
        None,
        None,
        None,
    ];
    assert_eq!(evaluate(&window(&w), &g).0, GwState::Loss);
    // three samples, all lost: down already
    assert_eq!(evaluate(&window(&[None, None, None]), &g).0, GwState::Down);
    // back: a reply after the outage ends "down" at once (loss remains)
    let w = [None, None, None, None, None, Some(1.0)];
    assert_eq!(evaluate(&window(&w), &g).0, GwState::Loss);
}

#[test]
fn trigger_decides_which_states_drop_a_member() {
    use GwState::*;
    for s in [Pending, Online, Unmonitored] {
        for t in [
            Trigger::Down,
            Trigger::Loss,
            Trigger::Latency,
            Trigger::LossLatency,
        ] {
            assert!(usable(s, t), "{s:?} {t:?}");
        }
    }
    for t in [
        Trigger::Down,
        Trigger::Loss,
        Trigger::Latency,
        Trigger::LossLatency,
    ] {
        assert!(!usable(Down, t));
    }
    assert!(usable(Loss, Trigger::Down) && usable(Loss, Trigger::Latency));
    assert!(!usable(Loss, Trigger::Loss) && !usable(Loss, Trigger::LossLatency));
    assert!(usable(Latency, Trigger::Down) && usable(Latency, Trigger::Loss));
    assert!(!usable(Latency, Trigger::Latency) && !usable(Latency, Trigger::LossLatency));
}

#[test]
fn ping_output_round_trip_is_parsed() {
    let out = "PING 198.51.100.1 (198.51.100.1) from 198.51.100.2 wan1: 56(84) bytes of data.\n\
               64 bytes from 198.51.100.1: icmp_seq=1 ttl=64 time=0.043 ms\n";
    assert_eq!(parse_ping_rtt(out), Some(0.043));
    assert_eq!(
        parse_ping_rtt("64 bytes from x: seq=0 ttl=64 time=12 ms"),
        Some(12.0)
    );
    assert_eq!(parse_ping_rtt("1 packets transmitted, 0 received"), None);
}

// ---------------------------------------------------------------------------
// resolution
// ---------------------------------------------------------------------------

#[test]
fn dynamic_gateways_learn_the_interfaces_own_default_route() {
    let k = kernel();
    let r = resolve_one(&gw("A", "@wan", None), Some("wan1"), &k);
    assert_eq!(r.address, Some("198.51.100.1".parse().unwrap()));
    assert!(r.routable() && r.link_up);
    // the static interface gateway (proto 250) counts, our own 253 never
    let r = resolve_one(&gw("B", "@opt1", None), Some("wan2"), &k);
    assert_eq!(r.address, Some("203.0.113.1".parse().unwrap()));
    // PPPoE: routed by device
    let r = resolve_one(&gw("P", "ppp0", None), Some("ppp0"), &k);
    assert!(r.ptp && r.address.is_none() && r.routable());
    // configured address wins
    let r = resolve_one(&gw("S", "lan0", Some("10.0.0.254")), Some("lan0"), &k);
    assert_eq!(r.address, Some("10.0.0.254".parse().unwrap()));
    // nothing learned yet
    let r = resolve_one(&gw("N", "lan0", None), Some("lan0"), &k);
    assert!(!r.routable() && r.problem.unwrap().contains("no IPv4 default route on lan0"));
    // missing device / unassigned role / cable out
    assert!(resolve_one(&gw("X", "eth9", None), Some("eth9"), &k)
        .problem
        .unwrap()
        .contains("does not exist"));
    assert!(resolve_one(&gw("X", "@opt7", None), None, &k)
        .problem
        .unwrap()
        .contains("@opt7 is not assigned"));
    let r = resolve_one(&gw("D", "wan3", Some("192.0.2.1")), Some("wan3"), &k);
    assert!(r.routable() && !r.link_up);
}

fn wlan_with(up: bool, oper: &str, dynamic_lease: bool) -> KernelState {
    let mut k = KernelState::default();
    k.links.insert(
        "wlan0".into(),
        crate::linkstate::KLink {
            name: "wlan0".into(),
            up,
            operstate: oper.into(),
            addrs: vec![crate::linkstate::KAddr {
                net: "10.42.0.106/24".parse().unwrap(),
                dynamic: dynamic_lease,
                noprefixroute: false,
                scope: "global".into(),
            }],
            ..Default::default()
        },
    );
    k
}

#[test]
fn a_lease_without_its_default_route_asks_for_a_dhcp_renew() {
    // the Wi-Fi uplink came back (carrier, lease still there) but the kernel dropped the route
    let k = wlan_with(true, "UP", true);
    let r = resolve_one(&gw("WWAN", "wlan0", None), Some("wlan0"), &k);
    assert!(!r.routable());
    assert_eq!(
        renew_wanted(&gw("WWAN", "wlan0", None), &r, &k).as_deref(),
        Some("wlan0")
    );
    // not while the radio is not associated, not for a static address, not for a fixed gateway
    for k2 in [
        wlan_with(true, "DORMANT", true),
        wlan_with(false, "DOWN", true),
        wlan_with(true, "UP", false),
    ] {
        let r = resolve_one(&gw("WWAN", "wlan0", None), Some("wlan0"), &k2);
        assert_eq!(renew_wanted(&gw("WWAN", "wlan0", None), &r, &k2), None);
    }
    let r = resolve_one(&gw("S", "wlan0", Some("10.42.0.1")), Some("wlan0"), &k);
    assert_eq!(
        renew_wanted(&gw("S", "wlan0", Some("10.42.0.1")), &r, &k),
        None
    );
    // the route is there: nothing to do
    let mut k3 = k.clone();
    k3.default_routes.push(crate::linkstate::KRoute {
        v6: false,
        dev: "wlan0".into(),
        gateway: Some("10.42.0.1".into()),
        metric: 201,
        protocol: "dhcp".into(),
    });
    let r = resolve_one(&gw("WWAN", "wlan0", None), Some("wlan0"), &k3);
    assert!(r.routable());
    assert_eq!(renew_wanted(&gw("WWAN", "wlan0", None), &r, &k3), None);
}

// ---------------------------------------------------------------------------
// planning
// ---------------------------------------------------------------------------

fn two_wan_cfg() -> (RoutingConfig, BTreeMap<String, Resolved>) {
    let cfg = RoutingConfig {
        gateways: vec![
            gw("WAN1", "@wan", None),
            gw("WAN2", "@opt1", None),
            gw("WAN3", "@opt2", None),
        ],
        groups: vec![GatewayGroup {
            name: "FAILOVER".into(),
            trigger: Trigger::Down,
            members: vec![
                Member {
                    gateway: "WAN1".into(),
                    tier: 1,
                    weight: 1,
                },
                Member {
                    gateway: "WAN2".into(),
                    tier: 2,
                    weight: 1,
                },
                Member {
                    gateway: "WAN3".into(),
                    tier: 2,
                    weight: 3,
                },
            ],
            description: None,
        }],
        ..Default::default()
    };
    let resolved = BTreeMap::from([
        ("WAN1".to_string(), resolved_up("wan1", "198.51.100.1")),
        ("WAN2".to_string(), resolved_up("wan2", "203.0.113.1")),
        ("WAN3".to_string(), resolved_up("wan3", "192.0.2.1")),
    ]);
    (cfg, resolved)
}

#[test]
fn tiers_fail_over_and_a_tier_load_balances_by_weight() {
    let (cfg, res) = two_wan_cfg();
    let g = &cfg.groups[0];
    let names = |v: Vec<&Member>| v.iter().map(|m| m.gateway.clone()).collect::<Vec<_>>();
    // all up (or not probed yet): tier 1 only
    assert_eq!(names(select_members(g, &res, &BTreeMap::new())), ["WAN1"]);
    // tier 1 down: both tier-2 members
    let s = BTreeMap::from([("WAN1".to_string(), st(GwState::Down))]);
    assert_eq!(names(select_members(g, &res, &s)), ["WAN2", "WAN3"]);
    // packet loss does not count with trigger "down"
    let s = BTreeMap::from([("WAN1".to_string(), st(GwState::Loss))]);
    assert_eq!(names(select_members(g, &res, &s)), ["WAN1"]);
    let mut g2 = g.clone();
    g2.trigger = Trigger::Loss;
    assert_eq!(names(select_members(&g2, &res, &s)), ["WAN2", "WAN3"]);
    // a member whose link dropped is out even before the probes notice
    let mut r2 = res.clone();
    r2.get_mut("WAN1").unwrap().link_up = false;
    assert_eq!(
        names(select_members(g, &r2, &BTreeMap::new())),
        ["WAN2", "WAN3"]
    );
    // everything down
    let s = BTreeMap::from([
        ("WAN1".to_string(), st(GwState::Down)),
        ("WAN2".to_string(), st(GwState::Down)),
        ("WAN3".to_string(), st(GwState::Down)),
    ]);
    assert!(select_members(g, &res, &s).is_empty());
}

#[cfg(feature = "multiwan")]
#[test]
fn the_default_route_follows_the_group() {
    let (mut cfg, res) = two_wan_cfg();
    cfg.default4 = Some("FAILOVER".into());
    let d = desired(&cfg, &res, &BTreeMap::new(), &BTreeMap::new());
    assert_eq!(d.routes.len(), 1);
    assert_eq!(
        d.routes[0].replace_args().join(" "),
        "-4 route replace default table 4250 metric 1 proto 253 via 198.51.100.1 dev wan1"
    );
    let s = BTreeMap::from([("WAN1".to_string(), st(GwState::Down))]);
    let d = desired(&cfg, &res, &s, &BTreeMap::new());
    assert_eq!(
        d.routes[0].replace_args().join(" "),
        "-4 route replace default table 4250 metric 1 proto 253 nexthop via 203.0.113.1 dev wan2 weight 1 \
         nexthop via 192.0.2.1 dev wan3 weight 3"
    );
    assert_eq!(d.default_hops["inet"], ["WAN2", "WAN3"]);
    // all down: no Patronus default; the interfaces' own defaults apply
    let s = BTreeMap::from([
        ("WAN1".to_string(), st(GwState::Down)),
        ("WAN2".to_string(), st(GwState::Down)),
        ("WAN3".to_string(), st(GwState::Down)),
    ]);
    let d = desired(&cfg, &res, &s, &BTreeMap::new());
    assert!(d.routes.is_empty());
    assert!(d.warnings[0].contains("every member of gateway group FAILOVER is down"));
}

#[cfg(not(feature = "multiwan"))]
#[test]
fn without_multiwan_a_group_is_never_used_as_default() {
    let (mut cfg, res) = two_wan_cfg();
    cfg.default4 = Some("FAILOVER".into());
    let d = desired(&cfg, &res, &BTreeMap::new(), &BTreeMap::new());
    assert!(d.routes.is_empty());
    assert!(d.warnings[0].contains("USE=multiwan"));
}

#[test]
fn a_single_default_gateway_and_static_routes_render_as_ip_commands() {
    let (mut cfg, mut res) = two_wan_cfg();
    cfg.groups.clear();
    cfg.default4 = Some("WAN2".into());
    cfg.gateways[0].monitor_ip = Some("9.9.9.9".parse().unwrap());
    cfg.routes = vec![
        StaticRoute {
            id: 1,
            destination: "10.20.0.0/16".parse().unwrap(),
            gateway: Some("192.168.1.2".into()),
            interface: None,
            metric: None,
            description: None,
            enabled: true,
        },
        StaticRoute {
            id: 2,
            destination: "172.16.0.0/12".parse().unwrap(),
            gateway: Some("WAN1".into()),
            interface: None,
            metric: Some(20),
            description: None,
            enabled: true,
        },
        StaticRoute {
            id: 3,
            destination: "10.30.0.0/24".parse().unwrap(),
            gateway: None,
            interface: Some("@opt5".into()),
            metric: None,
            description: None,
            enabled: true,
        },
        StaticRoute {
            id: 4,
            destination: "10.40.0.0/24".parse().unwrap(),
            gateway: None,
            interface: Some("@lan".into()),
            metric: None,
            description: None,
            enabled: true,
        },
        StaticRoute {
            id: 5,
            destination: "10.50.0.0/24".parse().unwrap(),
            gateway: Some("10.0.0.1".into()),
            interface: None,
            metric: None,
            description: None,
            enabled: false,
        },
    ];
    let devs = BTreeMap::from([
        ("@opt5".to_string(), None),
        ("@lan".to_string(), Some("lan0".to_string())),
    ]);
    let d = desired(&cfg, &res, &BTreeMap::new(), &devs);
    let lines: Vec<String> = d
        .routes
        .iter()
        .map(|r| r.replace_args().join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            "-4 route replace default table 4250 metric 1 proto 253 via 203.0.113.1 dev wan2",
            "-4 route replace 9.9.9.9/32 metric 0 proto 252 via 198.51.100.1 dev wan1",
            "-4 route replace 10.20.0.0/16 metric 0 proto 251 via 192.168.1.2",
            "-4 route replace 172.16.0.0/12 metric 20 proto 251 via 198.51.100.1 dev wan1",
            "-4 route replace 10.40.0.0/24 metric 0 proto 251 dev lan0",
        ]
    );
    assert_eq!(d.warnings.len(), 1);
    assert!(d.warnings[0].contains("@opt5 is not assigned"));
    // a dynamic gateway that lost its lease: its routes wait, with a reason
    res.get_mut("WAN1").unwrap().problem = Some("no IPv4 default route on wan1 yet".into());
    let d = desired(&cfg, &res, &BTreeMap::new(), &devs);
    assert!(d
        .warnings
        .iter()
        .any(|w| w.contains("172.16.0.0/12: gateway WAN1 cannot be used now")));
    assert!(!d
        .routes
        .iter()
        .any(|r| r.dst == "172.16.0.0/12" || r.dst == "9.9.9.9/32"));
}

// ---------------------------------------------------------------------------
// kernel diff
// ---------------------------------------------------------------------------

fn kr(dst: &str, metric: u32, proto: &str, hops: &[(&str, Option<&str>, u32)]) -> KRoute {
    KRoute {
        v6: false,
        dst: dst.into(),
        metric,
        proto: proto.into(),
        table: if dst == "default" { DEFAULT_TABLE } else { 254 },
        hops: hops
            .iter()
            .map(|(v, d, w)| Hop {
                via: (!v.is_empty()).then(|| v.to_string()),
                dev: d.map(str::to_string),
                weight: *w,
            })
            .collect(),
    }
}

#[test]
fn the_diff_is_empty_when_the_kernel_already_matches() {
    let want = vec![
        kr("default", 1, "253", &[("198.51.100.1", Some("wan1"), 1)]),
        kr("10.20.0.0/16", 0, "251", &[("192.168.1.2", None, 1)]),
    ];
    // the kernel filled in the device of the second route by itself
    let have = vec![
        kr("default", 1, "253", &[("198.51.100.1", Some("wan1"), 1)]),
        kr(
            "10.20.0.0/16",
            0,
            "251",
            &[("192.168.1.2", Some("lan0"), 1)],
        ),
    ];
    assert!(diff(&want, &have).is_empty());
}

#[test]
fn moved_routes_are_replaced_before_stale_ones_are_deleted() {
    let want = vec![kr(
        "default",
        1,
        "253",
        &[
            ("203.0.113.1", Some("wan2"), 1),
            ("192.0.2.1", Some("wan3"), 3),
        ],
    )];
    let have = vec![
        kr("default", 1, "253", &[("198.51.100.1", Some("wan1"), 1)]),
        kr("10.9.0.0/16", 0, "251", &[("192.168.1.2", Some("lan0"), 1)]),
    ];
    let ops: Vec<String> = diff(&want, &have).iter().map(|o| o.join(" ")).collect();
    assert_eq!(
        ops,
        [
            "-4 route replace default table 4250 metric 1 proto 253 nexthop via 203.0.113.1 dev wan2 weight 1 nexthop via 192.0.2.1 dev wan3 weight 3",
            "-4 route del 10.9.0.0/16 metric 0 proto 251",
        ]
    );
    // weights matter for multipath, order does not
    let have = vec![kr(
        "default",
        1,
        "253",
        &[
            ("192.0.2.1", Some("wan3"), 3),
            ("203.0.113.1", Some("wan2"), 1),
        ],
    )];
    assert!(diff(&want, &have).is_empty());
    let have = vec![kr(
        "default",
        1,
        "253",
        &[
            ("192.0.2.1", Some("wan3"), 1),
            ("203.0.113.1", Some("wan2"), 1),
        ],
    )];
    assert_eq!(diff(&want, &have).len(), 1);
}

#[test]
fn kernel_route_listings_parse_including_split_ipv6_multipath() {
    let v4 = r#"[{"dst":"default","protocol":"253","metric":1,"flags":[],"nexthops":[
        {"gateway":"203.0.113.1","dev":"wan2","weight":1,"flags":[]},
        {"gateway":"192.0.2.1","dev":"wan3","weight":3,"flags":[]}]},
        {"dst":"9.9.9.9","gateway":"198.51.100.1","dev":"wan1","protocol":"252","flags":[]}]"#;
    let r = parse_owned(v4, false, "253", DEFAULT_TABLE).unwrap();
    assert_eq!(r[0].hops.len(), 2);
    assert_eq!(r[0].hops[1].weight, 3);
    assert_eq!(r[1].dst, "9.9.9.9/32");
    assert_eq!(r[1].metric, 0);
    let v6 = r#"[{"dst":"default","gateway":"fe80::1","dev":"wan1","metric":1,"flags":[]},
                 {"dst":"default","gateway":"fe80::2","dev":"wan2","metric":1,"flags":[]},
                 {"dst":"2001:db8::1","gateway":"fe80::1","dev":"wan1","metric":0,"flags":[]}]"#;
    let r = parse_owned(v6, true, "253", DEFAULT_TABLE).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].hops.len(), 2);
    assert_eq!(r[1].dst, "2001:db8::1/128");
    assert!(parse_owned("", false, "251", 254).unwrap().is_empty());
    assert!(parse_owned("nonsense", false, "251", 254).is_err());
}

#[test]
fn policy_rules_follow_the_tables_in_use() {
    let route = |table: u32, v6: bool| KRoute {
        v6,
        dst: "default".into(),
        metric: 1,
        proto: "253".into(),
        table,
        hops: vec![],
    };
    let d = Desired {
        routes: vec![
            route(DEFAULT_TABLE, false),
            route(0x2_0001, false),
            route(0x1_0002, false),
            route(0x1_0003, true),
            kr("10.0.0.0/8", 0, "251", &[("192.0.2.1", None, 1)]),
        ],
        ..Default::default()
    };
    let want = wanted_rules(&d);
    let lines: Vec<String> = rule_ops(&want, &[]).iter().map(|o| o.join(" ")).collect();
    assert_eq!(
        lines,
        [
            "-4 rule add pref 31000 lookup main suppress_prefixlength 0",
            "-4 rule add pref 31100 fwmark 0x10002 lookup 65538",
            "-4 rule add pref 31101 fwmark 0x20001 lookup 131073",
            "-4 rule add pref 31900 lookup 4250",
            "-6 rule add pref 31000 lookup main suppress_prefixlength 0",
            "-6 rule add pref 31100 fwmark 0x10003 lookup 65539",
        ]
    );
    // the kernel's listing of exactly those: nothing to do
    let listing = r#"[{"priority":0,"src":"all","table":"local"},
        {"priority":31000,"src":"all","table":"main","suppress_prefixlen":0},
        {"priority":31100,"src":"all","fwmark":"0x10002","table":"65538"},
        {"priority":31101,"src":"all","fwmark":"0x20001","table":"131073"},
        {"priority":31900,"src":"all","table":"4250"},
        {"priority":32766,"src":"all","table":"main"}]"#;
    let have4 = parse_rules(listing, false).unwrap();
    assert_eq!(have4.len(), 4, "only Patronus' priorities");
    let want4: Vec<KRule> = want.iter().filter(|r| !r.v6).cloned().collect();
    assert!(rule_ops(&want4, &have4).is_empty(), "already right");
    // no default gateway, no gateways: every rule of ours goes, others stay
    let ops: Vec<String> = rule_ops(&[], &have4).iter().map(|o| o.join(" ")).collect();
    assert_eq!(
        ops,
        [
            "-4 rule del pref 31000",
            "-4 rule del pref 31100",
            "-4 rule del pref 31101",
            "-4 rule del pref 31900",
        ]
    );
    // something else squatting on one of our priorities is replaced
    let odd = parse_rules(r#"[{"priority":31900,"src":"all","table":"main"}]"#, false).unwrap();
    let ops: Vec<String> = rule_ops(&want4, &odd).iter().map(|o| o.join(" ")).collect();
    assert_eq!(ops.len(), 5);
    assert_eq!(ops[3], "-4 rule del pref 31900");
    assert_eq!(ops[4], "-4 rule add pref 31900 lookup 4250");
    assert!(parse_rules("", true).unwrap().is_empty());
    assert!(wanted_rules(&Desired::default()).is_empty());
}

#[test]
fn every_gateway_and_group_gets_a_policy_table() {
    let (mut cfg, res) = two_wan_cfg();
    cfg.marks = BTreeMap::from([
        ("WAN1".to_string(), 0x1_0001),
        ("WAN2".to_string(), 0x1_0002),
        ("FAILOVER".to_string(), 0x2_0001),
    ]);
    let s = BTreeMap::from([("WAN1".to_string(), st(GwState::Down))]);
    let d = desired(&cfg, &res, &s, &BTreeMap::new());
    let lines: Vec<String> = d
        .routes
        .iter()
        .map(|r| r.replace_args().join(" "))
        .collect();
    // a single gateway's table keeps it even while it is down (like the
    // default gateway: there is nothing else to send that traffic to)
    assert!(
        lines.contains(
            &"-4 route replace default table 65537 metric 1 proto 253 via 198.51.100.1 dev wan1"
                .to_string()
        ),
        "{lines:?}"
    );
    assert!(
        lines.contains(
            &"-4 route replace default table 65538 metric 1 proto 253 via 203.0.113.1 dev wan2"
                .to_string()
        ),
        "{lines:?}"
    );
    if MULTIWAN {
        // the group's table follows its failover
        assert!(lines.contains(&"-4 route replace default table 131073 metric 1 proto 253 nexthop via 203.0.113.1 dev wan2 weight 1 nexthop via 192.0.2.1 dev wan3 weight 3".to_string()), "{lines:?}");
    }
    // WAN3 has no mark (not stored yet): no table
    assert!(!lines.iter().any(|l| l.contains("table 65539")));
}

// ---------------------------------------------------------------------------
// store
// ---------------------------------------------------------------------------

async fn store() -> ConfigStore {
    let s = ConfigStore::open_in_memory().await.unwrap();
    s.set_interface_role("wan1", Some("wan")).await.unwrap();
    s.set_interface_role("wan2", Some("opt1")).await.unwrap();
    s.set_interface_role("lan0", Some("lan")).await.unwrap();
    s
}

fn gi(name: &str, iface: &str) -> GatewayInput {
    GatewayInput {
        name: name.into(),
        interface: iface.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn gateways_routes_and_defaults_round_trip_through_the_store() {
    let s = store().await;
    save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap();
    let mut g2 = gi("WAN2", "@opt1");
    g2.address = Some("203.0.113.1".into());
    g2.monitor_ip = Some("9.9.9.9".into());
    g2.loss_threshold = Some(40);
    save_gateway(&s, None, &g2.validated().unwrap())
        .await
        .unwrap();
    let cfg = load(&s).await.unwrap();
    let r = RouteInput {
        destination: "10.20.3.4/16".into(),
        gateway: Some("WAN2".into()),
        ..Default::default()
    }
    .validated(&cfg, 0)
    .unwrap();
    assert_eq!(
        r.destination.to_string(),
        "10.20.0.0/16",
        "stored as the network"
    );
    let id = save_route(&s, None, &r).await.unwrap();
    set_default(&s, Family::Inet, Some("WAN1")).await.unwrap();
    let cfg = load(&s).await.unwrap();
    assert_eq!(cfg.gateways.len(), 2);
    let w2 = cfg.gateway("WAN2").unwrap();
    assert_eq!(w2.address, Some("203.0.113.1".parse().unwrap()));
    assert_eq!((w2.loss_threshold, w2.latency_threshold), (40, 500));
    assert_eq!(cfg.routes[0].id, id);
    assert_eq!(cfg.routes[0].gateway.as_deref(), Some("WAN2"));
    assert_eq!(cfg.default4.as_deref(), Some("WAN1"));
    assert_eq!(cfg.default6, None);

    // in use: refused, with what uses it
    let e = delete_gateway(&s, "WAN1").await.unwrap_err().to_string();
    assert!(
        e.contains("Invalid") && e.contains("default IPv4 gateway"),
        "{e}"
    );
    let e = delete_gateway(&s, "WAN2").await.unwrap_err().to_string();
    assert!(e.contains("static route 10.20.0.0/16"), "{e}");
    // names are fixed; families must match the slot
    let e = save_gateway(&s, Some("WAN1"), &gi("WAN9", "@wan").validated().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("cannot be renamed"), "{e}");
    let mut v6 = gi("WAN1", "@wan");
    v6.family = Some("inet6".into());
    let e = save_gateway(&s, Some("WAN1"), &v6.validated().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("family cannot change"), "{e}");
    let e = set_default(&s, Family::Inet6, Some("WAN2"))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("not an IPv6 gateway"), "{e}");
    let e = set_default(&s, Family::Inet, Some("NOPE"))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("no gateway or group NOPE"), "{e}");
    let e = save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("already exists"), "{e}");

    // snapshot -> change -> restore
    let snap = snapshot_tables(&s).await.unwrap();
    set_default(&s, Family::Inet, None).await.unwrap();
    delete_route(&s, id).await.unwrap();
    delete_gateway(&s, "WAN2").await.unwrap();
    assert!(load(&s).await.unwrap().default4.is_none());
    restore_tables(&s, &snap).await.unwrap();
    let back = load(&s).await.unwrap();
    assert_eq!(back, cfg);
    // a store export/import keeps lane E too
    let doc = s.export_json().await.unwrap();
    let s2 = ConfigStore::open_in_memory().await.unwrap();
    s2.import_json(&doc).await.unwrap();
    assert_eq!(load(&s2).await.unwrap(), cfg);
    delete_route(&s, id).await.unwrap();
    assert!(delete_route(&s, id)
        .await
        .unwrap_err()
        .to_string()
        .contains("not found"));
}

#[test]
fn bad_input_is_refused_before_it_reaches_the_store() {
    let cfg = RoutingConfig {
        gateways: vec![gw("WAN1", "@wan", None)],
        ..Default::default()
    };
    let bad = |i: GatewayInput| i.validated().unwrap_err().to_string();
    assert!(bad(gi("1abc", "@wan")).contains("name"));
    assert!(bad(gi("a b", "@wan")).contains("name"));
    assert!(bad(gi("OK", "eth0; rm -rf /")).contains("interface"));
    let mut i = gi("OK", "@wan");
    i.address = Some("2001:db8::1".into());
    i.family = Some("inet".into());
    assert!(bad(i).contains("not an IPv4 address"));
    let mut i = gi("OK", "@wan");
    i.address = Some("2001:db8::1".into());
    assert_eq!(
        i.validated().unwrap().family,
        Family::Inet6,
        "family follows the address"
    );
    let mut i = gi("OK", "@wan");
    i.monitor_ip = Some("127.0.0.1".into());
    assert!(bad(i).contains("monitor IP"));
    let mut i = gi("OK", "@wan");
    i.loss_threshold = Some(0);
    assert!(bad(i).contains("loss threshold"));

    let r = |d: &str, g: Option<&str>, i: Option<&str>| {
        RouteInput {
            destination: d.into(),
            gateway: g.map(str::to_string),
            interface: i.map(str::to_string),
            ..Default::default()
        }
        .validated(&cfg, 0)
    };
    assert!(r("0.0.0.0/0", Some("1.2.3.4"), None)
        .unwrap_err()
        .to_string()
        .contains("Default gateway"));
    assert!(r("10.0.0.0/8", None, None)
        .unwrap_err()
        .to_string()
        .contains("gateway, an interface"));
    assert!(r("10.0.0.0/8", Some("NOPE"), None)
        .unwrap_err()
        .to_string()
        .contains("gateway name"));
    assert!(r("10.0.0.0/8", Some("2001:db8::1"), None)
        .unwrap_err()
        .to_string()
        .contains("IPv4"));
    assert!(r("2001:db8::/32", Some("WAN1"), None)
        .unwrap_err()
        .to_string()
        .contains("IPv4 gateway"));
    assert!(r("not-a-net", Some("1.2.3.4"), None).is_err());
    assert!(r("10.0.0.0/8", None, Some("@lan")).is_ok());

    let g = |m: MembersInput| {
        GroupInput {
            name: "G".into(),
            trigger: None,
            members: m,
            description: None,
        }
        .validated()
    };
    let ok = g(MembersInput::Spec("WAN1:1, WAN2:2:5".into())).unwrap();
    assert_eq!(
        ok.members,
        vec![
            Member {
                gateway: "WAN1".into(),
                tier: 1,
                weight: 1
            },
            Member {
                gateway: "WAN2".into(),
                tier: 2,
                weight: 5
            }
        ]
    );
    assert_eq!(ok.trigger, Trigger::Down);
    assert!(g(MembersInput::Spec("".into())).is_err());
    assert!(g(MembersInput::Spec("WAN1:1, WAN1:2".into()))
        .unwrap_err()
        .to_string()
        .contains("twice"));
    assert!(g(MembersInput::Spec("WAN1:9".into()))
        .unwrap_err()
        .to_string()
        .contains("tier"));
    assert!(g(MembersInput::Spec("WAN1:x".into())).is_err());
    assert!(g(MembersInput::Spec("WAN1:1:1:1".into())).is_err());
}

#[cfg(feature = "multiwan")]
#[tokio::test]
async fn groups_need_existing_gateways_of_one_family() {
    let s = store().await;
    save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap();
    let mut v6 = gi("WAN6", "@opt1");
    v6.family = Some("inet6".into());
    save_gateway(&s, None, &v6.validated().unwrap())
        .await
        .unwrap();
    let grp = |spec: &str| {
        GroupInput {
            name: "G".into(),
            trigger: Some("loss".into()),
            members: MembersInput::Spec(spec.into()),
            description: None,
        }
        .validated()
        .unwrap()
    };
    let e = save_group(&s, None, &grp("WAN1:1, NOPE:2"))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("Invalid") && e.contains("NOPE"), "{e}");
    let e = save_group(&s, None, &grp("WAN1:1, WAN6:2"))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("mix IPv4 and IPv6"), "{e}");
    // refused saves leave nothing behind
    assert!(load(&s).await.unwrap().groups.is_empty());
    save_group(&s, None, &grp("WAN1:1")).await.unwrap();
    set_default(&s, Family::Inet, Some("G")).await.unwrap();
    let e = delete_group(&s, "G").await.unwrap_err().to_string();
    assert!(e.contains("default IPv4 gateway"), "{e}");
    let e = delete_gateway(&s, "WAN1").await.unwrap_err().to_string();
    assert!(e.contains("gateway group G"), "{e}");
    let e = save_gateway(&s, None, &gi("G", "@wan").validated().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("already exists"), "{e}");
    set_default(&s, Family::Inet, None).await.unwrap();
    delete_group(&s, "G").await.unwrap();
    delete_gateway(&s, "WAN1").await.unwrap();
}

// ---------------------------------------------------------------------------
// applier + monitor against a fake `ip`
// ---------------------------------------------------------------------------

fn fake() -> FakeCmd {
    FakeCmd {
        links: LINKS.into(),
        addrs: "[]".into(),
        defaults4: DEFAULTS4.into(),
        defaults6: "[]".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn apply_installs_the_routes_and_removes_only_its_own_stale_ones() {
    let s = store().await;
    save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap();
    set_default(&s, Family::Inet, Some("WAN1")).await.unwrap();
    let cfg = load(&s).await.unwrap();
    let r = RouteInput {
        destination: "10.20.0.0/16".into(),
        gateway: Some("192.168.1.2".into()),
        interface: Some("@lan".into()),
        ..Default::default()
    }
    .validated(&cfg, 0)
    .unwrap();
    save_route(&s, None, &r).await.unwrap();
    let mut f = fake();
    // a stale static route from an earlier config, plus our current default
    f.owned.insert(
        ("-4".into(), "251".into()),
        r#"[{"dst":"10.99.0.0/16","gateway":"192.168.1.9","dev":"lan0","flags":[]}]"#.into(),
    );
    f.owned.insert(
        ("-4".into(), "253".into()),
        r#"[{"dst":"default","table":"4250","gateway":"198.51.100.1","dev":"wan1","metric":1,"flags":[]}]"#.into(),
    );
    let f = Arc::new(f);
    let a =
        RoutesApplier::new(f.clone(), PathBuf::from("/nonexistent")).with_status(BTreeMap::new());
    let rep = a.apply(&s).await.unwrap();
    assert_eq!(
        f.writes(),
        [
            "ip -4 route replace default table 65537 metric 1 proto 253 via 198.51.100.1 dev wan1",
            "ip -4 route replace 10.20.0.0/16 metric 0 proto 251 via 192.168.1.2 dev lan0",
            "ip -4 route del 10.99.0.0/16 metric 0 proto 251",
            "ip -4 rule add pref 31000 lookup main suppress_prefixlength 0",
            "ip -4 rule add pref 31100 fwmark 0x10001 lookup 65537",
            "ip -4 rule add pref 31900 lookup 4250",
        ],
        "the default route was already right; nothing else is touched"
    );
    assert_eq!(rep.applied.len(), 6);
    // the dry run shows the same plan without running anything
    let out = a.render(&s).await.unwrap();
    assert!(out.contains(
        "ip -4 route replace default table 4250 metric 1 proto 253 via 198.51.100.1 dev wan1"
    ));
    assert!(
        out.contains("ip -4 rule add pref 31000 lookup main suppress_prefixlength 0"),
        "{out}"
    );
    // status for the UI
    let st = a.status(&s).await.unwrap();
    assert_eq!(st["gateways"][0]["resolved_address"], "198.51.100.1");
    assert_eq!(st["gateways"][0]["dev"], "wan1");
    assert_eq!(st["default_via"]["inet"][0], "WAN1");
}

/// Two gateways with policy tables, so the apply wants several `ip rule`s.
async fn two_gateway_store() -> ConfigStore {
    let s = store().await;
    for (n, i) in [("WAN1", "@wan"), ("WAN2", "@opt1")] {
        save_gateway(&s, None, &gi(n, i).validated().unwrap())
            .await
            .unwrap();
    }
    set_default(&s, Family::Inet, Some("WAN1")).await.unwrap();
    s
}

/// Root cause of the netlab reds "ip -4 rule add pref 31101 ... File exists"
/// (lane-e-routing, lane-s-uplink): `patronus applyd`'s gateway monitor and a
/// root patronus-web (or `patronus apply`) are separate processes, each with its
/// own in-process mutex, so one's read of the kernel's rules and its `rule add`
/// interleaved with the other's. Two appliers sharing a kernel table and a lock
/// file must never both add the same rule.
#[tokio::test]
async fn two_processes_applying_routes_do_not_race_on_ip_rule_add() {
    let s = two_gateway_store().await;
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("run").join(APPLY_LOCK_FILE);
    let mut f = fake();
    f.kernel_rules = Some(std::time::Duration::from_millis(80));
    let f = Arc::new(f);
    let mk = || {
        RoutesApplier::new(f.clone(), PathBuf::from("/nonexistent"))
            .with_status(BTreeMap::new())
            .with_process_lock(lock.clone(), std::time::Duration::from_secs(10))
    };
    let (a, b) = (mk(), mk());
    let (ra, rb) = tokio::join!(a.apply(&s), b.apply(&s));
    ra.unwrap();
    rb.unwrap();
    let adds: Vec<String> = f
        .writes()
        .into_iter()
        .filter(|w| w.contains(" rule add "))
        .collect();
    let mut uniq = adds.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(adds.len(), uniq.len(), "a rule was added twice: {adds:?}");
    assert!(!adds.is_empty());
}

/// The negative control: without the shared lock the same two appliers do
/// race (this is the failure the netlab lanes saw), and the idempotent add
/// is what keeps the apply from failing on a rule that is already there.
#[tokio::test]
async fn a_rule_that_appeared_between_read_and_add_is_not_an_error() {
    let s = two_gateway_store().await;
    let mut f = fake();
    f.kernel_rules = Some(std::time::Duration::from_millis(80));
    let f = Arc::new(f);
    let mk = || {
        RoutesApplier::new(f.clone(), PathBuf::from("/nonexistent")).with_status(BTreeMap::new())
    };
    let (a, b) = (mk(), mk());
    let (ra, rb) = tokio::join!(a.apply(&s), b.apply(&s));
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    let dup = |r: &ApplyReport| r.applied.iter().any(|l| l.contains("already present"));
    assert!(
        dup(&ra) || dup(&rb),
        "no lock: the race must have happened and been absorbed"
    );
    // and the kernel ends up right: a third apply has nothing to do
    let c = mk().apply(&s).await.unwrap();
    assert!(
        c.applied.iter().all(|l| !l.contains(" rule ")),
        "{:?}",
        c.applied
    );
}

#[tokio::test]
async fn a_failing_route_is_reported_and_the_others_still_apply() {
    let s = store().await;
    let cfg = load(&s).await.unwrap();
    for (d, g) in [
        ("10.1.0.0/16", "10.99.99.99"),
        ("10.2.0.0/16", "192.168.1.2"),
    ] {
        let r = RouteInput {
            destination: d.into(),
            gateway: Some(g.into()),
            ..Default::default()
        }
        .validated(&cfg, 0)
        .unwrap();
        save_route(&s, None, &r).await.unwrap();
    }
    let mut f = fake();
    f.addrs = r#"[{"ifindex":2,"ifname":"wan1","addr_info":[{"family":"inet","local":"10.99.99.1","prefixlen":24,"scope":"global"}]}]"#.into();
    f.fail_on = Some("via 10.99.99.99".into());
    let f = Arc::new(f);
    let a =
        RoutesApplier::new(f.clone(), PathBuf::from("/nonexistent")).with_status(BTreeMap::new());
    let e = a.apply(&s).await.unwrap_err().to_string();
    assert!(e.contains("Nexthop has invalid gateway"), "{e}");
    assert!(f.writes().iter().any(|w| w.contains("10.2.0.0/16")));
}

#[tokio::test]
async fn a_route_whose_gateway_is_on_no_interface_yet_is_deferred_not_failed() {
    let s = store().await;
    let cfg = load(&s).await.unwrap();
    for (d, g) in [
        ("10.1.0.0/16", "10.99.99.99"),
        ("10.2.0.0/16", "192.168.1.2"),
    ] {
        let r = RouteInput {
            destination: d.into(),
            gateway: Some(g.into()),
            ..Default::default()
        }
        .validated(&cfg, 0)
        .unwrap();
        save_route(&s, None, &r).await.unwrap();
    }
    let mut f = fake();
    f.fail_on = Some("via 10.99.99.99".into());
    let f = Arc::new(f);
    let a =
        RoutesApplier::new(f.clone(), PathBuf::from("/nonexistent")).with_status(BTreeMap::new());
    let rep = a.apply(&s).await.expect("deferred, not an error");
    assert!(
        rep.warnings
            .iter()
            .any(|w| w.contains("deferred") && w.contains("10.99.99.99")),
        "{:?}",
        rep.warnings
    );
    assert!(f.writes().iter().any(|w| w.contains("10.2.0.0/16")));
}

#[tokio::test]
async fn load_balancing_turns_on_port_hashing() {
    let s = store().await;
    let dir = std::env::temp_dir().join(format!("patronus-routes-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("net/ipv4")).unwrap();
    std::fs::write(dir.join("net/ipv4/fib_multipath_hash_policy"), "0\n").unwrap();
    std::fs::create_dir_all(dir.join("net/ipv4/conf/wan1")).unwrap();
    std::fs::create_dir_all(dir.join("net/ipv4/conf/wan2")).unwrap();
    std::fs::write(dir.join("net/ipv4/conf/wan1/rp_filter"), "1\n").unwrap();
    std::fs::write(dir.join("net/ipv4/conf/wan2/rp_filter"), "0\n").unwrap();
    let a = RoutesApplier::new(Arc::new(fake()), dir.clone());
    let mut rep = ApplyReport::default();
    let one = Desired {
        routes: vec![kr(
            "default",
            1,
            "253",
            &[("198.51.100.1", Some("wan1"), 1)],
        )],
        ..Default::default()
    };
    a.multipath_hashing(&one, &mut rep);
    assert_eq!(
        std::fs::read_to_string(dir.join("net/ipv4/fib_multipath_hash_policy")).unwrap(),
        "0\n"
    );
    let two = Desired {
        routes: vec![kr(
            "default",
            1,
            "253",
            &[
                ("198.51.100.1", Some("wan1"), 1),
                ("203.0.113.1", Some("wan2"), 1),
            ],
        )],
        ..Default::default()
    };
    a.multipath_hashing(&two, &mut rep);
    assert_eq!(
        std::fs::read_to_string(dir.join("net/ipv4/fib_multipath_hash_policy")).unwrap(),
        "1"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("net/ipv4/conf/wan1/rp_filter")).unwrap(),
        "2",
        "strict -> loose"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("net/ipv4/conf/wan2/rp_filter")).unwrap(),
        "0\n",
        "off stays off"
    );
    assert_eq!(rep.applied.len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = s;
}

/// A container's read-only /proc/sys: the hash policy cannot be written.
/// The apply report and every status read must say so (with the fix), not
/// report the load balancing as fully applied.
#[test]
fn an_unwritable_hash_policy_is_a_warning_in_apply_and_status() {
    let dir = std::env::temp_dir().join(format!("patronus-routes-ro-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("net/ipv4")).unwrap();
    // a directory in place of the file: writing fails even as root
    std::fs::create_dir_all(dir.join("net/ipv4/fib_multipath_hash_policy")).unwrap();
    let a = RoutesApplier::new(Arc::new(fake()), dir.clone());
    let lb = Desired {
        routes: vec![kr(
            "default",
            1,
            "253",
            &[
                ("198.51.100.1", Some("wan1"), 1),
                ("203.0.113.1", Some("wan2"), 1),
            ],
        )],
        ..Default::default()
    };
    let mut rep = ApplyReport::default();
    a.multipath_hashing(&lb, &mut rep);
    assert!(rep.applied.is_empty(), "{:?}", rep.applied);
    assert_eq!(rep.warnings.len(), 1, "{:?}", rep.warnings);
    assert!(rep.warnings[0].contains("net.ipv4.fib_multipath_hash_policy should be 1"));
    assert!(rep.warnings[0].contains("--sysctl net.ipv4.fib_multipath_hash_policy=1"));
    let w = a.multipath_hash_warnings(&lb);
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("address pair only"), "{w:?}");

    // a readable 0 (sysctl not set) is reported too; 1 clears it
    std::fs::remove_dir_all(dir.join("net/ipv4/fib_multipath_hash_policy")).unwrap();
    std::fs::write(dir.join("net/ipv4/fib_multipath_hash_policy"), "0\n").unwrap();
    let w = a.multipath_hash_warnings(&lb);
    assert!(w.len() == 1 && w[0].contains("but it is 0"), "{w:?}");
    std::fs::write(dir.join("net/ipv4/fib_multipath_hash_policy"), "1\n").unwrap();
    assert!(a.multipath_hash_warnings(&lb).is_empty());

    // one uplink, or load balancing in the other family only: no warning
    std::fs::write(dir.join("net/ipv4/fib_multipath_hash_policy"), "0\n").unwrap();
    let one = Desired {
        routes: vec![kr(
            "default",
            1,
            "253",
            &[("198.51.100.1", Some("wan1"), 1)],
        )],
        ..Default::default()
    };
    assert!(a.multipath_hash_warnings(&one).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Replies per target; a target missing from the map never answers.
struct FakeProber(Mutex<BTreeMap<IpAddr, f64>>);

#[async_trait]
impl Prober for FakeProber {
    async fn probe(&self, _dev: &str, target: IpAddr) -> Option<f64> {
        self.0.lock().unwrap().get(&target).copied()
    }
}

/// Counts applies.
#[derive(Default)]
struct CountingApplier(Mutex<u32>);

#[async_trait]
impl Applier for CountingApplier {
    fn name(&self) -> &'static str {
        "routes"
    }
    fn phase(&self) -> Phase {
        Phase::Routes
    }
    async fn apply(&self, _s: &ConfigStore) -> Result<ApplyReport> {
        *self.0.lock().unwrap() += 1;
        Ok(ApplyReport::default())
    }
    async fn render(&self, _s: &ConfigStore) -> Result<String> {
        Ok(String::new())
    }
}

#[tokio::test]
async fn the_monitor_marks_a_silent_gateway_down_and_reapplies_on_changes_only() {
    let s = store().await;
    save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap();
    let mut g2 = gi("WAN2", "@opt1");
    g2.monitor_ip = Some("9.9.9.9".into());
    save_gateway(&s, None, &g2.validated().unwrap())
        .await
        .unwrap();
    let mut off = gi("OFF", "lan0");
    off.address = Some("192.168.1.254".into());
    off.monitor_enabled = Some(false);
    save_gateway(&s, None, &off.validated().unwrap())
        .await
        .unwrap();
    let prober = Arc::new(FakeProber(Mutex::new(BTreeMap::from([
        ("198.51.100.1".parse().unwrap(), 2.0),
        ("9.9.9.9".parse().unwrap(), 30.0),
    ]))));
    let applier = Arc::new(CountingApplier::default());
    let mut m = Monitor::new(applier.clone(), Arc::new(fake()), prober.clone());
    for _ in 0..3 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(m.states()["WAN1"].state, GwState::Online);
    assert_eq!(m.states()["WAN2"].state, GwState::Online);
    assert_eq!(
        m.states()["WAN2"].rtt_ms,
        Some(30.0),
        "probed the monitor IP"
    );
    assert_eq!(m.states()["OFF"].state, GwState::Unmonitored);
    // applied when the states first appeared (pending -> online), not on
    // every tick
    let applies = *applier.0.lock().unwrap();
    assert_eq!(applies, 2);
    m.tick(&s).await.unwrap();
    assert_eq!(*applier.0.lock().unwrap(), applies);
    // WAN1 stops answering: down after five lost probes, then one re-apply
    prober
        .0
        .lock()
        .unwrap()
        .remove(&"198.51.100.1".parse().unwrap());
    for _ in 0..4 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(m.states()["WAN1"].state, GwState::Loss);
    m.tick(&s).await.unwrap();
    assert_eq!(m.states()["WAN1"].state, GwState::Down);
    assert_eq!(m.states()["WAN1"].loss_pct, 55);
    let after_down = *applier.0.lock().unwrap();
    assert!(after_down > applies);
    // back
    prober
        .0
        .lock()
        .unwrap()
        .insert("198.51.100.1".parse().unwrap(), 2.0);
    m.tick(&s).await.unwrap();
    assert_ne!(m.states()["WAN1"].state, GwState::Down);
    assert!(*applier.0.lock().unwrap() > after_down);
}

/// Counts probes per target.
struct CountingProber {
    answers: Mutex<BTreeMap<IpAddr, f64>>,
    seen: Mutex<Vec<IpAddr>>,
}

#[async_trait]
impl Prober for CountingProber {
    async fn probe(&self, _dev: &str, target: IpAddr) -> Option<f64> {
        self.seen.lock().unwrap().push(target);
        self.answers.lock().unwrap().get(&target).copied()
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

async fn multi_target_store(reliability: u32, down: u32, up: u32, interval: u32) -> ConfigStore {
    let s = store().await;
    let mut g = gi("WWAN", "@wan");
    g.monitor_ip = Some("192.0.2.1".into());
    g.monitor_ips = Some("192.0.2.2, 192.0.2.3".into());
    g.monitor_reliability = Some(reliability);
    g.monitor_down = Some(down);
    g.monitor_up = Some(up);
    g.monitor_interval = Some(interval);
    save_gateway(&s, None, &g.validated().unwrap())
        .await
        .unwrap();
    s
}

fn counting(answering: &[&str]) -> Arc<CountingProber> {
    Arc::new(CountingProber {
        answers: Mutex::new(answering.iter().map(|a| (ip(a), 5.0)).collect()),
        seen: Mutex::new(vec![]),
    })
}

#[tokio::test]
async fn mwan3_reliability_needs_that_many_monitor_ips_to_answer() {
    let s = multi_target_store(2, 3, 1, 1).await;
    let p = counting(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
    let mut m = Monitor::new(
        Arc::new(CountingApplier::default()),
        Arc::new(fake()),
        p.clone(),
    );
    for _ in 0..3 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(m.states()["WWAN"].state, GwState::Online);
    // every round probed all three targets
    assert_eq!(p.seen.lock().unwrap().len(), 9);
    // one target answers: fewer than the reliability of 2, so the rounds are lost
    p.answers
        .lock()
        .unwrap()
        .retain(|k, _| *k == ip("192.0.2.1"));
    for _ in 0..3 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(
        m.states()["WWAN"].state,
        GwState::Down,
        "down after 3 failed rounds"
    );
    // reliability 1 would have been fine with a single answering target
    let s1 = multi_target_store(1, 3, 1, 1).await;
    let p1 = counting(&["192.0.2.3"]);
    let mut m1 = Monitor::new(Arc::new(CountingApplier::default()), Arc::new(fake()), p1);
    for _ in 0..4 {
        m1.tick(&s1).await.unwrap();
    }
    assert_eq!(m1.states()["WWAN"].state, GwState::Online);
}

#[tokio::test]
async fn mwan3_up_count_holds_a_down_gateway_until_enough_good_rounds() {
    let s = multi_target_store(1, 3, 3, 1).await;
    let p = counting(&["192.0.2.1"]);
    let mut m = Monitor::new(
        Arc::new(CountingApplier::default()),
        Arc::new(fake()),
        p.clone(),
    );
    for _ in 0..3 {
        m.tick(&s).await.unwrap();
    }
    p.answers.lock().unwrap().clear();
    for _ in 0..3 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(m.states()["WWAN"].state, GwState::Down);
    p.answers.lock().unwrap().insert(ip("192.0.2.2"), 5.0);
    for round in 1..=2 {
        m.tick(&s).await.unwrap();
        assert_eq!(
            m.states()["WWAN"].state,
            GwState::Down,
            "still down after {round} good round(s), up = 3"
        );
    }
    m.tick(&s).await.unwrap();
    assert_ne!(
        m.states()["WWAN"].state,
        GwState::Down,
        "up after 3 good rounds"
    );
}

#[tokio::test]
async fn mwan3_interval_spaces_the_probe_rounds() {
    let s = multi_target_store(1, 3, 1, 3600).await;
    let p = counting(&["192.0.2.1"]);
    let mut m = Monitor::new(
        Arc::new(CountingApplier::default()),
        Arc::new(fake()),
        p.clone(),
    );
    for _ in 0..4 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(
        p.seen.lock().unwrap().len(),
        3,
        "one round (3 targets) in an hour-long interval"
    );
}

#[tokio::test]
async fn monitor_settings_are_validated_stored_and_default_to_the_old_behaviour() {
    let s = store().await;
    let mut g = gi("A", "@wan");
    g.monitor_ip = Some("192.0.2.1".into());
    let v = g.validated().unwrap();
    assert!(v.monitor_ips.is_empty());
    assert_eq!(
        (
            v.monitor_reliability,
            v.monitor_interval,
            v.monitor_down,
            v.monitor_up
        ),
        (1, 1, DOWN_AFTER as u32, 1)
    );
    for bad in [
        GatewayInput {
            monitor_ips: Some("192.0.2.2 nonsense".into()),
            ..g.clone()
        },
        GatewayInput {
            monitor_ips: Some("2001:db8::1".into()),
            ..g.clone()
        },
        GatewayInput {
            monitor_reliability: Some(0),
            ..g.clone()
        },
        GatewayInput {
            monitor_reliability: Some(2),
            ..g.clone()
        },
        GatewayInput {
            monitor_interval: Some(0),
            ..g.clone()
        },
        GatewayInput {
            monitor_down: Some(0),
            ..g.clone()
        },
        GatewayInput {
            monitor_up: Some(11),
            ..g.clone()
        },
        GatewayInput {
            monitor_ips: Some(
                "192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7,192.0.2.8,192.0.2.9"
                    .into(),
            ),
            ..g.clone()
        },
    ] {
        assert!(bad.validated().is_err(), "{bad:?}");
    }
    let mut ok = g.clone();
    ok.monitor_ips = Some("192.0.2.2, 192.0.2.3 192.0.2.2".into());
    ok.monitor_reliability = Some(2);
    ok.monitor_interval = Some(10);
    ok.monitor_down = Some(3);
    ok.monitor_up = Some(5);
    save_gateway(&s, None, &ok.validated().unwrap())
        .await
        .unwrap();
    let back = load(&s).await.unwrap();
    let g = back.gateway("A").unwrap();
    assert_eq!(g.monitor_ips, vec![ip("192.0.2.2"), ip("192.0.2.3")]);
    assert_eq!(
        (
            g.monitor_reliability,
            g.monitor_interval,
            g.monitor_down,
            g.monitor_up
        ),
        (2, 10, 3, 5)
    );
    assert_eq!(g.targets(None).len(), 3);
}

/// Answers per probe id (`true` = ok); an id missing from the map fails.
struct FakeExtra(Mutex<BTreeMap<i64, bool>>);

#[async_trait]
impl ExtraProber for FakeExtra {
    async fn run(&self, _dev: &str, spec: &ProbeSpec) -> std::result::Result<f64, String> {
        if self
            .0
            .lock()
            .unwrap()
            .get(&spec.id)
            .copied()
            .unwrap_or(false)
        {
            Ok(12.0)
        } else {
            Err(format!("{} refused", spec.kind.as_str()))
        }
    }
}

/// One tick, then give the background probe round time to land.
async fn tick_and_settle(m: &mut Monitor, s: &ConfigStore) {
    m.tick(s).await.unwrap();
    for _ in 0..200 {
        if !m.extra_busy.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_failing_critical_probe_takes_the_gateway_down_a_plain_one_only_shows() {
    let s = store().await;
    save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap();
    for (kind, target, port, name, critical) in [
        ("dns", "1.1.1.1", Some(53), "example.com", 1),
        ("http", "https://example.com/", None, "", 0),
    ] {
        sqlx::query("INSERT INTO ins_uplink_probes (gateway, kind, target, port, name, critical, enabled) VALUES ('WAN1',?,?,?,?,?,1)")
            .bind(kind).bind(target).bind(port).bind(name).bind(critical)
            .execute(s.pool().unwrap()).await.unwrap();
    }
    let ids: Vec<i64> = load_probes(&s).await.iter().map(|p| p.id).collect();
    let (dns, http) = (ids[0], ids[1]);
    let prober = Arc::new(FakeProber(Mutex::new(BTreeMap::from([(
        "198.51.100.1".parse().unwrap(),
        2.0,
    )]))));
    let extra = Arc::new(FakeExtra(Mutex::new(BTreeMap::from([
        (dns, true),
        (http, true),
    ]))));
    let applier = Arc::new(CountingApplier::default());
    let mut m = Monitor::new(applier, Arc::new(fake()), prober).with_extra(extra.clone());
    // without with_extra nothing is probed: a monitor built the old way has no extra results
    for _ in 0..6 {
        tick_and_settle(&mut m, &s).await;
    }
    let st = &m.states()["WAN1"];
    assert_eq!(st.state, GwState::Online);
    assert_eq!(st.probes.len(), 2, "both probes ran: {:?}", st.probes);
    assert!(st.probes.iter().all(|p| p.ok) && st.probes.iter().any(|p| p.critical));
    // the plain HTTP probe fails: shown, but ping still decides the state
    extra.0.lock().unwrap().insert(http, false);
    for _ in 0..12 {
        tick_and_settle(&mut m, &s).await;
    }
    let st = &m.states()["WAN1"];
    assert_eq!(
        st.state,
        GwState::Online,
        "a non-critical probe never fails a gateway over"
    );
    let p = st.probes.iter().find(|p| p.id == http).unwrap();
    assert!(!p.ok && p.error.as_deref() == Some("http refused"), "{p:?}");
    // the critical DNS probe fails: after the hysteresis the samples count as lost -> Down
    extra.0.lock().unwrap().insert(dns, false);
    for _ in 0..25 {
        tick_and_settle(&mut m, &s).await;
    }
    let st = &m.states()["WAN1"];
    assert_eq!(
        st.state,
        GwState::Down,
        "ping answers but critical DNS is dead: {st:?}"
    );
    assert!(
        st.detail
            .as_deref()
            .unwrap_or("")
            .contains("critical dns probe"),
        "{:?}",
        st.detail
    );
    assert!(
        !usable(st.state, Trigger::Down),
        "so a group with trigger 'down' stops using it"
    );
    // DNS comes back: the gateway recovers
    extra.0.lock().unwrap().insert(dns, true);
    for _ in 0..40 {
        tick_and_settle(&mut m, &s).await;
        if m.states()["WAN1"].state == GwState::Online {
            break;
        }
    }
    assert_eq!(m.states()["WAN1"].state, GwState::Online);
}

#[tokio::test]
async fn disabled_probes_are_skipped_and_a_deleted_gateway_takes_its_probes_along() {
    let s = store().await;
    save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap();
    sqlx::query("INSERT INTO ins_uplink_probes (gateway, kind, target, port, name, critical, enabled) VALUES ('WAN1','tcp','192.0.2.9',443,'',0,1)")
        .execute(s.pool().unwrap()).await.unwrap();
    sqlx::query("INSERT INTO ins_uplink_probes (gateway, kind, target, port, name, critical, enabled) VALUES ('WAN1','tcp','192.0.2.10',443,'',0,0)")
        .execute(s.pool().unwrap()).await.unwrap();
    let extra = Arc::new(FakeExtra(Mutex::new(BTreeMap::new())));
    let prober = Arc::new(FakeProber(Mutex::new(BTreeMap::from([(
        "198.51.100.1".parse().unwrap(),
        2.0,
    )]))));
    let mut m = Monitor::new(
        Arc::new(CountingApplier::default()),
        Arc::new(fake()),
        prober,
    )
    .with_extra(extra);
    tick_and_settle(&mut m, &s).await;
    tick_and_settle(&mut m, &s).await; // the first round's results are read by the next tick
    assert_eq!(
        m.states()["WAN1"].probes.len(),
        1,
        "the disabled probe is skipped"
    );
    // deleting the gateway removes its probes (foreign key) and their results disappear
    sqlx::query("DELETE FROM route_gateways WHERE name='WAN1'")
        .execute(s.pool().unwrap())
        .await
        .unwrap();
    assert!(load_probes(&s).await.is_empty());
}

#[test]
fn probe_targets_are_pinned_to_their_gateway_like_a_monitor_ip() {
    let (mut cfg, res) = two_wan_cfg();
    cfg.groups.clear();
    cfg.default4 = Some("WAN2".into());
    cfg.gateways[0].monitor_ip = Some("9.9.9.9".parse().unwrap());
    cfg.probe_targets = vec![
        ("WAN1".into(), "1.1.1.1".parse().unwrap()),
        ("WAN1".into(), "1.1.1.1".parse().unwrap()), // two probes, one target: one route
        ("WAN1".into(), "9.9.9.9".parse().unwrap()), // already the monitor IP
        ("WAN2".into(), "9.9.9.9".parse().unwrap()), // another gateway's monitor IP: refused
        ("WAN2".into(), "8.8.8.8".parse().unwrap()),
        ("WAN2".into(), "203.0.113.1".parse().unwrap()), // the gateway itself: on-link already
        ("NOPE".into(), "7.7.7.7".parse().unwrap()),
        ("WAN2".into(), "2001:db8::53".parse().unwrap()), // IPv6 target on an IPv4 gateway
    ];
    let d = desired(&cfg, &res, &BTreeMap::new(), &BTreeMap::new());
    let lines: Vec<String> = d
        .routes
        .iter()
        .map(|r| r.replace_args().join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            "-4 route replace default table 4250 metric 1 proto 253 via 203.0.113.1 dev wan2",
            "-4 route replace 9.9.9.9/32 metric 0 proto 252 via 198.51.100.1 dev wan1",
            "-4 route replace 1.1.1.1/32 metric 0 proto 252 via 198.51.100.1 dev wan1",
            "-4 route replace 8.8.8.8/32 metric 0 proto 252 via 203.0.113.1 dev wan2",
        ]
    );
    assert!(
        d.warnings
            .iter()
            .any(|w| w.contains("9.9.9.9 of gateway WAN2 is already pinned to WAN1")),
        "{:?}",
        d.warnings
    );
}

#[test]
fn a_monitor_ip_shared_by_two_gateways_is_pinned_once() {
    // kingscross 2026-11-30: wan and wwan (imported from mwan3) both monitor
    // 1.1.1.1; two /32 routes for one address made every reconcile flip it
    let (mut cfg, res) = two_wan_cfg();
    cfg.groups.clear();
    cfg.default4 = Some("WAN1".into());
    cfg.gateways[0].monitor_ips = vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()];
    cfg.gateways[1].monitor_ips = vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()];
    let d = desired(&cfg, &res, &BTreeMap::new(), &BTreeMap::new());
    let pins: Vec<String> = d
        .routes
        .iter()
        .filter(|r| r.proto == MONITOR_PROTO)
        .map(|r| r.replace_args().join(" "))
        .collect();
    assert_eq!(
        pins,
        [
            "-4 route replace 1.1.1.1/32 metric 0 proto 252 via 198.51.100.1 dev wan1",
            "-4 route replace 9.9.9.9/32 metric 0 proto 252 via 198.51.100.1 dev wan1",
            "-4 route replace 8.8.8.8/32 metric 0 proto 252 via 203.0.113.1 dev wan2",
        ]
    );
    assert!(
        d.warnings
            .iter()
            .any(|w| w.contains("monitor IP 1.1.1.1 of gateway WAN2 is also monitored by WAN1")),
        "{:?}",
        d.warnings
    );
}

#[test]
fn probe_addresses_come_from_ip_literals_only() {
    let p = |kind, target: &str| ProbeSpec {
        id: 1,
        gateway: "G".into(),
        kind,
        target: target.into(),
        port: Some(443),
        name: String::new(),
        critical: false,
        enabled: true,
    };
    let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
    assert_eq!(probe_address(&p(ProbeKind::Tcp, "1.1.1.1")), ip("1.1.1.1"));
    assert_eq!(
        probe_address(&p(ProbeKind::Dns, "2001:db8::1")),
        ip("2001:db8::1")
    );
    assert_eq!(
        probe_address(&p(ProbeKind::Http, "http://192.0.2.7/health")),
        ip("192.0.2.7")
    );
    assert_eq!(
        probe_address(&p(ProbeKind::Http, "https://192.0.2.7:8443/x?y=1")),
        ip("192.0.2.7")
    );
    assert_eq!(
        probe_address(&p(ProbeKind::Http, "http://[2001:db8::7]:8080/")),
        ip("2001:db8::7")
    );
    assert_eq!(
        probe_address(&p(ProbeKind::Http, "https://example.com/")),
        None,
        "a name cannot be pinned"
    );
    assert_eq!(probe_address(&p(ProbeKind::Tcp, "example.com")), None);
}

#[test]
fn failback_gate_holds_a_recovered_gateway_for_its_delay() {
    use GwState::*;
    // no delay: back at once
    assert_eq!(failback_gate(Down, Online, 0, None, 100, 0), (Online, None));
    // healthy gateway is never held
    assert_eq!(
        failback_gate(Online, Online, 0, None, 100, 30),
        (Online, None)
    );
    // down -> first healthy sample starts the hold-down and stays down
    assert_eq!(
        failback_gate(Down, Online, 0, None, 100, 30),
        (Down, Some(100))
    );
    assert_eq!(
        failback_gate(Down, Pending, 0, Some(100), 110, 30),
        (Down, Some(100))
    );
    assert_eq!(
        failback_gate(Loss, Online, 0, Some(100), 129, 30),
        (Loss, Some(100))
    );
    // delay served
    assert_eq!(
        failback_gate(Latency, Online, 0, Some(100), 130, 30),
        (Online, None)
    );
    // a bad sample during the hold-down restarts the run
    assert_eq!(
        failback_gate(Down, Down, 0, Some(100), 115, 30),
        (Down, None)
    );
    assert_eq!(
        failback_gate(Down, Loss, 0, Some(100), 115, 30),
        (Loss, None)
    );
    // unmonitored is not a recovery
    assert_eq!(
        failback_gate(Down, Unmonitored, 0, None, 100, 30),
        (Unmonitored, None)
    );
    // quality verification: a window that still holds lost probes is not a
    // recovery, the hold-down run does not start and an open run restarts
    assert_eq!(failback_gate(Down, Online, 10, None, 100, 30), (Down, None));
    assert_eq!(
        failback_gate(Loss, Online, 10, Some(100), 140, 30),
        (Loss, None)
    );
    // with no delay configured the old behaviour stays
    assert_eq!(
        failback_gate(Down, Online, 10, None, 100, 0),
        (Online, None)
    );
}

#[test]
fn loss_state_has_hysteresis() {
    use GwState::*;
    // entering Loss is unchanged: evaluate() decides at the threshold
    assert_eq!(loss_hysteresis(Some(Online), Online, 10, 20), Online);
    assert_eq!(loss_hysteresis(None, Online, 10, 20), Online);
    // in Loss at a 20 % threshold: 10 % (half) or more keeps it in Loss
    assert_eq!(loss_hysteresis(Some(Loss), Online, 19, 20), Loss);
    assert_eq!(loss_hysteresis(Some(Loss), Online, 10, 20), Loss);
    assert_eq!(loss_hysteresis(Some(Loss), Latency, 10, 20), Loss);
    // below half it recovers
    assert_eq!(loss_hysteresis(Some(Loss), Online, 9, 20), Online);
    assert_eq!(loss_hysteresis(Some(Loss), Online, 0, 20), Online);
    // other fresh states are never overridden
    assert_eq!(loss_hysteresis(Some(Loss), Down, 100, 20), Down);
    assert_eq!(loss_hysteresis(Some(Loss), Pending, 0, 20), Pending);
    // a gateway that was Down or Latency is not held by this rule
    assert_eq!(loss_hysteresis(Some(Down), Online, 15, 20), Online);
    assert_eq!(loss_hysteresis(Some(Latency), Online, 15, 20), Online);
    // threshold 0 is not a hysteresis band
    assert_eq!(loss_hysteresis(Some(Loss), Online, 0, 0), Online);
}

#[tokio::test]
async fn failback_delay_is_validated_and_stored() {
    let s = store().await;
    let mut i = gi("WAN1", "@wan");
    i.failback_delay = Some(MAX_FAILBACK_SECS + 1);
    assert!(i
        .validated()
        .unwrap_err()
        .to_string()
        .contains("failback delay"));
    i.failback_delay = Some(45);
    save_gateway(&s, None, &i.validated().unwrap())
        .await
        .unwrap();
    assert_eq!(
        load(&s)
            .await
            .unwrap()
            .gateway("WAN1")
            .unwrap()
            .failback_delay,
        45
    );
    save_gateway(&s, None, &gi("WAN2", "@opt1").validated().unwrap())
        .await
        .unwrap();
    assert_eq!(
        load(&s)
            .await
            .unwrap()
            .gateway("WAN2")
            .unwrap()
            .failback_delay,
        0
    );
}

fn ramping(rec: i64, ramp: u32) -> GwStatus {
    let mut s = st(GwState::Online);
    s.recovered_at = Some(rec);
    s.ramp_secs = ramp;
    s
}

#[test]
fn ramp_pct_grows_in_steps_over_the_ramp() {
    let s = ramping(1000, 90);
    assert_eq!(ramp_pct(Some(&s), 1000), 10);
    assert_eq!(ramp_pct(Some(&s), 1009), 10);
    assert_eq!(ramp_pct(Some(&s), 1010), 20);
    assert_eq!(ramp_pct(Some(&s), 1045), 50);
    assert_eq!(ramp_pct(Some(&s), 1089), 90);
    assert_eq!(ramp_pct(Some(&s), 1090), 100);
    // off, unknown or never recovered: no ramp
    assert_eq!(ramp_pct(Some(&ramping(1000, 0)), 1000), 100);
    assert_eq!(ramp_pct(Some(&st(GwState::Online)), 1000), 100);
    assert_eq!(ramp_pct(None, 1000), 100);
}

#[test]
fn a_recovering_tier_shares_traffic_with_the_fallback_tier() {
    let (cfg, res) = two_wan_cfg();
    let g = &cfg.groups[0];
    let w = |s: &BTreeMap<String, GwStatus>, now: i64| {
        select_weighted(g, &res, s, now)
            .into_iter()
            .map(|(m, w)| (m.gateway.clone(), w))
            .collect::<Vec<_>>()
    };
    let one = |n: &str, w: u32| (n.to_string(), w);
    // no ramp: exactly the old selection and weights
    assert_eq!(w(&BTreeMap::new(), 5), [one("WAN1", 1)]);
    // WAN1 recovered at t=100 with a 100 s ramp: at t=125 it gets 30 %,
    // the tier-2 members split the other 70 % by their weights
    let s = BTreeMap::from([("WAN1".to_string(), ramping(100, 100))]);
    assert_eq!(
        w(&s, 125),
        [one("WAN1", 30), one("WAN2", 17), one("WAN3", 52)]
    );
    // ramp over: WAN1 alone again
    assert_eq!(w(&s, 200), [one("WAN1", 1)]);
    // nothing to fall back to (tier 2 down): the recovered tier carries all
    let mut s2 = s.clone();
    s2.insert("WAN2".into(), st(GwState::Down));
    s2.insert("WAN3".into(), st(GwState::Down));
    assert_eq!(w(&s2, 125), [one("WAN1", 1)]);
    // a gateway that is down is never ramped in
    let mut s3 = BTreeMap::from([("WAN1".to_string(), ramping(100, 100))]);
    s3.get_mut("WAN1").unwrap().state = GwState::Down;
    assert_eq!(w(&s3, 125), [one("WAN2", 1), one("WAN3", 3)]);
}

#[test]
fn ramping_group_renders_one_weighted_multipath_default() {
    if !MULTIWAN {
        return;
    }
    let (mut cfg, res) = two_wan_cfg();
    cfg.default4 = Some("FAILOVER".into());
    let s = BTreeMap::from([("WAN1".to_string(), ramping(now() - 10, 100))]);
    let d = desired(&cfg, &res, &s, &BTreeMap::new());
    let dr = d.routes.iter().find(|r| r.dst == "default").unwrap();
    let mut devs: Vec<&str> = dr.hops.iter().filter_map(|h| h.dev.as_deref()).collect();
    devs.sort();
    assert_eq!(devs, ["wan1", "wan2", "wan3"], "{dr:?}");
    let wan1 = dr.hops.iter().find(|h| h.dev.as_deref() == Some("wan1"));
    assert_eq!(wan1.map(|h| h.weight), Some(10), "{dr:?}");
}

#[tokio::test]
async fn failback_ramp_is_validated_and_stored() {
    let s = store().await;
    let mut i = gi("WAN1", "@wan");
    i.failback_ramp = Some(MAX_FAILBACK_SECS + 1);
    assert!(i
        .validated()
        .unwrap_err()
        .to_string()
        .contains("failback ramp"));
    i.failback_ramp = Some(60);
    save_gateway(&s, None, &i.validated().unwrap())
        .await
        .unwrap();
    assert_eq!(
        load(&s)
            .await
            .unwrap()
            .gateway("WAN1")
            .unwrap()
            .failback_ramp,
        60
    );
}

// ---------------------------------------------------------------------------
// reply routing (reply-to)
// ---------------------------------------------------------------------------

fn reply_wan(
    dev: &str,
    role: &str,
    n: u32,
    gw4: Option<&str>,
) -> patronus_config::policy::ReplyWan {
    patronus_config::policy::ReplyWan {
        dev: dev.into(),
        role: role.into(),
        mark: n << 24,
        gateway4: gw4.map(str::to_string),
        gateway6: None,
    }
}

#[test]
fn reply_tables_use_the_static_gateway_or_the_one_the_kernel_learned() {
    let cfg = RoutingConfig {
        reply: vec![
            reply_wan("wan1", "wan", 1, None),
            reply_wan("wan2", "opt1", 2, Some("203.0.113.7")),
            reply_wan("ppp0", "opt2", 3, None),
            reply_wan("wan3", "opt3", 4, None),
        ],
        ..Default::default()
    };
    let routes = reply_routes(&cfg, &kernel());
    let line = |r: &KRoute| r.replace_args().join(" ");
    let lines: Vec<String> = routes.iter().map(line).collect();
    // wan1: learned from its DHCP default; wan2: the configured gateway wins over the learned one;
    // ppp0: point to point (no next hop); wan3: no default route at all -> no table (and the 253 route
    // Patronus itself installs on wan2 is never "learned")
    assert_eq!(
        lines,
        [
            "-4 route replace default table 16777216 metric 1 proto 253 via 198.51.100.1 dev wan1",
            "-4 route replace default table 33554432 metric 1 proto 253 via 203.0.113.7 dev wan2",
            "-4 route replace default table 50331648 metric 1 proto 253 dev ppp0",
        ],
        "{lines:#?}"
    );
}

#[test]
fn reply_marks_become_masked_fwmark_rules_next_to_the_policy_rules() {
    let cfg = RoutingConfig {
        reply: vec![
            reply_wan("wan1", "wan", 1, None),
            reply_wan("wan2", "opt1", 2, Some("203.0.113.7")),
        ],
        ..Default::default()
    };
    let mut d = Desired::default();
    d.routes.extend(reply_routes(&cfg, &kernel()));
    // a policy-routing table (gateway mark) in the same plan
    d.routes.push(KRoute {
        v6: false,
        dst: "default".into(),
        metric: 1,
        proto: DEFAULT_PROTO.into(),
        table: 0x10001,
        hops: vec![Hop {
            via: Some("203.0.113.1".into()),
            dev: Some("wan2".into()),
            weight: 1,
        }],
    });
    let lines: Vec<String> = rule_ops(&wanted_rules(&d), &[])
        .iter()
        .map(|o| o.join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            "-4 rule add pref 31000 lookup main suppress_prefixlength 0",
            "-4 rule add pref 31100 fwmark 0x10001 lookup 65537",
            "-4 rule add pref 31501 fwmark 0x1000000/0xff000000 lookup 16777216",
            "-4 rule add pref 31502 fwmark 0x2000000/0xff000000 lookup 33554432",
        ]
    );
    // what `ip -j rule show` prints for them parses back to the same rules: no churn on the next apply
    let listing = r#"[{"priority":31000,"src":"all","table":"main","suppress_prefixlen":0},
        {"priority":31100,"src":"all","fwmark":"0x10001","table":"65537"},
        {"priority":31501,"src":"all","fwmark":"0x1000000/0xff000000","table":"16777216"},
        {"priority":31502,"src":"all","fwmark":"0x2000000/0xff000000","table":"33554432"}]"#;
    let have = parse_rules(listing, false).unwrap();
    assert!(rule_ops(&wanted_rules(&d), &have).is_empty());
    assert_eq!(have[2].fwmask, Some(0xff00_0000));
    assert_eq!(have[1].fwmask, None);
    // the policy mark 0x10001 and the reply mark space never overlap
    assert_eq!(0x10001 & patronus_config::policy::REPLY_MARK_MASK, 0);
    assert!(patronus_config::policy::is_reply_table(0x2000000));
    assert!(!patronus_config::policy::is_reply_table(0x10001));
}

#[test]
fn a_changed_learned_gateway_changes_the_reply_table() {
    let cfg = RoutingConfig {
        reply: vec![reply_wan("wan1", "wan", 1, None)],
        ..Default::default()
    };
    let mut k = kernel();
    let before = reply_routes(&cfg, &k);
    for r in k.default_routes.iter_mut().filter(|r| r.dev == "wan1") {
        r.gateway = Some("198.51.100.77".into());
    }
    let after = reply_routes(&cfg, &k);
    assert_ne!(before, after);
    assert_eq!(after[0].hops[0].via.as_deref(), Some("198.51.100.77"));
    // the diff a monitor tick applies: replace the table's default, nothing else
    let ops: Vec<String> = diff(&after, &before).iter().map(|o| o.join(" ")).collect();
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(ops[0].contains("via 198.51.100.77 dev wan1"));
}

/// `ip -j rule show` prints the mask of `fwmark 0x1000000/0xff000000` as a separate `fwmask` field; reading
/// it as "no mask" made every apply delete and re-add the reply rules (found by lane-e-routing's no-op check).
#[test]
fn the_fwmask_field_of_ip_j_rule_is_read_back() {
    let listing = r#"[{"priority":31501,"src":"all","fwmark":"0x1000000","fwmask":"0xff000000","table":"16777216"},
        {"priority":31100,"src":"all","fwmark":"0x10001","fwmask":"0xffffffff","table":"65537"}]"#;
    let rules = parse_rules(listing, false).unwrap();
    assert_eq!(rules[0].fwmark, Some(0x100_0000));
    assert_eq!(rules[0].fwmask, Some(0xff00_0000));
    assert_eq!(rules[1].fwmask, None, "a full mask is the same as none");
}

#[tokio::test]
async fn a_failed_over_wan_loses_its_tracked_connections_and_only_those() {
    let s = store().await;
    save_gateway(&s, None, &gi("WAN1", "@wan").validated().unwrap())
        .await
        .unwrap();
    let mut g2 = gi("WAN2", "@opt1");
    g2.monitor_ip = Some("9.9.9.9".into());
    save_gateway(&s, None, &g2.validated().unwrap())
        .await
        .unwrap();
    let prober = Arc::new(FakeProber(Mutex::new(BTreeMap::from([
        ("198.51.100.1".parse().unwrap(), 2.0),
        ("9.9.9.9".parse().unwrap(), 30.0),
    ]))));
    let cmd = Arc::new(FakeCmd {
        addrs: r#"[
 {"ifindex":2,"ifname":"wan1","addr_info":[{"family":"inet","local":"198.51.100.2","prefixlen":24,"scope":"global"}]},
 {"ifindex":3,"ifname":"wan2","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":24,"scope":"global"}]}
]"#
        .into(),
        ..fake()
    });
    let mut m = Monitor::new(
        Arc::new(CountingApplier::default()),
        cmd.clone(),
        prober.clone(),
    );
    for _ in 0..3 {
        m.tick(&s).await.unwrap();
    }
    let flushes = |c: &FakeCmd| -> Vec<String> {
        c.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("conntrack"))
            .cloned()
            .collect()
    };
    assert!(flushes(&cmd).is_empty(), "nothing failed yet");
    // WAN1 goes silent
    prober
        .0
        .lock()
        .unwrap()
        .remove(&"198.51.100.1".parse().unwrap());
    for _ in 0..6 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(m.states()["WAN1"].state, GwState::Down);
    let f = flushes(&cmd);
    assert!(
        f.contains(&"conntrack -D --reply-dst 198.51.100.2".to_string())
            && f.contains(&"conntrack -D --dst 198.51.100.2".to_string()),
        "{f:?}"
    );
    assert!(
        f.iter().all(|l| !l.contains("203.0.113.2")),
        "the working WAN2 keeps its flows: {f:?}"
    );
    // once, at the transition, not on every tick
    let n = f.len();
    for _ in 0..3 {
        m.tick(&s).await.unwrap();
    }
    assert_eq!(flushes(&cmd).len(), n);
}

#[test]
fn via_gateway_reads_the_next_hop() {
    let op: Vec<String> = [
        "-4",
        "route",
        "replace",
        "10.104.130.0/24",
        "via",
        "10.69.69.9",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(via_gateway(&op), Some("10.69.69.9".parse().unwrap()));
    assert_eq!(via_gateway(&op[..4]), None);
}
