//! Network interfaces: listing (rtnetlink) and the interfaces [`Applier`]
//! (lane C): store -> kernel for roles, static/DHCP/PPPoE addressing,
//! IPv6, MTU/MAC, VLANs, bonds and bridges. See [`InterfacesApplier`].

use futures::TryStreamExt;
use patronus_core::{
    types::{Interface, IpNetwork},
    Error, Result,
};
use rtnetlink::{new_connection, Handle};
use std::net::IpAddr;

/// Manages network interfaces
pub struct InterfaceManager {
    handle: Handle,
}

impl InterfaceManager {
    /// Create a new interface manager
    pub async fn new() -> Result<Self> {
        let (connection, handle, _) = new_connection()
            .map_err(|e| Error::Network(format!("Failed to create netlink connection: {}", e)))?;

        // Spawn the connection in the background
        tokio::spawn(connection);

        Ok(Self { handle })
    }

    /// List all network interfaces
    pub async fn list(&self) -> Result<Vec<Interface>> {
        let mut links = self.handle.link().get().execute();
        let mut interfaces = Vec::new();

        while let Some(msg) = links
            .try_next()
            .await
            .map_err(|e| Error::Network(format!("Failed to get interfaces: {}", e)))?
        {
            use netlink_packet_route::link::LinkAttribute;

            let name = msg
                .attributes
                .iter()
                .find_map(|attr| {
                    if let LinkAttribute::IfName(name) = attr {
                        Some(name.clone())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| format!("interface{}", msg.header.index));

            // Extract MAC address
            let mac_address = msg.attributes.iter().find_map(|attr| {
                if let LinkAttribute::Address(addr) = attr {
                    Some(
                        addr.iter()
                            .map(|b| format!("{:02x}", b))
                            .collect::<Vec<_>>()
                            .join(":"),
                    )
                } else {
                    None
                }
            });

            // Get IP addresses for this interface
            let ip_addresses = self.get_interface_ips(msg.header.index).await?;

            // Extract MTU from attributes if available
            let mtu = msg
                .attributes
                .iter()
                .find_map(|attr| {
                    if let LinkAttribute::Mtu(mtu) = attr {
                        Some(*mtu)
                    } else {
                        None
                    }
                })
                .unwrap_or(1500); // Default MTU

            // Check if interface is up by looking for IFF_UP flag
            let enabled = msg
                .header
                .flags
                .iter()
                .any(|flag| matches!(flag, netlink_packet_route::link::LinkFlag::Up));

            let interface = Interface {
                name,
                mac_address,
                ip_addresses,
                mtu,
                enabled,
                index: msg.header.index,
            };

            interfaces.push(interface);
        }

        Ok(interfaces)
    }

    /// Get IP addresses for a specific interface
    async fn get_interface_ips(&self, index: u32) -> Result<Vec<IpAddr>> {
        let mut addresses = self.handle.address().get().execute();
        let mut ips = Vec::new();

        while let Some(msg) = addresses
            .try_next()
            .await
            .map_err(|e| Error::Network(format!("Failed to get addresses: {}", e)))?
        {
            // Check if this address belongs to our interface
            if msg.header.index != index {
                continue;
            }

            use netlink_packet_route::address::AddressAttribute;

            // Extract the address
            for attr in &msg.attributes {
                if let AddressAttribute::Address(addr) = attr {
                    ips.push(*addr);
                }
            }
        }

        Ok(ips)
    }

    /// Get a specific interface by name
    pub async fn get_by_name(&self, name: &str) -> Result<Option<Interface>> {
        let interfaces = self.list().await?;
        Ok(interfaces.into_iter().find(|iface| iface.name == name))
    }

    /// Get a specific interface by index
    pub async fn get_by_index(&self, index: u32) -> Result<Option<Interface>> {
        let interfaces = self.list().await?;
        Ok(interfaces.into_iter().find(|iface| iface.index == index))
    }

    /// Enable a network interface (bring it up)
    pub async fn enable(&self, name: &str) -> Result<()> {
        let interface = self
            .get_by_name(name)
            .await?
            .ok_or_else(|| Error::Network(format!("Interface not found: {}", name)))?;

        self.handle
            .link()
            .set(interface.index)
            .up()
            .execute()
            .await
            .map_err(|e| Error::Network(format!("Failed to enable interface {}: {}", name, e)))?;

        tracing::info!("Enabled interface: {}", name);
        Ok(())
    }

    /// Disable a network interface (bring it down)
    pub async fn disable(&self, name: &str) -> Result<()> {
        let interface = self
            .get_by_name(name)
            .await?
            .ok_or_else(|| Error::Network(format!("Interface not found: {}", name)))?;

        self.handle
            .link()
            .set(interface.index)
            .down()
            .execute()
            .await
            .map_err(|e| Error::Network(format!("Failed to disable interface {}: {}", name, e)))?;

        tracing::info!("Disabled interface: {}", name);
        Ok(())
    }

    /// Set MTU for an interface
    pub async fn set_mtu(&self, name: &str, mtu: u32) -> Result<()> {
        let interface = self
            .get_by_name(name)
            .await?
            .ok_or_else(|| Error::Network(format!("Interface not found: {}", name)))?;

        self.handle
            .link()
            .set(interface.index)
            .mtu(mtu)
            .execute()
            .await
            .map_err(|e| Error::Network(format!("Failed to set MTU for {}: {}", name, e)))?;

        tracing::info!("Set MTU for {} to {}", name, mtu);
        Ok(())
    }

    /// Add an IP address to an interface
    pub async fn add_ip(&self, name: &str, ip: IpNetwork) -> Result<()> {
        let interface = self
            .get_by_name(name)
            .await?
            .ok_or_else(|| Error::Network(format!("Interface not found: {}", name)))?;

        self.handle
            .address()
            .add(interface.index, ip.addr, ip.prefix_len)
            .execute()
            .await
            .map_err(|e| Error::Network(format!("Failed to add IP {} to {}: {}", ip, name, e)))?;

        tracing::info!("Added IP {} to interface {}", ip.to_string(), name);
        Ok(())
    }

    /// Remove an IP address from an interface
    pub async fn remove_ip(&self, name: &str, ip: IpNetwork) -> Result<()> {
        let interface = self
            .get_by_name(name)
            .await?
            .ok_or_else(|| Error::Network(format!("Interface not found: {}", name)))?;

        self.handle
            .address()
            .del(
                self.handle
                    .address()
                    .add(interface.index, ip.addr, ip.prefix_len)
                    .message_mut()
                    .clone(),
            )
            .execute()
            .await
            .map_err(|e| {
                Error::Network(format!("Failed to remove IP {} from {}: {}", ip, name, e))
            })?;

        tracing::info!("Removed IP {} from interface {}", ip.to_string(), name);
        Ok(())
    }

    /// Flush all IP addresses from an interface
    pub async fn flush_ips(&self, name: &str) -> Result<()> {
        let interface = self
            .get_by_name(name)
            .await?
            .ok_or_else(|| Error::Network(format!("Interface not found: {}", name)))?;

        // Get all addresses for this interface
        let mut addresses = self.handle.address().get().execute();

        while let Some(msg) = addresses
            .try_next()
            .await
            .map_err(|e| Error::Network(format!("Failed to get addresses: {}", e)))?
        {
            if msg.header.index != interface.index {
                continue;
            }

            // Delete this address
            self.handle
                .address()
                .del(msg)
                .execute()
                .await
                .map_err(|e| Error::Network(format!("Failed to delete address: {}", e)))?;
        }

        tracing::info!("Flushed all IPs from interface: {}", name);
        Ok(())
    }
}

// =====================================================================
// Interfaces applier (lane C, boot phase `interfaces`)
// =====================================================================

use crate::dhcp_client;
use crate::linkstate::{argv, Cmd, KLink, KernelState, SystemCmd, MANAGED_ALIAS};
use crate::netconf::{IfaceConfig, NetConfig, V4Mode, V6Mode};
use crate::supervise::{DaemonSpec, NetPaths, Supervisor};
use async_trait::async_trait;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::declarative::{DeclarativeConfig, ResourceKind, ResourceSpec};
use patronus_config::store::ConfigStore;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

/// Route protocol number Patronus tags the default routes of static
/// interface gateways with, so it only ever removes its own routes.
pub const ROUTE_PROTO: &str = "250";

/// One step of an interfaces apply.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// `ip <args>`
    Ip(Vec<String>),
    /// Write `/proc/sys/<path>`.
    Sysctl { path: String, value: String },
    /// Keep a daemon (DHCP client, pppd) running with this exact config.
    Ensure(DaemonSpec),
    /// Stop a daemon Patronus started.
    Stop {
        service: &'static str,
        instance: String,
    },
    /// Ask the system dhcpcd manager to run DHCP on `dev` (the installed image has exactly one DHCP client: that manager;
    /// a second `dhcpcd` for the same port would just hand its command line to the manager and exit).
    SystemDhcp { dev: String, run_dir: PathBuf },
}

impl Op {
    pub fn describe(&self) -> String {
        match self {
            Op::Ip(a) => format!("ip {}", a.join(" ")),
            Op::Sysctl { path, value } => format!("{} = {value}", path.replace('/', ".")),
            Op::Ensure(s) => format!("run {}", s.describe()),
            Op::Stop { service, instance } => format!("stop {service}[{instance}]"),
            Op::SystemDhcp { dev, .. } => format!("system dhcpcd: DHCP on {dev}"),
        }
    }
}

/// What an apply would do.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    pub ops: Vec<Op>,
    pub warnings: Vec<String>,
}

/// Resolved DHCP client: (client, argv prefix, fallback warning).
pub type DhcpChoice =
    std::result::Result<(dhcp_client::Client, Vec<String>, Option<String>), String>;

/// Everything [`plan`] looks at.
pub struct PlanInput<'a> {
    pub cfg: &'a NetConfig,
    pub kernel: &'a KernelState,
    /// (service, instance) Patronus manages (has started) now.
    pub managed: &'a BTreeSet<(String, String)>,
    /// (service, instance) currently running.
    pub running: &'a BTreeSet<(String, String)>,
    /// DHCP client for IPv4-only use and for DHCPv6 use.
    pub dhcp_v4: &'a DhcpChoice,
    pub dhcp_v6: &'a DhcpChoice,
    /// Current value of a `/proc/sys` path (`net/ipv6/conf/eth0/accept_ra`).
    pub sysctl: &'a dyn Fn(&str) -> Option<String>,
    pub paths: &'a NetPaths,
    /// The box runs a system dhcpcd manager (the installer's network stack) and Patronus lets it be the DHCP client of
    /// the interfaces in DHCP mode instead of starting its own per-interface dhcpcd, which cannot coexist with it.
    /// Some(run dir of the manager) = delegating.
    pub delegate_dhcp: Option<PathBuf>,
}

struct Planner<'a> {
    inp: &'a PlanInput<'a>,
    plan: Plan,
    deleted: BTreeSet<String>,
    created: BTreeSet<String>,
    /// names configured but blocked by a foreign kernel device
    skip: BTreeSet<String>,
    upped: BTreeSet<String>,
    disabled: BTreeSet<String>,
}

fn ip(a: &[&str]) -> Op {
    Op::Ip(argv(a))
}

impl<'a> Planner<'a> {
    fn present(&self, n: &str) -> bool {
        self.created.contains(n) || (self.inp.kernel.get(n).is_some() && !self.deleted.contains(n))
    }

    /// Kernel view of a device that still exists unchanged (None if it
    /// was just created or is gone).
    fn klink(&self, n: &str) -> Option<&'a KLink> {
        if self.created.contains(n) || self.deleted.contains(n) {
            None
        } else {
            self.inp.kernel.get(n)
        }
    }

    /// DHCP on this interface is left to the system dhcpcd manager (no prefix delegation, which needs Patronus' own dhcpcd).
    fn delegated(&self, i: &IfaceConfig) -> bool {
        self.inp.delegate_dhcp.is_some() && i.pd_downstream.is_empty()
    }

    fn warn(&mut self, w: String) {
        if !self.plan.warnings.contains(&w) {
            self.plan.warnings.push(w);
        }
    }

    fn push(&mut self, op: Op) {
        self.plan.ops.push(op);
    }

    fn up(&mut self, n: &str) {
        if self.disabled.contains(n) || self.upped.contains(n) {
            return;
        }
        let is_up = self.klink(n).map(|k| k.up).unwrap_or(false);
        if !is_up {
            self.push(ip(&["link", "set", "dev", n, "up"]));
        }
        self.upped.insert(n.to_string());
    }

    /// Delete a managed device; VLANs stacked on it disappear with it.
    fn delete(&mut self, n: &str) {
        if self.deleted.contains(n) {
            return;
        }
        self.push(ip(&["link", "del", "dev", n]));
        self.mark_deleted(n);
    }

    fn mark_deleted(&mut self, n: &str) {
        self.deleted.insert(n.to_string());
        let children: Vec<String> = self
            .inp
            .kernel
            .links
            .values()
            .filter(|l| l.kind.as_deref() == Some("vlan") && l.link.as_deref() == Some(n))
            .map(|l| l.name.clone())
            .collect();
        for c in children {
            if !self.deleted.contains(&c) {
                self.mark_deleted(&c);
            }
        }
    }

    fn create(&mut self, args: Vec<String>, n: &str) {
        self.push(Op::Ip(args));
        self.push(ip(&["link", "set", "dev", n, "alias", MANAGED_ALIAS]));
        self.created.insert(n.to_string());
    }

    /// Enslave `m` to `master` unless it already is.
    fn enslave(&mut self, m: &str, master: &str, bond: bool) {
        if !self.present(m) {
            self.warn(format!("{master}: member {m} does not exist; skipped"));
            return;
        }
        let cur = self.klink(m).and_then(|k| k.master.clone());
        let master_fresh = self.created.contains(master);
        if cur.as_deref() == Some(master) && !master_fresh {
            self.up(m);
            return;
        }
        if let Some(o) = cur {
            if !self.deleted.contains(&o) {
                self.push(ip(&["link", "set", "dev", m, "nomaster"]));
            }
        }
        if bond {
            // the bonding driver only enslaves a port that is down
            self.push(ip(&["link", "set", "dev", m, "down"]));
            self.upped.remove(m);
        }
        self.push(ip(&["link", "set", "dev", m, "master", master]));
        if bond {
            self.push(ip(&["link", "set", "dev", m, "up"]));
            self.upped.insert(m.to_string());
        } else {
            self.up(m);
        }
    }

    /// Release ports a managed master has that are no longer configured.
    fn release_extra(&mut self, master: &str, members: &[String]) {
        if self.created.contains(master) {
            return;
        }
        // Only ports Patronus could have enslaved itself: a radio (hostapd adds its access-point interface to the bridge on its own)
        // and the virtual ports of other owners (VM taps, container veths, tunnels) are not ours to release. Taking them out of
        // the bridge stopped the access point forwarding after any interface edit (audit 2026-12-22, HP-033).
        let extra: Vec<String> = self
            .inp
            .kernel
            .links
            .values()
            .filter(|l| l.master.as_deref() == Some(master) && !members.contains(&l.name))
            .filter(|l| {
                !l.wireless
                    && !matches!(
                        l.kind.as_deref(),
                        Some(
                            "veth"
                                | "tun"
                                | "tap"
                                | "wlan"
                                | "macvtap"
                                | "vxlan"
                                | "gre"
                                | "gretap"
                                | "wireguard"
                        )
                    )
            })
            .map(|l| l.name.clone())
            .collect();
        for e in extra {
            if !self.deleted.contains(&e) {
                self.push(ip(&["link", "set", "dev", &e, "nomaster"]));
            }
        }
    }

    fn sysctl(&mut self, dev: &str, key: &str, value: &str) {
        let path = format!("net/ipv6/conf/{dev}/{key}");
        let fresh = !self.inp.kernel.links.contains_key(dev) || self.created.contains(dev);
        if fresh || (self.inp.sysctl)(&path).as_deref().map(str::trim) != Some(value) {
            self.push(Op::Sysctl {
                path,
                value: value.to_string(),
            });
        }
    }

    /// Default route via a static gateway (tagged ROUTE_PROTO); removes
    /// stale Patronus gateway routes on this device.
    fn gateway(&mut self, dev: &str, v6: bool, gw: Option<std::net::IpAddr>, metric: u32) {
        let fam = if v6 { "-6" } else { "-4" };
        let mine: Vec<_> = self
            .inp
            .kernel
            .default_routes
            .iter()
            .filter(|r| r.v6 == v6 && r.dev == dev && r.protocol == ROUTE_PROTO)
            .cloned()
            .collect();
        let want = gw.map(|g| g.to_string());
        let mut have_it = false;
        for r in &mine {
            if want.is_some()
                && r.gateway == want
                && r.metric == metric
                && self.klink(dev).is_some()
            {
                have_it = true;
            } else if self.klink(dev).is_some() {
                let mut a = vec!["route", "del", "default"];
                if let Some(g) = &r.gateway {
                    a.extend(["via", g]);
                }
                let m = r.metric.to_string();
                a.extend(["dev", dev, "metric", &m, "proto", ROUTE_PROTO]);
                let mut full = vec![fam];
                full.extend(a);
                self.push(ip(&full));
            }
        }
        if let (Some(g), false) = (want, have_it) {
            let m = metric.to_string();
            self.push(ip(&[
                fam,
                "route",
                "replace",
                "default",
                "via",
                &g,
                "dev",
                dev,
                "metric",
                &m,
                "proto",
                ROUTE_PROTO,
            ]));
        }
    }

    fn addr_diff(
        &mut self,
        dev: &str,
        want: &[ipnetwork::IpNetwork],
        v6: bool,
        keep_dynamic: bool,
    ) {
        // (address, dynamic, replace): `replace` = must be added again to be ours. A DHCP lease (finite lifetime) and, for IPv4, a
        // `noprefixroute` address (dhcpcd's own `static ip_address=`) both leave the connected route to dhcpcd: it vanishes at
        // dhcpcd's next config reload or carrier event while the address stays, and the LAN subnet is then unreachable.
        let have: Vec<(ipnetwork::IpNetwork, bool, bool)> = self
            .klink(dev)
            .map(|k| {
                if v6 {
                    k.v6_global()
                        .map(|a| (a.net, a.dynamic, a.dynamic))
                        .collect()
                } else {
                    k.v4()
                        .filter(|a| a.scope != "host")
                        .map(|a| (a.net, a.dynamic, a.dynamic || a.noprefixroute))
                        .collect()
                }
            })
            .unwrap_or_default();
        for (a, dynamic, _) in &have {
            // lane G: HA virtual IPs / aliases are the HA applier's
            let foreign = self
                .inp
                .cfg
                .keep_addrs
                .iter()
                .any(|(d, n)| d == dev && n.ip() == a.ip());
            if !want.contains(a) && !(keep_dynamic && *dynamic) && !foreign {
                self.push(ip(&["addr", "del", &a.to_string(), "dev", dev]));
            }
        }
        for a in want {
            match have.iter().find(|(h, _, _)| h == a) {
                None => self.push(ip(&["addr", "add", &a.to_string(), "dev", dev])),
                Some((_, _, true)) => {
                    // The address is there but it is a DHCP lease (finite lifetime, added `noprefixroute` by dhcpcd, which also
                    // owned the connected route): a static entry must be permanent and carry its own prefix route. Taking an
                    // interface over from a DHCP client used to leave exactly this address behind, and the gateway route then
                    // failed with "Nexthop has invalid gateway" once the client let go. `ip addr replace` keeps noprefixroute,
                    // so delete and add it again.
                    self.push(ip(&["addr", "del", &a.to_string(), "dev", dev]));
                    self.push(ip(&["addr", "add", &a.to_string(), "dev", dev]));
                }
                Some(_) => {}
            }
        }
    }

    fn address(&mut self, i: &IfaceConfig, is_ppp: bool) {
        let dev = i.name.as_str();
        let metric = dhcp_client::metric_for(i.role.as_deref(), i.metric);
        let dhcp_running = self
            .inp
            .running
            .contains(&(dhcp_client::SERVICE.to_string(), dev.to_string()));
        if !is_ppp {
            match i.ipv4_mode {
                V4Mode::Unmanaged => {}
                V4Mode::Static => {
                    self.addr_diff(dev, &i.ipv4, false, false);
                    self.gateway(dev, false, i.gateway4, metric);
                }
                V4Mode::Dhcp => {
                    if !dhcp_running {
                        // take over from static config: drop permanent addrs
                        self.addr_diff(dev, &[], false, true);
                    }
                    self.gateway(dev, false, None, metric);
                }
                V4Mode::None => {
                    self.addr_diff(dev, &[], false, false);
                    self.gateway(dev, false, None, metric);
                }
            }
        }
        match i.ipv6_mode {
            V6Mode::Unmanaged => {}
            V6Mode::Static => {
                self.sysctl(dev, "accept_ra", "0");
                self.sysctl(dev, "autoconf", "0");
                // a LAN with a static ULA that is also a WAN's pd_downstream
                // target keeps the prefix dhcpcd delegates onto it
                let pd_target = self
                    .inp
                    .cfg
                    .interfaces
                    .iter()
                    .any(|w| w.pd_downstream.iter().any(|d| d == dev));
                self.addr_diff(dev, &i.ipv6, true, pd_target);
                self.gateway(dev, true, i.gateway6, metric);
            }
            V6Mode::Slaac => {
                // forwarding is on, so RAs are only honoured with accept_ra=2
                self.sysctl(dev, "accept_ra", "2");
                self.sysctl(dev, "autoconf", "1");
                self.addr_diff(dev, &[], true, true);
                self.gateway(dev, true, None, metric);
            }
            V6Mode::Dhcp6 => {
                if !dhcp_running {
                    self.addr_diff(dev, &[], true, true);
                }
                self.gateway(dev, true, None, metric);
            }
            V6Mode::None => {
                self.sysctl(dev, "accept_ra", "0");
                self.sysctl(dev, "autoconf", "0");
                // a prefix delegated by the ISP lands here through dhcpcd
                let pd_target = self
                    .inp
                    .cfg
                    .interfaces
                    .iter()
                    .any(|w| w.pd_downstream.iter().any(|d| d == dev));
                self.addr_diff(dev, &[], true, pd_target);
                self.gateway(dev, true, None, metric);
            }
        }
        let v4 = !is_ppp && i.ipv4_mode == V4Mode::Dhcp;
        let v6 = i.ipv6_mode == V6Mode::Dhcp6;
        if (v4 || v6) && self.delegated(i) {
            // the system manager is the client: ask it only when the port has no lease yet (idempotent apply)
            let leased = self
                .klink(dev)
                .is_some_and(|k| k.v4().any(|a| a.dynamic && a.scope != "host"));
            if let (false, Some(run_dir)) = (leased, self.inp.delegate_dhcp.clone()) {
                self.push(Op::SystemDhcp {
                    dev: dev.to_string(),
                    run_dir,
                });
            }
        } else if v4 || v6 {
            let choice = if v6 {
                self.inp.dhcp_v6
            } else {
                self.inp.dhcp_v4
            };
            match choice {
                Ok((client, prefix, fallback)) => {
                    if let Some(w) = fallback {
                        self.warn(w.clone());
                    }
                    match dhcp_client::spec(
                        dev,
                        v4,
                        v6,
                        i.role.as_deref(),
                        i.metric,
                        *client,
                        prefix,
                        self.inp.paths,
                        &i.pd_downstream,
                        i.dhcp6_duid.as_deref(),
                        i.dhcp6_iaid,
                    ) {
                        Ok(s) => self.push(Op::Ensure(s)),
                        Err(e) => self.warn(format!("{dev}: DHCP client not started: {e}")),
                    }
                }
                Err(e) => self.warn(format!("{dev}: DHCP client not started: {e}")),
            }
        }
    }

    fn run(mut self) -> Plan {
        let inp = self.inp;
        let mut cfg = inp.cfg.clone();
        if !cfg!(feature = "vlan") && !cfg.vlans.is_empty() {
            self.warn(format!(
                "VLANs {} are configured but this build has no VLAN support (USE=vlan); skipped",
                cfg.vlans
                    .iter()
                    .map(|v| v.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            cfg.vlans.clear();
        }
        if !cfg!(feature = "pppoe") && !cfg.pppoe.is_empty() {
            self.warn(format!(
                "PPPoE links {} are configured but this build has no PPPoE support (USE=pppoe); skipped",
                cfg.pppoe.iter().map(|v| v.name.as_str()).collect::<Vec<_>>().join(", ")
            ));
            cfg.pppoe.clear();
        }
        cfg.vlans.retain(|v| v.enabled);
        cfg.bonds.retain(|v| v.enabled);
        cfg.bridges.retain(|v| v.enabled);
        cfg.pppoe.retain(|v| v.enabled);
        cfg.overlays.retain(|v| v.enabled);
        for i in &cfg.interfaces {
            if !i.enabled {
                self.disabled.insert(i.name.clone());
            }
        }

        // foreign devices squatting on a configured name are never touched
        for n in cfg.virtual_names() {
            if let Some(k) = inp.kernel.get(&n) {
                let is_ppp = cfg.pppoe.iter().any(|p| p.name == n);
                if !k.managed() && !(is_ppp && k.kind.as_deref() == Some("ppp")) {
                    self.warn(format!(
                        "{n} already exists and was not created by Patronus; leaving it alone"
                    ));
                    self.skip.insert(n);
                }
            }
        }

        // 1. stop daemons that are no longer wanted
        let want_dhcp: BTreeSet<String> = cfg
            .interfaces
            .iter()
            .filter(|i| i.enabled && (i.ipv4_mode == V4Mode::Dhcp || i.ipv6_mode == V6Mode::Dhcp6))
            .filter(|i| !self.delegated(i))
            .filter(|i| i.ipv6_mode == V6Mode::Dhcp6 || !cfg.pppoe.iter().any(|p| p.name == i.name))
            .map(|i| i.name.clone())
            .collect();
        let want_ppp: BTreeSet<String> = cfg
            .pppoe
            .iter()
            .filter(|p| !self.skip.contains(&p.name))
            .map(|p| p.name.clone())
            .collect();
        for (svc, inst) in inp.managed {
            let stop = (svc == dhcp_client::SERVICE && !want_dhcp.contains(inst))
                || (svc == crate::PPPOE_SERVICE && !want_ppp.contains(inst));
            if stop {
                let service = if svc == dhcp_client::SERVICE {
                    dhcp_client::SERVICE
                } else {
                    crate::PPPOE_SERVICE
                };
                self.push(Op::Stop {
                    service,
                    instance: inst.clone(),
                });
            }
        }

        // 2. delete stale / mismatched Patronus devices
        let kernel_links: Vec<&KLink> = inp.kernel.links.values().collect();
        for k in kernel_links {
            if !k.managed() {
                continue;
            }
            let keep = match k.kind.as_deref() {
                Some("vlan") => cfg
                    .vlans
                    .iter()
                    .any(|v| v.name == k.name && !vlan_mismatch(v, k)),
                Some("bond") => cfg
                    .bonds
                    .iter()
                    .any(|b| b.name == k.name && !crate::bond::needs_recreate(b, k)),
                Some("bridge") => cfg.bridges.iter().any(|b| b.name == k.name),
                Some("gre") | Some("gretap") | Some("vxlan") => cfg
                    .overlays
                    .iter()
                    .any(|o| o.name == k.name && !crate::overlay::needs_recreate(o, k)),
                _ => true,
            };
            if !keep {
                self.delete(&k.name.clone());
            }
        }

        // 3. bonds
        for b in cfg.bonds.clone() {
            if self.skip.contains(&b.name) {
                continue;
            }
            if !self.present(&b.name) {
                self.create(crate::bond::create_args(&b), &b.name);
            }
            for m in &b.members {
                self.enslave(m, &b.name, true);
            }
            self.release_extra(&b.name, &b.members);
            if let Some(p) = &b.primary {
                let cur = self.klink(&b.name).and_then(|k| k.bond_primary.clone());
                if cur.as_deref() != Some(p.as_str()) && self.present(p) {
                    self.push(ip(&[
                        "link", "set", "dev", &b.name, "type", "bond", "primary", p,
                    ]));
                }
            }
        }

        // 4. VLANs, parents first (QinQ)
        let vlans = cfg.vlans.clone();
        let ordered = vlan_order(&vlans);
        for v in &ordered {
            if self.skip.contains(&v.name) || self.present(&v.name) {
                continue;
            }
            if !self.present(&v.parent) {
                self.warn(format!(
                    "VLAN {}: parent {} does not exist; skipped",
                    v.name, v.parent
                ));
                continue;
            }
            self.up(&v.parent.clone());
            self.create(vlan_create_args(v), &v.name);
        }

        // 4b. GRE / GRE-TAP / VXLAN overlays (before bridges: a gretap or
        // vxlan device can be a bridge member)
        for o in cfg.overlays.clone() {
            if self.skip.contains(&o.name) || self.present(&o.name) {
                continue;
            }
            self.create(crate::overlay::create_args(&o), &o.name);
        }

        // 5. bridges
        for b in cfg.bridges.clone() {
            if self.skip.contains(&b.name) {
                continue;
            }
            if !self.present(&b.name) {
                self.create(crate::bridge::create_args(&b), &b.name);
            } else if self.klink(&b.name).and_then(|k| k.bridge_stp) != Some(b.stp) {
                self.push(Op::Ip(crate::bridge::stp_args(&b)));
            }
            for m in &b.members {
                self.enslave(m, &b.name, false);
            }
            self.release_extra(&b.name, &b.members);
        }

        // 6. link settings (lower devices first) + 7. addressing
        let virt = cfg.virtual_names();
        let mut order: Vec<String> = cfg
            .interfaces
            .iter()
            .filter(|i| !virt.contains(&i.name))
            .map(|i| i.name.clone())
            .collect();
        order.extend(cfg.bonds.iter().map(|b| b.name.clone()));
        order.extend(ordered.iter().map(|v| v.name.clone()));
        order.extend(cfg.bridges.iter().map(|b| b.name.clone()));
        order.extend(cfg.overlays.iter().map(|o| o.name.clone()));
        order.extend(cfg.pppoe.iter().map(|p| p.name.clone()));
        let mut seen = BTreeSet::new();
        for name in order {
            if !seen.insert(name.clone()) || self.skip.contains(&name) {
                continue;
            }
            let row = cfg.iface(&name).cloned();
            let is_ppp = cfg.pppoe.iter().any(|p| p.name == name);
            let is_virtual = virt.contains(&name) && !is_ppp;
            let managed = row.as_ref().is_some_and(|r| r.is_managed());
            if !managed && !is_virtual {
                continue;
            }
            if !self.present(&name) {
                if !is_ppp {
                    self.warn(format!(
                        "interface {name} does not exist; its settings are not applied"
                    ));
                }
                continue;
            }
            let enabled = row.as_ref().map(|r| r.enabled).unwrap_or(true);
            if !enabled {
                if self.klink(&name).map(|k| k.up).unwrap_or(true) {
                    self.push(ip(&["link", "set", "dev", &name, "down"]));
                }
                continue;
            }
            if let Some(r) = &row {
                if let Some(mac) = &r.mac {
                    let mac = crate::netconf::normalize_mac(mac).unwrap_or_else(|_| mac.clone());
                    if self.klink(&name).and_then(|k| k.mac.clone()).as_deref()
                        != Some(mac.as_str())
                    {
                        if self.klink(&name).map(|k| k.up).unwrap_or(false) {
                            self.push(ip(&["link", "set", "dev", &name, "down"]));
                        }
                        self.push(ip(&["link", "set", "dev", &name, "address", &mac]));
                        self.upped.remove(&name);
                        self.push(ip(&["link", "set", "dev", &name, "up"]));
                        self.upped.insert(name.clone());
                    }
                }
                if let Some(mtu) = r.mtu {
                    if self.klink(&name).map(|k| k.mtu) != Some(mtu) {
                        self.push(ip(&["link", "set", "dev", &name, "mtu", &mtu.to_string()]));
                    }
                }
            }
            self.up(&name);
            if let Some(r) = &row {
                if r.is_managed() {
                    self.address(r, is_ppp);
                }
            }
        }

        // 8. PPPoE links
        for p in cfg.pppoe.clone() {
            if self.skip.contains(&p.name) {
                continue;
            }
            if !self.present(&p.parent) {
                self.warn(format!(
                    "PPPoE {}: parent {} does not exist; not started",
                    p.name, p.parent
                ));
                continue;
            }
            self.up(&p.parent.clone());
            match pppoe_spec(&p, inp.paths) {
                Ok(s) => self.push(Op::Ensure(s)),
                Err(e) => self.warn(format!("PPPoE {}: not started: {e}", p.name)),
            }
        }
        self.plan
    }
}

#[cfg(feature = "vlan")]
fn vlan_mismatch(v: &crate::netconf::VlanConfig, k: &KLink) -> bool {
    crate::vlan::needs_recreate(v, k)
}
#[cfg(not(feature = "vlan"))]
fn vlan_mismatch(_v: &crate::netconf::VlanConfig, _k: &KLink) -> bool {
    true
}
#[cfg(feature = "vlan")]
fn vlan_order(v: &[crate::netconf::VlanConfig]) -> Vec<crate::netconf::VlanConfig> {
    crate::vlan::topo_order(v).into_iter().cloned().collect()
}
#[cfg(not(feature = "vlan"))]
fn vlan_order(v: &[crate::netconf::VlanConfig]) -> Vec<crate::netconf::VlanConfig> {
    v.to_vec()
}
#[cfg(feature = "vlan")]
fn vlan_create_args(v: &crate::netconf::VlanConfig) -> Vec<String> {
    crate::vlan::create_args(v)
}
#[cfg(not(feature = "vlan"))]
fn vlan_create_args(_v: &crate::netconf::VlanConfig) -> Vec<String> {
    unreachable!("VLANs are dropped from the plan without the vlan feature")
}
#[cfg(feature = "pppoe")]
fn pppoe_spec(p: &crate::netconf::PppoeConfig, paths: &NetPaths) -> Result<DaemonSpec> {
    crate::pppoe::spec(p, paths)
}
#[cfg(not(feature = "pppoe"))]
fn pppoe_spec(_p: &crate::netconf::PppoeConfig, _paths: &NetPaths) -> Result<DaemonSpec> {
    Err(Error::Network(
        "PPPoE support is not compiled in (USE=pppoe)".into(),
    ))
}

/// Compute the steps that bring the kernel in line with the store.
pub fn plan(inp: &PlanInput) -> Plan {
    Planner {
        inp,
        plan: Plan::default(),
        deleted: BTreeSet::new(),
        created: BTreeSet::new(),
        skip: BTreeSet::new(),
        upped: BTreeSet::new(),
        disabled: BTreeSet::new(),
    }
    .run()
}

/// The interfaces applier: roles, static/DHCP/PPPoE addressing, IPv6,
/// MTU/MAC, VLANs (802.1Q/QinQ), bonds and bridges.
#[derive(Clone)]
pub struct InterfacesApplier {
    cmd: Arc<dyn Cmd>,
    sup: Supervisor,
    proc_root: PathBuf,
    /// Keep the installer's system dhcpcd off the interfaces configured here
    /// ([`crate::system_dhcpcd`]); off for a test applier, which must never
    /// edit the host's dhcpcd.conf.
    release_system_dhcpcd: bool,
}

impl Default for InterfacesApplier {
    fn default() -> Self {
        Self {
            cmd: Arc::new(SystemCmd),
            sup: Supervisor::detect(),
            proc_root: PathBuf::from("/proc/sys"),
            release_system_dhcpcd: true,
        }
    }
}

impl InterfacesApplier {
    pub fn new(cmd: Arc<dyn Cmd>, sup: Supervisor, proc_root: PathBuf) -> Self {
        Self {
            cmd,
            sup,
            proc_root,
            release_system_dhcpcd: false,
        }
    }

    /// The interfaces Patronus owns: it configures an address (or none, for
    /// a bridge/bond member) or keeps them down. The system dhcpcd must not
    /// manage these.
    pub fn owned_interfaces(cfg: &NetConfig, delegating: bool) -> Vec<String> {
        // a port the system manager runs DHCP on for Patronus is the manager's, not denied to it
        let leased = |i: &crate::netconf::IfaceConfig| {
            delegating
                && i.enabled
                && i.pd_downstream.is_empty()
                && (i.ipv4_mode == V4Mode::Dhcp || i.ipv6_mode == V6Mode::Dhcp6)
        };
        let mut out: Vec<String> = cfg
            .interfaces
            .iter()
            .filter(|i| {
                i.ipv4_mode != V4Mode::Unmanaged || i.ipv6_mode != V6Mode::Unmanaged || !i.enabled
            })
            .filter(|i| !leased(i))
            .map(|i| i.name.clone())
            .collect();
        // bonds and bridges Patronus builds, and their member ports, are Patronus' too: without this the manager runs DHCP on
        // a trunk's untagged side (a bond that only carries VLANs) and on member ports
        let l2 = cfg
            .bonds
            .iter()
            .filter(|b| b.enabled)
            .flat_map(|b| std::iter::once(&b.name).chain(b.members.iter()))
            .chain(
                cfg.bridges
                    .iter()
                    .filter(|b| b.enabled)
                    .flat_map(|b| std::iter::once(&b.name).chain(b.members.iter())),
            );
        for dev in l2 {
            let delegated = cfg.interfaces.iter().any(|i| &i.name == dev && leased(i));
            if !delegated && !out.contains(dev) {
                out.push(dev.clone());
            }
        }
        out
    }

    /// A port that needs Patronus' own DHCP client: prefix delegation (the system manager's config has no `ia_pd` for it and a
    /// second dhcpcd cannot run beside the manager). Then Patronus is the DHCP client of every port and the manager goes away.
    pub fn needs_own_client(cfg: &NetConfig) -> Option<String> {
        cfg.interfaces
            .iter()
            .find(|i| {
                i.enabled
                    && !i.pd_downstream.is_empty()
                    && (i.ipv4_mode == V4Mode::Dhcp || i.ipv6_mode == V6Mode::Dhcp6)
            })
            .map(|i| i.name.clone())
    }

    /// Before the plan is computed (so it sees the kernel as it is
    /// afterwards): put the interfaces Patronus owns on the system dhcpcd's
    /// deny list and tell a running manager to let go of the newly denied
    /// ones. Never fails the apply: a problem is a warning.
    async fn release_from_system_dhcpcd(&self, store: &ConfigStore, report: &mut ApplyReport) {
        use crate::system_dhcpcd as sd;
        if !self.release_system_dhcpcd {
            return;
        }
        let settings = match Self::system_dhcpcd_settings(store).await {
            Some(s) => s,
            None => {
                report.warn("the system dhcpcd settings are invalid; not touching its config");
                return;
            }
        };
        if settings.mode == sd::Mode::Leave {
            return;
        }
        let Ok(cfg) = NetConfig::load(store).await else {
            return;
        };
        if let Some(port) = Self::needs_own_client(&cfg) {
            // every port becomes Patronus' (nothing is delegated below), so the manager is stopped for good: its addresses stay
            // (`persistent`) until Patronus' own clients and static config take each port over in this same apply
            let svc = patronus_core::service::ServiceManager::new();
            let enabled = svc.is_enabled("dhcpcd").unwrap_or(false);
            let running = sd::manager_running(&settings.run_dir);
            if enabled || running {
                // stop ONLY the manager: on OpenRC it provides `net`, and a plain stop also stops dnsmasq, the web UI, ...
                let stop = if running {
                    svc.stop_alone("dhcpcd")
                } else {
                    Ok(())
                };
                let off = if enabled {
                    svc.disable("dhcpcd")
                } else {
                    Ok(())
                };
                match (stop, off) {
                    (Ok(()), Ok(())) => report.applied(format!(
                        "system dhcpcd stopped and disabled: {port} uses prefix delegation, which needs Patronus' own DHCP client, so Patronus is the DHCP client of every port"
                    )),
                    (a, b) => report.warn(format!(
                        "could not stop/disable the system dhcpcd ({port} needs prefix delegation): {}",
                        a.err().or(b.err()).map(|e| e.to_string()).unwrap_or_default()
                    )),
                }
            }
            // OpenRC: dhcpcd provides `net`; disabled, it would still be started again as the `net` provider of the next
            // service that needs it (dnsmasq, the web UI) and take every port back. The drop-in moves `net` to patronus-firewall.
            if svc.init_system() == patronus_core::service::InitSystem::OpenRC {
                let key = store
                    .load_system_config(sd::OPENRC_DROPIN_KEY)
                    .await
                    .ok()
                    .flatten();
                match sd::openrc_dropin_path(key.as_deref())
                    .and_then(|p| sd::write_openrc_dropin(&p).map(|ch| (p, ch)))
                {
                    Ok((p, true)) => {
                        let _ = svc.refresh_dependencies();
                        report.applied(format!(
                            "{} written: OpenRC's `net` now comes from patronus-firewall, not the system dhcpcd",
                            p.display()
                        ))
                    }
                    Ok((_, false)) => {}
                    Err(e) => report.warn(format!("could not write the OpenRC `net` drop-in: {e}")),
                }
            }
        } else {
            // the system dhcpcd is in use again (no prefix delegation, or an admin enabled it): give `net` back to it
            let svc = patronus_core::service::ServiceManager::new();
            if svc.init_system() == patronus_core::service::InitSystem::OpenRC
                && svc.is_enabled("dhcpcd").unwrap_or(false)
            {
                let key = store
                    .load_system_config(sd::OPENRC_DROPIN_KEY)
                    .await
                    .ok()
                    .flatten();
                if let Ok(p) = sd::openrc_dropin_path(key.as_deref()) {
                    if sd::remove_openrc_dropin(&p).unwrap_or(false) {
                        let _ = svc.refresh_dependencies();
                        report.applied(format!(
                            "{} removed: the system dhcpcd provides `net` again",
                            p.display()
                        ));
                    }
                }
            }
        }
        let delegating = self.delegates_dhcp(store).await.is_some();
        let owned = Self::owned_interfaces(&cfg, delegating);
        let was: BTreeSet<String> = std::fs::read_to_string(&settings.conf)
            .map(|c| sd::denied(&c).into_iter().collect())
            .unwrap_or_default();
        match sd::write_block(&settings.conf, &owned) {
            Ok(true) => report.applied(format!(
                "system dhcpcd ({}) ignores {}",
                settings.conf.display(),
                if owned.is_empty() {
                    "no interface".to_string()
                } else {
                    owned.join(", ")
                }
            )),
            Ok(false) => {}
            Err(e) => {
                report.warn(format!(
                    "could not update {} to keep the system dhcpcd off {}: {e}",
                    settings.conf.display(),
                    owned.join(", ")
                ));
                return;
            }
        }
        for dev in owned.iter().filter(|d| !was.contains(*d)) {
            // no manager running, or it never had this interface: nothing to release
            let _ = self
                .cmd
                .run("dhcpcd", &["-x".to_string(), dev.clone()])
                .await;
        }
    }

    pub fn supervisor(&self) -> &Supervisor {
        &self.sup
    }

    /// The system dhcpcd manager's run dir when it is this box's DHCP client for the ports in DHCP mode: it is enabled (stable
    /// across the boot passes) or already running, and the operator did not opt out.
    async fn delegates_dhcp(&self, store: &ConfigStore) -> Option<PathBuf> {
        use crate::system_dhcpcd as sd;
        if !self.release_system_dhcpcd {
            return None;
        }
        let settings = Self::system_dhcpcd_settings(store).await?;
        if settings.mode == sd::Mode::Leave || !settings.conf.exists() {
            return None;
        }
        if NetConfig::load(store)
            .await
            .ok()
            .is_some_and(|c| Self::needs_own_client(&c).is_some())
        {
            return None;
        }
        let present = sd::manager_running(&settings.run_dir)
            || patronus_core::service::ServiceManager::new()
                .is_enabled("dhcpcd")
                .unwrap_or(false);
        present.then_some(settings.run_dir)
    }

    async fn system_dhcpcd_settings(store: &ConfigStore) -> Option<crate::system_dhcpcd::Settings> {
        use crate::system_dhcpcd as sd;
        let mode = store.load_system_config(sd::MODE_KEY).await.ok().flatten();
        let conf = store.load_system_config(sd::CONF_KEY).await.ok().flatten();
        let run = store.load_system_config(sd::RUN_KEY).await.ok().flatten();
        sd::Settings::from_values(mode.as_deref(), conf.as_deref(), run.as_deref()).ok()
    }

    /// Ask the running system manager to bring DHCP up on `dev`. Not running yet (early boot): its service starts it and
    /// the second boot pass finds the lease in place.
    async fn system_dhcp(&self, dev: &str, run_dir: &std::path::Path) -> Result<bool> {
        if !crate::system_dhcpcd::manager_running(run_dir) {
            return Ok(false);
        }
        self.cmd.run("dhcpcd", &[dev.to_string()]).await?;
        Ok(true)
    }

    // Modify only the planning copy. Preserve the shared MAC, IAID, DUID
    // and PD settings in the store for the next promotion.
    fn hold_wan(cfg: &mut NetConfig) {
        for i in &mut cfg.interfaces {
            if i.role.as_deref() == Some("wan") {
                i.enabled = false;
            }
        }
    }

    /// The WAN device named by an installed fence binding (None without HA fencing).
    fn fence_wan_dev() -> Option<String> {
        std::fs::read_to_string("/etc/patronus/ha-fence.conf")
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("wan_dev=").map(|d| d.trim().to_string()))
            .filter(|d| !d.is_empty())
    }

    /// Remove the plan's `ip link set dev DEV down` for the fence-controlled WAN.
    fn keep_fence_link(dev: &str, plan: &mut Plan) {
        plan.ops.retain(|op| {
            !matches!(op, Op::Ip(args) if matches!(args.as_slice(),
                [link, set, d, name, down] if link == "link" && set == "set"
                && d == "dev" && name == dev && down == "down"))
        });
    }

    // Don't wait for DHCP client shutdown or unrelated LAN changes before
    // dropping the shared port. Keep the remaining operations in plan order.
    fn wan_down_first(cfg: &NetConfig, plan: &mut Plan) {
        plan.ops.sort_by_key(|op| {
            !matches!(op, Op::Ip(args) if matches!(args.as_slice(),
                [link, set, dev, name, down] if link == "link" && set == "set"
                && dev == "dev" && down == "down"
                && cfg.iface(name).is_some_and(|i| i.role.as_deref() == Some("wan"))))
        });
    }

    /// Store config + kernel state -> plan.
    pub async fn compute(&self, store: &ConfigStore) -> Result<(NetConfig, KernelState, Plan)> {
        let mut cfg = NetConfig::load(store).await?;
        let kernel = KernelState::read(self.cmd.as_ref()).await?;
        // structural checks only: a NIC missing at boot is a warning, not a
        // reason to leave every other interface unconfigured
        let mut names = kernel.names();
        for i in &cfg.interfaces {
            names.push(i.name.clone());
        }
        for b in &cfg.bonds {
            names.extend(b.members.iter().cloned());
        }
        for b in &cfg.bridges {
            names.extend(b.members.iter().cloned());
        }
        for v in &cfg.vlans {
            names.push(v.parent.clone());
        }
        for p in &cfg.pppoe {
            names.push(p.parent.clone());
        }
        cfg.validate(&names)?;
        let held = crate::ha_standby::hold_vrrp_wan(store).await?
            && !crate::ha_standby::fence_owner_behind_gate();
        if held {
            Self::hold_wan(&mut cfg);
        }
        let mut managed = BTreeSet::new();
        let mut running = BTreeSet::new();
        for svc in [dhcp_client::SERVICE, crate::PPPOE_SERVICE] {
            for inst in self.sup.instances(svc) {
                if self.sup.is_running(svc, &inst) {
                    running.insert((svc.to_string(), inst.clone()));
                }
                managed.insert((svc.to_string(), inst));
            }
        }
        let over = store.load_system_config(dhcp_client::CLIENT_KEY).await?;
        let to_choice = |r: Result<(dhcp_client::Client, Vec<String>, Option<String>)>| {
            r.map_err(|e| e.to_string())
        };
        let dhcp_v4 = to_choice(dhcp_client::choose(over.as_deref(), false));
        let dhcp_v6 = to_choice(dhcp_client::choose(over.as_deref(), true));
        let root = self.proc_root.clone();
        let sysctl = move |p: &str| std::fs::read_to_string(root.join(p)).ok();
        let paths = self.sup.paths.clone();
        let delegate_dhcp = self.delegates_dhcp(store).await;
        let mut p = plan(&PlanInput {
            cfg: &cfg,
            kernel: &kernel,
            managed: &managed,
            running: &running,
            dhcp_v4: &dhcp_v4,
            dhcp_v6: &dhcp_v6,
            sysctl: &sysctl,
            paths: &paths,
            delegate_dhcp,
        });
        if held {
            // The fence controller owns the admin state of its WAN: the independent quiet probe
            // (and the passive sniffer) need the link up while this member is a held standby, and
            // the egress gates already keep a non-owner silent. Drift repair must not take the
            // link down under them every cycle.
            if let Some(dev) = Self::fence_wan_dev() {
                Self::keep_fence_link(&dev, &mut p);
            }
            Self::wan_down_first(&cfg, &mut p);
        }
        Ok((cfg, kernel, p))
    }

    async fn execute(&self, plan: &Plan, report: &mut ApplyReport) -> Vec<String> {
        let mut errors = Vec::new();
        for op in &plan.ops {
            let r: Result<bool> = match op {
                Op::Ip(a) => self.cmd.run("ip", a).await.map(|_| true),
                Op::Sysctl { path, value } => {
                    let p = self.proc_root.join(path);
                    std::fs::write(&p, format!("{value}\n"))
                        .map(|_| true)
                        .map_err(|e| Error::Network(format!("{}: {e}", p.display())))
                }
                Op::Ensure(s) => self.sup.ensure(s).await,
                Op::Stop { service, instance } => self.sup.stop(service, instance).await,
                Op::SystemDhcp { dev, run_dir } => self.system_dhcp(dev, run_dir).await,
            };
            match r {
                Ok(true) => report.applied(op.describe()),
                Ok(false) => {}
                Err(e) if already_gone(op, &e.to_string()) => {}
                Err(e) => errors.push(format!("{}: {e}", op.describe())),
            }
        }
        errors
    }
}

/// A delete whose target vanished between planning and executing (a DHCP
/// client releasing its lease on stop, a VLAN removed with its parent) has
/// reached the desired state.
fn already_gone(op: &Op, err: &str) -> bool {
    let Op::Ip(a) = op else { return false };
    let is_del = a
        .windows(2)
        .any(|w| (w[0] == "addr" || w[0] == "route" || w[0] == "link") && w[1] == "del");
    is_del
        && [
            "Cannot assign requested address",
            // iproute2 >= 6: "Error: ipv4: Address not found."
            "Address not found",
            "No such process",
            "Cannot find device",
            "No such device",
        ]
        .iter()
        .any(|m| err.contains(m))
}

#[async_trait]
impl Applier for InterfacesApplier {
    fn name(&self) -> &'static str {
        "interfaces"
    }

    fn phase(&self) -> Phase {
        Phase::Interfaces
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let mut report = ApplyReport::default();
        self.release_from_system_dhcpcd(store, &mut report).await;
        let (_, _, plan) = self.compute(store).await?;
        for w in &plan.warnings {
            report.warn(w.clone());
        }
        let errors = self.execute(&plan, &mut report).await;
        if errors.is_empty() {
            Ok(report)
        } else {
            Err(Error::Network(errors.join("; ")))
        }
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        let (_, _, mut plan) = self.compute(store).await?;
        plan.ops
            .retain(|op| !matches!(op, Op::Ensure(spec) if self.sup.up_to_date(spec)));
        let mut s = String::new();
        if plan.ops.is_empty() {
            s.push_str("# interfaces already match the store\n");
        }
        for op in &plan.ops {
            s.push_str(&op.describe());
            s.push('\n');
        }
        for w in &plan.warnings {
            s.push_str(&format!("# warning: {w}\n"));
        }
        Ok(s)
    }

    fn resource_kinds(&self) -> &'static [ResourceKind] {
        &[ResourceKind::Interface]
    }

    async fn upsert_resource(&self, store: &ConfigStore, config: &DeclarativeConfig) -> Result<()> {
        let ResourceSpec::Interface(spec) = &config.spec else {
            return Err(Error::Config(format!(
                "Invalid interface resource {}",
                config.metadata.name
            )));
        };
        let mut cfg = NetConfig::load(store).await?;
        let i = cfg.iface_mut(&spec.device);
        i.enabled = spec.enabled;
        i.mtu = spec.mtu;
        i.ipv4.clear();
        if let Some(a) = &spec.ip_address {
            i.ipv4_mode = V4Mode::Static;
            i.ipv4 = vec![a
                .parse()
                .map_err(|_| Error::Config(format!("Invalid IPv4 address {a:?}")))?];
        } else if spec.dhcp == Some(true) {
            i.ipv4_mode = V4Mode::Dhcp;
        }
        i.description = config.metadata.description.clone();
        let names = KernelState::read(self.cmd.as_ref())
            .await
            .map(|k| k.names())
            .unwrap_or_default();
        let mut all = names;
        all.push(spec.device.clone());
        cfg.validate(&all)?;
        cfg.save(store).await
    }

    async fn delete_resource(
        &self,
        store: &ConfigStore,
        _kind: &ResourceKind,
        name: &str,
    ) -> Result<()> {
        let mut cfg = NetConfig::load(store).await?;
        if let Some(i) = cfg.interfaces.iter_mut().find(|i| i.name == name) {
            let role = i.role.clone();
            *i = IfaceConfig::new(name);
            i.role = role;
        }
        cfg.save(store).await
    }
}

#[cfg(test)]
mod applier_tests {
    use super::*;

    #[test]
    fn deletes_whose_target_already_vanished_count_as_done() {
        let del = ip(&["addr", "del", "203.0.113.9/24", "dev", "wan0"]);
        let add = ip(&["addr", "add", "203.0.113.9/24", "dev", "wan0"]);
        // a DHCP client releasing its lease on stop removes the address first
        assert!(already_gone(&del, "Error: ipv4: Address not found."));
        assert!(already_gone(
            &del,
            "RTNETLINK answers: Cannot assign requested address"
        ));
        assert!(!already_gone(&add, "Error: ipv4: Address not found."));
        assert!(!already_gone(&del, "Operation not permitted"));
    }
    #[test]
    fn a_held_fence_wan_keeps_its_link_state_but_other_links_still_go_down() {
        let mut p = Plan {
            ops: vec![
                Op::Ip(vec![
                    "link".into(),
                    "set".into(),
                    "dev".into(),
                    "ens19".into(),
                    "down".into(),
                ]),
                Op::Ip(vec![
                    "link".into(),
                    "set".into(),
                    "dev".into(),
                    "wlan0".into(),
                    "down".into(),
                ]),
                Op::Ip(vec![
                    "addr".into(),
                    "flush".into(),
                    "dev".into(),
                    "ens19".into(),
                ]),
            ],
            warnings: vec![],
        };
        InterfacesApplier::keep_fence_link("ens19", &mut p);
        assert_eq!(p.ops.len(), 2, "{:?}", p.ops);
        assert!(!p.ops.iter().any(|o| matches!(o, Op::Ip(a) if a.last().map(String::as_str) == Some("down") && a.contains(&"ens19".to_string()))));
    }
    use crate::linkstate::KernelState;
    use crate::netconf::BridgeConfig;
    #[cfg(feature = "vlan")]
    use crate::netconf::{BondConfig, VlanConfig};

    const LINKS: &str = r#"[
 {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback"},
 {"ifindex":2,"ifname":"eth0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","address":"52:54:00:00:00:10"},
 {"ifindex":3,"ifname":"eth1","flags":[],"mtu":1500,"operstate":"DOWN","link_type":"ether","address":"52:54:00:00:00:11"},
 {"ifindex":4,"ifname":"eth2","flags":[],"mtu":1500,"operstate":"DOWN","link_type":"ether","address":"52:54:00:00:00:12"},
 {"ifindex":9,"ifname":"old0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","ifalias":"patronus","linkinfo":{"info_kind":"bridge","info_data":{"stp_state":0}}},
 {"ifindex":10,"ifname":"foreign0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","linkinfo":{"info_kind":"bridge","info_data":{"stp_state":0}}}
]"#;
    const ADDRS: &str = r#"[
 {"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global","valid_life_time":4294967295}]}
]"#;

    fn run(cfg: &NetConfig, k: &KernelState, running: &[(&str, &str)]) -> Plan {
        run_with(cfg, k, running, None)
    }

    fn run_with(
        cfg: &NetConfig,
        k: &KernelState,
        running: &[(&str, &str)],
        delegate_dhcp: Option<PathBuf>,
    ) -> Plan {
        let managed: BTreeSet<(String, String)> = running
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let v4: DhcpChoice = Ok((dhcp_client::Client::Udhcpc, vec!["udhcpc".into()], None));
        let v6: DhcpChoice = Err("DHCPv6 needs dhcpcd".into());
        let sysctl = |_: &str| Some("1\n".to_string());
        let paths = NetPaths::under(std::path::Path::new("/tmp/x"));
        plan(&PlanInput {
            cfg,
            kernel: k,
            managed: &managed,
            running: &managed,
            dhcp_v4: &v4,
            dhcp_v6: &v6,
            sysctl: &sysctl,
            paths: &paths,
            delegate_dhcp,
        })
    }

    fn lines(p: &Plan) -> Vec<String> {
        p.ops.iter().map(|o| o.describe()).collect()
    }

    #[test]
    fn a_static_entry_replaces_the_same_address_when_it_is_only_a_dhcp_lease() {
        // dhcpcd's lease: finite lifetime, noprefixroute (it owned the connected route too). The static config names the same address.
        let addrs = r#"[
 {"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global","dynamic":true,"valid_life_time":80000}]}
]"#;
        let k = KernelState::parse(LINKS, addrs).unwrap();
        let mut c = NetConfig::default();
        let i = c.iface_mut("eth0");
        i.ipv4_mode = V4Mode::Static;
        i.ipv4 = vec!["10.0.0.5/24".parse().unwrap()];
        i.gateway4 = Some("10.0.0.1".parse().unwrap());
        let l = lines(&run(&c, &k, &[]));
        let del = l
            .iter()
            .position(|x| x == "ip addr del 10.0.0.5/24 dev eth0");
        let add = l
            .iter()
            .position(|x| x == "ip addr add 10.0.0.5/24 dev eth0");
        assert!(del.is_some() && add.is_some() && del < add, "{l:?}");
        // a permanent address already in place is left alone
        let k = KernelState::parse(LINKS, ADDRS).unwrap();
        let mut c = NetConfig::default();
        let i = c.iface_mut("eth0");
        i.ipv4_mode = V4Mode::Static;
        i.ipv4 = vec!["10.0.0.5/24".parse().unwrap()];
        let l = lines(&run(&c, &k, &[]));
        assert!(
            !l.iter()
                .any(|x| x.contains("addr del") || x.contains("addr add")),
            "{l:?}"
        );
    }

    #[test]
    fn a_static_address_dhcpcd_added_with_noprefixroute_is_added_again() {
        // dhcpcd's `static ip_address=` entry: permanent but noprefixroute, the connected route is dhcpcd's (proto dhcp) and goes
        // when dhcpcd reloads its config at the next carrier event (audit HP-004: LAN subnet unreachable, replies left by the WAN).
        let addrs = r#"[
 {"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global","noprefixroute":true,"valid_life_time":4294967295}]}
]"#;
        let k = KernelState::parse(LINKS, addrs).unwrap();
        let mut c = NetConfig::default();
        let i = c.iface_mut("eth0");
        i.ipv4_mode = V4Mode::Static;
        i.ipv4 = vec!["10.0.0.5/24".parse().unwrap()];
        let l = lines(&run(&c, &k, &[]));
        let del = l
            .iter()
            .position(|x| x == "ip addr del 10.0.0.5/24 dev eth0");
        let add = l
            .iter()
            .position(|x| x == "ip addr add 10.0.0.5/24 dev eth0");
        assert!(del.is_some() && add.is_some() && del < add, "{l:?}");
    }

    #[test]
    fn vrrp_backup_drops_only_the_cable_port() {
        let mut c = NetConfig::default();
        c.iface_mut("eth0").ipv4_mode = V4Mode::Dhcp;
        c.iface_mut("eth0").role = Some("wan".into());
        c.iface_mut("eth1").role = Some("lan".into());
        InterfacesApplier::hold_wan(&mut c);
        assert!(c.iface_mut("eth1").enabled);
        let k = KernelState::parse(LINKS, "[]").unwrap();
        let mut plan = run(&c, &k, &[(dhcp_client::SERVICE, "eth0")]);
        plan.ops
            .insert(0, ip(&["link", "set", "dev", "eth1", "down"]));
        InterfacesApplier::wan_down_first(&c, &mut plan);
        let ops = lines(&plan);
        assert_eq!(ops[0], "ip link set dev eth0 down");
        assert_eq!(ops[1], "ip link set dev eth1 down");
    }

    #[test]
    fn with_a_system_dhcpcd_manager_the_dhcp_port_is_left_to_it() {
        let run_dir = PathBuf::from("/run/dhcpcd");
        let mut c = NetConfig::default();
        c.iface_mut("eth0").ipv4_mode = V4Mode::Dhcp;
        c.iface_mut("eth0").role = Some("wan".into());
        // no lease yet: ask the manager, never start a second dhcpcd for the port
        let k = KernelState::parse(LINKS, "[]").unwrap();
        let mine = |p: Plan| -> Vec<String> {
            lines(&p)
                .into_iter()
                .filter(|x| !x.contains("old0"))
                .collect()
        };
        let l = mine(run_with(&c, &k, &[], Some(run_dir.clone())));
        assert_eq!(l, vec!["system dhcpcd: DHCP on eth0"], "{l:?}");
        // the manager's lease is in place: nothing to do (idempotent)
        let leased = r#"[{"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global","dynamic":true,"valid_life_time":80000}]}]"#;
        let k = KernelState::parse(LINKS, leased).unwrap();
        assert!(mine(run_with(&c, &k, &[], Some(run_dir.clone()))).is_empty());
        // an own per-interface client from an earlier configuration is stopped
        let l = lines(&run_with(
            &c,
            &k,
            &[("patronus-dhcpc", "eth0")],
            Some(run_dir.clone()),
        ));
        assert!(
            l.iter().any(|x| x.contains("stop patronus-dhcpc[eth0]")),
            "{l:?}"
        );
        // without a manager the interface gets Patronus' own client, as before
        let l = lines(&run_with(
            &c,
            &KernelState::parse(LINKS, "[]").unwrap(),
            &[],
            None,
        ));
        assert!(l.iter().any(|x| x.starts_with("run ")), "{l:?}");
    }

    #[test]
    fn prefix_delegation_needs_patronus_own_client() {
        let mut c = NetConfig::default();
        c.iface_mut("eth0").ipv4_mode = V4Mode::Dhcp;
        assert_eq!(InterfacesApplier::needs_own_client(&c), None);
        c.iface_mut("eth0").ipv6_mode = V6Mode::Dhcp6;
        c.iface_mut("eth0").pd_downstream = vec!["eth1".into()];
        assert_eq!(InterfacesApplier::needs_own_client(&c), Some("eth0".into()));
        // with the manager gone the port is Patronus' own, kept off the system config
        assert_eq!(InterfacesApplier::owned_interfaces(&c, false), vec!["eth0"]);
        c.iface_mut("eth0").enabled = false;
        assert_eq!(InterfacesApplier::needs_own_client(&c), None);
    }

    #[test]
    fn the_system_dhcpcd_is_kept_off_static_ports_but_not_off_the_ports_it_leases() {
        let mut c = NetConfig::default();
        c.iface_mut("eth0").ipv4_mode = V4Mode::Dhcp;
        let i = c.iface_mut("eth1");
        i.ipv4_mode = V4Mode::Static;
        i.ipv4 = vec!["192.168.9.1/24".parse().unwrap()];
        c.iface_mut("eth2").role = Some("opt1".into()); // role only: still the manager's
        assert_eq!(
            InterfacesApplier::owned_interfaces(&c, false),
            vec!["eth0", "eth1"]
        );
        assert_eq!(InterfacesApplier::owned_interfaces(&c, true), vec!["eth1"]);
    }

    #[test]
    fn the_system_dhcpcd_is_kept_off_bonds_bridges_and_their_members() {
        use crate::netconf::{BondConfig, BridgeConfig};
        let mut c = NetConfig::default();
        c.bonds.push(BondConfig {
            name: "bond0".into(),
            mode: "802.3ad".into(),
            miimon: 100,
            lacp_rate: Some("fast".into()),
            xmit_hash_policy: None,
            primary: None,
            members: vec!["eth0".into(), "eth1".into()],
            enabled: true,
            description: None,
        });
        c.bridges.push(BridgeConfig {
            name: "br0".into(),
            stp: false,
            members: vec!["eth2".into()],
            enabled: true,
            description: None,
        });
        // the trunk's VLAN carries the lease; the untagged bond itself has no row
        c.iface_mut("bond0.100").ipv4_mode = V4Mode::Dhcp;
        assert_eq!(
            InterfacesApplier::owned_interfaces(&c, true),
            vec!["bond0", "eth0", "eth1", "br0", "eth2"]
        );
        // a bridge the manager leases for Patronus stays the manager's; its member does not
        c.iface_mut("br0").ipv4_mode = V4Mode::Dhcp;
        assert_eq!(
            InterfacesApplier::owned_interfaces(&c, true),
            vec!["bond0", "eth0", "eth1", "eth2"]
        );
        c.bonds[0].enabled = false;
        assert_eq!(InterfacesApplier::owned_interfaces(&c, true), vec!["eth2"]);
    }

    #[test]
    fn an_interface_apply_does_not_pull_foreign_ports_out_of_a_bridge() {
        // br0 is ours with one configured member (eth2). hostapd's radio (wlan0), a VM's tap (a veth here) and a stale physical
        // port (eth1) are all enslaved to it. Only the stale physical port is ours to release (audit HP-033: the access point
        // left its bridge and stopped forwarding after any interface edit).
        let links = r#"[
 {"ifindex":4,"ifname":"eth2","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","master":"br0"},
 {"ifindex":3,"ifname":"eth1","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","master":"br0"},
 {"ifindex":7,"ifname":"wlan0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","master":"br0"},
 {"ifindex":8,"ifname":"vnet0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","master":"br0","linkinfo":{"info_kind":"veth"}},
 {"ifindex":9,"ifname":"br0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","ifalias":"patronus","linkinfo":{"info_kind":"bridge","info_data":{"stp_state":0}}}
]"#;
        let mut k = KernelState::parse(links, "[]").unwrap();
        k.links.get_mut("wlan0").unwrap().wireless = true;
        let mut c = NetConfig::default();
        c.bridges.push(BridgeConfig {
            name: "br0".into(),
            stp: false,
            members: vec!["eth2".into()],
            enabled: true,
            description: None,
        });
        let l = lines(&run(&c, &k, &[]));
        assert!(
            l.contains(&"ip link set dev eth1 nomaster".to_string()),
            "{l:?}"
        );
        assert!(
            !l.iter().any(|x| x.contains("wlan0") || x.contains("vnet0")),
            "foreign ports must stay in the bridge: {l:?}"
        );
    }

    #[test]
    fn unmanaged_rows_and_foreign_devices_are_left_alone() {
        let k = KernelState::parse(LINKS, ADDRS).unwrap();
        let mut c = NetConfig::default();
        c.iface_mut("eth0").role = Some("wan".into());
        c.bridges.push(BridgeConfig {
            name: "foreign0".into(),
            stp: false,
            members: vec![],
            enabled: true,
            description: None,
        });
        let p = run(&c, &k, &[]);
        // the stale Patronus bridge goes, nothing else is touched
        assert_eq!(lines(&p), vec!["ip link del dev old0"]);
        assert!(
            p.warnings.iter().any(|w| w.contains("foreign0")),
            "{:?}",
            p.warnings
        );
    }

    #[cfg(feature = "vlan")]
    #[test]
    fn builds_bond_vlan_bridge_static_and_dhcp_in_dependency_order() {
        let k = KernelState::parse(LINKS, ADDRS).unwrap();
        let mut c = NetConfig::default();
        let w = c.iface_mut("eth0");
        w.role = Some("wan".into());
        w.ipv4_mode = V4Mode::Dhcp;
        w.mtu = Some(1400);
        c.bonds.push(BondConfig {
            name: "bond0".into(),
            mode: "active-backup".into(),
            miimon: 100,
            lacp_rate: None,
            xmit_hash_policy: None,
            primary: Some("eth1".into()),
            members: vec!["eth1".into(), "eth2".into()],
            enabled: true,
            description: None,
        });
        c.vlans.push(VlanConfig {
            name: "bond0.10".into(),
            parent: "bond0".into(),
            vlan_id: 10,
            protocol: "802.1q".into(),
            enabled: true,
            description: None,
        });
        c.bridges.push(BridgeConfig {
            name: "br0".into(),
            stp: false,
            members: vec!["bond0.10".into()],
            enabled: true,
            description: None,
        });
        let l = c.iface_mut("br0");
        l.role = Some("lan".into());
        l.ipv4_mode = V4Mode::Static;
        l.ipv4 = vec!["192.168.7.1/24".parse().unwrap()];
        l.gateway4 = None;
        l.ipv6_mode = V6Mode::Static;
        l.ipv6 = vec!["fd00:7::1/64".parse().unwrap()];
        let p = run(&c, &k, &[]);
        let ls = lines(&p);
        let pos = |s: &str| {
            ls.iter()
                .position(|l| l == s)
                .unwrap_or_else(|| panic!("{s:?} not in {ls:#?}"))
        };
        assert!(
            pos("ip link add name bond0 type bond mode active-backup miimon 100")
                < pos("ip link set dev eth1 master bond0")
        );
        assert!(pos("ip link set dev eth1 down") < pos("ip link set dev eth1 master bond0"));
        assert!(
            pos("ip link set dev eth2 master bond0")
                < pos("ip link set dev bond0 type bond primary eth1")
        );
        assert!(
            pos("ip link set dev bond0 alias patronus")
                < pos("ip link add link bond0 name bond0.10 type vlan id 10 protocol 802.1Q")
        );
        assert!(
            pos("ip link add link bond0 name bond0.10 type vlan id 10 protocol 802.1Q")
                < pos("ip link set dev bond0.10 master br0")
        );
        assert!(pos("ip link set dev eth0 mtu 1400") > 0);
        // eth0 switches static -> dhcp: its permanent address goes first
        assert!(
            pos("ip addr del 10.0.0.5/24 dev eth0")
                < pos(&ls
                    .iter()
                    .find(|l| l.starts_with("run patronus-dhcpc[eth0]"))
                    .unwrap()
                    .clone())
        );
        pos("ip addr add 192.168.7.1/24 dev br0");
        pos("ip addr add fd00:7::1/64 dev br0");
        pos("net.ipv6.conf.br0.accept_ra = 0");
        pos("ip link set dev br0 up");
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }

    #[cfg(feature = "vlan")]
    #[test]
    fn a_matching_kernel_needs_nothing_and_dhcp6_without_dhcpcd_warns() {
        let links = r#"[
 {"ifindex":2,"ifname":"eth0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether"},
 {"ifindex":3,"ifname":"eth0.5","link":"eth0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","ifalias":"patronus","linkinfo":{"info_kind":"vlan","info_data":{"protocol":"802.1Q","id":5}}}
]"#;
        let addrs = r#"[{"ifname":"eth0.5","addr_info":[{"family":"inet","local":"10.5.0.1","prefixlen":24,"scope":"global","valid_life_time":4294967295}]}]"#;
        let mut k = KernelState::parse(links, addrs).unwrap();
        k.default_routes.push(crate::linkstate::KRoute {
            v6: false,
            dev: "eth0.5".into(),
            gateway: Some("10.5.0.254".into()),
            metric: 300,
            protocol: ROUTE_PROTO.into(),
        });
        let mut c = NetConfig::default();
        c.vlans.push(VlanConfig {
            name: "eth0.5".into(),
            parent: "eth0".into(),
            vlan_id: 5,
            protocol: "802.1q".into(),
            enabled: true,
            description: None,
        });
        let i = c.iface_mut("eth0.5");
        i.role = Some("lan".into());
        i.ipv4_mode = V4Mode::Static;
        i.ipv4 = vec!["10.5.0.1/24".parse().unwrap()];
        i.gateway4 = Some("10.5.0.254".parse().unwrap());
        let p = run(&c, &k, &[]);
        assert!(p.ops.is_empty(), "{:#?}", lines(&p));
        // gateway removed -> only our route is deleted
        c.iface_mut("eth0.5").gateway4 = None;
        assert_eq!(
            lines(&run(&c, &k, &[])),
            vec!["ip -4 route del default via 10.5.0.254 dev eth0.5 metric 300 proto 250"]
        );
        c.iface_mut("eth0").ipv6_mode = V6Mode::Dhcp6;
        let p = run(&c, &k, &[("patronus-dhcpc", "ethX")]);
        assert!(lines(&p).contains(&"stop patronus-dhcpc[ethX]".to_string()));
        assert!(
            p.warnings.iter().any(|w| w.contains("dhcpcd")),
            "{:?}",
            p.warnings
        );
    }

    #[cfg(feature = "vlan")]
    #[test]
    fn changing_a_vlan_id_recreates_it_and_disabled_interfaces_go_down() {
        let links = r#"[
 {"ifindex":2,"ifname":"eth0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether"},
 {"ifindex":3,"ifname":"v","link":"eth0","flags":["UP"],"mtu":1500,"operstate":"UP","link_type":"ether","ifalias":"patronus","linkinfo":{"info_kind":"vlan","info_data":{"protocol":"802.1Q","id":5}}}
]"#;
        let k = KernelState::parse(links, "[]").unwrap();
        let mut c = NetConfig::default();
        c.vlans.push(VlanConfig {
            name: "v".into(),
            parent: "eth0".into(),
            vlan_id: 6,
            protocol: "802.1q".into(),
            enabled: true,
            description: None,
        });
        c.iface_mut("eth0").enabled = false;
        let ls = lines(&run(&c, &k, &[]));
        assert_eq!(ls[0], "ip link del dev v");
        assert!(
            ls.contains(&"ip link set dev eth0 down".to_string()),
            "{ls:#?}"
        );
        assert!(
            ls.contains(&"ip link add link eth0 name v type vlan id 6 protocol 802.1Q".to_string())
        );
    }
}
