//! Bridge networking for containers (roadmap phase 7).
//!
//! This module owns the host side of container networking: the `vessel0`
//! bridge, the per-container veth pair, IP address allocation and NAT. It
//! shells out to `ip` and `nft` behind a small interface so phase 12 can swap
//! in netlink without touching callers.
//!
//! Everything here is synchronous and expects to run as root (or with
//! `CAP_NET_ADMIN`). The daemon and the foreground CLI both call it.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};

use vessel_core::config::PortMapping;
use vessel_core::error::VesselError;
use vessel_core::paths;

/// Trait for netlink operations. This abstracts the `ip` and `nft` command
/// invocations so that phase 12 can replace them with a netlink-based
/// implementation without changing callers.
pub trait NetlinkOps: Send + Sync {
    /// Runs a command and returns success/failure.
    fn command(&self, program: &str, args: &[&str]) -> Result<(), VesselError>;

    /// Runs a command and returns stdout on success.
    fn command_stdout(&self, program: &str, args: &[&str]) -> Result<String, VesselError>;

    /// Runs `nsenter` in the target network namespace.
    fn nsenter(&self, pid: i32, args: &[&str]) -> Result<(), VesselError>;

    /// Checks if a network interface exists.
    fn interface_exists(&self, name: &str) -> Result<bool, VesselError>;

    /// Checks if an interface has a specific IPv4 address.
    fn interface_has_address(&self, name: &str, address: &str) -> Result<bool, VesselError>;

    /// Enables IPv4 forwarding.
    fn enable_forwarding(&self) -> Result<(), VesselError>;

    /// Returns the default outbound interface name.
    fn default_interface(&self) -> Result<String, VesselError>;

    /// Checks if an nftables table exists.
    fn table_exists(&self) -> Result<bool, VesselError>;

    /// Checks if an nftables chain exists.
    fn chain_exists(&self, name: &str) -> Result<bool, VesselError>;

    /// Sets up nftables NAT for a subnet.
    fn nft_nat(&self, subnet: &str, outbound: &str) -> Result<(), VesselError>;

    /// Removes nftables NAT for a subnet (best effort).
    fn remove_nat(&self, subnet: &str, outbound: &str);

    /// Sets up iptables NAT for a subnet (fallback).
    fn iptables_nat(&self, subnet: &str, outbound: &str) -> Result<(), VesselError>;
}

/// Default implementation using `ip`, `nft`, and `nsenter` commands.
pub struct CommandNetlinkOps;

impl NetlinkOps for CommandNetlinkOps {
    fn command(&self, program: &str, args: &[&str]) -> Result<(), VesselError> {
        let output = Command::new(program).args(args).output().map_err(|error| {
            VesselError::Network(format!("cannot run {program} {}: {error}", args.join(" ")))
        })?;
        if output.status.success() {
            return Ok(());
        }
        Err(VesselError::Network(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    fn command_stdout(&self, program: &str, args: &[&str]) -> Result<String, VesselError> {
        let output = Command::new(program).args(args).output().map_err(|error| {
            VesselError::Network(format!("cannot run {program} {}: {error}", args.join(" ")))
        })?;
        if !output.status.success() {
            return Err(VesselError::Network(format!(
                "{program} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn nsenter(&self, pid: i32, args: &[&str]) -> Result<(), VesselError> {
        let pid = pid.to_string();
        let mut full = vec!["--target", &pid, "--net", "ip"];
        full.extend_from_slice(args);
        self.command("nsenter", &full)
    }

    fn interface_exists(&self, name: &str) -> Result<bool, VesselError> {
        let output = Command::new("ip")
            .args(["link", "show", name])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run ip: {error}")))?;
        Ok(output.status.success())
    }

    fn interface_has_address(&self, name: &str, address: &str) -> Result<bool, VesselError> {
        let text = self.command_stdout("ip", &["-4", "addr", "show", "dev", name])?;
        Ok(text.lines().any(|line| {
            line.split_whitespace()
                .any(|token| token == address || token.starts_with(&format!("{address}/")))
        }))
    }

    fn enable_forwarding(&self) -> Result<(), VesselError> {
        let path = "/proc/sys/net/ipv4/ip_forward";
        match fs::write(path, b"1\n") {
            Ok(()) => Ok(()),
            Err(error) => Err(VesselError::Network(format!(
                "cannot enable IPv4 forwarding ({path}): {error}"
            ))),
        }
    }

    fn default_interface(&self) -> Result<String, VesselError> {
        let text = self.command_stdout("ip", &["route", "show", "default"])?;
        for line in text.lines() {
            if let Some(index) = line.find(" dev ") {
                let rest = &line[index + 5..];
                if let Some(name) = rest.split_whitespace().next() {
                    return Ok(name.to_string());
                }
            }
        }
        Err(VesselError::Network(
            "no default route; cannot configure bridge NAT".into(),
        ))
    }

    fn table_exists(&self) -> Result<bool, VesselError> {
        let output = Command::new("nft")
            .args(["list", "table", "ip", "vessel"])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(output.status.success())
    }

    fn chain_exists(&self, name: &str) -> Result<bool, VesselError> {
        let output = Command::new("nft")
            .args(["list", "chain", "ip", "vessel", name])
            .output()
            .map_err(|error| VesselError::Network(format!("cannot run nft: {error}")))?;
        Ok(output.status.success())
    }

    fn nft_nat(&self, subnet: &str, outbound: &str) -> Result<(), VesselError> {
        if !self.table_exists()? {
            self.command("nft", &["add", "table", "ip", "vessel"])?;
        }
        if !self.chain_exists("postrouting")? {
            self.command(
                "nft",
                &[
                    "add",
                    "chain",
                    "ip",
                    "vessel",
                    "postrouting",
                    "{ type nat hook postrouting priority 100 ; }",
                ],
            )?;
        }
        let listing =
            self.command_stdout("nft", &["list", "chain", "ip", "vessel", "postrouting"])?;
        let needle = format!("ip saddr {subnet} oifname \"{outbound}\" masquerade");
        if listing.lines().any(|line| line.contains(&needle)) {
            return Ok(());
        }
        self.command(
            "nft",
            &[
                "add",
                "rule",
                "ip",
                "vessel",
                "postrouting",
                "ip",
                "saddr",
                subnet,
                "oifname",
                &format!("\"{outbound}\""),
                "masquerade",
            ],
        )
    }

    fn remove_nat(&self, subnet: &str, outbound: &str) {
        let listing = match self.command_stdout(
            "nft",
            &["-a", "list", "chain", "ip", "vessel", "postrouting"],
        ) {
            Ok(text) => text,
            Err(_) => return,
        };
        let needle = format!("ip saddr {subnet} oifname \"{outbound}\" masquerade");
        for line in listing.lines() {
            if !line.contains(&needle) {
                continue;
            }
            let Some(handle) = line
                .split("handle ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
            else {
                continue;
            };
            let _ = self.command(
                "nft",
                &[
                    "delete",
                    "rule",
                    "ip",
                    "vessel",
                    "postrouting",
                    "handle",
                    handle,
                ],
            );
        }
        let _ = Command::new("iptables")
            .args([
                "-t",
                "nat",
                "-D",
                "POSTROUTING",
                "-s",
                subnet,
                "-o",
                outbound,
                "-j",
                "MASQUERADE",
            ])
            .output();
    }

    fn iptables_nat(&self, subnet: &str, outbound: &str) -> Result<(), VesselError> {
        self.command(
            "iptables",
            &[
                "-t",
                "nat",
                "-C",
                "POSTROUTING",
                "-s",
                subnet,
                "-o",
                outbound,
                "-j",
                "MASQUERADE",
            ],
        )
        .or_else(|_| {
            self.command(
                "iptables",
                &[
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-s",
                    subnet,
                    "-o",
                    outbound,
                    "-j",
                    "MASQUERADE",
                ],
            )
        })
    }
}

pub const DEFAULT_BRIDGE: &str = "vessel0";
pub const DEFAULT_SUBNET: &str = "10.89.0.0/16";
const STATE_VERSION: u32 = 1;

/// A persisted container-network assignment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Allocation {
    pub address: String,
    pub host_if: String,
    pub container_if: String,
    pub hostname: String,
    /// Container name, used for name resolution in user-defined networks.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ports: Vec<PortMapping>,
}

/// On-disk IPAM and bridge configuration. One document per data root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkState {
    pub version: u32,
    pub name: String,
    pub subnet: String,
    pub gateway: String,
    pub prefix: u8,
    /// Next host offset to hand out. Offsets 0 and 1 are the network and
    /// gateway addresses.
    pub next_host: u32,
    pub allocations: BTreeMap<String, Allocation>,
}

impl Default for NetworkState {
    fn default() -> Self {
        let (network, prefix) = parse_subnet(DEFAULT_SUBNET);
        let gateway = offset_to_address(network, 1);
        NetworkState {
            version: STATE_VERSION,
            name: DEFAULT_BRIDGE.to_string(),
            subnet: DEFAULT_SUBNET.to_string(),
            gateway: gateway.to_string(),
            prefix,
            next_host: 2,
            allocations: BTreeMap::new(),
        }
    }
}

impl NetworkState {
    fn allocate(&mut self, id: &str) -> Result<(Ipv4Addr, u32), VesselError> {
        let (network, _) = parse_subnet(&self.subnet);
        let host = self.next_host;
        if host >= (1u32 << (32 - self.prefix)) {
            return Err(VesselError::Network(format!(
                "bridge subnet {} is exhausted",
                self.subnet
            )));
        }
        let address = offset_to_address(network, host);
        self.next_host += 1;
        let _ = id;
        Ok((address, host))
    }
}

/// One row of `vessel network ls`.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    pub name: String,
    pub bridge: String,
    pub subnet: String,
    pub gateway: String,
    pub containers: usize,
}

/// Host-side bridge controller. Create one with [`BridgeNetwork::open`].
pub struct BridgeNetwork {
    state_path: PathBuf,
    lock_path: PathBuf,
    state: NetworkState,
    #[allow(dead_code)]
    netlink: Box<dyn NetlinkOps>,
}

impl BridgeNetwork {
    pub fn open() -> Result<Self, VesselError> {
        Self::open_with_netlink(paths::network_state_path(), Box::new(CommandNetlinkOps))
    }

    pub fn open_with_netlink(
        state_path: PathBuf,
        netlink: Box<dyn NetlinkOps>,
    ) -> Result<Self, VesselError> {
        let directory = state_path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(directory).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot create network directory {}: {error}",
                directory.display()
            ))
        })?;
        let lock_path = state_path.with_extension("lock");
        let state = read_state(&state_path)?;
        Ok(BridgeNetwork {
            state_path,
            lock_path,
            state,
            netlink,
        })
    }

    /// Opens the default bridge (`None`) or a user-defined network.
    pub fn open_named(name: Option<&str>) -> Result<Self, VesselError> {
        Self::open_named_with_netlink(name, Box::new(CommandNetlinkOps))
    }

    pub fn open_named_with_netlink(
        name: Option<&str>,
        netlink: Box<dyn NetlinkOps>,
    ) -> Result<Self, VesselError> {
        match name {
            None => Self::open_with_netlink(paths::network_state_path(), netlink),
            Some(name) => {
                let name = validate_network_name(name)?;
                let state_path = paths::user_network_path(&name);
                if !state_path.exists() {
                    return Err(VesselError::Network(format!(
                        "network {name} does not exist"
                    )));
                }
                Self::open_with_netlink(state_path, netlink)
            }
        }
    }

    /// Creates a user-defined bridge and its initial NAT rule. Fails when the
    /// network already exists.
    pub fn create_named(
        name: &str,
        subnet: &str,
        gateway: Option<&str>,
    ) -> Result<Self, VesselError> {
        Self::create_named_with_netlink(name, subnet, gateway, Box::new(CommandNetlinkOps))
    }

    pub fn create_named_with_netlink(
        name: &str,
        subnet: &str,
        gateway: Option<&str>,
        netlink: Box<dyn NetlinkOps>,
    ) -> Result<Self, VesselError> {
        let name = validate_network_name(name)?;
        let state_path = paths::user_network_path(&name);
        if state_path.exists() {
            return Err(VesselError::Network(format!(
                "network {name} already exists"
            )));
        }
        let (network, prefix) = parse_subnet(subnet);
        let gateway = gateway
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| offset_to_address(network, 1).to_string());
        let state = NetworkState {
            version: STATE_VERSION,
            name: bridge_name(&name),
            subnet: subnet.to_string(),
            gateway,
            prefix,
            next_host: 2,
            allocations: BTreeMap::new(),
        };
        if let Some(parent) = state_path.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot create network directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        write_state(&state_path, &state)?;
        let network = Self::open_with_netlink(state_path.clone(), netlink)?;
        if let Err(error) = network.ensure() {
            let _ = fs::remove_file(&state_path);
            return Err(error);
        }
        Ok(network)
    }

    pub fn state(&self) -> &NetworkState {
        &self.state
    }

    pub fn name(&self) -> &str {
        &self.state.name
    }

    /// Creates the bridge and its NAT rules if they do not exist yet. Safe to
    /// call on every start; it verifies each piece first.
    pub fn ensure(&self) -> Result<(), VesselError> {
        let name = self.state.name.clone();
        if !self.netlink.interface_exists(&name)? {
            self.netlink
                .command("ip", &["link", "add", "name", &name, "type", "bridge"])?;
        }
        let address = format!("{}/{}", self.state.gateway, self.state.prefix);
        if !self
            .netlink
            .interface_has_address(&name, &self.state.gateway)?
        {
            self.netlink
                .command("ip", &["addr", "add", &address, "dev", &name])?;
        }
        self.netlink.command("ip", &["link", "set", &name, "up"])?;
        self.netlink.enable_forwarding()?;
        self.ensure_nat()?;
        Ok(())
    }

    /// Rebuilds the published-port DNAT rules from the persisted allocations.
    pub fn sync_rules(&self) -> Result<(), VesselError> {
        self.apply_nat_rules()
    }

    fn ensure_nat(&self) -> Result<(), VesselError> {
        let outbound = self.netlink.default_interface()?;
        let subnet = self.state.subnet.clone();
        // Prefer nftables; fall back to iptables when nft is unavailable.
        match self.netlink.nft_nat(&subnet, &outbound) {
            Ok(()) => {}
            Err(nft_error) => {
                tracing::warn!(%nft_error, "nftables NAT setup failed; trying iptables");
                self.netlink.iptables_nat(&subnet, &outbound)?;
            }
        }
        self.apply_nat_rules()
    }

    /// Attaches a container to the bridge. `netns_pid` is the host PID of the
    /// container's PID 1 (the process that owns the new network namespace).
    pub fn attach(
        &mut self,
        id: &str,
        netns_pid: i32,
        hostname: &str,
        name: Option<&str>,
        ports: &[PortMapping],
    ) -> Result<Allocation, VesselError> {
        self.ensure()?;
        let _lock = self.lock()?;
        self.state = read_state(&self.state_path)?;

        let mut allocation = match self.state.allocations.get(id) {
            Some(existing) => {
                let mut allocation = existing.clone();
                allocation.hostname = hostname.to_string();
                allocation.name = name.map(ToOwned::to_owned);
                allocation.ports = ports.to_vec();
                // A restart gets the same address, but the old veth disappeared
                // with the previous network namespace. Recreate the pair when
                // the host interface is gone.
                if !self.netlink.interface_exists(&allocation.host_if)? {
                    let address = allocation.address.parse::<Ipv4Addr>().map_err(|error| {
                        VesselError::Filesystem(format!(
                            "stored container address {:?} is invalid: {error}",
                            allocation.address
                        ))
                    })?;
                    self.create_veth(
                        &allocation.host_if,
                        &allocation.container_if,
                        address,
                        self.state.prefix,
                        &self.state.gateway,
                        netns_pid,
                    )?;
                }
                allocation
            }
            None => {
                let (address, _) = self.state.allocate(id)?;
                let host_if = interface_name("v", id);
                let container_if = interface_name("c", id);
                let allocation = Allocation {
                    address: address.to_string(),
                    host_if: host_if.clone(),
                    container_if: container_if.clone(),
                    hostname: hostname.to_string(),
                    name: name.map(ToOwned::to_owned),
                    ports: ports.to_vec(),
                };
                self.create_veth(
                    &host_if,
                    &container_if,
                    address,
                    self.state.prefix,
                    &self.state.gateway,
                    netns_pid,
                )?;
                allocation
            }
        };

        self.state
            .allocations
            .insert(id.to_string(), allocation.clone());
        self.save()?;
        self.apply_nat_rules()?;
        allocation.ports = ports.to_vec();
        Ok(allocation)
    }

    fn create_veth(
        &self,
        host_if: &str,
        container_if: &str,
        address: Ipv4Addr,
        prefix: u8,
        gateway: &str,
        netns_pid: i32,
    ) -> Result<(), VesselError> {
        let result = (|| -> Result<(), VesselError> {
            self.netlink.command(
                "ip",
                &[
                    "link",
                    "add",
                    host_if,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    container_if,
                ],
            )?;
            self.netlink
                .command("ip", &["link", "set", host_if, "master", &self.state.name])?;
            self.netlink
                .command("ip", &["link", "set", host_if, "up"])?;
            self.netlink.command(
                "ip",
                &["link", "set", container_if, "netns", &netns_pid.to_string()],
            )?;
            self.netlink.nsenter(
                netns_pid,
                &[
                    "addr",
                    "add",
                    &format!("{address}/{prefix}"),
                    "dev",
                    container_if,
                ],
            )?;
            self.netlink
                .nsenter(netns_pid, &["link", "set", container_if, "up"])?;
            self.netlink
                .nsenter(netns_pid, &["route", "add", "default", "via", gateway])?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = self.netlink.command("ip", &["link", "del", host_if]);
            return Err(error);
        }
        Ok(())
    }

    /// Removes a container's veth pair and releases its address. Best effort:
    /// a missing interface is not an error, because the container may never
    /// have been attached.
    pub fn detach(&mut self, id: &str) -> Result<(), VesselError> {
        let _lock = self.lock()?;
        self.state = read_state(&self.state_path)?;
        let Some(allocation) = self.state.allocations.remove(id) else {
            return Ok(());
        };
        let _ = self
            .netlink
            .command("ip", &["link", "del", &allocation.host_if]);
        self.save()?;
        self.apply_nat_rules()
    }

    /// Releases an address without touching the host interface. Used when a
    /// container was never started.
    pub fn release(&mut self, id: &str) -> Result<(), VesselError> {
        self.detach(id)
    }

    fn apply_nat_rules(&self) -> Result<(), VesselError> {
        if !self.netlink.table_exists()? {
            if self.state.allocations.is_empty() {
                return Ok(());
            }
            self.netlink
                .command("nft", &["add", "table", "ip", "vessel"])?;
        }
        self.ensure_chain("prerouting", "prerouting", -100)?;
        self.ensure_chain("output", "output", -100)?;
        let _ = self
            .netlink
            .command("nft", &["flush", "chain", "ip", "vessel", "prerouting"]);
        let _ = self
            .netlink
            .command("nft", &["flush", "chain", "ip", "vessel", "output"]);
        for allocation in self.state.allocations.values() {
            for port in &allocation.ports {
                self.add_dnat("prerouting", allocation, port, false)?;
                self.add_dnat("output", allocation, port, true)?;
            }
        }
        Ok(())
    }

    fn ensure_chain(&self, name: &str, hook: &str, priority: i32) -> Result<(), VesselError> {
        if !self.netlink.chain_exists(name)? {
            self.netlink.command(
                "nft",
                &[
                    "add",
                    "chain",
                    "ip",
                    "vessel",
                    name,
                    &format!("{{ type nat hook {hook} priority {priority} ; }}"),
                ],
            )?;
        }
        Ok(())
    }

    fn add_dnat(
        &self,
        chain: &str,
        allocation: &Allocation,
        port: &vessel_core::config::PortMapping,
        output: bool,
    ) -> Result<(), VesselError> {
        // The userland proxy owns loopback publishes; DNAT them only for
        // traffic that arrives on a non-loopback address.
        if output && port.host_ip.as_deref() == Some("127.0.0.1") {
            return Ok(());
        }
        let protocol = match port.protocol {
            vessel_core::config::PortProtocol::Tcp => "tcp",
            vessel_core::config::PortProtocol::Udp => "udp",
        };
        let host_port = port.host_port.to_string();
        let target = format!("{}:{}", allocation.address, port.container_port);
        let mut rule = vec![
            "add", "rule", "ip", "vessel", chain, protocol, "dport", &host_port,
        ];
        match port.host_ip.as_deref() {
            Some(host_ip) if !host_ip.is_empty() && host_ip != "0.0.0.0" => {
                rule.extend(["ip", "daddr", host_ip]);
            }
            _ if output => rule.extend(["ip", "daddr", "!=", "127.0.0.0/8"]),
            _ => {}
        }
        rule.extend(["dnat", "to", &target]);
        if let Err(error) = self.netlink.command("nft", &rule) {
            tracing::warn!(%error, "cannot add published-port DNAT rule");
        }
        Ok(())
    }

    fn lock(&self) -> Result<Flock<File>, VesselError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&self.lock_path)
            .map_err(|error| {
                VesselError::Filesystem(format!(
                    "cannot open network lock {}: {error}",
                    self.lock_path.display()
                ))
            })?;
        Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, error)| {
            VesselError::Filesystem(format!(
                "cannot lock network state {}: {error}",
                self.lock_path.display()
            ))
        })
    }

    fn save(&self) -> Result<(), VesselError> {
        write_state(&self.state_path, &self.state)
    }
}

/// Releases a container's allocation by ID. Used by the engine on removal and
/// by reconciliation for leaked interfaces.
pub fn detach(id: &str, network: Option<&str>) -> Result<(), VesselError> {
    if let Some(name) = network {
        let name = validate_network_name(name)?;
        if !paths::user_network_path(&name).exists() {
            return Ok(());
        }
    }
    let mut bridge = BridgeNetwork::open_named(network)?;
    bridge.detach(id)
}

/// Lists the default bridge and every user-defined network.
pub fn list_networks() -> Result<Vec<NetworkInfo>, VesselError> {
    let mut networks = Vec::new();
    if let Ok(state) = read_state(&paths::network_state_path()) {
        networks.push(NetworkInfo {
            name: "bridge".to_string(),
            bridge: state.name,
            subnet: state.subnet,
            gateway: state.gateway,
            containers: state.allocations.len(),
        });
    }
    let directory = paths::network_dir();
    if directory.exists() {
        for entry in fs::read_dir(&directory).map_err(|error| {
            VesselError::Filesystem(format!(
                "cannot read network directory {}: {error}",
                directory.display()
            ))
        })? {
            let entry = entry.map_err(|error| {
                VesselError::Filesystem(format!("cannot read network entry: {error}"))
            })?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            if path == paths::network_state_path() {
                continue;
            }
            let state = read_state(&path)?;
            let name = path
                .file_stem()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_string();
            networks.push(NetworkInfo {
                name,
                bridge: state.name,
                subnet: state.subnet,
                gateway: state.gateway,
                containers: state.allocations.len(),
            });
        }
    }
    networks.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(networks)
}

/// Returns one network's persisted configuration.
pub fn inspect_network(name: &str) -> Result<NetworkState, VesselError> {
    let name = validate_network_name(name)?;
    let path = paths::user_network_path(&name);
    if !path.exists() {
        return Err(VesselError::Network(format!(
            "network {name} does not exist"
        )));
    }
    read_state(&path)
}

/// Removes an empty user-defined network. Refuses when containers still use it.
pub fn remove_network(name: &str) -> Result<(), VesselError> {
    let name = validate_network_name(name)?;
    let path = paths::user_network_path(&name);
    if !path.exists() {
        return Err(VesselError::Network(format!(
            "network {name} does not exist"
        )));
    }
    let state = read_state(&path)?;
    if !state.allocations.is_empty() {
        return Err(VesselError::Network(format!(
            "network {name} still has {} container(s)",
            state.allocations.len()
        )));
    }
    let netlink = CommandNetlinkOps;
    if let Ok(outbound) = netlink.default_interface() {
        netlink.remove_nat(&state.subnet, &outbound);
    }
    let _ = netlink.command("ip", &["link", "del", &state.name]);
    let _ = fs::remove_file(paths::network_hosts_path(&name));
    fs::remove_file(&path).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot remove network state {}: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Writes the generated `/etc/hosts` for a user-defined network and returns its
/// path. `None` means the default bridge, which does not get a generated file.
pub fn prepare_hosts(network: Option<&str>) -> Result<Option<PathBuf>, VesselError> {
    let Some(name) = network else {
        return Ok(None);
    };
    let name = validate_network_name(name)?;
    let path = paths::user_network_path(&name);
    if !path.exists() {
        return Err(VesselError::Network(format!(
            "network {name} does not exist"
        )));
    }
    let state = read_state(&path)?;
    let hosts = paths::network_hosts_path(&name);
    write_hosts(&hosts, &state)?;
    Ok(Some(hosts))
}

/// Rewrites the generated hosts file after an attach or detach so the bind
/// mount inside the container sees the new peer.
pub fn refresh_hosts(network: Option<&str>) -> Result<(), VesselError> {
    let Some(name) = network else {
        return Ok(());
    };
    let name = validate_network_name(name)?;
    let path = paths::user_network_path(&name);
    if !path.exists() {
        return Ok(());
    }
    let state = read_state(&path)?;
    write_hosts(&paths::network_hosts_path(&name), &state)
}

fn write_hosts(path: &Path, state: &NetworkState) -> Result<(), VesselError> {
    let mut lines = vec![
        "# Generated by Vessel; do not edit.".to_string(),
        "127.0.0.1\tlocalhost".to_string(),
        "::1\tlocalhost".to_string(),
    ];
    let mut allocations: Vec<&Allocation> = state.allocations.values().collect();
    allocations.sort_by(|left, right| left.address.cmp(&right.address));
    for allocation in allocations {
        let host = allocation.name.as_deref().unwrap_or(&allocation.hostname);
        lines.push(format!("{}\t{host}", allocation.address));
    }
    // Write in place: the container bind-mounts this file, so replacing the
    // inode with a rename would leave the mount looking at the old contents.
    fs::write(path, format!("{}\n", lines.join("\n"))).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot write hosts file {}: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

fn validate_network_name(name: &str) -> Result<String, VesselError> {
    let invalid = || {
        VesselError::InvalidArgument(
            "network name must be 1-12 characters from [A-Za-z0-9._-]".to_string(),
        )
    };
    if name.is_empty() || name.len() > 12 || name == "." || name == ".." {
        return Err(invalid());
    }
    if !name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
    {
        return Err(invalid());
    }
    Ok(name.to_string())
}

fn bridge_name(name: &str) -> String {
    format!("br-{name}")
}

/// Reconciles persisted allocations with the containers that are actually
/// running. `live` holds the IDs of running containers whose PID is alive.
/// Allocations without a live container or without their host interface are
/// dropped, their veth is deleted if it still exists, and the NAT rules are
/// rebuilt from what remains. Used at daemon startup (roadmap 7.7).
pub fn reconcile(live: &std::collections::BTreeSet<String>) -> Result<(), VesselError> {
    let netlink = CommandNetlinkOps;
    for path in state_paths() {
        if !path.exists() {
            continue;
        }
        let mut state = read_state(&path)?;
        let stale: Vec<String> = state
            .allocations
            .iter()
            .filter(|(id, allocation)| {
                !live.contains(*id)
                    || !netlink
                        .interface_exists(&allocation.host_if)
                        .unwrap_or(false)
            })
            .map(|(id, _)| id.clone())
            .collect();
        if stale.is_empty() {
            continue;
        }
        for id in stale {
            if let Some(allocation) = state.allocations.remove(&id) {
                let _ = netlink.command("ip", &["link", "del", &allocation.host_if]);
                tracing::warn!(id = %id, "reconciled a leaked container network allocation");
            }
        }
        write_state(&path, &state)?;
        let network = BridgeNetwork::open_with_netlink(path.clone(), Box::new(CommandNetlinkOps))?;
        network.sync_rules()?;
        let network_name = if path == paths::network_state_path() {
            None
        } else {
            path.file_stem().and_then(|value| value.to_str())
        };
        refresh_hosts(network_name)?;
    }
    Ok(())
}

fn state_paths() -> Vec<PathBuf> {
    let mut paths = vec![paths::network_state_path()];
    let directory = paths::network_dir();
    if let Ok(entries) = fs::read_dir(&directory) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            if path == paths::network_state_path() {
                continue;
            }
            paths.push(path);
        }
    }
    paths
}

/// Deletes a container-side interface from the host namespace by name. Used
/// when a container died before the veth was moved.
pub fn delete_interface(name: &str) -> Result<(), VesselError> {
    CommandNetlinkOps.command("ip", &["link", "del", name])
}

fn interface_name(prefix: &str, id: &str) -> String {
    let short = &id[..id.len().min(12)];
    format!("{prefix}{short}")
}

fn parse_subnet(subnet: &str) -> (u32, u8) {
    let mut parts = subnet.split('/');
    let address = parts
        .next()
        .and_then(|text| text.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(10, 89, 0, 0));
    let prefix = parts
        .next()
        .and_then(|text| text.parse::<u8>().ok())
        .unwrap_or(16)
        .min(30);
    (u32::from(address), prefix)
}

fn offset_to_address(network: u32, offset: u32) -> Ipv4Addr {
    Ipv4Addr::from(network.saturating_add(offset))
}

fn read_state(path: &Path) -> Result<NetworkState, VesselError> {
    if !path.exists() {
        let state = NetworkState::default();
        write_state(path, &state)?;
        return Ok(state);
    }
    let bytes = fs::read(path).map_err(|error| {
        VesselError::Filesystem(format!("cannot read {}: {error}", path.display()))
    })?;
    let state: NetworkState = serde_json::from_slice(&bytes).map_err(|error| {
        VesselError::Filesystem(format!(
            "network state {} is corrupt: {error}",
            path.display()
        ))
    })?;
    if state.version != STATE_VERSION {
        return Err(VesselError::Filesystem(format!(
            "unsupported network state version {} in {}",
            state.version,
            path.display()
        )));
    }
    Ok(state)
}

fn write_state(path: &Path, state: &NetworkState) -> Result<(), VesselError> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| VesselError::Internal(format!("cannot encode network state: {error}")))?;
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, &bytes).map_err(|error| {
        VesselError::Filesystem(format!("cannot write {}: {error}", temporary.display()))
    })?;
    fs::rename(&temporary, path).map_err(|error| {
        VesselError::Filesystem(format!("cannot replace {}: {error}", path.display()))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_parsing_defaults_to_the_bridge_range() {
        let (network, prefix) = parse_subnet(DEFAULT_SUBNET);
        assert_eq!(prefix, 16);
        assert_eq!(Ipv4Addr::from(network), Ipv4Addr::new(10, 89, 0, 0));
        assert_eq!(offset_to_address(network, 1), Ipv4Addr::new(10, 89, 0, 1));
    }

    #[test]
    fn allocation_advances_and_persists() {
        let directory = std::env::temp_dir().join(format!("vessel-net-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let path = directory.join("network.json");
        let mut network =
            BridgeNetwork::open_with_netlink(path.clone(), Box::new(CommandNetlinkOps))
                .expect("open");
        let (first, _) = network.state.allocate("a").expect("allocate");
        let (second, _) = network.state.allocate("b").expect("allocate");
        assert_eq!(first, Ipv4Addr::new(10, 89, 0, 2));
        assert_eq!(second, Ipv4Addr::new(10, 89, 0, 3));
        network.save().expect("save");
        let reloaded = read_state(&path).expect("reload");
        assert_eq!(reloaded.next_host, 4);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn interface_names_fit_if_nametoindex_limits() {
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(interface_name("v", id), "v0123456789ab");
        assert!(interface_name("v", id).len() <= 15);
    }
}
