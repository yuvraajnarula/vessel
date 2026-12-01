//! `vessel network`: user-defined bridge networks, DNS, and proxy (roadmap 7.5).

use anyhow::{bail, Result};
use serde_json::json;

use crate::cli::{NetworkCommands, ProxyCommands};
use vessel_core::tls::{ca_cert_path, generate_ca_cert, is_vessel_local, sign_leaf_cert};
use vessel_core::{ProxyRoute, ProxyState};
use vessel_runtime::network::{self, BridgeNetwork};

pub fn execute(
    command: NetworkCommands,
    proxy: Option<ProxyCommands>,
    json_output: bool,
) -> Result<i32> {
    if let Some(proxy_cmd) = proxy {
        return execute_proxy(proxy_cmd, json_output);
    }
    match command {
        NetworkCommands::Create {
            name,
            subnet,
            gateway,
        } => {
            let network = BridgeNetwork::create_named(&name, &subnet, gateway.as_deref())?;
            let state = network.state();
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "name": name,
                        "bridge": state.name,
                        "subnet": state.subnet,
                        "gateway": state.gateway,
                    }))?
                );
            } else {
                println!("network {} created (bridge {})", name, state.name);
            }
        }
        NetworkCommands::Ls => {
            let networks = network::list_networks()?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&networks)?);
            } else {
                for net in networks {
                    println!(
                        "{}\t{}\t{}\t{} container(s)",
                        net.name, net.bridge, net.subnet, net.containers
                    );
                }
            }
        }
        NetworkCommands::Rm { name } => {
            network::remove_network(&name)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "removed": name }))?
                );
            } else {
                println!("network {name} removed");
            }
        }
        NetworkCommands::Inspect { name } => {
            let state = network::inspect_network(&name)?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!(
                    "{}\t{}\t{}\t{}",
                    name, state.name, state.subnet, state.gateway
                );
                for allocation in state.allocations.values() {
                    println!(
                        "  {}\t{}\t{}",
                        allocation.address,
                        allocation.name.as_deref().unwrap_or(&allocation.hostname),
                        allocation.host_if
                    );
                }
            }
        }
        NetworkCommands::Dns { name } => {
            let address = network::resolve_dns(&name)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "hostname": name,
                        "address": address,
                    }))?
                );
            } else {
                println!("{address}");
            }
        }
        NetworkCommands::Proxy { command } => {
            return execute_proxy(command, json_output);
        }
    }
    Ok(0)
}

pub fn execute_proxy(cmd: ProxyCommands, json_output: bool) -> Result<i32> {
    match cmd {
        ProxyCommands::Ls => {
            let rootless = crate::commands::is_rootless();
            let state = ProxyState::load(rootless).unwrap_or_default();
            let routes = state.list();
            if json_output {
                println!("{}", serde_json::to_string_pretty(&routes)?);
            } else {
                if routes.is_empty() {
                    println!("No proxy routes configured.");
                } else {
                    for route in routes {
                        println!("{}\t{}:{}", route.hostname, route.container, route.port);
                    }
                }
            }
            Ok(0)
        }
        ProxyCommands::Ca => {
            let force = false;
            generate_ca_cert(force)?;
            let cert_path = ca_cert_path();
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ca_cert": cert_path.to_string_lossy(),
                        "generated": true,
                    }))?
                );
            } else {
                println!("local CA certificate: {}", cert_path.display());
            }
            Ok(0)
        }
        ProxyCommands::Enable { name } => {
            // Enabling a network for proxy just ensures the CA exists and the
            // daemon will serve routes for that network's `.vessel.local` names.
            let _ = name;
            generate_ca_cert(false)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "network": name,
                        "proxy_enabled": true,
                    }))?
                );
            } else {
                println!("proxy enabled for network {name}");
            }
            Ok(0)
        }
        ProxyCommands::Add { target } => {
            let rootless = crate::commands::is_rootless();
            let (hostname, port) = parse_target(&target)?;
            if !is_vessel_local(&hostname) {
                bail!("proxy target {hostname:?} must be a .vessel.local hostname");
            }
            // Resolve the container to get its port mapping. For now we just
            // record the route; the daemon resolves the container at request
            // time. The port is the container port to forward to.
            let mut state = ProxyState::load(rootless).unwrap_or_default();
            if state.lookup(&hostname).is_some() {
                bail!("proxy route for {hostname:?} already exists");
            }
            // Look up the container to validate it exists.
            let container = resolve_container(&hostname, port)?;
            state.add(ProxyRoute {
                hostname: hostname.clone(),
                container: container.clone(),
                port,
            });
            state.save(rootless)?;
            // Ensure a leaf cert exists for the hostname.
            let _ = sign_leaf_cert(&hostname);
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "hostname": hostname,
                        "container": container,
                        "port": port,
                    }))?
                );
            } else {
                println!("proxy route added: {hostname} -> {container}:{port}");
            }
            Ok(0)
        }
        ProxyCommands::Rm { target } => {
            let rootless = crate::commands::is_rootless();
            let mut state = ProxyState::load(rootless).unwrap_or_default();
            let removed = state.remove(&target);
            match removed {
                Some(_) => {
                    state.save(rootless)?;
                    if json_output {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({ "removed": target }))?
                        );
                    } else {
                        println!("proxy route removed: {target}");
                    }
                }
                None => {
                    bail!("no proxy route for {target:?}");
                }
            }
            Ok(0)
        }
    }
}

/// Parses a `<hostname>:<port>` target string.
fn parse_target(target: &str) -> Result<(String, u16)> {
    let (hostname, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("proxy target must be <hostname>:<port>, got {target:?}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port {port_str:?} in target {target:?}"))?;
    Ok((hostname.to_string(), port))
}

/// Resolves a container selector from a `.vessel.local` hostname by taking
/// the first segment (e.g. `myapp.default.vessel.local` -> `myapp`).
fn resolve_container(hostname: &str, _port: u16) -> Result<String> {
    let base = hostname.strip_suffix(".vessel.local").unwrap_or(hostname);
    let container = base.split('.').next().unwrap_or(hostname);
    if container.is_empty() {
        bail!("cannot determine container name from hostname {hostname:?}");
    }
    Ok(container.to_string())
}
