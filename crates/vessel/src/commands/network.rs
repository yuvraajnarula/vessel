//! `vessel network`: user-defined bridge networks, DNS, and proxy (roadmap 7.5).

use anyhow::{bail, Result};
use serde_json::json;

use crate::cli::{NetworkCommands, ProxyCommands};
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
            bail!(
                "vessel network dns is not yet implemented; DG8 (local HTTPS approach) is undecided. \
                 Target: {}",
                name
            );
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
            if json_output {
                println!("{}", serde_json::to_string_pretty(&json!([]))?);
            } else {
                println!("No proxy routes configured.");
            }
        }
        ProxyCommands::Ca => {
            bail!(
                "vessel network proxy ca is not yet implemented; DG8 (local HTTPS approach) is undecided."
            );
        }
        ProxyCommands::Enable { name } => {
            bail!(
                "vessel network proxy enable is not yet implemented; DG8 (local HTTPS approach) is undecided. \
                 Target network: {}",
                name
            );
        }
        ProxyCommands::Add { target } => {
            bail!(
                "vessel network proxy add is not yet implemented; DG8 (local HTTPS approach) is undecided. \
                 Target: {}",
                target
            );
        }
        ProxyCommands::Rm { target } => {
            bail!(
                "vessel network proxy rm is not yet implemented; DG8 (local HTTPS approach) is undecided. \
                 Target: {}",
                target
            );
        }
    }
    Ok(0)
}
