//! `vessel network`: user-defined bridge networks (roadmap 7.5).

use anyhow::Result;
use serde_json::json;

use crate::cli::NetworkCommands;
use vessel_runtime::network::{self, BridgeNetwork};

pub fn execute(command: NetworkCommands, json_output: bool) -> Result<i32> {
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
                for network in networks {
                    println!(
                        "{}\t{}\t{}\t{} container(s)",
                        network.name, network.bridge, network.subnet, network.containers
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
    }
    Ok(0)
}
