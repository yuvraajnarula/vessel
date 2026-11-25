//! `vessel trust key {add,ls,rm}`: manage trusted ed25519 public keys per
//! registry for image signature verification (roadmap 14.4).

use anyhow::{Context, Result};
use serde_json::json;

use crate::cli::TrustCommands;
use vessel_image::config::RegistryConfig;

pub fn execute(command: TrustCommands, json_output: bool) -> Result<i32> {
    let mut config = RegistryConfig::load()?;
    match command {
        TrustCommands::Add { registry, key_file } => {
            let pem = std::fs::read_to_string(&key_file)
                .with_context(|| format!("cannot read key file {}", key_file.display()))?;
            config.trust_key(&registry, &pem)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "registry": registry,
                        "added": true,
                    }))?
                );
            } else {
                println!("trusted key added for registry {registry}");
            }
        }
        TrustCommands::Ls => {
            // RegistryConfig doesn't expose all trusted keys directly;
            // show what's configured in the config file.
            if json_output {
                let mut output = serde_json::Map::new();
                for (registry, keys) in &config.trusted_keys {
                    output.insert(registry.clone(), json!(keys.len()));
                }
                println!("{}", serde_json::to_string_pretty(&json!(output))?);
            } else {
                if config.trusted_keys.is_empty() {
                    println!("No trusted keys configured.");
                } else {
                    for (registry, keys) in &config.trusted_keys {
                        println!("{registry}: {} key(s)", keys.len());
                    }
                }
            }
        }
        TrustCommands::Rm { registry } => {
            if config.trusted_keys.remove(&registry).is_some() {
                config.save()?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "registry": registry,
                            "removed": true,
                        }))?
                    );
                } else {
                    println!("trusted keys removed for registry {registry}");
                }
            } else {
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "registry": registry,
                            "removed": false,
                        }))?
                    );
                } else {
                    println!("no trusted keys for registry {registry}");
                }
            }
        }
    }
    Ok(0)
}
