//! `vessel secret create|ls|rm`. Values are read from a file or stdin and are
//! never echoed, logged, or stored in container configuration.

use std::io::{self, Read};

use anyhow::{Context, Result};
use serde_json::json;

use crate::cli::SecretCommands;
use vessel_engine::secret;

pub fn execute(command: SecretCommands, json_output: bool) -> Result<i32> {
    match command {
        SecretCommands::Create { name, file } => {
            let mut value = Vec::new();
            match file {
                Some(path) => {
                    value = std::fs::read(&path)
                        .with_context(|| format!("cannot read secret file {}", path.display()))?;
                }
                None => {
                    io::stdin()
                        .read_to_end(&mut value)
                        .context("cannot read secret from stdin")?;
                }
            }
            let info = secret::create(&name, &value, crate::commands::is_rootless())?;
            // Drop the value as soon as it has been persisted.
            value.fill(0);
            if json_output {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("{}", info.name);
            }
        }
        SecretCommands::Ls => {
            let secrets = secret::list(crate::commands::is_rootless())?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&secrets)?);
            } else {
                for secret in secrets {
                    println!("{}", secret.name);
                }
            }
        }
        SecretCommands::Rm { names } => {
            for name in names {
                secret::remove(&name, crate::commands::is_rootless())?;
                if !json_output {
                    println!("{name}");
                }
            }
            if json_output {
                println!("{}", json!({ "removed": true }));
            }
        }
    }
    Ok(0)
}
