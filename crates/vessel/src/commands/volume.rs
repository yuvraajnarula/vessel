use anyhow::Result;
use serde_json::json;

use crate::cli::VolumeCommands;
use vessel_engine::volume;

pub fn execute(command: VolumeCommands, json_output: bool) -> Result<i32> {
    let rootless = crate::commands::is_rootless();
    match command {
        VolumeCommands::Create { name } => {
            let info = volume::create(&name, rootless)?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("{}", info.name);
            }
        }
        VolumeCommands::Ls => {
            let volumes = volume::list(rootless)?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&volumes)?);
            } else {
                for v in volumes {
                    println!("{}\t{}", v.name, v.mountpoint);
                }
            }
        }
        VolumeCommands::Rm { names } => {
            for name in names {
                volume::remove(&name, rootless)?;
                if !json_output {
                    println!("{name}");
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"removed": name}))?
                    );
                }
            }
        }
        VolumeCommands::Inspect { name } => {
            let info = volume::inspect(&name, rootless)?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("{}\t{}", info.name, info.mountpoint);
            }
        }
    }
    Ok(0)
}
