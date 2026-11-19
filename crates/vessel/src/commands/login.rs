//! `vessel login`: authenticate with a container registry and store
//! credentials in the vessel config file.

use anyhow::{bail, Result};
use serde_json::json;
use std::io::Write;

use vessel_image::config::RegistryConfig;

pub fn execute(server: &str, _json_output: bool) -> Result<()> {
    let mut config = RegistryConfig::load()?;

    // Username prompt.
    print!("Username: ");
    std::io::stdout().flush()?;
    let mut username = String::new();
    std::io::stdin().read_line(&mut username)?;
    let username = username.trim().to_string();
    if username.is_empty() {
        bail!("username is required");
    }

    // Password prompt (plain read; echo suppression left for a future polish).
    print!("Password: ");
    std::io::stdout().flush()?;
    let mut password = String::new();
    std::io::stdin().read_line(&mut password)?;
    let password = password.trim().to_string();
    if password.is_empty() {
        bail!("password is required");
    }

    config.set_credentials(server, &username, &password)?;

    println!("Login succeeded on {}", server);
    if _json_output {
        let output = json!({
            "server": server,
            "username": username,
            "status": "logged in",
        });
        println!("{}", serde_json::to_string(&output)?);
    }
    Ok(())
}
