//! `vessel remote`: connect to a remote daemon over mTLS.
//!
//! The remote client forwards the remaining CLI arguments to the daemon's
//! HTTP/JSON API. It is a thin wrapper around `Client::new_remote`; the
//! existing CLI dispatch is reused so `vessel remote host:6444 ps` runs
//! `vessel ps` against the remote daemon.

use anyhow::Result;

use crate::client::Client;

/// Connects to a remote daemon and runs the given subcommand. The subcommand
/// is the remaining `vessel` arguments after `remote host:6444`.
pub fn execute(
    address: &str,
    cert: Option<&str>,
    key: Option<&str>,
    ca: Option<&str>,
    args: &[String],
) -> Result<i32> {
    let client = Client::new_remote(address, cert, key, ca)?;
    // The first arg is the subcommand name; the rest are forwarded.
    let (subcommand, rest) = args
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("vessel remote requires a subcommand"))?;
    let response = client.request(
        "POST",
        "/v1/remote/exec",
        Some(&serde_json::json!({
            "subcommand": subcommand,
            "args": rest,
        })),
    )?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(0)
}
