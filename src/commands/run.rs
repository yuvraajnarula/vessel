use anyhow::Result;
use tracing::{info, debug};

pub fn execute(image: &str, command: &[String]) -> Result<()> {
    info!(image = %image, "starting container");
    if command.is_empty() {
        debug!("no command specified, defaulting to /bin/sh");
    } else {
        debug!(cmd = ?command, "executing user command");
     }
     anyhow::bail!("container runtime not yet implemented ");
}