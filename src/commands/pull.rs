use anyhow::Result;
use tracing::info;
pub fn execute(image: &str) -> Result<()> {
    info!(image =  %image, "pulling image from registry");
    anyhow::bail!("image pulling not yet implemented");
}