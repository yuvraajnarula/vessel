use anyhow::Result;

use crate::commands::image::execute_pull;

pub fn execute(image: &str, platform: Option<&str>) -> Result<()> {
    execute_pull(image, platform, false)
}
