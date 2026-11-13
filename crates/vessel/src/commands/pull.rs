use anyhow::Result;

use crate::commands::image::execute_pull;

pub fn execute(image: &str, platform: Option<&str>, json_output: bool) -> Result<()> {
    execute_pull(image, platform, json_output)
}
