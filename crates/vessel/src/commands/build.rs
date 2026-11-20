//! `vessel build`: build an image from a Dockerfile.

use anyhow::Result;
use serde_json::json;

use vessel_image::build::build;

pub fn execute(
    dockerfile: &str,
    context: &str,
    tag: Option<&str>,
    _json_output: bool,
) -> Result<()> {
    let result = build(
        std::path::Path::new(dockerfile),
        std::path::Path::new(context),
        tag,
    )?;

    if _json_output {
        let output = json!({
            "reference": result.reference,
            "manifest_digest": result.manifest_digest,
            "config_digest": result.config_digest,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!("Built {} ({})", result.reference, result.manifest_digest);
    }
    Ok(())
}
