//! `vessel rm`: remove stopped containers, or force-kill running ones.

use anyhow::Result;
use serde_json::json;

use vessel_engine::Engine;

pub fn execute(selectors: &[String], force: bool, json_output: bool) -> Result<()> {
    let engine = Engine::open_for(crate::commands::is_rootless());
    let mut removed = Vec::new();
    for selector in selectors {
        let container = engine.inspect(selector)?;
        engine.remove(selector, force)?;
        removed.push(container.name);
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&json!(removed))?);
    } else {
        for name in &removed {
            println!("{name}");
        }
    }
    Ok(())
}
