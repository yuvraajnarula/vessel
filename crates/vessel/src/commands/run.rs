//! `vessel run`: validate options, then hand off to the engine.

use anyhow::Result;

use vessel_core::config::{CgroupLimits, ContainerSecurity};
use vessel_engine::{Engine, RunOptions};

pub fn execute(
    image: &str,
    name: Option<String>,
    hostname: Option<String>,
    no_init: bool,
    remove_on_exit: bool,
    command: &[String],
    limits: CgroupLimits,
    security: ContainerSecurity,
) -> Result<i32> {
    Ok(Engine::open_default().run(RunOptions {
        image: image.to_string(),
        name,
        hostname,
        no_init,
        remove_on_exit,
        command: command.to_vec(),
        env: Vec::new(),
        working_dir: None,
        user: None,
        entrypoint: None,
        limits,
        security,
    })?)
}
