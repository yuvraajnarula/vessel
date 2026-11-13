//! `vessel run`: foreground containers run in-process; `-d` hands the
//! container to the daemon, which starts a shim for it.

use std::collections::BTreeMap;

use anyhow::{bail, Result};

use vessel_core::config::{
    BindMount, CgroupLimits, ContainerSecurity, NetworkMode, PortMapping, RestartMode,
    RestartPolicy,
};
use vessel_engine::{Engine, RunOptions};

#[allow(clippy::too_many_arguments)]
pub fn execute(
    image: &str,
    name: Option<String>,
    hostname: Option<String>,
    no_init: bool,
    remove_on_exit: bool,
    env: &[String],
    working_dir: Option<String>,
    user: Option<String>,
    entrypoint: Option<String>,
    command: &[String],
    limits: CgroupLimits,
    security: ContainerSecurity,
    restart: RestartPolicy,
    detach: bool,
    tty: bool,
    network: NetworkMode,
    network_name: Option<String>,
    mounts: Vec<BindMount>,
    ports: Vec<PortMapping>,
    labels: BTreeMap<String, String>,
    json_output: bool,
) -> Result<i32> {
    let options = RunOptions {
        image: image.to_string(),
        name,
        hostname,
        no_init,
        remove_on_exit,
        command: command.to_vec(),
        env: env.to_vec(),
        working_dir,
        user,
        entrypoint,
        limits,
        security,
        restart,
        detach,
        tty,
        network,
        network_name,
        mounts,
        ports,
        labels,
    };

    if detach {
        crate::commands::daemon_cmds::run_detached(options, json_output)?;
        return Ok(0);
    }
    if options.restart.mode != RestartMode::No {
        bail!("--restart requires --detach; a foreground run has no supervisor");
    }
    Ok(Engine::open_default().run(options)?)
}
