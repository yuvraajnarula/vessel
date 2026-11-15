//! `vessel run`: foreground containers run in-process; `-d` hands the
//! container to the daemon, which starts a shim for it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{bail, Result};

use vessel_core::config::{
    CgroupLimits, ContainerSecurity, Mount, NetworkMode, PortMapping, RestartMode, RestartPolicy,
    UlimitSpec,
};
use vessel_engine::{Engine, RunOptions};

#[allow(clippy::too_many_arguments)]
pub fn execute(
    image: &str,
    name: Option<String>,
    hostname: Option<String>,
    init: Option<bool>,
    remove_on_exit: bool,
    env: &[String],
    env_files: &[PathBuf],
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
    mounts: Vec<Mount>,
    ports: Vec<PortMapping>,
    labels: BTreeMap<String, String>,
    ulimits: Vec<UlimitSpec>,
    sysctls: Vec<(String, String)>,
    shm_size: Option<String>,
    add_hosts: Vec<(String, String)>,
    dns: Vec<String>,
    dns_opts: Vec<String>,
    dns_search: Vec<String>,
    json_output: bool,
) -> Result<i32> {
    let options = RunOptions {
        image: image.to_string(),
        name,
        hostname,
        init,
        no_init: init.map(|init| !init).unwrap_or(false),
        remove_on_exit,
        command: command.to_vec(),
        env: env.to_vec(),
        env_files: env_files.to_vec(),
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
        ulimits,
        sysctls,
        shm_size,
        add_hosts,
        dns,
        dns_opts,
        dns_search,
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
