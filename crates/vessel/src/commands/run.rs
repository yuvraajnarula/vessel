//! `vessel run`: foreground containers run in-process; `-d` hands the
//! container to the daemon, which starts a shim for it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{bail, Result};

use vessel_core::config::{
    CgroupLimits, ContainerSecurity, HealthConfig, Mount, NetworkMode, PortMapping, RestartMode,
    RestartPolicy, UlimitSpec,
};
use vessel_core::policy::{PolicyConfig, Principal};
use vessel_core::units::parse_duration;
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
    secrets: Vec<vessel_core::config::SecretRef>,
    ports: Vec<PortMapping>,
    labels: BTreeMap<String, String>,
    ulimits: Vec<UlimitSpec>,
    sysctls: Vec<(String, String)>,
    shm_size: Option<String>,
    add_hosts: Vec<(String, String)>,
    dns: Vec<String>,
    dns_opts: Vec<String>,
    dns_search: Vec<String>,
    health_cmd: &[String],
    health_interval: &str,
    health_timeout: &str,
    health_retries: u32,
    health_start_period: &str,
    rootless: bool,
    log_driver: Option<String>,
    stop_signal: Option<String>,
    stop_timeout: Option<u64>,
    json_output: bool,
) -> Result<i32> {
    let health = if !health_cmd.is_empty() {
        Some(HealthConfig {
            cmd: health_cmd.to_vec(),
            interval: parse_duration(health_interval)?,
            timeout: parse_duration(health_timeout)?,
            retries: health_retries,
            start_period: parse_duration(health_start_period)?,
        })
    } else {
        None
    };

    // Create principal from current process credentials
    let config = PolicyConfig::load().unwrap_or_default();
    let current_uid = nix::unistd::Uid::current().as_raw();
    let current_gid = nix::unistd::Gid::current().as_raw();
    let principal = Principal {
        uid: current_uid,
        gid: current_gid,
        profile: config.resolve_profile(current_uid, current_gid).to_string(),
        on_behalf_of: None,
    };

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
        secrets,
        ports,
        labels,
        ulimits,
        sysctls,
        shm_size,
        add_hosts,
        dns,
        dns_opts,
        dns_search,
        health,
        principal: Some(principal),
        rootless: Some(rootless),
        log_driver,
        stop_signal,
        stop_timeout,
    };

    if detach {
        crate::commands::daemon_cmds::run_detached(options, json_output)?;
        return Ok(0);
    }
    if options.restart.mode != RestartMode::No {
        bail!("--restart requires --detach; a foreground run has no supervisor");
    }
    Ok(Engine::open_for(rootless).run(options)?)
}
