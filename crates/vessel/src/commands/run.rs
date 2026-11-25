//! `vessel run`: foreground containers run in-process; `-d` hands the
//! container to the daemon, which starts a shim for it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{bail, Result};
use serde_json::json;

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

/// `vessel run --auto-generate <dir>`: detects the stack, generates a plan,
/// and outputs it as JSON. Actual image building waits for DG3 resolution.
pub fn execute_auto_generate(
    dir: &str,
    auto_generate: bool,
    github: Option<&str>,
    _name: Option<String>,
    json_output: bool,
) -> Result<i32> {
    if !auto_generate && github.is_none() {
        bail!("run --auto-generate or --github is required");
    }

    if let Some(_repo) = github {
        bail!(
            "--github is not yet available; DG7 (remote repo execution) is undecided. \
             Use: vessel build --auto-generate {} --dry-run --json",
            dir
        );
    }

    let path = std::path::Path::new(dir);
    let detection = vessel_core::plan::detect_stack(path)?;

    let (base_image, dep_manager, build_cmd, entrypoint) =
        vessel_core::plan::stack_to_plan_defaults(&detection.stack);

    let mut plan = vessel_core::plan::BuildPlan::new(dir);
    plan.stack = detection.stack.clone();
    let base_image_clone = base_image.clone();

    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    base_image_clone.hash(&mut hasher);
    for lf in &detection.lockfiles {
        lf.hash(&mut hasher);
    }
    plan.cache_key = format!("{:x}", hasher.finish());

    plan.base_image = base_image_clone.clone();

    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "target" || name == ".git" || name == "node_modules" {
            continue;
        }
        plan.copy.push(vessel_core::plan::CopyEntry {
            src: name.clone(),
            dest: format!("/app/{}", name),
        });
    }

    if !detection.lockfiles.is_empty() {
        plan.deps = Some(vessel_core::plan::DepInstall {
            manager: dep_manager.clone(),
            lockfiles: detection.lockfiles.clone(),
            command: vec![dep_manager, "install".to_string()],
            cache_key: plan.cache_key.clone(),
        });
    }

    if !build_cmd.is_empty() {
        plan.build = Some(vessel_core::plan::BuildStep {
            command: build_cmd,
            workdir: Some("/app".to_string()),
            env: std::collections::BTreeMap::new(),
        });
    }

    plan.runtime.workdir = Some("/app".to_string());
    plan.runtime.read_only_rootfs = true;
    let entrypoint_clone = entrypoint.clone();
    plan.entrypoint = entrypoint;

    if json_output {
        let output = serde_json::to_string_pretty(&json!({
            "plan": plan,
            "stack": format!("{:?}", detection.stack),
            "cache_key": plan.cache_key,
            "next_step": "vessel build --plan <plan-file> (DG3: builder not yet selected)",
        }))?;
        println!("{}", output);
    } else {
        println!("Stack: {:?}", detection.stack);
        println!("Base image: {}", base_image_clone);
        println!("Cache key: {}", plan.cache_key);
        println!("Copy entries: {}", plan.copy.len());
        println!("Entrypoint: {:?}", entrypoint_clone);
        println!("Use: vessel build --auto-generate {} --dry-run --json", dir);
    }

    Ok(0)
}
