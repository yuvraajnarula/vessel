//! `vessel` command-line interface.
//!
//! Dispatches container, image, network, volume, policy, daemon and agent
//! commands. The CLI is synchronous; daemon-backed operations use a small
//! blocking HTTP/JSON client over a unix socket. Every command supports
//! `--json`, and stdout carries data only.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use serde_json::json;
use tracing::Level;
use tracing_subscriber::EnvFilter;

use vessel_core::caps;
use vessel_core::config::{
    CgroupLimits, ContainerSecurity, Mount, NetworkMode, PortMapping, PortProtocol, RestartPolicy,
    SeccompPolicy, SecretRef, UlimitSpec,
};
use vessel_core::error::{VesselError, E_INTERNAL};
use vessel_core::name::validate_secret_name;
use vessel_core::units::{parse_cpus, parse_memory_swap, parse_size};
use vessel_engine::{Engine, RestoreOptions};
use vessel_runtime::security::validate_sysctls;

mod cli;
mod client;
mod commands;
mod dashboard;

use cli::{Cli, Commands, DaemonCommands, ImageCommands, NetworkCommands, SystemCommands};
use commands::is_rootless;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_output = cli.json;
    let filter = EnvFilter::try_from_env("VESSEL_LOG").unwrap_or_else(|_| {
        let level = match cli.verbose {
            0 => Level::WARN,
            1 => Level::INFO,
            2 => Level::DEBUG,
            _ => Level::TRACE,
        };
        EnvFilter::new(level.to_string())
    });

    // stdout carries data only; logs and diagnostics belong on stderr.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    match dispatch(cli) {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(error) => {
            let (code, exit_code) = error_info(&error);
            report_error(&error, code, json_output);
            ExitCode::from(exit_code.clamp(0, 255) as u8)
        }
    }
}

fn dispatch(cli: Cli) -> Result<i32> {
    let json = cli.json;
    match cli.command {
        Commands::Run {
            image,
            auto_generate,
            github,
            name,
            hostname,
            no_init,
            init,
            remove,
            detach,
            tty,
            network,
            volume,
            mount,
            tmpfs,
            secret,
            publish,
            label,
            restart,
            env,
            env_files,
            workdir,
            user,
            entrypoint,
            memory,
            memory_swap,
            cpus,
            pids_limit,
            cap_drop,
            cap_add,
            allow_new_privs,
            seccomp,
            read_only,
            landlock,
            privileged,
            time_namespace,
            rootless,
            ulimits,
            sysctls,
            shm_size,
            add_hosts,
            dns,
            dns_opts,
            dns_search,
            health_cmd,
            health_interval,
            health_timeout,
            health_retries,
            health_start_period,
            command,
            log_driver,
            stop_signal,
            stop_timeout,
        } => {
            if auto_generate || github.is_some() {
                return commands::run::execute_auto_generate(
                    &image,
                    auto_generate,
                    github.as_deref(),
                    name,
                    json,
                );
            }
            let limits = parse_limits(
                memory.as_deref(),
                memory_swap.as_deref(),
                cpus.as_deref(),
                pids_limit,
            )?;
            let security = parse_security(
                &cap_drop,
                &cap_add,
                allow_new_privs,
                seccomp.as_deref(),
                read_only,
                landlock,
                privileged,
                time_namespace,
            )?;
            let restart = RestartPolicy::parse(&restart)?;
            let network = network
                .as_deref()
                .unwrap_or(if rootless { "none" } else { "bridge" });
            let (network, network_name) = parse_network(network)?;
            let mounts = parse_mounts(&volume, &mount, &tmpfs)?;
            let secrets = parse_secrets(&secret)?;
            let ports = parse_ports(&publish)?;
            let labels = vessel_core::labels::parse_all(&label)?;
            let parsed_ulimits = parse_ulimits(&ulimits)?;
            let parsed_add_hosts = parse_add_hosts(&add_hosts)?;
            let parsed_sysctls = parse_sysctls(&sysctls)?;
            validate_sysctls(&parsed_sysctls)?;
            let init = if no_init {
                Some(false)
            } else if init {
                Some(true)
            } else {
                None
            };
            Ok(commands::run::execute(
                &image,
                name,
                hostname,
                init,
                remove,
                &env,
                &env_files,
                workdir,
                user,
                entrypoint,
                &command,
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
                parsed_ulimits,
                parsed_sysctls,
                shm_size.as_deref().map(str::to_owned),
                parsed_add_hosts,
                dns,
                dns_opts,
                dns_search,
                &health_cmd,
                &health_interval,
                &health_timeout,
                health_retries,
                &health_start_period,
                rootless,
                log_driver,
                stop_signal,
                stop_timeout,
                json,
            )?)
        }
        Commands::Stop {
            timeout,
            containers,
        } => {
            commands::daemon_cmds::stop(&containers, timeout, json)?;
            Ok(0)
        }
        Commands::Kill { signal, containers } => {
            commands::daemon_cmds::kill(&containers, &signal, json)?;
            Ok(0)
        }
        Commands::Restart { containers } => {
            commands::daemon_cmds::restart(&containers, json)?;
            Ok(0)
        }
        Commands::Pause { containers } => {
            let engine = Engine::open_for(is_rootless());
            for selector in &containers {
                engine.pause(selector)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true}))?);
            }
            Ok(0)
        }
        Commands::Unpause { containers } => {
            let engine = Engine::open_for(is_rootless());
            for selector in &containers {
                engine.unpause(selector)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true}))?);
            }
            Ok(0)
        }
        Commands::Checkpoint { container, dest } => {
            let engine = Engine::open_for(is_rootless());
            engine.checkpoint(&container, &dest)?;
            if json {
                let value = serde_json::json!({
                    "status": "checkpointed",
                    "container": container,
                    "dest": dest.display().to_string(),
                });
                println!("{}", serde_json::to_string(&value)?);
            } else {
                println!("checkpointed {container} -> {}", dest.display());
            }
            Ok(0)
        }
        Commands::Restore { src, name } => {
            let engine = Engine::open_for(is_rootless());
            let container = engine.restore(&src, RestoreOptions { name })?;
            if json {
                let value = serde_json::json!({
                    "id": container.id,
                    "name": container.name,
                    "status": container.state.status.as_str(),
                });
                println!("{}", serde_json::to_string(&value)?);
            } else {
                println!("restored {} ({})", container.id, container.name);
            }
            Ok(0)
        }
        Commands::Dashboard { port } => {
            dashboard::run(port, is_rootless())?;
            Ok(0)
        }
        Commands::Remote {
            address,
            cert,
            key,
            ca,
            args,
        } => commands::remote::execute(
            &address,
            cert.as_deref(),
            key.as_deref(),
            ca.as_deref(),
            &args,
        ),
        Commands::Wait { containers } => {
            commands::daemon_cmds::wait(&containers, json)?;
            Ok(0)
        }
        Commands::Logs {
            container,
            follow,
            tail,
            since,
            until,
            grep,
            errors_only,
            max_bytes,
            since_cursor,
            filter,
            timestamps,
            raw,
        } => {
            commands::daemon_cmds::logs(
                &container,
                follow,
                tail,
                since,
                until,
                grep.as_deref(),
                errors_only,
                max_bytes,
                since_cursor,
                commands::filter::label(&filter)?.as_deref(),
                timestamps,
                raw,
                json,
            )?;
            Ok(0)
        }
        Commands::Stats {
            container,
            no_stream,
        } => {
            commands::observe::stats(&container, no_stream, json)?;
            Ok(0)
        }
        Commands::Context {
            container,
            tail,
            since_cursor,
            errors_only,
            max_bytes,
            raw,
        } => {
            commands::observe::context(
                &container,
                tail,
                since_cursor,
                errors_only,
                max_bytes,
                json,
                raw,
            )?;
            Ok(0)
        }
        Commands::Events {
            since_seq,
            follow,
            filter,
        } => {
            commands::daemon_cmds::events(
                since_seq,
                follow,
                commands::filter::label(&filter)?.as_deref(),
                json,
            )?;
            Ok(0)
        }
        Commands::Top { container } => {
            commands::daemon_cmds::top(&container, json)?;
            Ok(0)
        }
        Commands::Cp {
            source,
            dest,
            archive,
            follow_link,
        } => commands::cp::execute(&source, &dest, archive, follow_link, json),
        Commands::Commit {
            container,
            reference,
            author,
            message,
            change,
            pause,
        } => {
            commands::commit::execute(&container, reference, author, message, &change, pause, json)
        }
        Commands::Diff { container } => commands::diff::execute(&container, json),
        Commands::Exec {
            container,
            interactive,
            tty,
            env,
            user,
            workdir,
            command,
        } => commands::exec::exec(
            &container,
            interactive,
            tty,
            &env,
            user,
            workdir,
            &command,
            json,
        ),
        Commands::Attach {
            container,
            no_stdin,
        } => commands::exec::attach(&container, no_stdin, json),
        Commands::Daemon { command } => match command {
            DaemonCommands::Start => commands::daemon_cmds::daemon_start(json),
            DaemonCommands::Stop => commands::daemon_cmds::daemon_stop(json),
            DaemonCommands::Status => commands::daemon_cmds::daemon_status(json),
        },
        Commands::Network { command } => match command {
            NetworkCommands::Proxy { command } => commands::network::execute_proxy(command, json),
            _ => commands::network::execute(command, None, json),
        },
        Commands::Volume { command } => commands::volume::execute(command, json),
        Commands::Secret { command } => commands::secret::execute(command, json),
        Commands::Trust { command } => commands::trust::execute(command, json),
        Commands::Pull {
            image,
            platform,
            rootless,
            lazy,
        } => {
            commands::pull::execute(&image, platform.as_deref(), rootless, lazy, json)?;
            Ok(0)
        }
        Commands::Build {
            dockerfile,
            context,
            tag,
            auto_generate,
            plan,
            dry_run,
        } => {
            commands::build::execute(
                &dockerfile,
                &context,
                tag.as_deref(),
                auto_generate,
                plan.as_deref(),
                dry_run,
                json,
            )?;
            Ok(0)
        }
        Commands::Login { server } => {
            commands::login::execute(&server, json)?;
            Ok(0)
        }
        Commands::Push { image, sign } => {
            commands::push::execute(&image, sign, json)?;
            Ok(0)
        }
        Commands::Ps { all, filter } => {
            commands::ps::execute(all, &filter, json)?;
            Ok(0)
        }
        Commands::Overview { depth } => {
            commands::overview::execute(depth, json)?;
            Ok(0)
        }
        Commands::Guide { topic, format } => {
            commands::guide::execute(topic.as_deref(), &format, json)?;
            Ok(0)
        }
        Commands::CommandList {} => {
            commands::meta::commands(json)?;
            Ok(0)
        }
        Commands::Schema { command } => {
            commands::meta::schema(&command, json)?;
            Ok(0)
        }
        Commands::Explain { code } => {
            commands::meta::explain(&code, json)?;
            Ok(0)
        }
        Commands::Mcp { print_config } => {
            if print_config {
                commands::mcp::print_config()?;
            }
            Ok(0)
        }
        Commands::Agent { subcommand, target } => {
            commands::agent::execute(&subcommand, target.as_deref(), json)?;
            Ok(0)
        }
        Commands::Sandbox {
            subcommand,
            container,
            project,
            image,
            mem,
            net,
            ttl,
            cmd,
        } => commands::sandbox::execute(
            &subcommand,
            container.as_deref(),
            project.as_deref(),
            &image,
            &mem,
            &net,
            &ttl,
            &cmd,
            json,
        ),
        Commands::Inspect { container } => {
            commands::inspect::execute(&container, json)?;
            Ok(0)
        }
        Commands::Rm { force, containers } => {
            commands::rm::execute(&containers, force, json)?;
            Ok(0)
        }
        Commands::Images { digests } => {
            commands::image::list(digests, json)?;
            Ok(0)
        }
        Commands::Rmi { force, images } => {
            commands::image::remove(&images, force, json)?;
            Ok(0)
        }
        Commands::Save { output, images } => {
            commands::image::save(&images, output.as_deref(), json)?;
            Ok(0)
        }
        Commands::Load { input } => {
            commands::image::load(input.as_deref(), json)?;
            Ok(0)
        }
        Commands::Import { source, reference } => {
            commands::image::import(&source, &reference, json)?;
            Ok(0)
        }
        Commands::Doctor { bundle } => Ok(if commands::doctor::execute(json, bundle.as_deref())? {
            0
        } else {
            1
        }),
        Commands::Policy { command } => commands::policy::execute(command, json),
        Commands::Audit {
            limit,
            json: audit_json,
            denials,
            since,
            profile,
        } => {
            let since = commands::policy::parse_since(since.as_deref())?;
            commands::policy::show_audit(limit, audit_json || json, denials, since, profile)
        }
        Commands::System { command } => match command {
            SystemCommands::Df => {
                commands::system::df(is_rootless(), json)?;
                Ok(0)
            }
            SystemCommands::Prune { volumes } => {
                commands::system::prune(is_rootless(), volumes, json)?;
                Ok(0)
            }
        },
        Commands::Image(cmd) => match cmd {
            ImageCommands::Ls { digests } => {
                commands::image::list(digests, json)?;
                Ok(0)
            }
            ImageCommands::Rm { force, images } => {
                commands::image::remove(&images, force, json)?;
                Ok(0)
            }
            ImageCommands::Prune { all } => {
                commands::image::prune(all, json)?;
                Ok(0)
            }
            ImageCommands::Inspect { images } => {
                commands::image::inspect(&images, json)?;
                Ok(0)
            }
            ImageCommands::Save { output, images } => {
                commands::image::save(&images, output.as_deref(), json)?;
                Ok(0)
            }
            ImageCommands::Load { input } => {
                commands::image::load(input.as_deref(), json)?;
                Ok(0)
            }
            ImageCommands::Import { source, reference } => {
                commands::image::import(&source, &reference, json)?;
                Ok(0)
            }
        },
    }
}

/// Parses `--secret NAME[,target=/path]`. The value is never part of the CLI;
/// it is read from the root-only store when the container starts.
fn parse_secrets(values: &[String]) -> Result<Vec<SecretRef>> {
    let mut secrets = Vec::new();
    for value in values {
        let mut parts = value.split(',');
        let name = parts.next().unwrap_or("").trim();
        validate_secret_name(name)?;
        let mut target = SecretRef::default_target(name);
        for option in parts {
            let Some((key, option_value)) = option.split_once('=') else {
                return Err(VesselError::InvalidArgument(format!(
                    "secret option {option:?} must be key=value"
                ))
                .into());
            };
            match key.trim() {
                "target" => {
                    let path = option_value.trim();
                    if path.is_empty() {
                        return Err(VesselError::InvalidArgument(
                            "secret target must not be empty".into(),
                        )
                        .into());
                    }
                    target = PathBuf::from(path);
                }
                other => {
                    return Err(VesselError::InvalidArgument(format!(
                        "unknown secret option {other:?}"
                    ))
                    .into())
                }
            }
        }
        secrets.push(SecretRef {
            name: name.to_string(),
            target,
        });
    }
    Ok(secrets)
}

fn parse_network(value: &str) -> Result<(NetworkMode, Option<String>)> {
    match value {
        "bridge" | "default" => Ok((NetworkMode::Bridge, None)),
        "host" => Ok((NetworkMode::Host, None)),
        "none" => Ok((NetworkMode::None, None)),
        other if other.starts_with("container:") => {
            let id = other.strip_prefix("container:").unwrap_or_default();
            if id.is_empty() {
                return Err(VesselError::InvalidArgument(
                    "container network mode requires an ID: container:<id>".into(),
                )
                .into());
            }
            Ok((NetworkMode::Container(id.to_string()), None))
        }
        other => Ok((NetworkMode::Bridge, Some(other.to_string()))),
    }
}

/// Parses `-v/--volume`, `--mount`, and `--tmpfs` into container mounts.
fn parse_mounts(
    volumes: &[String],
    mount_specs: &[String],
    tmpfs: &[String],
) -> Result<Vec<Mount>> {
    let mut mounts = Vec::new();
    for value in volumes {
        mounts.push(parse_volume_spec(value)?);
    }
    for value in mount_specs {
        mounts.push(parse_mount_spec(value)?);
    }
    for value in tmpfs {
        mounts.push(parse_tmpfs_spec(value)?);
    }
    Ok(mounts)
}

fn parse_volume_spec(value: &str) -> Result<Mount> {
    let mut parts = value.splitn(3, ':');
    let source = parts.next().unwrap_or_default();
    let destination = parts.next().unwrap_or_default();
    let options = parts.next().unwrap_or_default();
    if source.is_empty() || destination.is_empty() {
        return Err(VesselError::InvalidArgument(format!(
            "volume {value:?} must be SOURCE:DEST[:ro]"
        ))
        .into());
    }
    if !destination.starts_with('/') {
        return Err(VesselError::InvalidArgument(format!(
            "mount destination {destination:?} must be absolute"
        ))
        .into());
    }
    let read_only = options
        .split(',')
        .any(|option| matches!(option.trim(), "ro" | "readonly"));
    let dest = PathBuf::from(destination);
    if source.starts_with('/') {
        return Ok(Mount::bind(source.to_string(), dest, read_only));
    }
    if source.starts_with('.') {
        return Err(VesselError::InvalidArgument(format!(
            "host bind source {source:?} must be absolute"
        ))
        .into());
    }
    vessel_core::name::validate_volume_name(source)?;
    Ok(Mount::named_volume(source.to_string(), dest, read_only))
}

fn parse_mount_spec(value: &str) -> Result<Mount> {
    let mut kind: Option<String> = None;
    let mut source: Option<String> = None;
    let mut target: Option<String> = None;
    let mut read_only = false;
    let mut tmpfs_opts: Vec<String> = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((key, val)) = part.split_once('=') {
            match key {
                "type" => kind = Some(val.to_string()),
                "source" | "src" => source = Some(val.to_string()),
                "target" | "destination" | "dst" => target = Some(val.to_string()),
                "readonly" => read_only = val == "true" || val == "1",
                "ro" => {
                    if val == "true" || val == "1" {
                        read_only = true;
                    }
                }
                "bind-propagation" => {}
                "tmpfs-size" => tmpfs_opts.push(format!("size={val}")),
                "tmpfs-mode" => tmpfs_opts.push(format!("mode={val}")),
                _ if key.starts_with("tmpfs-") => tmpfs_opts.push(format!("{}={val}", &key[6..])),
                _ => {
                    if kind.as_deref() == Some("tmpfs") {
                        tmpfs_opts.push(part.to_string());
                    }
                }
            }
        } else if part == "readonly" || part == "ro" {
            read_only = true;
        }
    }
    let kind = kind.unwrap_or_else(|| {
        if source.is_some() {
            "bind".to_string()
        } else {
            "tmpfs".to_string()
        }
    });
    let target = target.ok_or_else(|| {
        VesselError::InvalidArgument(format!("mount {value:?} requires target=..."))
    })?;
    if !target.starts_with('/') {
        return Err(VesselError::InvalidArgument(format!(
            "mount target {target:?} must be absolute"
        ))
        .into());
    }
    let dest = PathBuf::from(target);
    match kind.as_str() {
        "bind" => {
            let source = source.ok_or_else(|| {
                VesselError::InvalidArgument(format!("bind mount {value:?} requires source=..."))
            })?;
            if !PathBuf::from(&source).is_absolute() {
                return Err(VesselError::InvalidArgument(format!(
                    "bind mount source {source:?} must be absolute"
                ))
                .into());
            }
            Ok(Mount::bind(source, dest, read_only))
        }
        "volume" => {
            let source = source.ok_or_else(|| {
                VesselError::InvalidArgument(format!("volume mount {value:?} requires source=..."))
            })?;
            vessel_core::name::validate_volume_name(&source)?;
            Ok(Mount::named_volume(source, dest, read_only))
        }
        "tmpfs" => {
            let options = if tmpfs_opts.is_empty() {
                None
            } else {
                Some(tmpfs_opts.join(","))
            };
            Ok(Mount::tmpfs(dest, options))
        }
        other => Err(VesselError::InvalidArgument(format!(
            "unsupported mount type {other:?} in {value:?}"
        ))
        .into()),
    }
}

fn parse_tmpfs_spec(value: &str) -> Result<Mount> {
    let (target, options) = match value.split_once(':') {
        Some((target, opts)) if !opts.is_empty() => (target, Some(opts.to_string())),
        _ => (value, None),
    };
    if target.is_empty() || !target.starts_with('/') {
        return Err(VesselError::InvalidArgument(format!(
            "tmpfs mount target {target:?} must be an absolute path"
        ))
        .into());
    }
    Ok(Mount::tmpfs(PathBuf::from(target), options))
}

fn parse_ports(values: &[String]) -> Result<Vec<PortMapping>> {
    values.iter().map(|value| parse_port(value)).collect()
}

fn parse_port(value: &str) -> Result<PortMapping> {
    let (address, protocol) = match value.split_once('/') {
        Some((address, protocol)) => {
            let protocol = match protocol.to_ascii_lowercase().as_str() {
                "tcp" => PortProtocol::Tcp,
                "udp" => PortProtocol::Udp,
                other => {
                    return Err(VesselError::InvalidArgument(format!(
                        "unknown port protocol {other:?} in {value:?}"
                    ))
                    .into())
                }
            };
            (address, protocol)
        }
        None => (value, PortProtocol::Tcp),
    };
    let parts: Vec<&str> = address.split(':').collect();
    let (host_ip, host, container) = match parts.as_slice() {
        [container] => (None, None, *container),
        [host, container] => (None, Some(*host), *container),
        [ip, host, container] => (Some(*ip), Some(*host), *container),
        _ => {
            return Err(VesselError::InvalidArgument(format!(
                "port mapping {value:?} must be [ip:]host:container[/proto]"
            ))
            .into())
        }
    };
    let container_port = parse_port_number(container, value)?;
    let host_port = match host {
        Some(host) => parse_port_number(host, value)?,
        None => container_port,
    };
    let host_ip = match host_ip {
        Some(ip) => {
            let parsed: std::net::Ipv4Addr = ip.parse().map_err(|_| {
                VesselError::InvalidArgument(format!("invalid host IP {ip:?} in {value:?}"))
            })?;
            Some(parsed.to_string())
        }
        None => None,
    };
    Ok(PortMapping {
        host_ip,
        host_port,
        container_port,
        protocol,
    })
}

fn parse_port_number(value: &str, mapping: &str) -> Result<u16> {
    let port = value.parse::<u16>().map_err(|_| {
        VesselError::InvalidArgument(format!("invalid port {value:?} in {mapping:?}"))
    })?;
    if port == 0 {
        return Err(
            VesselError::InvalidArgument(format!("port must not be zero in {mapping:?}")).into(),
        );
    }
    Ok(port)
}

fn parse_limits(
    memory: Option<&str>,
    memory_swap: Option<&str>,
    cpus: Option<&str>,
    pids: Option<u64>,
) -> Result<CgroupLimits> {
    let memory = memory.map(parse_size).transpose()?;
    let memory_swap = memory_swap.map(parse_memory_swap).transpose()?;
    let cpus = cpus.map(parse_cpus).transpose()?;
    Ok(CgroupLimits::from_values(memory, memory_swap, cpus, pids)?)
}

/// Builds the security profile from flags. The engine applies `--privileged`
/// last, because it widens the profile regardless of the individual flags.
#[allow(clippy::too_many_arguments)]
fn parse_security(
    cap_drop: &[String],
    cap_add: &[String],
    allow_new_privs: bool,
    seccomp: Option<&str>,
    read_only: bool,
    landlock: bool,
    privileged: bool,
    time_namespace: bool,
) -> Result<ContainerSecurity> {
    let capabilities = caps::resolve(cap_drop, cap_add)?;
    let seccomp = match seccomp {
        None | Some("default") => SeccompPolicy::Default,
        Some("unconfined") => SeccompPolicy::Unconfined,
        Some(path) if !path.is_empty() => SeccompPolicy::Profile {
            path: PathBuf::from(path),
        },
        Some(_) => {
            return Err(VesselError::InvalidArgument("seccomp policy name is empty".into()).into())
        }
    };
    Ok(ContainerSecurity {
        capabilities,
        no_new_privs: !allow_new_privs,
        seccomp,
        read_only_rootfs: read_only,
        landlock,
        privileged,
        time_namespace,
    })
}

/// Parses `--ulimit NAME=SOFT:HARD` or `--ulimit NAME=VALUE` into specs.
fn parse_ulimits(values: &[String]) -> Result<Vec<UlimitSpec>> {
    let mut out = Vec::new();
    for value in values {
        let Some((name, spec)) = value.split_once('=') else {
            return Err(VesselError::InvalidArgument(format!(
                "ulimit {value:?} must be NAME=SOFT:HARD or NAME=VALUE"
            ))
            .into());
        };
        if name.is_empty() {
            return Err(VesselError::InvalidArgument(format!(
                "ulimit {value:?} has an empty name"
            ))
            .into());
        }
        let (soft, hard) = match spec.split_once(':') {
            Some((soft, hard)) => (
                Some(parse_ulimit_value(soft, value)?),
                Some(parse_ulimit_value(hard, value)?),
            ),
            None => {
                let v = parse_ulimit_value(spec, value)?;
                (Some(v), Some(v))
            }
        };
        out.push(UlimitSpec {
            name: name.to_string(),
            soft,
            hard,
        });
    }
    Ok(out)
}

fn parse_ulimit_value(text: &str, value: &str) -> Result<u64> {
    match text.parse::<u64>() {
        Ok(v) => Ok(v),
        Err(_) => Err(VesselError::InvalidArgument(format!(
            "ulimit {value:?} has invalid limit {text:?}"
        ))
        .into()),
    }
}

/// Parses `--sysctl KEY=VALUE` into `(key, value)` pairs.
fn parse_sysctls(values: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for value in values {
        let Some((key, val)) = value.split_once('=') else {
            return Err(VesselError::InvalidArgument(format!(
                "sysctl {value:?} must be KEY=VALUE"
            ))
            .into());
        };
        if key.is_empty() {
            return Err(
                VesselError::InvalidArgument(format!("sysctl {value:?} has an empty key")).into(),
            );
        }
        out.push((key.to_string(), val.to_string()));
    }
    Ok(out)
}

/// Parses `--add-host HOSTNAME:IP` into `(hostname, ip)` pairs.
fn parse_add_hosts(values: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for value in values {
        let Some((hostname, ip)) = value.split_once(':') else {
            return Err(VesselError::InvalidArgument(format!(
                "add-host {value:?} must be HOSTNAME:IP"
            ))
            .into());
        };
        if hostname.is_empty() {
            return Err(VesselError::InvalidArgument(format!(
                "add-host {value:?} has an empty hostname"
            ))
            .into());
        }
        ip.parse::<std::net::IpAddr>().map_err(|_| {
            VesselError::InvalidArgument(format!("add-host {value:?} has an invalid IP {ip:?}"))
        })?;
        out.push((hostname.to_string(), ip.to_string()));
    }
    Ok(out)
}

fn error_info(error: &anyhow::Error) -> (&'static str, i32) {
    match error.downcast_ref::<VesselError>() {
        Some(error) => (error.code(), error.exit_code()),
        None => (E_INTERNAL, 125),
    }
}

fn report_error(error: &anyhow::Error, code: &str, json_output: bool) {
    let explanation = vessel_core::explain::explain(code);
    if json_output {
        let mut payload = json!({
            "error": {
                "code": code,
                "message": format!("{error:#}"),
                "details": {}
            }
        });
        if let Some(explanation) = explanation {
            payload["error"]["hint"] = json!(explanation.fix);
            payload["error"]["next_steps"] = json!([explanation.example]);
        }
        match serde_json::to_string(&payload) {
            Ok(text) => println!("{text}"),
            Err(serialization_error) => {
                eprintln!("vessel: {E_INTERNAL}: cannot serialize error: {serialization_error}")
            }
        }
    } else {
        eprintln!("vessel: {code}: {error:#}");
        if let Some(explanation) = explanation {
            eprintln!("hint: {}", explanation.fix);
            eprintln!("example: {}", explanation.example);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_swap_without_memory() {
        let error = parse_limits(None, Some("64m"), None, None).unwrap_err();
        let error = error
            .downcast_ref::<VesselError>()
            .expect("typed vessel error");
        assert_eq!(error.code(), "E_INVALID_ARGUMENT");
    }

    #[test]
    fn builds_limits_from_flags() {
        let limits = parse_limits(Some("32m"), Some("64m"), Some("0.5"), Some(8)).unwrap();
        assert_eq!(limits.memory_max, Some(32 * 1024 * 1024));
        assert_eq!(limits.memory_swap_max, Some(32 * 1024 * 1024));
        assert_eq!(limits.cpu_quota, Some(50_000));
        assert_eq!(limits.pids_max, Some(8));
    }

    #[test]
    fn default_security_is_restrictive() {
        let security = parse_security(&[], &[], false, None, false, false, false, false).unwrap();
        assert_eq!(security.capabilities.len(), 14);
        assert!(security.no_new_privs);
        assert_eq!(security.seccomp, SeccompPolicy::Default);
        assert!(!security.read_only_rootfs);
        assert!(!security.privileged);
    }

    #[test]
    fn capability_flags_are_resolved_before_the_engine_sees_them() {
        let security = parse_security(
            &["ALL".into()],
            &["CHOWN".into()],
            false,
            None,
            false,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(security.capabilities, vec!["CHOWN"]);
    }

    #[test]
    fn seccomp_names_and_paths_are_understood() {
        let unconfined = parse_security(
            &[],
            &[],
            false,
            Some("unconfined"),
            false,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(unconfined.seccomp, SeccompPolicy::Unconfined);

        let profile = parse_security(
            &[],
            &[],
            false,
            Some("/tmp/profile.json"),
            false,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            profile.seccomp,
            SeccompPolicy::Profile {
                path: PathBuf::from("/tmp/profile.json")
            }
        );
    }

    #[test]
    fn memory_limit_turns_swap_off_unless_asked() {
        let limits = parse_limits(Some("32m"), None, None, None).unwrap();
        assert_eq!(limits.memory_swap_max, Some(0));

        let unlimited = parse_limits(Some("32m"), Some("-1"), None, None).unwrap();
        assert_eq!(unlimited.memory_swap_max, None);
    }

    #[test]
    fn parses_container_network_mode() {
        assert_eq!(
            parse_network("container:target").unwrap(),
            (NetworkMode::Container("target".into()), None)
        );
        assert!(parse_network("container:").is_err());
    }

    #[test]
    fn parses_bind_named_volume_and_tmpfs_mount_forms() {
        let mounts = parse_mounts(
            &["/tmp/source:/host:ro".into(), "data:/volume".into()],
            &[
                "type=bind,source=/tmp/source,target=/mounted,readonly".into(),
                "type=volume,source=data,target=/named".into(),
                "type=tmpfs,target=/mounted-tmpfs,tmpfs-size=64k,tmpfs-mode=1777".into(),
            ],
            &["/tmpfs:size=32k,mode=1777".into()],
        )
        .unwrap();

        assert_eq!(
            mounts[0],
            Mount::bind("/tmp/source", PathBuf::from("/host"), true)
        );
        assert_eq!(
            mounts[1],
            Mount::named_volume("data", PathBuf::from("/volume"), false)
        );
        assert_eq!(
            mounts[2],
            Mount::bind("/tmp/source", PathBuf::from("/mounted"), true)
        );
        assert_eq!(
            mounts[3],
            Mount::named_volume("data", PathBuf::from("/named"), false)
        );
        assert_eq!(
            mounts[4],
            Mount::tmpfs(
                PathBuf::from("/mounted-tmpfs"),
                Some("size=64k,mode=1777".into())
            )
        );
        assert_eq!(
            mounts[5],
            Mount::tmpfs(PathBuf::from("/tmpfs"), Some("size=32k,mode=1777".into()))
        );
    }

    #[test]
    fn rejects_invalid_named_volume_and_relative_mount_targets() {
        assert!(parse_volume_spec("../volume:/data").is_err());
        assert!(parse_volume_spec("./relative:/data").is_err());
        assert!(parse_volume_spec("volume:relative").is_err());
        assert!(parse_mount_spec("type=bind,source=relative,target=/data").is_err());
        assert!(parse_mount_spec("type=volume,source=bad/name,target=/data").is_err());
        assert!(parse_tmpfs_spec("relative").is_err());
    }
}
