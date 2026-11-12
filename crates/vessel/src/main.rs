use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use serde_json::json;
use tracing::Level;
use tracing_subscriber::EnvFilter;

use vessel_core::caps;
use vessel_core::config::{CgroupLimits, ContainerSecurity, SeccompPolicy};
use vessel_core::error::{VesselError, E_INTERNAL};
use vessel_core::units::{parse_cpus, parse_memory_swap, parse_size};

mod cli;
mod commands;

use cli::{Cli, Commands, ImageCommands};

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
            name,
            hostname,
            no_init,
            remove,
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
            command,
        } => {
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
            Ok(commands::run::execute(
                &image, name, hostname, no_init, remove, &command, limits, security,
            )?)
        }
        Commands::Pull { image, platform } => {
            commands::pull::execute(&image, platform.as_deref())?;
            Ok(0)
        }
        Commands::Ps { all } => {
            commands::ps::execute(all, json)?;
            Ok(0)
        }
        Commands::Inspect { container } => {
            commands::inspect::execute(&container, json)?;
            Ok(0)
        }
        Commands::Rm { force, containers } => {
            commands::rm::execute(&containers, force, json)?;
            Ok(0)
        }
        Commands::Doctor => Ok(if commands::doctor::execute(json)? {
            0
        } else {
            1
        }),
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
        Some(_) => anyhow::bail!("seccomp policy name is empty"),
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

fn error_info(error: &anyhow::Error) -> (&'static str, i32) {
    match error.downcast_ref::<VesselError>() {
        Some(error) => (error.code(), error.exit_code()),
        None => (E_INTERNAL, 125),
    }
}

fn report_error(error: &anyhow::Error, code: &str, json_output: bool) {
    if json_output {
        let payload = json!({
            "error": {
                "code": code,
                "message": format!("{error:#}"),
                "details": {}
            }
        });
        match serde_json::to_string(&payload) {
            Ok(text) => println!("{text}"),
            Err(serialization_error) => {
                eprintln!("vessel: {E_INTERNAL}: cannot serialize error: {serialization_error}")
            }
        }
    } else {
        eprintln!("vessel: {code}: {error:#}");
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
}
