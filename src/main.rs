mod cli;
mod commands;
mod error;
mod runtime;

use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use serde_json::json;
use tracing::Level;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Commands};
use error::{VesselError, E_INTERNAL};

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
            hostname,
            no_init,
            command,
        } => Ok(commands::run::execute(&image, hostname, no_init, &command)?),
        Commands::Pull { image } => {
            commands::pull::execute(&image)?;
            Ok(0)
        }
        Commands::Doctor => Ok(if commands::doctor::execute(json)? {
            0
        } else {
            1
        }),
        Commands::Ps => {
            tracing::info!("listing containers");
            anyhow::bail!("not yet implemented")
        }
        Commands::Images => {
            tracing::info!("listing images");
            anyhow::bail!("not yet implemented")
        }
    }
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
