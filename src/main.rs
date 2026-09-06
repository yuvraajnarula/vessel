mod cli;
mod commands;
mod error;
mod runtime;

use anyhow::Result;
use clap::Parser;
use tracing::Level;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_env("VESSEL_LOG").unwrap_or_else(|_| {
    let level = match cli.verbose {
        0 => Level::WARN,
        1 => Level::INFO,
        2 => Level::DEBUG,
        _ => Level::TRACE,
    };
    EnvFilter::new(level.to_string()) 
});

    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).init();
    match cli.command {
        Commands::Run {image, command}=>{
            commands::run::execute(&image, &command)?;
        }
        Commands::Pull {image} => {
            commands::pull::execute(&image)?; 

        }
        Commands::Ps => {
            tracing::info!("listing containers");
            anyhow::bail!("not yet implemented")
        }
        Commands::Images => {
            tracing::info!("listing images");
            anyhow::bail!("not yet implemented")
        }
    }

    Ok(())
}