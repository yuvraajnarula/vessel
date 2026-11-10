use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "vessel",
    version,
    about = "A developer-grade container runtime",
    long_about = None
)]
pub struct Cli {
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Print machine-readable JSON (errors and supported command output).
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    Run {
        image: String,

        /// Hostname for the container (default: a short random ID).
        #[arg(long)]
        hostname: Option<String>,

        /// Make the payload PID 1 instead of running the Vessel init stub.
        #[arg(long = "no-init")]
        no_init: bool,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    Pull {
        image: String,
    },
    Ps,
    Images,
    /// Check whether this host can run Vessel containers.
    Doctor,
}
