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

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    Run {
        image: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    Pull {
        image: String,
    },
    Ps,
    Images,
    /// Check whether this host can run Vessel containers.
    Doctor {
        /// Print one JSON document instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
}
