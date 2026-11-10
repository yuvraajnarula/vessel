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

        /// Assign a unique, human-readable name.
        #[arg(long)]
        name: Option<String>,

        /// Hostname for the container (default: the container's short ID).
        #[arg(long)]
        hostname: Option<String>,

        /// Make the payload PID 1 instead of running the Vessel init stub.
        #[arg(long = "no-init")]
        no_init: bool,

        /// Remove the container record when it exits.
        #[arg(long = "rm")]
        remove: bool,

        /// Memory limit, for example `32m` or `1g`.
        #[arg(long)]
        memory: Option<String>,

        /// Total memory plus swap, for example `64m`; `-1` means unlimited.
        /// Requires `--memory`. Defaults to no swap when `--memory` is set.
        #[arg(long = "memory-swap", allow_hyphen_values = true)]
        memory_swap: Option<String>,

        /// CPU limit, for example `0.5` or `2`.
        #[arg(long)]
        cpus: Option<String>,

        /// Maximum number of tasks in the container cgroup.
        #[arg(long = "pids-limit")]
        pids_limit: Option<u64>,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    Pull {
        image: String,
    },
    /// List containers.
    Ps {
        /// Include stopped containers.
        #[arg(short = 'a', long)]
        all: bool,
    },
    /// Show one container's configuration and state.
    Inspect {
        container: String,
    },
    /// Remove one or more stopped containers.
    Rm {
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    Images,
    /// Check whether this host can run Vessel containers.
    Doctor,
}
