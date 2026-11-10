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

// `run` intentionally carries every per-container flag; boxing the variant only
// to satisfy a size lint would make the CLI definition harder to read.
#[allow(clippy::large_enum_variant)]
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

        /// Drop a capability from Docker's default set (repeatable); `ALL`
        /// drops every capability.
        #[arg(long = "cap-drop", value_name = "CAP", action = clap::ArgAction::Append)]
        cap_drop: Vec<String>,

        /// Add a capability back to the set (repeatable).
        #[arg(long = "cap-add", value_name = "CAP", action = clap::ArgAction::Append)]
        cap_add: Vec<String>,

        /// Keep setuid binaries and other privilege transitions enabled.
        #[arg(long = "allow-new-privs")]
        allow_new_privs: bool,

        /// Seccomp policy: `default`, `unconfined`, or a profile file path.
        #[arg(long, value_name = "POLICY")]
        seccomp: Option<String>,

        /// Make the container rootfs read-only (with tmpfs on /tmp and /run).
        #[arg(long = "read-only")]
        read_only: bool,

        /// Restrict filesystem writes to /tmp, /run and /dev/shm with Landlock.
        #[arg(long)]
        landlock: bool,

        /// Disable isolation. Allowed in phase 3 with a warning; phase 9 policy
        /// will refuse it.
        #[arg(long)]
        privileged: bool,

        /// Give the container a private time namespace.
        #[arg(long = "time-namespace")]
        time_namespace: bool,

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
