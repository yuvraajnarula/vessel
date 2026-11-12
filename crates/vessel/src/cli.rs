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
        /// Image reference (e.g., alpine, docker.io/library/alpine:latest)
        image: String,

        /// Platform to pull (e.g., linux/amd64, linux/arm64)
        #[arg(long)]
        platform: Option<String>,
    },
    /// List containers.
    Ps {
        /// Include stopped containers.
        #[arg(short = 'a', long)]
        all: bool,
    },
    /// Show one container's configuration and state.
    Inspect { container: String },
    /// Remove one or more stopped containers.
    Rm {
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Manage images.
    #[command(subcommand)]
    Image(ImageCommands),
    /// Check whether this host can run Vessel containers.
    Doctor,
}

#[derive(Subcommand)]
pub enum ImageCommands {
    /// List images.
    Ls {
        /// Show image digests.
        #[arg(long)]
        digests: bool,
    },
    /// Remove one or more images.
    Rm {
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Remove unused images.
    Prune {
        /// Remove all unused images, not just dangling ones.
        #[arg(long = "all", short = 'a')]
        all: bool,
    },
    /// Display detailed information on one or more images.
    Inspect {
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Save one or more images to a tar archive (OCI image layout).
    Save {
        /// Output file (use - for stdout).
        #[arg(short = 'o', long)]
        output: Option<String>,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Load an image from a tar archive (OCI image layout).
    Load {
        /// Input file (use - for stdin).
        #[arg(short = 'i', long)]
        input: Option<String>,
    },
    /// Import a local directory as an image.
    Import {
        /// Source directory.
        source: String,
        /// Image reference (e.g., myapp:latest).
        reference: String,
    },
}
