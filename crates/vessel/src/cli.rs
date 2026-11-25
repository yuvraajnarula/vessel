use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "vessel",
    version,
    about = "A developer-grade container runtime",
    long_about = None
)]
pub struct Cli {
    // `-v` belongs to `run`/`exec` for volumes; verbosity stays long-only.
    #[arg(long, action = clap::ArgAction::Count, global = true)]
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

        /// Auto-generate a build plan from a local directory and run it.
        /// The `image` argument is then the directory path.
        #[arg(long, conflicts_with = "detach")]
        auto_generate: bool,

        /// Fetch a remote repository (`owner/repo[@ref]`), build a plan, and run it.
        /// Requires `--auto-generate` unless a `vessel.plan.json` is present.
        #[arg(long, value_name = "OWNER/REPO[@REF]")]
        github: Option<String>,

        /// Assign a unique, human-readable name.
        #[arg(long)]
        name: Option<String>,

        /// Hostname for the container (default: the container's short ID).
        #[arg(long)]
        hostname: Option<String>,

        /// Make the payload PID 1 instead of running the Vessel init stub.
        #[arg(long = "no-init")]
        no_init: bool,

        /// Run an init process inside the container that forwards signals and
        /// reaps children. Enabled by default; `--no-init` disables it.
        #[arg(long)]
        init: bool,

        /// Remove the container record when it exits.
        #[arg(long = "rm")]
        remove: bool,

        /// Run in the background under the daemon and a per-container shim.
        #[arg(short = 'd', long)]
        detach: bool,

        /// Allocate a PTY console; enables `vessel attach` and job control.
        #[arg(short = 't', long)]
        tty: bool,

        /// Network: `bridge` (rootful default), `host`, `none`, or a user-defined name.
        /// Rootless runs default to `none` until the pasta backend is available.
        #[arg(long, value_name = "NETWORK")]
        network: Option<String>,

        /// Bind-mount a host path or named volume: `SOURCE:DEST[:ro]` (repeatable).
        #[arg(short = 'v', long = "volume", value_name = "SOURCE:DEST[:ro]", action = clap::ArgAction::Append)]
        volume: Vec<String>,

        /// Mount: type=bind|volume|tmpfs,target=/ctr[,source=...][,readonly|ro][,tmpfs-size=...][,tmpfs-mode=...].
        #[arg(long = "mount", value_name = "KEY=VALUE,...", action = clap::ArgAction::Append)]
        mount: Vec<String>,

        /// Mount a tmpfs at TARGET, optionally with options: `TARGET[:OPTIONS]`.
        #[arg(long = "tmpfs", value_name = "TARGET[:OPTIONS]", action = clap::ArgAction::Append)]
        tmpfs: Vec<String>,

        /// Mount a secret from the root-only store: `NAME[,target=/path]`
        /// (repeatable). Default target: `/run/secrets/NAME`.
        #[arg(long = "secret", value_name = "NAME[,target=PATH]", action = clap::ArgAction::Append)]
        secret: Vec<String>,

        /// Publish a container port: `[ip:]host:container[/proto]` (repeatable).
        #[arg(short = 'p', long = "publish", value_name = "IP:HOST:CONTAINER/PROTO", action = clap::ArgAction::Append)]
        publish: Vec<String>,

        /// Attach metadata as KEY=VALUE or KEY (repeatable).
        #[arg(long = "label", value_name = "KEY[=VALUE]", action = clap::ArgAction::Append)]
        label: Vec<String>,

        /// Restart policy: `no`, `on-failure[:max]`, `always`, `unless-stopped`.
        /// Requires `--detach`.
        #[arg(long, default_value = "no")]
        restart: String,

        /// Set an environment variable (repeatable). `-e KEY` copies the host
        /// value; `-e KEY=VALUE` overrides the image value.
        #[arg(short = 'e', long = "env", value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
        env: Vec<String>,

        /// Read environment variables from a file (repeatable). Each line is
        /// `KEY=VALUE`; `-e`/`--env` overrides take precedence.
        #[arg(long = "env-file", value_name = "FILE", action = clap::ArgAction::Append)]
        env_files: Vec<PathBuf>,

        /// Working directory inside the container.
        #[arg(short = 'w', long = "workdir", value_name = "DIR")]
        workdir: Option<String>,

        /// User or uid[:gid] to run as.
        #[arg(short = 'u', long = "user", value_name = "USER")]
        user: Option<String>,

        /// Override the image entrypoint (an empty value clears it).
        #[arg(long = "entrypoint", value_name = "COMMAND")]
        entrypoint: Option<String>,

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

        /// Run the container in rootless mode (user namespace, no root required).
        #[arg(long)]
        rootless: bool,

        /// Container log driver: `json-file` (default), `journald`, or `syslog`.
        #[arg(long = "log-driver", value_name = "DRIVER")]
        log_driver: Option<String>,

        /// Signal to send on stop (default SIGTERM).
        #[arg(long = "stop-signal", value_name = "SIGNAL")]
        stop_signal: Option<String>,

        /// Seconds to wait after the stop signal before SIGKILL (default 10).
        #[arg(long = "stop-timeout", value_name = "SECONDS")]
        stop_timeout: Option<u64>,

        /// Set a process resource limit: `name=soft:hard` or `name=value`
        /// (repeatable).
        #[arg(long = "ulimit", value_name = "ULIMIT", action = clap::ArgAction::Append)]
        ulimits: Vec<String>,

        /// Set a namespaced sysctl: `key=value` (repeatable).
        #[arg(long = "sysctl", value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
        sysctls: Vec<String>,

        /// Size of `/dev/shm`, for example `64m`.
        #[arg(long = "shm-size", value_name = "SIZE")]
        shm_size: Option<String>,

        /// Add a host-to-IP mapping to `/etc/hosts`: `hostname:ip` (repeatable).
        #[arg(long = "add-host", value_name = "HOSTNAME:IP", action = clap::ArgAction::Append)]
        add_hosts: Vec<String>,

        /// Set custom DNS servers (repeatable).
        #[arg(long = "dns", value_name = "SERVER", action = clap::ArgAction::Append)]
        dns: Vec<String>,

        /// Set DNS resolver options (repeatable).
        #[arg(long = "dns-opt", value_name = "OPT", action = clap::ArgAction::Append)]
        dns_opts: Vec<String>,

        /// Set DNS search domains (repeatable).
        #[arg(long = "dns-search", value_name = "DOMAIN", action = clap::ArgAction::Append)]
        dns_search: Vec<String>,

        /// Health check command (repeatable). Exit 0 means healthy.
        #[arg(long = "health-cmd", value_name = "CMD", action = clap::ArgAction::Append)]
        health_cmd: Vec<String>,

        /// Interval between health checks.
        #[arg(
            long = "health-interval",
            value_name = "DURATION",
            default_value = "30s"
        )]
        health_interval: String,

        /// Timeout for a single health check.
        #[arg(
            long = "health-timeout",
            value_name = "DURATION",
            default_value = "30s"
        )]
        health_timeout: String,

        /// Consecutive failures before the container is marked unhealthy.
        #[arg(long = "health-retries", value_name = "N", default_value_t = 3)]
        health_retries: u32,

        /// Grace period after start before failures count toward retries.
        #[arg(
            long = "health-start-period",
            value_name = "DURATION",
            default_value = "0s"
        )]
        health_start_period: String,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    Pull {
        /// Image reference (e.g., alpine, docker.io/library/alpine:latest)
        image: String,

        /// Platform to pull (e.g., linux/amd64, linux/arm64)
        #[arg(long)]
        platform: Option<String>,

        /// Pull into the rootless (per-user) image store.
        #[arg(long)]
        rootless: bool,

        /// Lazy pull: download manifest + config eagerly, defer layer blob
        /// downloads and unpacking until `vessel run` needs them.
        #[arg(long)]
        lazy: bool,
    },
    /// Build an image from a Dockerfile or auto-generate a plan.
    Build {
        /// Path to the Dockerfile (defaults to ./Dockerfile).
        #[arg(default_value = "Dockerfile")]
        dockerfile: String,

        /// Build context directory (defaults to current directory).
        #[arg(default_value = ".")]
        context: String,

        /// Tag to apply to the built image (e.g., myapp:latest).
        #[arg(short = 't', long)]
        tag: Option<String>,

        /// Auto-generate a build plan from the directory instead of using a
        /// Dockerfile. Implies --dry-run when combined with --plan only.
        #[arg(long)]
        auto_generate: bool,

        /// Use a pre-written plan file (JSON) instead of auto-detection.
        #[arg(long, value_name = "FILE")]
        plan: Option<String>,

        /// Print the plan without building.
        #[arg(long)]
        dry_run: bool,
    },
    /// Log in to a container registry. Prompts for username and password and
    /// stores them in the vessel config file (`$HOME/.config/vessel/config.json`).
    Login {
        /// Registry server (e.g., docker.io, ghcr.io). Defaults to docker.io.
        #[arg(default_value = "docker.io")]
        server: String,
    },
    /// Push an image to a container registry. Uploads all layers, the config,
    /// and the manifest from the local content store.
    Push {
        /// Image reference (e.g., docker.io/library/alpine:latest)
        image: String,

        /// Sign the manifest with a locally-generated ed25519 key and trust
        /// the resulting public key for this registry.
        #[arg(long)]
        sign: bool,
    },
    /// List containers.
    Ps {
        /// Include stopped containers.
        #[arg(short = 'a', long)]
        all: bool,

        /// Filter by label: `--filter label=KEY[=VALUE]` (repeatable).
        #[arg(long, value_name = "label=KEY[=VALUE]", action = clap::ArgAction::Append)]
        filter: Vec<String>,
    },
    /// Show a compact overview of the system: daemon status, container
    /// counts, resource totals, and an `attention` list with severities.
    Overview {
        /// Detail level: 0 (about 400 tokens), 1 (one line per container),
        /// or 2 (full command map and guide pointers).
        #[arg(long, value_name = "N", default_value_t = 0)]
        depth: u8,
    },
    /// Embedded guide for agents and humans.
    Guide {
        /// Topic to look up (e.g. quickstart, container, network, policy).
        topic: Option<String>,

        /// Output format.
        #[arg(long, value_name = "FORMAT", default_value = "md")]
        format: String,
    },
    /// Print the full command tree with flags, types and mutation markers.
    #[command(name = "commands")]
    CommandList {},
    /// Print the JSON Schema for a command's `--json` output.
    Schema {
        /// Command name (for example `ps`, `inspect`, `overview`).
        #[arg(default_value = "overview")]
        command: String,
    },
    /// Explain a stable error code: cause, usual fix and an example.
    Explain { code: String },
    /// Print ready-to-paste MCP client configuration for `vessel-mcp`.
    Mcp {
        /// Print MCP client config to stdout.
        #[arg(long)]
        print_config: bool,
    },
    /// Install or print agent integration files (skill, AGENTS.md snippet, MCP config).
    Agent {
        /// Subcommand: `install`, `report`.
        #[arg(value_name = "SUBCOMMAND")]
        subcommand: String,
        /// Target to write or print: `claude-code`, `agents-md` or `mcp` (for `install`).
        #[arg(value_name = "TARGET")]
        target: Option<String>,
    },
    /// Run commands in a sandbox with agent-safe defaults (read-only rootfs,
    /// capped memory, no network by default). Returns structured JSON.
    Sandbox {
        /// Subcommand: `run`, `start`, `exec`, `stop`.
        #[arg(value_name = "SUBCOMMAND")]
        subcommand: String,
        /// Container selector for `start`, `exec`, `stop`.
        #[arg(long, value_name = "CONTAINER")]
        container: Option<String>,
        /// Project directory to bind-mount read-only into the container (`run` only).
        #[arg(long, value_name = "DIR")]
        project: Option<String>,
        /// Image to run (default: alpine).
        #[arg(long, value_name = "IMAGE", default_value = "alpine")]
        image: String,
        /// Memory limit (e.g. 2g, 512m).
        #[arg(long, value_name = "MEM", default_value = "2g")]
        mem: String,
        /// Network mode: `none` or `egress`.
        #[arg(long, value_name = "MODE", default_value = "none")]
        net: String,
        /// Time-to-live for `start` sessions (e.g. `30m`, `2h`).
        #[arg(long, value_name = "DURATION", default_value = "1h")]
        ttl: String,
        /// Command and arguments to run (after --, for `run`/`exec`).
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// Show recent policy audit entries (alias for `policy audit`).
    Audit {
        /// Number of entries to show.
        #[arg(short = 'n', long, default_value = "10")]
        limit: usize,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
        /// Show only denied entries.
        #[arg(long)]
        denials: bool,
        /// Show only entries since this duration ago (for example `7d`, `30m`).
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
        /// Filter by principal profile (e.g. agent, developer, admin).
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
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
    /// List images.
    Images {
        /// Show image digests.
        #[arg(long)]
        digests: bool,
    },
    /// Remove one or more images.
    Rmi {
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Save one or more images to an OCI archive.
    Save {
        #[arg(short = 'o', long)]
        output: Option<String>,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Load an image from an OCI archive.
    Load {
        #[arg(short = 'i', long)]
        input: Option<String>,
    },
    /// Import a local directory as an image.
    Import { source: String, reference: String },
    /// Manage images.
    #[command(subcommand)]
    Image(ImageCommands),
    /// Stop one or more running containers (SIGTERM, then SIGKILL).
    Stop {
        /// Seconds to wait before SIGKILL.
        #[arg(short = 't', long, default_value_t = 10)]
        timeout: u64,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Send a signal to one or more running containers.
    Kill {
        #[arg(short = 's', long, default_value = "KILL")]
        signal: String,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Restart one or more containers in place.
    Restart {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Checkpoint a running container's filesystem and config into a bundle dir.
    Checkpoint {
        #[arg(required = true)]
        container: String,
        /// Destination directory for the checkpoint bundle.
        #[arg(required = true)]
        dest: PathBuf,
    },
    /// Restore a container from a checkpoint bundle dir.
    Restore {
        /// Checkpoint bundle directory.
        #[arg(required = true)]
        src: PathBuf,
        /// Override the restored container's name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Start a local web dashboard on the native engine API.
    Dashboard {
        /// Port to listen on (default 8080).
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
    /// Wait for containers to exit and print their exit codes.
    Wait {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Pause a running container (SIGSTOP).
    Pause {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Resume a paused container (SIGCONT).
    Unpause {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Connect to a remote daemon over mTLS.
    Remote {
        /// Address to connect to, e.g. `host:6444`.
        #[arg(required = true)]
        address: String,
        /// Path to the client certificate (PEM).
        #[arg(long)]
        cert: Option<String>,
        /// Path to the client private key (PEM).
        #[arg(long)]
        key: Option<String>,
        /// Path to the CA certificate (PEM).
        #[arg(long)]
        ca: Option<String>,
        /// Subcommand to run against the remote daemon.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show a container's logs.
    Logs {
        container: String,

        /// Keep streaming new output.
        #[arg(short = 'f', long)]
        follow: bool,

        /// Show only the last N lines.
        #[arg(long)]
        tail: Option<u64>,

        /// Show lines at or after this unix timestamp.
        #[arg(long)]
        since: Option<u64>,

        /// Show lines at or before this unix timestamp.
        #[arg(long)]
        until: Option<u64>,

        /// Only show lines containing this text.
        #[arg(long)]
        grep: Option<String>,

        /// Only show stderr and error-like lines.
        #[arg(long = "errors-only")]
        errors_only: bool,

        /// Stop after this many output bytes (oldest lines are dropped).
        #[arg(long = "max-bytes")]
        max_bytes: Option<u64>,

        /// Resume after a cursor returned by an earlier `logs --json` or context call.
        #[arg(long = "since-cursor")]
        since_cursor: Option<u64>,

        /// Only stream when the container matches `label=KEY[=VALUE]`.
        #[arg(long, value_name = "label=KEY[=VALUE]", action = clap::ArgAction::Append)]
        filter: Vec<String>,

        /// Prefix each line with its timestamp.
        #[arg(short = 't', long = "timestamps")]
        timestamps: bool,

        /// Keep ANSI escape sequences and terminal control codes (default:
        /// stripped from container output).
        #[arg(long)]
        raw: bool,
    },
    /// Show live resource usage from the container cgroup.
    Stats {
        container: String,

        /// Print one snapshot instead of streaming every second.
        #[arg(long = "no-stream")]
        no_stream: bool,
    },
    /// Show one bounded, agent-oriented summary of a container.
    Context {
        container: String,

        /// Number of recent log lines to include.
        #[arg(long, default_value_t = 50)]
        tail: u64,

        /// Return only log lines after this cursor.
        #[arg(long = "since-cursor")]
        since_cursor: Option<u64>,

        /// Only include stderr and error-like log lines.
        #[arg(long = "errors-only")]
        errors_only: bool,

        /// Cap the log payload size (oldest lines are dropped first).
        #[arg(long = "max-bytes", default_value_t = 65536)]
        max_bytes: u64,

        /// Keep ANSI escape sequences (default: stripped from container output).
        #[arg(long)]
        raw: bool,
    },
    /// Show lifecycle events, oldest first.
    Events {
        /// Start after this sequence number.
        #[arg(long = "since-seq", default_value_t = 0)]
        since_seq: u64,

        /// Keep streaming new events.
        #[arg(short = 'f', long)]
        follow: bool,

        /// Only show events from containers matching `label=KEY[=VALUE]`.
        #[arg(long, value_name = "label=KEY[=VALUE]", action = clap::ArgAction::Append)]
        filter: Vec<String>,
    },
    /// Show the processes running inside a container.
    Top { container: String },
    /// Copy files between a container and the host.
    Cp {
        source: String,
        dest: String,

        /// Archive mode: preserve permissions, ownership, timestamps.
        #[arg(short = 'a', long)]
        archive: bool,

        /// Follow symlinks in source.
        #[arg(short = 'L', long)]
        follow_link: bool,
    },
    /// Create an image from a container's changes.
    Commit {
        container: String,

        /// Repository and tag for the new image.
        #[arg(value_name = "REPOSITORY[:TAG]")]
        reference: Option<String>,

        /// Author of the image.
        #[arg(long)]
        author: Option<String>,

        /// Commit message.
        #[arg(long)]
        message: Option<String>,

        /// Apply Dockerfile instructions to the created image.
        #[arg(long, value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
        change: Vec<String>,

        /// Pause the container while committing.
        #[arg(short = 'p', long, default_value_t = true)]
        pause: bool,
    },
    /// Inspect changes to a container's filesystem.
    Diff { container: String },
    /// Run a command in a running container.
    Exec {
        container: String,

        /// Keep stdin open for the command.
        #[arg(short = 'i', long)]
        interactive: bool,

        /// Allocate a pseudo-terminal for the command.
        #[arg(short = 't', long)]
        tty: bool,

        /// Set an environment variable (repeatable).
        #[arg(short = 'e', long = "env", value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
        env: Vec<String>,

        /// User or uid[:gid] to run as.
        #[arg(short = 'u', long = "user", value_name = "USER")]
        user: Option<String>,

        /// Working directory inside the container.
        #[arg(short = 'w', long = "workdir", value_name = "DIR")]
        workdir: Option<String>,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Attach to a running container's console (requires `run -t`).
    Attach {
        container: String,

        /// Do not forward this terminal's input to the container.
        #[arg(long = "no-stdin")]
        no_stdin: bool,
    },
    /// Manage the background daemon.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommands,
    },
    /// Manage user-defined bridge networks.
    Network {
        #[command(subcommand)]
        command: NetworkCommands,
    },
    /// Manage named volumes.
    Volume {
        #[command(subcommand)]
        command: VolumeCommands,
    },
    /// Manage secrets stored outside container configuration.
    Secret {
        #[command(subcommand)]
        command: SecretCommands,
    },
    /// Manage trusted image-signing keys per registry.
    Trust {
        #[command(subcommand)]
        command: TrustCommands,
    },
    /// Check whether this host can run Vessel containers.
    Doctor {
        /// Produce a redacted support bundle (tar.gz) at the given path.
        #[arg(long)]
        bundle: Option<String>,
    },
    /// Inspect and check security policy.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Disk usage and garbage collection.
    System {
        #[command(subcommand)]
        command: SystemCommands,
    },
}

#[derive(Subcommand)]
pub enum VolumeCommands {
    /// Create a named volume.
    Create {
        /// Volume name.
        name: String,
    },
    /// List volumes.
    Ls,
    /// Remove one or more volumes.
    Rm {
        /// Volume names.
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Display detailed information about a volume.
    Inspect {
        /// Volume name.
        name: String,
    },
}

#[derive(Subcommand)]
pub enum SecretCommands {
    /// Create a secret from a file or stdin. The value is never echoed.
    Create {
        /// Secret name.
        name: String,
        /// Read the value from this file instead of stdin.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// List secret names (never values).
    Ls,
    /// Remove one or more secrets.
    Rm {
        /// Secret names.
        #[arg(required = true)]
        names: Vec<String>,
    },
}

/// Manage trusted image-signing keys per registry.
#[derive(Subcommand)]
pub enum TrustCommands {
    /// Add a trusted ed25519 public key for a registry.
    Add {
        /// Registry hostname (e.g. docker.io, ghcr.io).
        registry: String,
        /// Path to a PEM-encoded ed25519 public key file.
        #[arg(long, value_name = "FILE")]
        key_file: std::path::PathBuf,
    },
    /// List trusted keys per registry.
    Ls,
    /// Remove trusted keys for a registry.
    Rm {
        /// Registry hostname.
        registry: String,
    },
}

#[derive(Subcommand)]
pub enum NetworkCommands {
    /// Create a user-defined bridge network.
    Create {
        /// Name, 1-12 characters from [A-Za-z0-9._-].
        name: String,
        /// Subnet in CIDR form.
        #[arg(long, default_value = "10.90.0.0/16")]
        subnet: String,
        /// Gateway address inside the subnet.
        #[arg(long)]
        gateway: Option<String>,
    },
    /// List the default bridge and every user-defined network.
    Ls,
    /// Remove an empty network.
    Rm {
        /// Network name.
        name: String,
    },
    /// Show one network's configuration and allocations.
    Inspect {
        /// Network name.
        name: String,
    },
    /// Local DNS: resolve `<container>.<network>.vessel.local` to a container IP.
    /// Depends on DG8 (local HTTPS approach). **Not yet implemented.**
    Dns {
        /// Hostname to resolve (e.g. `myapp.default.vessel.local`).
        name: String,
    },
    /// Reverse proxy for automatic HTTPS (DG8). **Not yet implemented.**
    Proxy {
        #[command(subcommand)]
        command: ProxyCommands,
    },
}

#[derive(Subcommand)]
pub enum ProxyCommands {
    /// List active proxy routes.
    Ls,
    /// Show the local CA certificate.
    Ca,
    /// Enable the reverse proxy for a network.
    Enable {
        /// Network name.
        name: String,
    },
    /// Add a proxy route for a container port.
    Add {
        /// Container and port: `<container>:<port>`.
        target: String,
    },
    /// Remove a proxy route.
    Rm {
        /// Container and port: `<container>:<port>`.
        target: String,
    },
}

#[derive(Subcommand)]
pub enum DaemonCommands {
    /// Start the daemon (or report that it is already running).
    Start,
    /// Ask the daemon to exit.
    Stop,
    /// Report whether the daemon is running.
    Status,
}

#[derive(Subcommand)]
pub enum PolicyCommands {
    /// Show the effective policy for the current user or another uid.
    Show {
        /// User to inspect: `me` (default) or a numeric uid.
        #[arg(long = "as", value_name = "UID")]
        as_uid: Option<String>,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check if an operation would be allowed by policy (dry run).
    Check {
        /// UID to check as (requires admin).
        #[arg(long = "as-uid")]
        as_uid: Option<u32>,
        /// Operation to check: create, exec, cp, commit, diff, network, volume.
        operation: String,
        /// Arguments for the operation (as key=value pairs).
        #[arg(value_name = "KEY=VALUE")]
        args: Vec<String>,
    },
    /// Show recent audit log entries.
    Audit {
        /// Number of entries to show.
        #[arg(short = 'n', long, default_value = "10")]
        limit: usize,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
        /// Show only denied entries.
        #[arg(long)]
        denials: bool,
        /// Show only entries since this many seconds ago.
        #[arg(long, value_name = "SECONDS")]
        since: Option<u64>,
        /// Filter by principal profile (e.g. agent, developer, admin).
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
    },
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

#[derive(Subcommand)]
pub enum SystemCommands {
    /// Show disk usage.
    Df,
    /// Remove unused data.
    Prune {
        /// Also remove unused named volumes.
        #[arg(long)]
        volumes: bool,
    },
}
