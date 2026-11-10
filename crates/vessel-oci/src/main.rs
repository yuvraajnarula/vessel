//! OCI-compatible container runtime CLI.
//!
//! Implements the OCI runtime spec lifecycle operations: create, start, state,
//! kill, delete, and features. Drives `vessel-runtime` directly (not the
//! vessel engine).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

mod convert;
mod hooks;
mod state;

use vessel_runtime::cgroup::Cgroup;

#[derive(Parser)]
#[command(name = "vessel-oci", about = "OCI container runtime")]
struct Cli {
    /// OCI root directory for container state
    #[arg(long, default_value = "/run/vessel-oci")]
    root: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a container from an OCI bundle
    Create {
        /// Bundle directory containing config.json and rootfs
        #[arg(short, long)]
        bundle: PathBuf,

        /// Container ID
        id: String,
    },
    /// Start a created container
    Start {
        /// Container ID
        id: String,
    },
    /// Get container state
    State {
        /// Container ID
        id: String,
    },
    /// Kill a running container
    Kill {
        /// Container ID
        id: String,

        /// Signal to send (default: SIGTERM)
        #[arg(short, long, default_value = "SIGTERM")]
        signal: String,
    },
    /// Delete a container's state
    Delete {
        /// Container ID
        id: String,
    },
    /// Print the OCI features supported by this runtime
    Features,
}

fn main() {
    if let Err(error) = try_main() {
        eprintln!("{error}");
        process::exit(1);
    }
}

fn try_main() -> Result<()> {
    let cli = Cli::parse();
    ensure_root(&cli.root)?;

    match cli.command {
        Command::Create { bundle, id } => {
            let state_dir = cli.root.join(&id);
            create(&cli.root, &state_dir, &bundle, &id)?;
        }
        Command::Start { id } => {
            let state_dir = cli.root.join(&id);
            start(&state_dir, &cli.root, &id)?;
        }
        Command::State { id } => {
            let state_dir = cli.root.join(&id);
            state_cmd(&state_dir, &id)?;
        }
        Command::Kill { id, signal } => {
            let state_dir = cli.root.join(&id);
            kill(&state_dir, &id, &signal)?;
        }
        Command::Delete { id } => {
            let state_dir = cli.root.join(&id);
            delete(&state_dir, &id)?;
        }
        Command::Features => {
            features()?;
        }
    }
    Ok(())
}

fn ensure_root(root: &Path) -> Result<()> {
    if !root.exists() {
        std::fs::create_dir_all(root)
            .with_context(|| format!("cannot create OCI root {root:?}"))?;
    }
    Ok(())
}

fn create(root: &Path, state_dir: &Path, bundle: &Path, id: &str) -> Result<()> {
    let prepared = convert::prepare(bundle, id, state_dir)?;

    // Create the state directory
    let paths = state::StatePaths::new(root, id)?;
    paths.create()?;

    // Create FIFOs
    state::mkfifo(&paths.start_fifo())?;
    state::mkfifo(&paths.gate_fifo())?;

    // Create the cgroup using the hashed cgroup name
    let cgroup_id = state::cgroup_name(id);
    let cgroup = Cgroup::create(&cgroup_id, &prepared.limits)?;

    // Update the spec with the cgroup path
    let mut spec = prepared.spec;
    spec.cgroup_path = Some(cgroup.path().to_path_buf());

    // Fork and run the container setup
    let spawn_result = vessel_runtime::spawn(&spec);
    let mut handle = match spawn_result {
        Ok(handle) => handle,
        Err(error) => {
            let _ = cgroup.remove();
            return Err(error.into());
        }
    };

    // Wait for the init PID first (needed for createRuntime hooks)
    let init_pid = match handle.wait_pid() {
        Ok(pid) => pid,
        Err(error) => {
            let _ = cgroup.remove();
            return Err(error.into());
        }
    };

    // Wait for the create gate to be released (before createContainer hooks)
    if let Err(error) = handle.wait_created() {
        let _ = cgroup.remove();
        return Err(error.into());
    }

    // Wait for the payload to be ready (security applied, paused for start)
    if let Err(error) = handle.wait_payload_ready() {
        let _ = cgroup.remove();
        return Err(error.into());
    }

    // Run createRuntime hooks with state on stdin
    let creating_state = state::OciState {
        oci_version: prepared.oci_version,
        id: id.to_string(),
        status: state::STATUS_CREATED.to_string(),
        pid: Some(init_pid),
        bundle: prepared.bundle.clone(),
        annotations: prepared.annotations.clone(),
    };
    let state_json = serde_json::to_string(&creating_state)?;
    if let Err(error) = hooks::run_host_hooks_with_state(
        prepared.hooks.create_runtime().as_ref(),
        &prepared.bundle,
        &state_json,
    ) {
        let _ = cgroup.remove();
        return Err(error.into());
    }

    // Save the OCI state
    let oci_state = state::OciState {
        oci_version: creating_state.oci_version.clone(),
        id: id.to_string(),
        status: state::STATUS_CREATED.to_string(),
        pid: Some(init_pid),
        bundle: prepared.bundle.clone(),
        annotations: prepared.annotations,
    };
    let internal_state = state::InternalState {
        pid_start_time: handle.start_time(),
        cgroup_id: cgroup_id,
    };
    paths.save_state(&oci_state)?;
    paths.save_internal(&internal_state)?;

    println!("{id}");
    Ok(())
}

fn start(root: &Path, _state_dir: &Path, id: &str) -> Result<()> {
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }

    let (oci_state, _internal) = paths.load()?;

    // Open the start FIFO for writing to unblock the container
    let start_fifo = paths.start_fifo();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&start_fifo)
        .with_context(|| format!("cannot open start fifo {start_fifo:?}"))?;
    file.write_all(b"\n")?;
    drop(file);

    // Update state to running
    let oci_state = state::OciState {
        oci_version: oci_state.oci_version,
        id: oci_state.id,
        status: state::STATUS_RUNNING.to_string(),
        pid: oci_state.pid,
        bundle: oci_state.bundle,
        annotations: oci_state.annotations,
    };
    paths.save_state(&oci_state)?;

    println!("{id}");
    Ok(())
}

fn state_cmd(state_dir: &Path, id: &str) -> Result<()> {
    // Get the root from state_dir parent
    let root = state_dir.parent().unwrap_or(state_dir);
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }

    let (oci_state, _internal) = paths.load()?;
    let json = oci_state.to_json()?;
    println!("{json}");
    Ok(())
}

fn kill(state_dir: &Path, id: &str, signal: &str) -> Result<()> {
    let root = state_dir.parent().unwrap_or(state_dir);
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }

    let (oci_state, _internal) = paths.load()?;

    let pid = match oci_state.pid {
        Some(pid) => pid,
        None => bail!("container {id} has no PID"),
    };

    let signal_num = match signal {
        "SIGTERM" => libc::SIGTERM,
        "SIGKILL" => libc::SIGKILL,
        "SIGINT" => libc::SIGINT,
        "SIGQUIT" => libc::SIGQUIT,
        "SIGSTOP" => libc::SIGSTOP,
        "SIGCONT" => libc::SIGCONT,
        _ => bail!("unknown signal {signal}"),
    };

    unsafe {
        libc::kill(pid as libc::pid_t, signal_num);
    }

    Ok(())
}

fn delete(state_dir: &Path, id: &str) -> Result<()> {
    let root = state_dir.parent().unwrap_or(state_dir);
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }

    paths.remove()?;
    Ok(())
}

fn features() -> Result<()> {
    let features = oci_spec::runtime::Features::default();
    let json = serde_json::to_string_pretty(&features)?;
    println!("{json}");
    Ok(())
}
