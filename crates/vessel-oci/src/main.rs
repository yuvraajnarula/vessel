//! OCI-compatible container runtime CLI.
//!
//! Implements the OCI runtime spec lifecycle operations: create, start, state,
//! kill, delete, and features. Drives `vessel-runtime` directly (not the vessel
//! engine), so an external runtime caller such as Docker or containerd can use
//! the same post-fork implementation as `vessel run`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use oci_spec::runtime::FeaturesBuilder;

use vessel_oci::{convert, hooks, state};

use vessel_runtime::cgroup::{self, Cgroup};
use vessel_runtime::process as runtime_process;

const STOP_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_POLL: Duration = Duration::from_millis(20);

#[derive(Parser)]
#[command(name = "vessel-oci", about = "OCI container runtime")]
struct Cli {
    /// OCI root directory for container state.
    #[arg(long, global = true, default_value = "/run/vessel-oci")]
    root: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a container from an OCI bundle.
    Create {
        /// Container ID.
        id: String,

        /// Bundle directory containing config.json and rootfs.
        #[arg(short, long)]
        bundle: PathBuf,

        /// Write the container PID to this file.
        #[arg(long = "pid-file")]
        pid_file: Option<PathBuf>,

        /// Accepted for OCI CLI compatibility; terminal containers are refused.
        #[arg(long = "console-socket")]
        console_socket: Option<PathBuf>,
    },
    /// Start a created container.
    Start {
        /// Container ID.
        id: String,
    },
    /// Print an OCI state document.
    State {
        /// Container ID.
        id: String,
    },
    /// Send a signal to the container's init process.
    Kill {
        /// Container ID.
        id: String,

        /// Signal name (`SIGTERM`, `TERM`) or number.
        #[arg(default_value = "SIGTERM")]
        signal: String,
    },
    /// Delete a stopped container.
    Delete {
        /// Container ID.
        id: String,

        /// Kill the container if it is still running.
        #[arg(short, long)]
        force: bool,
    },
    /// Print the OCI features supported by this runtime.
    Features,
}

fn main() {
    if let Err(error) = try_main() {
        eprintln!("vessel-oci: {error:#}");
        process::exit(1);
    }
}

fn try_main() -> Result<()> {
    let cli = Cli::parse();
    ensure_root(&cli.root)?;

    match cli.command {
        Command::Create {
            id,
            bundle,
            pid_file,
            console_socket,
        } => {
            if console_socket.is_some() {
                bail!("console sockets are not supported; terminal containers are refused");
            }
            create(&cli.root, &bundle, &id, pid_file.as_deref())?;
        }
        Command::Start { id } => start(&cli.root, &id)?,
        Command::State { id } => state_cmd(&cli.root, &id)?,
        Command::Kill { id, signal } => kill(&cli.root, &id, &signal)?,
        Command::Delete { id, force } => delete(&cli.root, &id, force)?,
        Command::Features => features()?,
    }
    Ok(())
}

fn ensure_root(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir_all(root)
        .with_context(|| format!("cannot create OCI root {}", root.display()))?;
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot secure OCI root {}", root.display()))?;
    Ok(())
}

fn create(root: &Path, bundle: &Path, id: &str, pid_file: Option<&Path>) -> Result<()> {
    let paths = state::StatePaths::new(root, id)?;
    if paths.exists() {
        bail!("container {id} already exists");
    }

    let prepared = convert::prepare(bundle, id, paths.dir())?;
    paths.create()?;

    if let Err(error) = create_inner(&paths, prepared, pid_file) {
        cleanup_failed_create(&paths, id);
        return Err(error);
    }
    Ok(())
}

fn create_inner(
    paths: &state::StatePaths,
    prepared: convert::Prepared,
    pid_file: Option<&Path>,
) -> Result<()> {
    state::mkfifo(&paths.start_fifo()).context("cannot create the start FIFO")?;
    state::mkfifo(&paths.gate_fifo()).context("cannot create the create gate FIFO")?;

    let cgroup = Cgroup::create(
        &prepared.cgroup_id,
        &prepared.limits,
        prepared.spec.rootless,
    )
    .context("cannot create the container cgroup")?;
    let has_process = prepared.has_process;

    let mut spec = prepared.spec;
    spec.cgroup_path = Some(cgroup.path().to_path_buf());

    let mut handle = match vessel_runtime::spawn(&spec) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = cgroup.remove();
            return Err(error.into());
        }
    };

    // 1. Wait until PID 1 exists. createRuntime hooks receive this PID.
    let init_pid = match handle.wait_pid() {
        Ok(pid) => pid,
        Err(error) => {
            abort_created(handle, &cgroup);
            return Err(error.into());
        }
    };

    // 2. PID 1 is blocked at the create gate before createContainer hooks and
    //    before pivot_root, which is exactly where createRuntime hooks belong.
    if let Err(error) = handle.wait_created() {
        abort_created(handle, &cgroup);
        return Err(error.into());
    }

    let state_json = state::OciState {
        oci_version: prepared.oci_version.clone(),
        id: paths.id().to_string(),
        status: state::STATUS_CREATED.to_string(),
        pid: Some(init_pid),
        bundle: prepared.bundle.clone(),
        annotations: prepared.annotations.clone(),
    };
    if let Err(error) = hooks::run_host_hooks_with_state(
        prepared.hooks.create_runtime().as_ref(),
        &prepared.bundle,
        &state_json.to_json()?,
    ) {
        abort_created(handle, &cgroup);
        return Err(error);
    }

    // 3. Release the gate. PID 1 now runs createContainer hooks, switches root,
    //    applies mounts and security, then pauses on the start FIFO.
    let gate = paths.gate_fifo();
    let mut gate_file = std::fs::OpenOptions::new()
        .write(true)
        .open(&gate)
        .with_context(|| format!("cannot open the create gate {}", gate.display()))?;
    gate_file
        .write_all(b"\n")
        .with_context(|| format!("cannot write the create gate {}", gate.display()))?;
    drop(gate_file);

    if let Err(error) = handle.wait_payload_ready() {
        abort_created(handle, &cgroup);
        return Err(error.into());
    }
    spec.bind_source_handles.clear();

    // 4. Record the created container. The setup child (the parent of PID 1)
    //    stays behind to reap the payload; the create command itself exits.
    let internal = state::InternalState {
        pid_start_time: runtime_process::start_time(init_pid),
        cgroup_id: prepared.cgroup_id,
        has_process,
    };
    paths.save_internal(&internal)?;
    paths.save_state(&state_json)?;

    if let Some(path) = pid_file {
        write_pid_file(path, init_pid)?;
    }
    Ok(())
}

fn abort_created(handle: vessel_runtime::ChildHandle, cgroup: &Cgroup) {
    // The setup child waits for PID 1. Killing it triggers PID 1's
    // parent-death signal, which tears down the whole container.
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(handle.pid()),
        nix::sys::signal::Signal::SIGKILL,
    );
    let _ = handle.wait();
    let _ = cgroup.remove();
}

fn cleanup_failed_create(paths: &state::StatePaths, id: &str) {
    let _ = paths.remove();
    let _ = cgroup::remove_by_id(&state::cgroup_name(id));
}

fn write_pid_file(path: &Path, pid: i32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create pid-file directory {}", parent.display()))?;
    }
    let temporary = path.with_extension(format!("tmp.{}", process::id()));
    // OCI callers parse the file as a bare integer; do not append a newline.
    std::fs::write(&temporary, pid.to_string())
        .with_context(|| format!("cannot write pid file {}", temporary.display()))?;
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot secure pid file {}", temporary.display()))?;
    std::fs::rename(&temporary, path)
        .with_context(|| format!("cannot install pid file {}", path.display()))?;
    Ok(())
}

fn start(root: &Path, id: &str) -> Result<()> {
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }
    let (mut oci_state, internal) = paths.load()?;
    if oci_state.status != state::STATUS_CREATED {
        bail!("container {id} is not in the created state");
    }

    // OCI allows `create` without `process`, but such a container has no
    // payload to start. Tear it down so callers waiting for `stopped` make
    // progress, then report the start failure.
    if !internal.has_process {
        if let Some(pid) = oci_state
            .pid
            .filter(|pid| runtime_process::is_same_process(*pid, internal.pid_start_time))
        {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            );
            for _ in 0..100 {
                if !runtime_process::is_same_process(pid, internal.pid_start_time) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        oci_state.status = state::STATUS_STOPPED.to_string();
        oci_state.pid = None;
        paths.save_state(&oci_state)?;
        bail!("container {id} has no process configured");
    }

    let pid = oci_state
        .pid
        .filter(|pid| runtime_process::is_same_process(*pid, internal.pid_start_time))
        .with_context(|| format!("container {id} is not running"))?;

    // prestart is deprecated in favour of createRuntime, but OCI 1.0 callers
    // still use it. It runs at `start`, in the runtime namespace, before the
    // user process is released.
    if let Ok(Some(hook_set)) = load_hooks(&oci_state.bundle) {
        #[allow(deprecated)]
        let prestart = hook_set.prestart();
        hooks::run_host_hooks_with_state(
            prestart.as_ref(),
            &oci_state.bundle,
            &oci_state.to_json()?,
        )?;
    }

    let start_fifo = paths.start_fifo();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&start_fifo)
        .with_context(|| format!("cannot open start FIFO {}", start_fifo.display()))?;
    file.write_all(b"\n")
        .with_context(|| format!("cannot start container {id}"))?;
    drop(file);

    oci_state.status = state::STATUS_RUNNING.to_string();
    paths.save_state(&oci_state)?;

    // poststart hooks run after the user process has been started. Hook errors
    // are reported but do not undo the already-started container.
    if let Ok(Some(hook_set)) = load_hooks(&oci_state.bundle) {
        hooks::run_host_hooks_best_effort(
            hook_set.poststart().as_ref(),
            &oci_state.bundle,
            &oci_state.to_json()?,
        );
    }
    let _ = pid;
    Ok(())
}

fn state_cmd(root: &Path, id: &str) -> Result<()> {
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }
    let (mut oci_state, internal) = paths.load()?;

    let alive = oci_state
        .pid
        .map(|pid| runtime_process::is_same_process(pid, internal.pid_start_time))
        .unwrap_or(false);
    if !alive
        && (oci_state.status == state::STATUS_CREATED || oci_state.status == state::STATUS_RUNNING)
    {
        oci_state.status = state::STATUS_STOPPED.to_string();
        let _ = paths.save_state(&oci_state);
    }

    println!("{}", oci_state.to_json()?);
    Ok(())
}

fn kill(root: &Path, id: &str, signal: &str) -> Result<()> {
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }
    let (oci_state, internal) = paths.load()?;

    let pid = oci_state
        .pid
        .filter(|pid| runtime_process::is_same_process(*pid, internal.pid_start_time))
        .with_context(|| format!("container {id} is not running"))?;
    let signal = parse_signal(signal)?;

    // SAFETY: kill(2) takes integer arguments only.
    let result = unsafe { libc::kill(pid, signal) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            bail!("container {id} is not running");
        }
        return Err(error).with_context(|| format!("cannot signal container {id}"));
    }
    Ok(())
}

fn parse_signal(value: &str) -> Result<libc::c_int> {
    if let Ok(number) = value.parse::<libc::c_int>() {
        return Ok(number);
    }
    let name = value
        .strip_prefix("SIG")
        .or_else(|| value.strip_prefix("sig"))
        .unwrap_or(value)
        .to_ascii_uppercase();
    let signal = match name.as_str() {
        "HUP" => libc::SIGHUP,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "ILL" => libc::SIGILL,
        "TRAP" => libc::SIGTRAP,
        "ABRT" | "IOT" => libc::SIGABRT,
        "BUS" => libc::SIGBUS,
        "FPE" => libc::SIGFPE,
        "KILL" => libc::SIGKILL,
        "USR1" => libc::SIGUSR1,
        "SEGV" => libc::SIGSEGV,
        "USR2" => libc::SIGUSR2,
        "PIPE" => libc::SIGPIPE,
        "ALRM" => libc::SIGALRM,
        "TERM" => libc::SIGTERM,
        "CHLD" | "CLD" => libc::SIGCHLD,
        "CONT" => libc::SIGCONT,
        "STOP" => libc::SIGSTOP,
        "TSTP" => libc::SIGTSTP,
        "TTIN" => libc::SIGTTIN,
        "TTOU" => libc::SIGTTOU,
        "URG" => libc::SIGURG,
        "XCPU" => libc::SIGXCPU,
        "XFSZ" => libc::SIGXFSZ,
        "VTALRM" => libc::SIGVTALRM,
        "PROF" => libc::SIGPROF,
        "WINCH" => libc::SIGWINCH,
        "IO" | "POLL" => libc::SIGIO,
        "PWR" => libc::SIGPWR,
        "SYS" => libc::SIGSYS,
        other => bail!("unknown signal {other:?}"),
    };
    Ok(signal)
}

fn delete(root: &Path, id: &str, force: bool) -> Result<()> {
    let paths = state::StatePaths::new(root, id)?;
    if !paths.exists() {
        bail!("container {id} does not exist");
    }
    let (oci_state, internal) = paths.load()?;

    let alive = oci_state
        .pid
        .map(|pid| runtime_process::is_same_process(pid, internal.pid_start_time))
        .unwrap_or(false);
    if alive {
        if !force {
            bail!("container {id} is still running; use --force to delete it");
        }
        let pid = oci_state.pid.expect("alive implies a PID");
        // SAFETY: kill(2) takes integer arguments only.
        let result = unsafe { libc::kill(pid, libc::SIGKILL) };
        if result != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("cannot kill container {id}"));
        }
        wait_until_gone(pid, internal.pid_start_time)?;
    }

    // poststop hooks run after the container is gone. A missing bundle must not
    // prevent cleanup, but hook failures are reported before deletion so the
    // caller can see them.
    if let Ok(Some(hook_set)) = load_hooks(&oci_state.bundle) {
        let stopped = state::OciState {
            status: state::STATUS_STOPPED.to_string(),
            ..oci_state
        };
        hooks::run_host_hooks_best_effort(
            hook_set.poststop().as_ref(),
            &stopped.bundle,
            &stopped.to_json()?,
        );
    }

    if let Err(error) = cgroup::remove_by_id(&internal.cgroup_id) {
        tracing::warn!(id, %error, "cannot remove container cgroup");
    }
    paths.remove()
}

fn wait_until_gone(pid: i32, start_time: Option<u64>) -> Result<()> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    while Instant::now() < deadline {
        if !runtime_process::is_same_process(pid, start_time) {
            return Ok(());
        }
        std::thread::sleep(STOP_POLL);
    }
    bail!("container process {pid} did not exit after SIGKILL")
}

fn load_hooks(bundle: &Path) -> Result<Option<oci_spec::runtime::Hooks>> {
    let config = bundle.join("config.json");
    let spec = oci_spec::runtime::Spec::load(&config)
        .with_context(|| format!("cannot load {}", config.display()))?;
    Ok(spec.hooks().clone())
}

fn features() -> Result<()> {
    let namespaces = vec![
        oci_spec::runtime::LinuxNamespaceType::Pid,
        oci_spec::runtime::LinuxNamespaceType::Mount,
        oci_spec::runtime::LinuxNamespaceType::Uts,
        oci_spec::runtime::LinuxNamespaceType::Ipc,
        oci_spec::runtime::LinuxNamespaceType::Network,
        oci_spec::runtime::LinuxNamespaceType::Cgroup,
        oci_spec::runtime::LinuxNamespaceType::Time,
    ];
    let capabilities = vessel_core::caps::ALL_CAPABILITIES
        .iter()
        .map(|(name, _)| format!("CAP_{name}"))
        .collect::<Vec<_>>();
    let hooks = vec![
        "prestart".to_string(),
        "createRuntime".to_string(),
        "createContainer".to_string(),
        "startContainer".to_string(),
        "poststart".to_string(),
        "poststop".to_string(),
    ];
    let mount_options = vec![
        "bind".to_string(),
        "rbind".to_string(),
        "ro".to_string(),
        "rw".to_string(),
        "nosuid".to_string(),
        "nodev".to_string(),
        "noexec".to_string(),
        "private".to_string(),
        "rprivate".to_string(),
        "shared".to_string(),
        "rshared".to_string(),
        "slave".to_string(),
        "rslave".to_string(),
        "unbindable".to_string(),
        "runbindable".to_string(),
    ];

    let features = FeaturesBuilder::default()
        .oci_version_min(state::OCI_VERSION_MIN)
        .oci_version_max(state::OCI_VERSION_MAX)
        .hooks(hooks)
        .mount_options(mount_options)
        .linux(
            oci_spec::runtime::LinuxFeatureBuilder::default()
                .namespaces(namespaces)
                .capabilities(capabilities)
                .cgroup(
                    oci_spec::runtime::CgroupBuilder::default()
                        .v2(true)
                        .build()?,
                )
                .seccomp(
                    oci_spec::runtime::SeccompBuilder::default()
                        .enabled(true)
                        .build()?,
                )
                .build()?,
        )
        .build()?;

    println!("{}", serde_json::to_string_pretty(&features)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_and_numeric_signals() {
        assert_eq!(parse_signal("SIGTERM").unwrap(), libc::SIGTERM);
        assert_eq!(parse_signal("kill").unwrap(), libc::SIGKILL);
        assert_eq!(parse_signal("9").unwrap(), libc::SIGKILL);
        assert!(parse_signal("NOPE").is_err());
    }
}
