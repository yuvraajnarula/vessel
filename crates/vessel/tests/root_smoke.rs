//! Root-only integration tests.
//!
//! Mark tests with `#[ignore = "..."]` and run them with `make test-root`.
//! The root suite must use the isolated state root from `VESSEL_ROOT`; never
//! read or write `/var/lib/vessel` from a test.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

const WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(20);

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn test_root() -> PathBuf {
    PathBuf::from(
        std::env::var("VESSEL_ROOT")
            .expect("make test-root must set VESSEL_ROOT to an isolated directory"),
    )
}

fn require_alpine() {
    let rootfs = test_root().join("images/alpine/rootfs");
    assert!(
        rootfs.is_dir(),
        "missing test image at {}; prepare it with: mkdir -p {}/images && cp -a ~/.vessel/images/alpine {}/images/",
        rootfs.display(),
        test_root().display(),
        test_root().display()
    );
}

fn vessel(args: &[&str]) -> Output {
    require_alpine();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vessel"));
    command.args(args);
    command.env("VESSEL_LOG", "error");
    command.output().expect("failed to run vessel")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn root_suite_uses_isolated_state() {
    let root = test_root();
    assert_ne!(
        root,
        PathBuf::from("/var/lib/vessel"),
        "root tests must not use real state"
    );
    assert!(
        root.to_string_lossy().contains("test"),
        "VESSEL_ROOT should point at a test directory, got {}",
        root.display()
    );
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn container_exit_code_is_propagated() {
    let output = vessel(&["run", "alpine", "/bin/sh", "-c", "exit 7"]);
    assert_eq!(output.status.code(), Some(7), "stderr: {}", stderr(&output));
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn missing_command_exits_127() {
    let output = vessel(&["run", "alpine", "/does-not-exist"]);
    assert_eq!(
        output.status.code(),
        Some(127),
        "stderr: {}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("E_RUNTIME_SETUP"));
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn invalid_image_exits_125() {
    let output = vessel(&["run", "../../etc"]);
    assert_eq!(
        output.status.code(),
        Some(125),
        "stderr: {}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("E_INVALID_ARGUMENT"));
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn payload_is_pid_2_and_forks_work() {
    let output = vessel(&[
        "run",
        "alpine",
        "/bin/sh",
        "-c",
        "echo self=$$; ls / >/dev/null && echo forks-work",
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("self=2"), "payload was not PID 2: {text}");
    assert!(text.contains("forks-work"), "forks failed: {text}");
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn no_init_makes_payload_pid_1() {
    let output = vessel(&[
        "run",
        "--no-init",
        "alpine",
        "/bin/sh",
        "-c",
        "echo self=$$",
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("self=1"));
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn hostname_defaults_to_short_id_and_can_be_overridden() {
    let output = vessel(&["run", "alpine", "hostname"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let container_hostname = stdout(&output).trim().to_string();
    assert_eq!(container_hostname.len(), 12);
    assert!(container_hostname.chars().all(|c| c.is_ascii_hexdigit()));

    let output = vessel(&["run", "--hostname", "my-box", "alpine", "hostname"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output).trim(), "my-box");
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn host_environment_is_not_inherited() {
    require_alpine();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vessel"));
    command.args(["run", "alpine", "/bin/sh", "-c", "env"]);
    command.env("VESSEL_LOG", "error");
    command.env("FOO", "bar");
    command.env("SECRET_TOKEN", "hunter2");
    let output = command.output().expect("failed to run vessel");
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(!text.contains("FOO=bar"), "FOO leaked: {text}");
    assert!(!text.contains("hunter2"), "SECRET_TOKEN leaked: {text}");
    assert!(text.contains("HOME=/root"));
    assert!(text.contains("HOSTNAME="));
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn dev_is_minimal() {
    let output = vessel(&["run", "alpine", "ls", "/dev"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    for expected in [
        "null", "zero", "full", "random", "urandom", "tty", "pts", "shm", "ptmx", "stdin",
        "stdout", "stderr", "fd",
    ] {
        assert!(
            text.split_whitespace().any(|name| name == expected),
            "missing /dev/{expected}: {text}"
        );
    }
    for forbidden in ["sda", "sdb", "mem", "kmsg"] {
        assert!(
            !text.split_whitespace().any(|name| name == forbidden),
            "host device /dev/{forbidden} leaked: {text}"
        );
    }
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn only_stdio_fds_survive() {
    let output = vessel(&["run", "alpine", "ls", "/proc/self/fd"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let fds: Vec<u32> = stdout(&output)
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect();
    assert!(fds.contains(&0) && fds.contains(&1) && fds.contains(&2));
    assert!(
        fds.iter().all(|fd| *fd <= 3),
        "leaked file descriptors: {fds:?}"
    );
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn killed_child_does_not_leave_a_zombie() {
    let output = vessel(&[
        "run",
        "alpine",
        "/bin/sh",
        "-c",
        "sleep 100 & kill -9 $!; wait; echo ok",
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("ok"));
}

fn unique_name(prefix: &str) -> String {
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{counter}", std::process::id())
}

fn spawn_vessel(args: &[&str]) -> Child {
    require_alpine();
    Command::new(env!("CARGO_BIN_EXE_vessel"))
        .args(args)
        .env("VESSEL_LOG", "error")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn vessel")
}

fn parse_json(output: &Output, what: &str) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{what} did not emit JSON: {error}\nstdout: {}\nstderr: {}",
            stdout(output),
            stderr(output)
        )
    })
}

/// A background `vessel run` plus a best-effort cleanup when a test fails.
struct Run {
    name: String,
    child: Option<Child>,
}

impl Run {
    fn start(name: &str, args: &[&str]) -> Self {
        Run {
            name: name.to_string(),
            child: Some(spawn_vessel(args)),
        }
    }

    fn cli_pid(&self) -> i32 {
        self.child.as_ref().expect("run is still active").id() as i32
    }

    /// Reaps the CLI after an expected kill or exit. Returns its status.
    fn reap(&mut self) -> std::process::ExitStatus {
        self.child
            .take()
            .expect("run is still active")
            .wait()
            .expect("failed to wait for vessel")
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // Ignore "not found": the test may already have removed the container.
        let _ = vessel(&["rm", "-f", &self.name]);
    }
}

fn wait_for_state(name: &str, wanted: &str) -> Value {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let mut last;
    loop {
        let output = vessel(&["inspect", name, "--json"]);
        if output.status.success() {
            let container = parse_json(&output, "inspect");
            if container["state"]["status"] == wanted {
                return container;
            }
            last = container["state"]["status"]
                .as_str()
                .unwrap_or("<missing>")
                .to_string();
        } else {
            last = format!(
                "rc={} stderr={}",
                output.status.code().unwrap_or(-1),
                stderr(&output)
            );
        }
        assert!(
            Instant::now() < deadline,
            "container {name} did not reach {wanted}; last: {last}"
        );
        sleep(POLL_INTERVAL);
    }
}

fn ps_entry(name: &str) -> Option<Value> {
    let output = vessel(&["ps", "-a", "--json"]);
    assert!(
        output.status.success(),
        "ps -a --json failed: {}",
        stderr(&output)
    );
    let entries = parse_json(&output, "ps");
    entries
        .as_array()
        .expect("ps output is an array")
        .iter()
        .find(|entry| entry["name"] == name)
        .cloned()
}

fn wait_for_ps_status(name: &str, wanted: &str) -> Value {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        if let Some(entry) = ps_entry(name) {
            if entry["status"] == wanted {
                return entry;
            }
        }
        assert!(
            Instant::now() < deadline,
            "container {name} did not reach ps status {wanted}"
        );
        sleep(POLL_INTERVAL);
    }
}

fn cgroup_dir(id: &str) -> PathBuf {
    Path::new("/sys/fs/cgroup/vessel").join(id)
}

fn wait_for_cgroup_gone(id: &str) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while cgroup_dir(id).exists() {
        assert!(
            Instant::now() < deadline,
            "cgroup {} was not removed",
            cgroup_dir(id).display()
        );
        sleep(POLL_INTERVAL);
    }
}

fn read_cgroup(id: &str, file: &str) -> String {
    let path = cgroup_dir(id).join(file);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
        .trim()
        .to_string()
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn named_container_is_visible_conflicts_and_can_be_removed() {
    let name = unique_name("named");
    let mut run = Run::start(&name, &["run", "--name", &name, "alpine", "sleep", "300"]);
    let container = wait_for_state(&name, "running");
    let id = container["id"]
        .as_str()
        .expect("id is a string")
        .to_string();
    assert_eq!(id.len(), 64);

    let entry = ps_entry(&name).expect("named container must appear in ps -a");
    assert_eq!(entry["id"], id.as_str());
    assert_eq!(entry["status"], "running");

    let running_only = vessel(&["ps", "--json"]);
    assert!(
        running_only.status.success(),
        "stderr: {}",
        stderr(&running_only)
    );
    let running_entries = parse_json(&running_only, "ps");
    assert!(
        running_entries
            .as_array()
            .expect("ps output is an array")
            .iter()
            .all(|entry| entry["status"] == "running"),
        "ps without -a returned a stopped container: {running_entries}"
    );

    let inspect = vessel(&["inspect", &name, "--json"]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    let inspected = parse_json(&inspect, "inspect");
    assert_eq!(inspected["name"], name.as_str());
    assert!(
        inspected["state"]["pid"].as_i64().unwrap_or(0) > 0,
        "running container has no pid: {inspected}"
    );

    let conflict = vessel(&["run", "--name", &name, "alpine", "true"]);
    assert_eq!(conflict.status.code(), Some(125));
    assert!(
        stderr(&conflict).contains("E_CONTAINER_NAME_CONFLICT"),
        "stderr: {}",
        stderr(&conflict)
    );

    let refused = vessel(&["rm", &name]);
    assert_eq!(refused.status.code(), Some(125));
    assert!(
        stderr(&refused).contains("E_INVALID_ARGUMENT"),
        "stderr: {}",
        stderr(&refused)
    );

    let removed = vessel(&["rm", "-f", &name]);
    assert!(removed.status.success(), "stderr: {}", stderr(&removed));
    assert_eq!(run.reap().code(), Some(137));
    wait_for_cgroup_gone(&id);
    assert!(ps_entry(&name).is_none(), "removed container still in ps");
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn cgroup_limits_are_applied_and_cleaned_up() {
    let name = unique_name("limits");
    let mut run = Run::start(
        &name,
        &[
            "run",
            "--name",
            &name,
            "--memory",
            "32m",
            "--memory-swap",
            "64m",
            "--cpus",
            "0.5",
            "--pids-limit",
            "8",
            "alpine",
            "sleep",
            "300",
        ],
    );
    let container = wait_for_state(&name, "running");
    let id = container["id"]
        .as_str()
        .expect("id is a string")
        .to_string();

    assert_eq!(read_cgroup(&id, "memory.max"), "33554432");
    assert_eq!(read_cgroup(&id, "memory.swap.max"), "33554432");
    assert_eq!(read_cgroup(&id, "cpu.max"), "50000 100000");
    assert_eq!(read_cgroup(&id, "pids.max"), "8");
    assert_eq!(read_cgroup(&id, "memory.oom.group"), "1");
    assert_eq!(
        std::fs::read_to_string("/sys/fs/cgroup/vessel/cgroup.procs")
            .expect("read parent cgroup.procs")
            .trim(),
        "",
        "the parent cgroup must hold no processes"
    );

    let removed = vessel(&["rm", "-f", &name]);
    assert!(removed.status.success(), "stderr: {}", stderr(&removed));
    run.reap();
    wait_for_cgroup_gone(&id);

    // The suite runs single-threaded and every test cleans up after itself.
    let leftovers: Vec<_> = std::fs::read_dir("/sys/fs/cgroup/vessel")
        .expect("read vessel cgroup root")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name())
        .collect();
    assert!(
        leftovers.is_empty(),
        "container cgroups were left behind: {leftovers:?}"
    );
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn remove_on_exit_leaves_no_record() {
    let name = unique_name("autoremove");
    let output = vessel(&["run", "--rm", "--name", &name, "alpine", "true"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(
        ps_entry(&name).is_none(),
        "--rm container record survived exit"
    );
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn memory_limit_oom_kills_and_is_recorded() {
    let name = unique_name("oom");
    let output = vessel(&[
        "run",
        "--name",
        &name,
        "--memory",
        "32m",
        "alpine",
        "/bin/sh",
        "-c",
        "head -c 100m /dev/zero | tail > /dev/null",
    ]);
    assert_eq!(
        output.status.code(),
        Some(137),
        "expected an OOM kill; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );

    let inspect = vessel(&["inspect", &name, "--json"]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    let container = parse_json(&inspect, "inspect");
    assert_eq!(container["state"]["status"], "exited");
    assert_eq!(container["state"]["exit_code"], 137);
    assert_eq!(container["state"]["oom_killed"], true);
    assert_eq!(container["state"]["reason"], "oom");
    assert_eq!(container["config"]["limits"]["memory_max"], 33554432);
    assert_eq!(container["config"]["limits"]["memory_swap_max"], 0);

    let removed = vessel(&["rm", &name]);
    assert!(removed.status.success(), "stderr: {}", stderr(&removed));
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn pids_limit_blocks_forks_without_host_impact() {
    let name = unique_name("pids");
    let output = vessel(&[
        "run",
        "--name",
        &name,
        "--pids-limit",
        "5",
        "alpine",
        "/bin/sh",
        "-c",
        "for i in 1 2 3 4 5 6 7 8; do sleep 5 & done; wait; echo survived",
    ]);
    assert!(
        !output.status.success(),
        "fork storm unexpectedly succeeded: {}",
        stdout(&output)
    );
    assert_ne!(output.status.code(), Some(125), "run failed to start");
    assert!(
        stderr(&output).contains("can't fork"),
        "expected a fork failure report, got: {}",
        stderr(&output)
    );

    let inspect = vessel(&["inspect", &name, "--json"]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    let container = parse_json(&inspect, "inspect");
    assert_eq!(container["state"]["status"], "exited");
    assert_eq!(container["config"]["limits"]["pids_max"], 5);

    let removed = vessel(&["rm", &name]);
    assert!(removed.status.success(), "stderr: {}", stderr(&removed));
}

#[test]
#[ignore = "root-only suite; run via `make test-root`"]
fn killed_cli_is_reconciled_to_dead() {
    let name = unique_name("killed");
    let mut run = Run::start(&name, &["run", "--name", &name, "alpine", "sleep", "300"]);
    let container = wait_for_state(&name, "running");
    let id = container["id"]
        .as_str()
        .expect("id is a string")
        .to_string();

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(run.cli_pid()),
        nix::sys::signal::Signal::SIGKILL,
    )
    .expect("kill the vessel CLI");
    run.reap();

    let entry = wait_for_ps_status(&name, "dead");
    assert_eq!(entry["id"], id.as_str());
    assert_eq!(entry["reason"], "runtime_error");

    let inspect = vessel(&["inspect", &name, "--json"]);
    assert!(inspect.status.success(), "stderr: {}", stderr(&inspect));
    let container = parse_json(&inspect, "inspect");
    assert_eq!(container["state"]["status"], "dead");
    assert!(
        container["state"]["reason_detail"]
            .as_str()
            .unwrap_or_default()
            .contains("disappeared"),
        "missing reconciliation detail: {container}"
    );

    let state_path = test_root().join("containers").join(&id).join("state.json");
    let state: Value = serde_json::from_slice(
        &std::fs::read(&state_path).expect("read state.json after reconciliation"),
    )
    .expect("state.json must stay valid JSON");
    assert_eq!(state["status"], "dead");

    wait_for_cgroup_gone(&id);
    let removed = vessel(&["rm", &name]);
    assert!(removed.status.success(), "stderr: {}", stderr(&removed));
}
