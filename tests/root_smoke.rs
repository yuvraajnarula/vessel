//! Root-only integration tests.
//!
//! Mark tests with `#[ignore = "..."]` and run them with `make test-root`.
//! The root suite must use the isolated state root from `VESSEL_ROOT`; never
//! read or write `/var/lib/vessel` from a test.

use std::path::PathBuf;
use std::process::{Command, Output};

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
