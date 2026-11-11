//! OCI lifecycle hook execution.
//!
//! Host hooks run from normal runtime code. Container hooks run from post-fork
//! code, so the same care applies as in `child.rs`: no `?`, `panic!`, `unwrap`
//! or `expect` in those paths.

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use vessel_core::error::VesselError;

use crate::spec::HookSpec;

macro_rules! hook_try {
    ($label:expr, $expression:expr) => {
        match $expression {
            Ok(value) => value,
            Err(error) => return Err(VesselError::RuntimeSetup(format!("{}: {error}", $label))),
        }
    };
}

/// Runs hooks from the runtime's (host) namespaces.
pub fn run_host_hooks(hooks: &[HookSpec], bundle: &Path) -> Result<(), VesselError> {
    run_host_hooks_with_state(hooks, bundle, None)
}

/// Runs host hooks, passing an OCI state document on stdin.
pub fn run_host_hooks_with_state(
    hooks: &[HookSpec],
    bundle: &Path,
    state: Option<&str>,
) -> Result<(), VesselError> {
    for hook in hooks {
        run_hook(hook, bundle, state)?;
    }
    Ok(())
}

/// Runs hooks from inside the container namespaces (still before or after
/// pivot_root depending on the hook phase).
pub fn run_child_hooks(hooks: &[HookSpec], cwd: &Path) -> Result<(), VesselError> {
    run_child_hooks_with_state(hooks, cwd, None)
}

/// Runs container-namespace hooks, passing an OCI state document on stdin.
pub fn run_child_hooks_with_state(
    hooks: &[HookSpec],
    cwd: &Path,
    state: Option<&str>,
) -> Result<(), VesselError> {
    for hook in hooks {
        if !hook.path.is_absolute() {
            return Err(VesselError::RuntimeSetup(format!(
                "hook path {} is not absolute",
                hook.path.display()
            )));
        }
        let mut command = Command::new(&hook.path);
        if hook.args.is_empty() {
            command.arg(&hook.path);
        } else {
            // OCI hook args include argv[0]; Command::new already uses the
            // path as argv[0], so replace it instead of appending a duplicate.
            use std::os::unix::process::CommandExt;
            command.arg0(&hook.args[0]);
            command.args(&hook.args[1..]);
        }
        command.current_dir(cwd);
        command.env_clear();
        for entry in &hook.env {
            if let Some((key, value)) = entry.split_once('=') {
                command.env(key, value);
            }
        }
        command.stdin(Stdio::piped());
        let mut child = hook_try!(
            format!("cannot start hook {}", hook.path.display()),
            command.spawn()
        );
        if let Some(state) = state {
            if let Some(mut stdin) = child.stdin.take() {
                hook_try!(
                    format!("cannot write state to hook {}", hook.path.display()),
                    stdin.write_all(state.as_bytes())
                );
            }
        }
        let status = hook_try!(
            format!("cannot wait for hook {}", hook.path.display()),
            wait_with_timeout(&mut child, hook.timeout_seconds)
        );
        if !status.success() {
            return Err(VesselError::RuntimeSetup(format!(
                "hook {} exited with {}",
                hook.path.display(),
                status
                    .code()
                    .map(|code| format!("code {code}"))
                    .unwrap_or_else(|| "a signal".into())
            )));
        }
    }
    Ok(())
}

fn run_hook(hook: &HookSpec, bundle: &Path, state: Option<&str>) -> Result<(), VesselError> {
    if !hook.path.is_absolute() {
        return Err(VesselError::RuntimeSetup(format!(
            "hook path {} is not absolute",
            hook.path.display()
        )));
    }
    let mut command = Command::new(&hook.path);
    if hook.args.is_empty() {
        command.arg(&hook.path);
    } else {
        command.args(&hook.args);
    }
    command.current_dir(bundle);
    command.env_clear();
    for entry in &hook.env {
        if let Some((key, value)) = entry.split_once('=') {
            command.env(key, value);
        }
    }
    command.stdin(Stdio::piped());
    let mut child = command.spawn().map_err(|error| {
        VesselError::RuntimeSetup(format!(
            "cannot start hook {}: {error}",
            hook.path.display()
        ))
    })?;
    if let Some(state) = state {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(state.as_bytes()).map_err(|error| {
                VesselError::RuntimeSetup(format!(
                    "cannot write state to hook {}: {error}",
                    hook.path.display()
                ))
            })?;
        }
    }
    let status = wait_with_timeout(&mut child, hook.timeout_seconds)?;
    if !status.success() {
        return Err(VesselError::RuntimeSetup(format!(
            "hook {} exited with {}",
            hook.path.display(),
            status
                .code()
                .map(|code| format!("code {code}"))
                .unwrap_or_else(|| "a signal".into())
        )));
    }
    Ok(())
}

fn wait_with_timeout(
    child: &mut Child,
    timeout_seconds: Option<u64>,
) -> Result<std::process::ExitStatus, VesselError> {
    let Some(seconds) = timeout_seconds.filter(|seconds| *seconds > 0) else {
        return child
            .wait()
            .map_err(|error| VesselError::RuntimeSetup(format!("hook wait failed: {error}")));
    };
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(VesselError::RuntimeSetup(format!(
                        "hook did not finish within {seconds}s"
                    )));
                }
                sleep(Duration::from_millis(10));
            }
            Err(error) => {
                return Err(VesselError::RuntimeSetup(format!(
                    "hook wait failed: {error}"
                )))
            }
        }
    }
}
