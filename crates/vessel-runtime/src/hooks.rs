//! OCI lifecycle hook execution.
//!
//! Host hooks run from normal runtime code. Container hooks run from post-fork
//! code, so the same care applies as in `child.rs`: no `?`, `panic!`, `unwrap`
//! or `expect` in those paths.

use std::path::Path;
use std::process::{Child, Command};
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
    for hook in hooks {
        run_hook(hook, bundle)?;
    }
    Ok(())
}

/// Runs hooks from inside the container namespaces (still before or after
/// pivot_root depending on the hook phase).
pub fn run_child_hooks(hooks: &[HookSpec], cwd: &Path) -> Result<(), VesselError> {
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
            command.args(&hook.args);
        }
        command.current_dir(cwd);
        command.env_clear();
        for entry in &hook.env {
            if let Some((key, value)) = entry.split_once('=') {
                command.env(key, value);
            }
        }
        let mut child = hook_try!(
            format!("cannot start hook {}", hook.path.display()),
            command.spawn()
        );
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

fn run_hook(hook: &HookSpec, bundle: &Path) -> Result<(), VesselError> {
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
    let mut child = command.spawn().map_err(|error| {
        VesselError::RuntimeSetup(format!(
            "cannot start hook {}: {error}",
            hook.path.display()
        ))
    })?;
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
