//! OCI lifecycle hook execution for the vessel-oci runtime.
//!
//! Host hooks (createRuntime, poststart, poststop) run from the CLI process.
//! Container hooks (createContainer, startContainer) are defined in the spec
//! but executed by the container process itself.

use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use crate::convert::hook_specs;
use oci_spec::runtime::Hook;
use vessel_runtime::spec::HookSpec;

/// Run host hooks (createRuntime, poststart, poststop) with optional state on stdin.
pub fn run_host_hooks_with_state(
    hooks: Option<&Vec<Hook>>,
    bundle: &std::path::Path,
    state: &str,
) -> Result<()> {
    let specs = hook_specs(hooks);
    for spec in &specs {
        run_hook(spec, bundle, state)?;
    }
    Ok(())
}

fn run_hook(spec: &HookSpec, bundle: &std::path::Path, state: &str) -> Result<()> {
    if !spec.path.is_absolute() {
        anyhow::bail!("hook path {} is not absolute", spec.path.display());
    }

    let mut command = Command::new(&spec.path);
    if spec.args.is_empty() {
        command.arg(&spec.path);
    } else {
        command.args(&spec.args);
    }
    command.current_dir(bundle);
    command.env_clear();
    for entry in &spec.env {
        if let Some((key, value)) = entry.split_once('=') {
            command.env(key, value);
        }
    }
    command.stdin(Stdio::piped());

    let mut child = command
        .spawn()
        .with_context(|| format!("cannot start hook {}", spec.path.display()))?;

    if !state.is_empty() {
        if let Some(mut stdin) = child.stdin.take() {
            std::io::Write::write_all(&mut stdin, state.as_bytes())
                .with_context(|| format!("cannot write state to hook {}", spec.path.display()))?;
        }
    }

    let timeout = spec.timeout_seconds.unwrap_or(30);
    let status = if timeout > 0 {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        anyhow::bail!(
                            "hook {} did not finish within {timeout}s",
                            spec.path.display()
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => anyhow::bail!("hook wait failed: {error}"),
            }
        }
    } else {
        child.wait()?
    };

    if !status.success() {
        anyhow::bail!(
            "hook {} exited with {}",
            spec.path.display(),
            status
                .code()
                .map(|c| format!("code {c}"))
                .unwrap_or_else(|| "a signal".into())
        );
    }

    Ok(())
}
