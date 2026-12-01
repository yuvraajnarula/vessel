use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use serde::{Deserialize, Serialize};
use vessel_core::error::VesselError;
use vessel_core::id::is_full_id;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerState {
    pub status: String,
    #[serde(default)]
    pub pid: Option<i32>,
    #[serde(default)]
    pub bundle: Option<PathBuf>,
}

pub struct HandlerExec {
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub stdio: Option<HandlerExecStdio>,
}

pub struct HandlerExecStdio {
    pub stdin: Option<OwnedFd>,
    pub stdout: OwnedFd,
    pub stderr: OwnedFd,
}

pub trait HandlerExecProcess {
    fn try_wait(&mut self) -> Result<Option<i32>, VesselError>;
}

pub trait RuntimeHandler {
    fn create(&self, id: &str, bundle: &Path) -> Result<(), VesselError>;
    fn start(&self, id: &str) -> Result<(), VesselError>;
    fn exec(
        &self,
        id: &str,
        process: HandlerExec,
    ) -> Result<Box<dyn HandlerExecProcess>, VesselError>;
    fn kill(&self, id: &str, signal: &str) -> Result<(), VesselError>;
    fn delete(&self, id: &str) -> Result<(), VesselError>;
    fn state(&self, id: &str) -> Result<HandlerState, VesselError>;
}

pub struct OciRuntimeHandler {
    binary: PathBuf,
    root: PathBuf,
}

struct OciExecProcess {
    child: Child,
}

impl HandlerExecProcess for OciExecProcess {
    fn try_wait(&mut self) -> Result<Option<i32>, VesselError> {
        self.child
            .try_wait()
            .map(|status| status.map(|status| status.code().unwrap_or(128)))
            .map_err(|error| {
                VesselError::RuntimeSetup(format!("cannot wait for OCI exec process: {error}"))
            })
    }
}

impl OciRuntimeHandler {
    pub fn new(binary: PathBuf, root: PathBuf) -> Result<Self, VesselError> {
        if !binary.is_absolute() || !root.is_absolute() {
            return Err(VesselError::InvalidArgument(format!(
                "OCI runtime binary and state root paths must be absolute: {} and {}",
                binary.display(),
                root.display()
            )));
        }
        Ok(Self { binary, root })
    }

    fn run(&self, id: &str, operation: &str, args: &[String]) -> Result<Output, VesselError> {
        validate_id(id)?;
        let output = Command::new(&self.binary)
            .arg("--root")
            .arg(&self.root)
            .arg(operation)
            .args(args)
            .arg(id)
            .output()
            .map_err(|error| {
                VesselError::RuntimeSetup(format!(
                    "cannot execute OCI runtime {} for {operation}: {error}",
                    self.binary.display()
                ))
            })?;
        if !output.status.success() {
            return Err(VesselError::RuntimeSetup(format!(
                "OCI runtime {} {operation} failed for {id}: {}",
                self.binary.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(output)
    }
}

impl RuntimeHandler for OciRuntimeHandler {
    fn create(&self, id: &str, bundle: &Path) -> Result<(), VesselError> {
        if !bundle.is_absolute() {
            return Err(VesselError::InvalidArgument(format!(
                "OCI bundle path must be absolute: {}",
                bundle.display()
            )));
        }
        let args = vec![
            "--bundle".to_string(),
            bundle.to_string_lossy().into_owned(),
        ];
        self.run(id, "create", &args)?;
        Ok(())
    }

    fn start(&self, id: &str) -> Result<(), VesselError> {
        self.run(id, "start", &[])?;
        Ok(())
    }

    fn exec(
        &self,
        id: &str,
        process: HandlerExec,
    ) -> Result<Box<dyn HandlerExecProcess>, VesselError> {
        validate_id(id)?;
        if process.argv.is_empty() {
            return Err(VesselError::InvalidArgument(
                "OCI exec command cannot be empty".into(),
            ));
        }
        if process.cwd.as_ref().is_some_and(|cwd| !cwd.is_absolute()) {
            return Err(VesselError::InvalidArgument(
                "OCI exec working directory must be absolute".into(),
            ));
        }
        for entry in &process.env {
            if !entry
                .split_once('=')
                .is_some_and(|(key, _)| !key.is_empty() && !key.contains('\0'))
            {
                return Err(VesselError::InvalidArgument(
                    "OCI exec environment entries must be KEY=VALUE".into(),
                ));
            }
        }
        let stdio = process.stdio.ok_or_else(|| {
            VesselError::InvalidArgument("OCI exec requires shim-owned stdio descriptors".into())
        })?;
        let mut command = Command::new(&self.binary);
        command.arg("--root").arg(&self.root).arg("exec");
        command.stdin(stdio.stdin.map(Stdio::from).unwrap_or_else(Stdio::null));
        command.stdout(Stdio::from(stdio.stdout));
        command.stderr(Stdio::from(stdio.stderr));
        if let Some(cwd) = &process.cwd {
            command.arg("--cwd").arg(cwd);
        }
        for entry in &process.env {
            command.arg("--env").arg(entry);
        }
        let child = command
            .arg(id)
            .args(&process.argv)
            .spawn()
            .map_err(|error| {
                VesselError::RuntimeSetup(format!(
                    "cannot execute OCI runtime {} for exec: {error}",
                    self.binary.display()
                ))
            })?;
        Ok(Box::new(OciExecProcess { child }))
    }

    fn kill(&self, id: &str, signal: &str) -> Result<(), VesselError> {
        if signal.is_empty() || !signal.chars().all(|char| char.is_ascii_alphanumeric()) {
            return Err(VesselError::InvalidArgument(
                "OCI runtime signal must be a non-empty token".into(),
            ));
        }
        validate_id(id)?;
        let output = Command::new(&self.binary)
            .arg("--root")
            .arg(&self.root)
            .arg("kill")
            .arg(id)
            .arg(signal)
            .output()
            .map_err(|error| {
                VesselError::RuntimeSetup(format!(
                    "cannot execute OCI runtime {} for kill: {error}",
                    self.binary.display()
                ))
            })?;
        if !output.status.success() {
            return Err(VesselError::RuntimeSetup(format!(
                "OCI runtime {} kill failed for {id}: {}",
                self.binary.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    fn delete(&self, id: &str) -> Result<(), VesselError> {
        self.run(id, "delete", &[])?;
        Ok(())
    }

    fn state(&self, id: &str) -> Result<HandlerState, VesselError> {
        let output = self.run(id, "state", &[])?;
        serde_json::from_slice(&output.stdout).map_err(|error| {
            VesselError::RuntimeSetup(format!(
                "OCI runtime {} returned invalid state for {id}: {error}",
                self.binary.display()
            ))
        })
    }
}

fn validate_id(id: &str) -> Result<(), VesselError> {
    if !is_full_id(id) {
        return Err(VesselError::InvalidArgument(format!(
            "invalid OCI runtime container id {id:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct FakeHandler {
        root: PathBuf,
    }

    struct FakeExecProcess(Option<i32>);

    impl HandlerExecProcess for FakeExecProcess {
        fn try_wait(&mut self) -> Result<Option<i32>, VesselError> {
            Ok(self.0.take())
        }
    }

    impl FakeHandler {
        fn new(root: PathBuf) -> Self {
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        fn state_path(&self, id: &str) -> PathBuf {
            self.root.join(format!("{id}.json"))
        }

        fn write_state(&self, id: &str, state: &HandlerState) -> Result<(), VesselError> {
            let bytes = serde_json::to_vec(state)
                .map_err(|error| VesselError::RuntimeSetup(error.to_string()))?;
            let path = self.state_path(id);
            let temporary = path.with_extension(format!("tmp.{}", std::process::id()));
            fs::write(&temporary, bytes)
                .and_then(|()| fs::rename(&temporary, &path))
                .map_err(|error| VesselError::Filesystem(error.to_string()))
        }

        fn read_state(&self, id: &str) -> Result<HandlerState, VesselError> {
            let bytes = fs::read(self.state_path(id))
                .map_err(|error| VesselError::Filesystem(error.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|error| VesselError::RuntimeSetup(error.to_string()))
        }
    }

    impl RuntimeHandler for FakeHandler {
        fn create(&self, id: &str, bundle: &Path) -> Result<(), VesselError> {
            validate_id(id)?;
            if !bundle.is_absolute() {
                return Err(VesselError::InvalidArgument(
                    "bundle path must be absolute".into(),
                ));
            }
            if self.state_path(id).exists() {
                return Err(VesselError::InvalidArgument(
                    "fake handler container already exists".into(),
                ));
            }
            self.write_state(
                id,
                &HandlerState {
                    status: "created".into(),
                    pid: None,
                    bundle: Some(bundle.to_path_buf()),
                },
            )
        }

        fn start(&self, id: &str) -> Result<(), VesselError> {
            validate_id(id)?;
            let mut state = self.read_state(id)?;
            if state.status != "created" {
                return Err(VesselError::RuntimeSetup(
                    "fake handler container is not in created state".into(),
                ));
            }
            state.status = "running".into();
            state.pid = Some(42);
            self.write_state(id, &state)
        }

        fn exec(
            &self,
            id: &str,
            process: HandlerExec,
        ) -> Result<Box<dyn HandlerExecProcess>, VesselError> {
            validate_id(id)?;
            if self.read_state(id)?.status != "running" {
                return Err(VesselError::ContainerNotRunning(id.to_string()));
            }
            if process.argv.is_empty() {
                return Err(VesselError::InvalidArgument(
                    "fake handler exec command cannot be empty".into(),
                ));
            }
            Ok(Box::new(FakeExecProcess(Some(0))))
        }

        fn kill(&self, id: &str, _signal: &str) -> Result<(), VesselError> {
            validate_id(id)?;
            let mut state = self.read_state(id)?;
            if state.status != "running" {
                return Err(VesselError::ContainerNotRunning(id.to_string()));
            }
            state.status = "stopped".into();
            state.pid = None;
            self.write_state(id, &state)
        }

        fn delete(&self, id: &str) -> Result<(), VesselError> {
            validate_id(id)?;
            let path = self.state_path(id);
            if self.read_state(id)?.status == "running" {
                return Err(VesselError::RuntimeSetup(
                    "fake handler refuses to delete a running container".into(),
                ));
            }
            fs::remove_file(path).map_err(|error| VesselError::Filesystem(error.to_string()))
        }

        fn state(&self, id: &str) -> Result<HandlerState, VesselError> {
            validate_id(id)?;
            self.read_state(id)
        }
    }

    fn temp_dir() -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vessel-runtime-handler-{}-{timestamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn fake_handler_lifecycle_state_survives_handler_reconstruction() {
        let root = temp_dir();
        let id = "a".repeat(64);
        let handler = FakeHandler::new(root.clone());

        handler.create(&id, Path::new("/tmp/bundle")).unwrap();
        handler.start(&id).unwrap();
        let mut result = handler
            .exec(
                &id,
                HandlerExec {
                    argv: vec!["/bin/true".into()],
                    env: Vec::new(),
                    cwd: None,
                    stdio: None,
                },
            )
            .unwrap();
        assert_eq!(result.try_wait().unwrap(), Some(0));

        drop(handler);
        let restarted_handler = FakeHandler::new(root.clone());
        assert_eq!(restarted_handler.state(&id).unwrap().status, "running");
        restarted_handler.kill(&id, "TERM").unwrap();
        assert_eq!(restarted_handler.state(&id).unwrap().status, "stopped");
        restarted_handler.delete(&id).unwrap();
        assert!(!root.join(format!("{id}.json")).exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn oci_handler_rejects_relative_binary_and_bundle_paths() {
        assert!(
            OciRuntimeHandler::new(PathBuf::from("runc"), PathBuf::from("/tmp/state")).is_err()
        );
        assert!(
            OciRuntimeHandler::new(PathBuf::from("/usr/bin/runc"), PathBuf::from("state")).is_err()
        );
        let handler =
            OciRuntimeHandler::new(PathBuf::from("/usr/bin/runc"), PathBuf::from("/tmp/state"))
                .unwrap();
        assert!(handler
            .create(&"b".repeat(64), Path::new("bundle"))
            .is_err());
    }

    #[test]
    fn oci_handler_rejects_invalid_container_ids() {
        let handler =
            OciRuntimeHandler::new(PathBuf::from("/usr/bin/runc"), PathBuf::from("/tmp/state"))
                .unwrap();
        assert!(handler.start("short").is_err());
    }

    #[test]
    fn oci_handler_rejects_invalid_exec_parameters_before_launch() {
        let handler =
            OciRuntimeHandler::new(PathBuf::from("/usr/bin/runc"), PathBuf::from("/tmp/state"))
                .unwrap();
        let id = "c".repeat(64);
        let relative_cwd = HandlerExec {
            argv: vec!["/bin/true".into()],
            env: Vec::new(),
            cwd: Some(PathBuf::from("relative")),
            stdio: None,
        };
        assert!(handler.exec(&id, relative_cwd).is_err());

        let invalid_env = HandlerExec {
            argv: vec!["/bin/true".into()],
            env: vec!["NO_EQUALS".into()],
            cwd: None,
            stdio: None,
        };
        assert!(handler.exec(&id, invalid_env).is_err());
    }
}
