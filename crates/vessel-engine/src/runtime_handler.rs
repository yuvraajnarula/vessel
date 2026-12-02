use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::json;
use vessel_core::error::VesselError;
use vessel_core::id::is_full_id;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerState {
    pub status: String,
    #[serde(default)]
    pub pid: Option<i32>,
    #[serde(default)]
    pub bundle: Option<PathBuf>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
}

pub struct HandlerExec {
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub stdio: Option<HandlerExecStdio>,
    pub terminal: bool,
    pub user: HandlerExecUser,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerExecUser {
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_gids: Vec<u32>,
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

impl Clone for OciRuntimeHandler {
    fn clone(&self) -> Self {
        OciRuntimeHandler {
            binary: self.binary.clone(),
            root: self.root.clone(),
        }
    }
}

struct OciExecProcess {
    child: Child,
    process_file: Option<PathBuf>,
}

impl HandlerExecProcess for OciExecProcess {
    fn try_wait(&mut self) -> Result<Option<i32>, VesselError> {
        let status = self
            .child
            .try_wait()
            .map(|status| status.map(|status| status.code().unwrap_or(128)))
            .map_err(|error| {
                VesselError::RuntimeSetup(format!("cannot wait for OCI exec process: {error}"))
            })?;
        if status.is_some() {
            self.remove_process_file()?;
        }
        Ok(status)
    }
}

impl OciExecProcess {
    fn remove_process_file(&mut self) -> Result<(), VesselError> {
        let Some(path) = self.process_file.take() else {
            return Ok(());
        };
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(VesselError::Filesystem(format!(
                "cannot remove OCI exec process spec {}: {error}",
                path.display()
            ))),
        }
    }
}

impl Drop for OciExecProcess {
    fn drop(&mut self) {
        if let Some(path) = self.process_file.take() {
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(path = %path.display(), %error, "cannot remove OCI exec process spec");
                }
            }
        }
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
        if process.terminal {
            return Err(VesselError::RuntimeSetup(
                "OCI runtime exec PTY forwarding is not implemented yet".into(),
            ));
        }
        if process.cwd.as_ref().is_some_and(|cwd| !cwd.is_absolute()) {
            return Err(VesselError::InvalidArgument(
                "OCI exec working directory must be absolute".into(),
            ));
        }
        for entry in &process.env {
            if !entry.split_once('=').is_some_and(|(key, value)| {
                !key.is_empty() && !key.contains('\0') && !value.contains('\0')
            }) {
                return Err(VesselError::InvalidArgument(
                    "OCI exec environment entries must be KEY=VALUE".into(),
                ));
            }
        }
        let stdio = process.stdio.ok_or_else(|| {
            VesselError::InvalidArgument("OCI exec requires shim-owned stdio descriptors".into())
        })?;
        let cwd = process
            .cwd
            .as_ref()
            .map(|cwd| cwd.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".into());
        let process_spec = json!({
            "terminal": process.terminal,
            "user": {
                "uid": process.user.uid,
                "gid": process.user.gid,
                "additionalGids": process.user.additional_gids,
            },
            "args": process.argv,
            "env": process.env,
            "cwd": cwd,
        });
        let process_file = write_exec_process_spec(&self.root, &process_spec)?;
        let mut command = Command::new(&self.binary);
        command.arg("--root").arg(&self.root).arg("exec");
        command.stdin(stdio.stdin.map(Stdio::from).unwrap_or_else(Stdio::null));
        command.stdout(Stdio::from(stdio.stdout));
        command.stderr(Stdio::from(stdio.stderr));
        command.arg("--process").arg(&process_file);
        let child = command.arg(id).spawn().map_err(|error| {
            let _ = std::fs::remove_file(&process_file);
            VesselError::RuntimeSetup(format!(
                "cannot execute OCI runtime {} for exec: {error}",
                self.binary.display()
            ))
        })?;
        Ok(Box::new(OciExecProcess {
            child,
            process_file: Some(process_file),
        }))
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

static NEXT_EXEC_SPEC: AtomicUsize = AtomicUsize::new(0);

fn write_exec_process_spec(root: &Path, spec: &serde_json::Value) -> Result<PathBuf, VesselError> {
    std::fs::create_dir_all(root).map_err(|error| {
        VesselError::Filesystem(format!(
            "cannot create OCI runtime state root {}: {error}",
            root.display()
        ))
    })?;
    let bytes = serde_json::to_vec(spec).map_err(|error| {
        VesselError::RuntimeSetup(format!("cannot encode OCI exec spec: {error}"))
    })?;
    for _ in 0..16 {
        let path = root.join(format!(
            "exec-{}-{}.json",
            std::process::id(),
            NEXT_EXEC_SPEC.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(VesselError::Filesystem(format!(
                    "cannot create OCI exec process spec {}: {error}",
                    path.display()
                )))
            }
        };
        if let Err(error) = std::io::Write::write_all(&mut file, &bytes) {
            let _ = std::fs::remove_file(&path);
            return Err(VesselError::Filesystem(format!(
                "cannot write OCI exec process spec {}: {error}",
                path.display()
            )));
        }
        return Ok(path);
    }
    Err(VesselError::Filesystem(
        "could not allocate a unique OCI exec process spec".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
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
                    exit_code: None,
                    signal: None,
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
            state.exit_code = Some(0);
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

    fn fake_runtime(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let binary = root.join("fake-runtime");
        let log = root.join("runtime-args.log");
        let exec_spec = root.join("exec-spec-copy.json");
        let quote =
            |path: &Path| format!("'{}'", path.display().to_string().replace('\'', "'\\''"));
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" >> {}\n\
             if [ \"$3\" = exec ]; then cp \"$5\" {}; fi\n\
             if [ \"$3\" = state ]; then printf '{{\"status\":\"running\",\"pid\":123,\"bundle\":\"/tmp/bundle\"}}'; fi\n",
            quote(&log),
            quote(&exec_spec)
        );
        fs::write(&binary, script).unwrap();
        let mut permissions = fs::metadata(&binary).unwrap().permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&binary, permissions).unwrap();
        (binary, log, exec_spec)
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
                    terminal: false,
                    user: HandlerExecUser {
                        uid: 0,
                        gid: 0,
                        additional_gids: Vec::new(),
                    },
                },
            )
            .unwrap();
        assert_eq!(result.try_wait().unwrap(), Some(0));

        drop(handler);
        let restarted_handler = FakeHandler::new(root.clone());
        assert_eq!(restarted_handler.state(&id).unwrap().status, "running");
        restarted_handler.kill(&id, "TERM").unwrap();
        let stopped = restarted_handler.state(&id).unwrap();
        assert_eq!(stopped.status, "stopped");
        assert_eq!(stopped.exit_code, Some(0));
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
            terminal: false,
            user: HandlerExecUser {
                uid: 0,
                gid: 0,
                additional_gids: Vec::new(),
            },
        };
        assert!(handler.exec(&id, relative_cwd).is_err());

        let invalid_env = HandlerExec {
            argv: vec!["/bin/true".into()],
            env: vec!["NO_EQUALS".into()],
            cwd: None,
            stdio: None,
            terminal: false,
            user: HandlerExecUser {
                uid: 0,
                gid: 0,
                additional_gids: Vec::new(),
            },
        };
        assert!(handler.exec(&id, invalid_env).is_err());

        let terminal = HandlerExec {
            argv: vec!["/bin/true".into()],
            env: Vec::new(),
            cwd: None,
            stdio: None,
            terminal: true,
            user: HandlerExecUser {
                uid: 0,
                gid: 0,
                additional_gids: Vec::new(),
            },
        };
        assert!(handler.exec(&id, terminal).is_err());
    }

    #[test]
    fn exec_process_spec_is_private_and_removed_after_process_exit() {
        let root = temp_dir();
        let process_spec = json!({
            "terminal": true,
            "user": {
                "uid": 1000,
                "gid": 1000,
                "additionalGids": [10, 20],
            },
            "args": ["/bin/echo", "hello"],
            "env": ["KEY=value"],
            "cwd": "/work",
        });
        let path = write_exec_process_spec(&root, &process_spec).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap(),
            process_spec
        );

        let child = Command::new("/bin/true").spawn().unwrap();
        let mut running = OciExecProcess {
            child,
            process_file: Some(path.clone()),
        };
        let mut exit_code = None;
        for _ in 0..100 {
            if let Some(code) = running.try_wait().unwrap() {
                exit_code = Some(code);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(exit_code, Some(0));
        assert!(!path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn oci_adapter_uses_runtime_cli_and_shim_owned_exec_spec() {
        let root = temp_dir();
        let (binary, log, exec_spec_copy) = fake_runtime(&root);
        let runtime_root = root.join("runtime-state");
        let handler = OciRuntimeHandler::new(binary, runtime_root.clone()).unwrap();
        let id = "d".repeat(64);
        handler.create(&id, Path::new("/tmp/bundle")).unwrap();
        handler.start(&id).unwrap();
        let state = handler.state(&id).unwrap();
        assert_eq!(state.status, "running");
        assert_eq!(state.pid, Some(123));

        let mut exec = handler
            .exec(
                &id,
                HandlerExec {
                    argv: vec!["/bin/echo".into(), "safe argument".into()],
                    env: vec!["KEY=value".into()],
                    cwd: Some(PathBuf::from("/work")),
                    stdio: Some(HandlerExecStdio {
                        stdin: None,
                        stdout: fs::File::open("/dev/null").unwrap().into(),
                        stderr: fs::File::open("/dev/null").unwrap().into(),
                    }),
                    terminal: false,
                    user: HandlerExecUser {
                        uid: 1000,
                        gid: 1001,
                        additional_gids: vec![20],
                    },
                },
            )
            .unwrap();
        let mut exit_code = None;
        for _ in 0..100 {
            if let Some(code) = exec.try_wait().unwrap() {
                exit_code = Some(code);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(exit_code, Some(0));
        let exec_spec: serde_json::Value =
            serde_json::from_slice(&fs::read(exec_spec_copy).unwrap()).unwrap();
        assert_eq!(exec_spec["terminal"], false);
        assert_eq!(exec_spec["user"]["uid"], 1000);
        assert_eq!(exec_spec["user"]["additionalGids"][0], 20);
        assert_eq!(exec_spec["args"][1], "safe argument");
        assert_eq!(exec_spec["env"][0], "KEY=value");
        assert_eq!(exec_spec["cwd"], "/work");

        handler.kill(&id, "TERM").unwrap();
        handler.delete(&id).unwrap();
        let args = fs::read_to_string(log).unwrap();
        assert!(args.contains("create\n--bundle\n/tmp/bundle"));
        assert!(args.contains("kill\n"));
        assert!(args.contains("\nTERM\n"));
        assert!(args.contains("delete\n"));

        fs::remove_dir_all(root).unwrap();
    }
}
