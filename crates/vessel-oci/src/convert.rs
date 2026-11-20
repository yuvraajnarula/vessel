//! Converts an OCI `config.json` into the runtime's `ContainerSpec`.
//!
//! The conversion is deliberately strict about anything Vessel cannot enforce:
//! silently ignoring a security setting would be worse than refusing the
//! container.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use oci_spec::runtime::{
    Capability, Hook, Hooks, Linux, LinuxCapabilities, LinuxDevice, LinuxDeviceType,
    LinuxNamespaceType, LinuxResources, Mount, PosixRlimit, PosixRlimitType, Process, Spec,
};
use vessel_core::caps;
use vessel_core::config::CgroupLimits;
use vessel_runtime::mounts;
use vessel_runtime::seccomp;
use vessel_runtime::security;
use vessel_runtime::spec::{
    CapabilitySpec, ContainerSpec, DeviceKind, DeviceSpec, HookSpec, MountPlan, MountSpec,
    RlimitSpec, UserSpec,
};

use crate::state::{OciState, OCI_VERSION_MAX, OCI_VERSION_MIN};

pub struct Prepared {
    pub spec: ContainerSpec,
    #[allow(dead_code)]
    pub limits: CgroupLimits,
    pub cgroup_id: String,
    pub annotations: Option<HashMap<String, String>>,
    pub oci_version: String,
    pub hooks: Hooks,
    pub bundle: PathBuf,
    #[allow(dead_code)]
    pub terminal: bool,
    /// OCI allows `process` to be omitted so `create` succeeds but `start`
    /// must fail. No payload is ever released for such a container.
    pub has_process: bool,
}

pub fn prepare(bundle: &Path, id: &str, state_dir: &Path) -> Result<Prepared> {
    let bundle = bundle
        .canonicalize()
        .with_context(|| format!("cannot open bundle {}", bundle.display()))?;
    let config = bundle.join("config.json");
    let config_bytes =
        std::fs::read(&config).with_context(|| format!("cannot read {}", config.display()))?;
    let raw_config: serde_json::Value = serde_json::from_slice(&config_bytes)
        .with_context(|| format!("invalid JSON in {}", config.display()))?;
    let spec = Spec::load(&config).with_context(|| format!("cannot load {}", config.display()))?;

    let process_config = spec.process().as_ref();
    let has_process = process_config.is_some();
    // `process` is optional in OCI. Use an inert placeholder for conversion so
    // `create` can pause the container; `start` refuses containers without a
    // process and tears them down before the placeholder can run.
    let process = process_config.cloned().unwrap_or_default();
    let root = spec
        .root()
        .as_ref()
        .context("config.json has no root section")?;
    let linux = spec.linux().as_ref();

    if spec.version().is_empty() {
        bail!("config.json has no ociVersion");
    }
    if !oci_version_supported(spec.version()) {
        bail!(
            "ociVersion {} is outside the supported range {OCI_VERSION_MIN}..={OCI_VERSION_MAX}",
            spec.version()
        );
    }

    let root_path = root.path();
    if root_path.is_absolute() {
        bail!(
            "root.path {} must be relative to the bundle",
            root_path.display()
        );
    }
    if root_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("root.path {} escapes the bundle", root_path.display());
    }
    let rootfs = bundle
        .join(root_path)
        .canonicalize()
        .with_context(|| format!("cannot open rootfs {}", bundle.join(root_path).display()))?;
    if !rootfs.is_dir() {
        bail!("rootfs {} is not a directory", rootfs.display());
    }

    /// Detect a WebAssembly module in the rootfs. Returns the path to the
    /// `.wasm` file relative to the rootfs root, if one exists.
    fn detect_wasm_module(rootfs: &Path) -> Option<PathBuf> {
        // Look for main.wasm at the rootfs root, then any .wasm file.
        for candidate in ["main.wasm", "app.wasm", "module.wasm"] {
            let path = rootfs.join(candidate);
            if path.is_file() && is_wasm_module(&path) {
                return Some(PathBuf::from(candidate));
            }
        }
        // Fall back to scanning for any .wasm file at depth 1.
        if let Ok(entries) = std::fs::read_dir(rootfs) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "wasm")
                    && path.is_file()
                    && is_wasm_module(&path)
                {
                    return path.file_name().map(PathBuf::from);
                }
            }
        }
        None
    }

    /// Reads the first 4 bytes of `path` and checks for the WebAssembly magic
    /// number `\0asm` (0x00 0x61 0x73 0x6D).
    fn is_wasm_module(path: &Path) -> bool {
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(_) => return false,
        };
        let mut magic = [0_u8; 4];
        if file.read_exact(&mut magic).is_err() {
            return false;
        }
        magic == [0x00, 0x61, 0x73, 0x6D]
    }

    let wasm_module = detect_wasm_module(&rootfs);

    let command = if has_process {
        let command = process.args().clone().unwrap_or_default();
        if command.is_empty() {
            bail!("process.args is empty");
        }
        validate_command(&command)?;
        command
    } else if let Some(wasm_path) = &wasm_module {
        // WebAssembly module: invoke wasmtime as a pluggable runtime handler.
        // The wasmtime binary must be installed on the host.
        vec![
            "wasmtime".to_string(),
            wasm_path.to_string_lossy().to_string(),
        ]
    } else {
        // Inert; `start` never releases the container. This also keeps the
        // init stub from ever exec'ing an empty command.
        vec!["/bin/false".to_string()]
    };

    let cwd = if has_process {
        let cwd = process.cwd().clone();
        if !cwd.is_absolute()
            || cwd
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            bail!(
                "process.cwd {} must be an absolute container path",
                cwd.display()
            );
        }
        cwd
    } else {
        PathBuf::from("/")
    };

    let env = process.env().clone().unwrap_or_default();
    if has_process {
        validate_env(&env)?;
    }

    let terminal = process.terminal().unwrap_or(false);
    if terminal {
        bail!("terminal containers are not supported by vessel-oci");
    }
    if process.apparmor_profile().is_some() {
        bail!("apparmorProfile is not supported by vessel-oci");
    }
    if process.selinux_label().is_some() {
        bail!("selinuxLabel is not supported by vessel-oci");
    }

    let namespace_flags = namespace_flags(linux)?;
    let rootfs_propagation = rootfs_propagation(linux)?;
    let hostname = spec.hostname().clone().unwrap_or_default();
    let set_hostname = namespace_flags & libc::CLONE_NEWUTS != 0 && !hostname.is_empty();

    let user = process.user();
    let user = UserSpec {
        uid: user.uid(),
        gid: user.gid(),
        additional_gids: user.additional_gids().clone().unwrap_or_default(),
    };

    let capabilities = capabilities_from(process.capabilities().as_ref())?;
    let no_new_privs = process.no_new_privileges().unwrap_or(false);
    let rlimits = rlimits_from(process.rlimits().as_ref())?;
    let oom_score_adj = process.oom_score_adj();

    let (mount_specs, bind_source_handles) = mounts_from(spec.mounts().as_ref())?;
    let devices = devices_from(linux)?;
    let sysctls = linux
        .and_then(|linux| linux.sysctl().as_ref())
        .map(|map| {
            map.iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    security::validate_sysctls(&sysctls)?;
    let masked_paths = path_list(
        linux.and_then(|linux| linux.masked_paths().as_ref()),
        "maskedPaths",
    )?;
    let readonly_paths = path_list(
        linux.and_then(|linux| linux.readonly_paths().as_ref()),
        "readonlyPaths",
    )?;

    // Compile the seccomp block straight from the raw document. Serializing
    // through oci-spec would drop Docker's `includes`/`excludes` extensions,
    // turning conditionally allowed syscalls into unconditional allows.
    let seccomp = match raw_config.pointer("/linux/seccomp") {
        Some(profile) if !profile.is_null() => {
            let text = serde_json::to_string(profile)
                .context("cannot serialize the OCI seccomp profile")?;
            let capability_names = caps::names_from_mask(capabilities.permitted);
            let compiled = seccomp::compile_json(&text, &capability_names)
                .map_err(|error| anyhow::anyhow!("invalid OCI seccomp profile: {error}"))?;
            Some(compiled)
        }
        _ => None,
    };

    let limits = limits_from(linux.and_then(|linux| linux.resources().as_ref()))?;
    reject_unsupported(linux, process_config)?;

    let hooks = spec.hooks().clone().unwrap_or_default();
    let annotations = spec.annotations().clone();
    let oci_version = spec.version().clone();
    let create_container_hooks = hook_specs(hooks.create_container().as_ref());
    let start_hooks = hook_specs(hooks.start_container().as_ref());

    // Container hooks run after the fork and cannot see state written later.
    // Build their documents now; the PID is intentionally omitted.
    let creating_state = OciState {
        oci_version: oci_version.clone(),
        id: id.to_string(),
        status: crate::state::STATUS_CREATED.to_string(),
        pid: None,
        bundle: bundle.clone(),
        annotations: annotations.clone(),
    };
    let spec = ContainerSpec {
        rootfs,
        hostname,
        set_hostname,
        command,
        env,
        default_env: false,
        cwd,
        user: Some(user),
        // OCI wants the configured process to be PID 1. Vessel's separate init
        // stub is only used for `vessel run`.
        no_init: true,
        cgroup_path: None,
        cgroup_prejoined: false,
        namespace_flags,
        netns_gate: false,
        netns_target: None,
        netns_target_fd: None,
        rootfs_propagation,
        overlay: None,
        mounts: MountPlan::Oci(mount_specs),
        extra_mounts: Vec::new(),
        secret_mounts: Vec::new(),
        secret_handles: Vec::new(),
        bind_source_handles,
        tty: false,
        masked_paths,
        readonly_paths,
        devices,
        capabilities,
        no_new_privs,
        seccomp,
        read_only_rootfs: root.readonly().unwrap_or(false),
        landlock_writable: Vec::new(),
        rlimits,
        oom_score_adj,
        sysctls,
        shm_size: None,
        add_hosts: Vec::new(),
        dns: Vec::new(),
        dns_opts: Vec::new(),
        dns_search: Vec::new(),
        pause_fifo: Some(state_dir.join("start.fifo")),
        create_gate: Some(state_dir.join("create.fifo")),
        detach: true,
        create_container_hooks,
        create_container_hook_state: Some(creating_state.to_json()?),
        start_hooks,
        start_hook_state: Some(creating_state.to_json()?),
        rootless: false,
        uid_map: None,
        gid_map: None,
        namespace_fd_pipe: None,
    };

    Ok(Prepared {
        spec,
        limits,
        cgroup_id: crate::state::cgroup_name(id),
        annotations,
        oci_version,
        hooks,
        bundle,
        terminal,
        has_process,
    })
}

fn oci_version_supported(version: &str) -> bool {
    let parse = |value: &str| -> Option<(u64, u64)> {
        let mut parts = value.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        Some((major, minor))
    };
    let Some((major, minor)) = parse(version) else {
        return false;
    };
    let Some((min_major, min_minor)) = parse(OCI_VERSION_MIN) else {
        return false;
    };
    let Some((max_major, max_minor)) = parse(OCI_VERSION_MAX) else {
        return false;
    };
    (major, minor) >= (min_major, min_minor) && (major, minor) <= (max_major, max_minor)
}

fn namespace_flags(linux: Option<&Linux>) -> Result<i32> {
    // OCI: an omitted namespace entry means "inherit the runtime namespace".
    // Host namespaces would defeat Vessel's isolation, so absent namespaces are
    // treated as empty and rejected by the PID/mount check below.
    let Some(linux) = linux else {
        bail!("config.json inherits host namespaces, which vessel-oci refuses");
    };
    let Some(namespaces) = linux.namespaces() else {
        bail!("config.json inherits host namespaces, which vessel-oci refuses");
    };

    let mut flags = 0;
    let mut has_pid = false;
    let mut has_mount = false;
    for namespace in namespaces {
        if namespace.path().is_some() {
            bail!("joining an existing namespace is not supported");
        }
        match namespace.typ() {
            LinuxNamespaceType::Mount => {
                flags |= libc::CLONE_NEWNS;
                has_mount = true;
            }
            LinuxNamespaceType::Cgroup => flags |= libc::CLONE_NEWCGROUP,
            LinuxNamespaceType::Uts => flags |= libc::CLONE_NEWUTS,
            LinuxNamespaceType::Ipc => flags |= libc::CLONE_NEWIPC,
            LinuxNamespaceType::Pid => {
                flags |= libc::CLONE_NEWPID;
                has_pid = true;
            }
            LinuxNamespaceType::Network => flags |= libc::CLONE_NEWNET,
            LinuxNamespaceType::Time => flags |= libc::CLONE_NEWTIME,
            LinuxNamespaceType::User => {
                bail!("user namespaces are not supported until phase 10")
            }
        }
    }
    if !has_pid || !has_mount {
        bail!("config.json must create both PID and mount namespaces");
    }
    Ok(flags)
}

fn rootfs_propagation(linux: Option<&Linux>) -> Result<Option<nix::mount::MsFlags>> {
    use nix::mount::MsFlags;

    let Some(value) = linux.and_then(|linux| linux.rootfs_propagation().as_deref()) else {
        return Ok(None);
    };
    let flags = match value {
        "shared" => MsFlags::MS_SHARED,
        "rshared" => MsFlags::MS_SHARED | MsFlags::MS_REC,
        "slave" => MsFlags::MS_SLAVE,
        "rslave" => MsFlags::MS_SLAVE | MsFlags::MS_REC,
        "private" => MsFlags::MS_PRIVATE,
        "rprivate" => MsFlags::MS_PRIVATE | MsFlags::MS_REC,
        "unbindable" => MsFlags::MS_UNBINDABLE,
        "runbindable" => MsFlags::MS_UNBINDABLE | MsFlags::MS_REC,
        other => bail!("unsupported linux.rootfsPropagation {other:?}"),
    };
    Ok(Some(flags))
}

fn mounts_from(mounts: Option<&Vec<Mount>>) -> Result<(Vec<MountSpec>, Vec<Arc<File>>)> {
    let Some(mounts) = mounts else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut specs = Vec::with_capacity(mounts.len());
    let mut bind_source_handles = Vec::new();
    for mount in mounts {
        let options = mount.options().clone().unwrap_or_default();
        let mut parsed = mounts::parse_mount(
            mount.destination(),
            mount.source().as_deref(),
            mount.typ().as_deref(),
            &options,
        )
        .with_context(|| format!("invalid mount {}", mount.destination().display()))?;
        if parsed.bind {
            let source = parsed.source.as_deref().ok_or_else(|| {
                anyhow::anyhow!("bind mount {} has no source", parsed.destination.display())
            })?;
            let (pinned_source, source_handle) = mounts::pin_bind_source(source)?;
            parsed.source = Some(pinned_source);
            parsed.bind_source_fd = Some(source_handle.as_raw_fd());
            bind_source_handles.push(source_handle);
        }
        specs.push(parsed);
    }
    Ok((specs, bind_source_handles))
}

fn devices_from(linux: Option<&Linux>) -> Result<Vec<DeviceSpec>> {
    let Some(devices) = linux.and_then(|linux| linux.devices().as_ref()) else {
        return Ok(Vec::new());
    };
    devices.iter().map(device_from).collect()
}

fn device_from(device: &LinuxDevice) -> Result<DeviceSpec> {
    let kind = match device.typ() {
        LinuxDeviceType::B => DeviceKind::Block,
        LinuxDeviceType::C | LinuxDeviceType::U => DeviceKind::Char,
        LinuxDeviceType::P => DeviceKind::Fifo,
        LinuxDeviceType::A => {
            bail!(
                "device {} uses type 'a', which is only valid in cgroup device rules",
                device.path().display()
            )
        }
    };
    if device.major() < 0 || device.minor() < 0 {
        bail!(
            "device {} has a negative major/minor",
            device.path().display()
        );
    }
    Ok(DeviceSpec {
        path: device.path().clone(),
        kind,
        major: device.major() as u64,
        minor: device.minor() as u64,
        mode: device.file_mode().unwrap_or(0o660),
        uid: device.uid().unwrap_or(0),
        gid: device.gid().unwrap_or(0),
    })
}

fn capabilities_from(capabilities: Option<&LinuxCapabilities>) -> Result<CapabilitySpec> {
    let Some(capabilities) = capabilities else {
        return Ok(CapabilitySpec::default());
    };
    Ok(CapabilitySpec {
        bounding: capability_mask(capabilities.bounding())?,
        effective: capability_mask(capabilities.effective())?,
        permitted: capability_mask(capabilities.permitted())?,
        inheritable: capability_mask(capabilities.inheritable())?,
        ambient: capability_mask(capabilities.ambient())?,
    })
}

fn capability_mask(set: &Option<HashSet<Capability>>) -> Result<u64> {
    let names = set
        .as_ref()
        .map(|capabilities| {
            capabilities
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(caps::mask_from_names(&names)?)
}

fn rlimits_from(rlimits: Option<&Vec<PosixRlimit>>) -> Result<Vec<RlimitSpec>> {
    let Some(rlimits) = rlimits else {
        return Ok(Vec::new());
    };
    rlimits
        .iter()
        .map(|limit| {
            let resource = match limit.typ() {
                PosixRlimitType::RlimitCpu => libc::RLIMIT_CPU,
                PosixRlimitType::RlimitFsize => libc::RLIMIT_FSIZE,
                PosixRlimitType::RlimitData => libc::RLIMIT_DATA,
                PosixRlimitType::RlimitStack => libc::RLIMIT_STACK,
                PosixRlimitType::RlimitCore => libc::RLIMIT_CORE,
                PosixRlimitType::RlimitRss => libc::RLIMIT_RSS,
                PosixRlimitType::RlimitNproc => libc::RLIMIT_NPROC,
                PosixRlimitType::RlimitNofile => libc::RLIMIT_NOFILE,
                PosixRlimitType::RlimitMemlock => libc::RLIMIT_MEMLOCK,
                PosixRlimitType::RlimitAs => libc::RLIMIT_AS,
                PosixRlimitType::RlimitLocks => libc::RLIMIT_LOCKS,
                PosixRlimitType::RlimitSigpending => libc::RLIMIT_SIGPENDING,
                PosixRlimitType::RlimitMsgqueue => libc::RLIMIT_MSGQUEUE,
                PosixRlimitType::RlimitNice => libc::RLIMIT_NICE,
                PosixRlimitType::RlimitRtprio => libc::RLIMIT_RTPRIO,
                PosixRlimitType::RlimitRttime => libc::RLIMIT_RTTIME,
            };
            Ok(RlimitSpec {
                resource: resource as libc::c_int,
                soft: limit.soft(),
                hard: limit.hard(),
            })
        })
        .collect()
}

fn limits_from(resources: Option<&LinuxResources>) -> Result<CgroupLimits> {
    let mut limits = CgroupLimits::default();
    let Some(resources) = resources else {
        return Ok(limits);
    };

    if let Some(memory) = resources.memory() {
        let memory_max = memory
            .limit()
            .filter(|limit| *limit > 0)
            .map(|limit| limit as u64);
        limits.memory_max = memory_max;
        limits.memory_swap_max = match (memory_max, memory.swap()) {
            // OCI `swap` is memory + swap; -1 means unlimited. No swap value
            // means the runtime does not impose a swap limit.
            (_, None) | (_, Some(-1)) => None,
            (Some(memory), Some(swap)) => {
                let swap = swap as u64;
                if swap < memory {
                    bail!("memory.swap ({swap}) is smaller than memory.limit ({memory})");
                }
                Some(swap - memory)
            }
            (None, Some(swap)) if swap >= 0 => Some(swap as u64),
            (None, Some(_)) => None,
        };
    }

    if let Some(cpu) = resources.cpu() {
        if let Some(quota) = cpu.quota().filter(|quota| *quota > 0) {
            limits.cpu_quota = Some(quota as u64);
        }
        if let Some(period) = cpu.period().filter(|period| *period > 0) {
            limits.cpu_period = period;
        }
    }

    if let Some(pids) = resources.pids() {
        if pids.limit() > 0 {
            limits.pids_max = Some(pids.limit() as u64);
        }
    }

    Ok(limits)
}

fn reject_unsupported(linux: Option<&Linux>, process: Option<&Process>) -> Result<()> {
    if let Some(linux) = linux {
        if linux
            .time_offsets()
            .as_ref()
            .is_some_and(|offsets| !offsets.is_empty())
        {
            bail!("time namespace offsets are not supported by vessel-oci");
        }
        if linux
            .net_devices()
            .as_ref()
            .is_some_and(|devices| !devices.is_empty())
        {
            bail!("moving network devices is not supported by vessel-oci");
        }
        if linux.intel_rdt().is_some() {
            bail!("Intel RDT is not supported by vessel-oci");
        }
        if linux.memory_policy().is_some() {
            bail!("NUMA memory policy is not supported by vessel-oci");
        }
        if linux.personality().is_some() {
            bail!("personality is not supported by vessel-oci");
        }
        if linux.cgroups_path().is_some() {
            tracing::warn!("cgroupsPath is ignored; Vessel manages its own cgroup path");
        }
        if let Some(resources) = linux.resources() {
            if resources
                .devices()
                .as_ref()
                .is_some_and(|devices| !devices.is_empty())
            {
                tracing::warn!("cgroup device rules are not supported by vessel-oci");
            }
            if resources
                .unified()
                .as_ref()
                .is_some_and(|values| !values.is_empty())
            {
                tracing::warn!("unified cgroup values are not supported by vessel-oci");
            }
        }
    }
    if let Some(process) = process {
        if process.io_priority().is_some() {
            tracing::warn!("ioPriority is not supported by vessel-oci");
        }
        if process.scheduler().is_some() {
            tracing::warn!("scheduler is not supported by vessel-oci");
        }
    }
    Ok(())
}

fn path_list(paths: Option<&Vec<String>>, field: &str) -> Result<Vec<PathBuf>> {
    let Some(paths) = paths else {
        return Ok(Vec::new());
    };
    let mut parsed = Vec::with_capacity(paths.len());
    for value in paths {
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            bail!("{field} entry {value:?} is not absolute");
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            bail!("{field} entry {value:?} contains '..'");
        }
        parsed.push(path);
    }
    Ok(parsed)
}

fn validate_env(env: &[String]) -> Result<()> {
    for entry in env {
        if entry.contains('\0') {
            bail!("environment entry contains NUL");
        }
        let Some((key, _)) = entry.split_once('=') else {
            bail!("environment entry {entry:?} is not KEY=VALUE");
        };
        if key.is_empty() {
            bail!("environment entry {entry:?} has an empty key");
        }
    }
    Ok(())
}

fn validate_command(command: &[String]) -> Result<()> {
    for argument in command {
        if argument.contains('\0') {
            bail!("process.args contains NUL");
        }
    }
    Ok(())
}

pub fn hook_specs(hooks: Option<&Vec<Hook>>) -> Vec<HookSpec> {
    hooks
        .map(|hooks| {
            hooks
                .iter()
                .map(|hook| HookSpec {
                    path: hook.path().clone(),
                    args: hook.args().clone().unwrap_or_default(),
                    env: hook.env().clone().unwrap_or_default(),
                    timeout_seconds: hook
                        .timeout()
                        .filter(|timeout| *timeout > 0)
                        .map(|timeout| timeout as u64),
                })
                .collect()
        })
        .unwrap_or_default()
}
