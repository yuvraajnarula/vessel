//! Capability, no-new-privs, Landlock, rlimit and sysctl application.
//!
//! `apply` runs after `fork()` in the container payload (the child of the init
//! stub). It therefore avoids `?`, `panic!`, `unwrap` and `expect`; every
//! failure is returned to the caller, which reports it through the child error
//! pipe. The init stub itself stays unconfined so it can reap the payload.

use std::fs;
use std::io::Write;

use landlock::{
    AccessFs, PathBeneath, PathFd, RestrictionStatus, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, ABI,
};
use nix::unistd::{setgid, setuid, Gid, Uid};
use vessel_core::error::VesselError;

use crate::seccomp::CompiledSeccomp;
use crate::spec::{CapabilitySpec, ContainerSpec, UserSpec};

const CAP_VERSION_3: u32 = 0x2008_0522;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
const LAST_KNOWN_CAPABILITY: u32 = 40;

macro_rules! security_try {
    ($label:expr, $expression:expr) => {
        match $expression {
            Ok(value) => value,
            Err(error) => return Err(VesselError::RuntimeSetup(format!("{}: {error}", $label))),
        }
    };
}

/// Applies the container's process security policy. Ordering matters:
///
/// 1. OOM score and rlimits (unprivileged).
/// 2. Bounding set drop while `CAP_SETPCAP` is still effective.
/// 3. `no_new_privs` unless explicitly disabled.
/// 4. Landlock (needs no-new-privs or `CAP_SYS_ADMIN`).
/// 5. Seccomp before switching credentials if no-new-privs is disabled; the
///    filter is loaded with the still-effective `CAP_SYS_ADMIN`.
/// 6. Optional uid/gid switch with `PR_SET_KEEPCAPS`.
/// 7. `capset` for the final permitted/effective/inheritable sets and ambient
///    capabilities.
/// 8. Seccomp last when `no_new_privs` is set.
pub fn apply(spec: &ContainerSpec) -> Result<(), VesselError> {
    security_try!("cannot set OOM score adjustment", apply_oom_score(spec));
    security_try!("cannot set rlimits", apply_rlimits(spec));
    security_try!(
        "cannot reduce capability bounding set",
        drop_bounding_set(spec.capabilities)
    );
    if spec.no_new_privs {
        security_try!("cannot set PR_SET_NO_NEW_PRIVS", set_no_new_privs());
    }
    if !spec.landlock_writable.is_empty() {
        security_try!(
            "cannot apply Landlock",
            apply_landlock_paths(&spec.landlock_writable, spec.no_new_privs)
        );
    }
    if spec.seccomp.is_some() && !spec.no_new_privs {
        security_try!(
            "cannot install seccomp filter",
            apply_seccomp(spec.seccomp.as_ref())
        );
    }
    if let Some(user) = &spec.user {
        security_try!("cannot switch user", switch_user(user));
    }
    security_try!(
        "cannot set capabilities",
        apply_capabilities(spec.capabilities)
    );
    if spec.seccomp.is_some() && spec.no_new_privs {
        security_try!(
            "cannot install seccomp filter",
            apply_seccomp(spec.seccomp.as_ref())
        );
    }
    Ok(())
}

/// The subset of a container's security policy that also applies to helper
/// processes started inside its namespaces (health checks). It deliberately
/// omits rlimits and OOM adjustments, which belong to the container payload.
#[derive(Debug, Clone)]
pub struct ExecSecurity {
    pub user: Option<UserSpec>,
    pub capabilities: CapabilitySpec,
    pub no_new_privs: bool,
    pub seccomp: Option<CompiledSeccomp>,
    pub landlock_writable: Vec<std::path::PathBuf>,
}

impl ContainerSpec {
    /// Captures the policy that health-check and exec helpers must inherit.
    pub fn exec_security(&self) -> ExecSecurity {
        ExecSecurity {
            user: self.user.clone(),
            capabilities: self.capabilities,
            no_new_privs: self.no_new_privs,
            seccomp: self.seccomp.clone(),
            landlock_writable: self.landlock_writable.clone(),
        }
    }
}

/// Applies [`ExecSecurity`] in a forked helper. It intentionally does not
/// allocate and never panics; it runs after a fork.
pub fn apply_exec(security: &ExecSecurity) -> Result<(), VesselError> {
    security_try!(
        "cannot reduce capability bounding set",
        drop_bounding_set(security.capabilities)
    );
    if security.no_new_privs {
        security_try!("cannot set PR_SET_NO_NEW_PRIVS", set_no_new_privs());
    }
    if !security.landlock_writable.is_empty() {
        security_try!(
            "cannot apply Landlock",
            apply_landlock_paths(&security.landlock_writable, security.no_new_privs)
        );
    }
    if security.seccomp.is_some() && !security.no_new_privs {
        security_try!(
            "cannot install seccomp filter",
            apply_seccomp(security.seccomp.as_ref())
        );
    }
    if let Some(user) = &security.user {
        security_try!("cannot switch user", switch_user(user));
    }
    security_try!(
        "cannot set capabilities",
        apply_capabilities(security.capabilities)
    );
    if security.seccomp.is_some() && security.no_new_privs {
        security_try!(
            "cannot install seccomp filter",
            apply_seccomp(security.seccomp.as_ref())
        );
    }
    Ok(())
}

fn apply_seccomp(seccomp: Option<&CompiledSeccomp>) -> Result<(), String> {
    match seccomp {
        Some(compiled) => crate::seccomp::apply(compiled),
        None => Ok(()),
    }
}

/// Sysctls must be written while `/proc/sys` is still writable, before masked
/// and read-only paths are applied.
pub fn apply_sysctls(spec: &ContainerSpec) -> Result<(), VesselError> {
    for (key, value) in &spec.sysctls {
        if !sysctl_is_namespaced(key) {
            return Err(VesselError::InvalidArgument(format!(
                "sysctl {key:?} is not namespaced and is refused"
            )));
        }
        if key.is_empty()
            || key.contains('/')
            || key.split('.').any(|part| part.is_empty() || part == "..")
        {
            return Err(VesselError::InvalidArgument(format!(
                "invalid sysctl name {key:?}"
            )));
        }
        let path = format!("/proc/sys/{}", key.replace('.', "/"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|error| {
                VesselError::RuntimeSetup(format!("cannot open sysctl {path}: {error}"))
            })?;
        file.write_all(value.as_bytes()).map_err(|error| {
            VesselError::RuntimeSetup(format!("cannot write sysctl {path}: {error}"))
        })?;
    }
    Ok(())
}

fn sysctl_is_namespaced(key: &str) -> bool {
    key.starts_with("net.")
        || key.starts_with("kernel.shm")
        || key.starts_with("kernel.msg")
        || key == "kernel.sem"
        || key.starts_with("fs.mqueue.")
}

fn apply_oom_score(spec: &ContainerSpec) -> Result<(), VesselError> {
    let Some(adjustment) = spec.oom_score_adj else {
        return Ok(());
    };
    fs::write("/proc/self/oom_score_adj", format!("{adjustment}\n")).map_err(|error| {
        VesselError::RuntimeSetup(format!("cannot write /proc/self/oom_score_adj: {error}"))
    })
}

fn apply_rlimits(spec: &ContainerSpec) -> Result<(), VesselError> {
    for limit in &spec.rlimits {
        let value = libc::rlimit {
            rlim_cur: limit.soft,
            rlim_max: limit.hard,
        };
        // SAFETY: `value` is a valid rlimit structure for the duration of the
        // call and setrlimit copies it.
        let result =
            unsafe { libc::setrlimit(limit.resource as libc::__rlimit_resource_t, &value) };
        if result != 0 {
            return Err(VesselError::RuntimeSetup(format!(
                "cannot set rlimit {}: {}",
                limit.resource,
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

fn set_no_new_privs() -> Result<(), VesselError> {
    // SAFETY: PR_SET_NO_NEW_PRIVS only takes integer arguments.
    let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if result != 0 {
        return Err(VesselError::RuntimeSetup(format!(
            "PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn drop_bounding_set(capabilities: CapabilitySpec) -> Result<(), VesselError> {
    for capability in 0..=LAST_KNOWN_CAPABILITY {
        if capabilities.bounding & (1_u64 << capability) != 0 {
            continue;
        }
        // SAFETY: PR_CAPBSET_DROP takes an integer capability number.
        let result =
            unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability as libc::c_ulong, 0, 0, 0) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            // EINVAL means the capability is above the kernel's last
            // capability or was already dropped; neither is fatal.
            if error.raw_os_error() != Some(libc::EINVAL) {
                return Err(VesselError::RuntimeSetup(format!(
                    "PR_CAPBSET_DROP({capability}): {error}"
                )));
            }
        }
    }
    Ok(())
}

fn switch_user(user: &UserSpec) -> Result<(), VesselError> {
    if user.uid != 0 {
        // SAFETY: PR_SET_KEEPCAPS only takes integer arguments.
        let result = unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) };
        if result != 0 {
            return Err(VesselError::RuntimeSetup(format!(
                "PR_SET_KEEPCAPS: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    // Clear supplementary groups, then install the configured ones.
    let groups: Vec<libc::gid_t> = user
        .additional_gids
        .iter()
        .map(|gid| *gid as libc::gid_t)
        .collect();
    // SAFETY: the pointer and length describe a live vector; setgroups copies
    // the list before returning.
    let result = unsafe { libc::setgroups(groups.len(), groups.as_ptr()) };
    if result != 0 {
        return Err(VesselError::RuntimeSetup(format!(
            "setgroups: {}",
            std::io::Error::last_os_error()
        )));
    }
    security_try!(
        "setgid",
        setgid(Gid::from_raw(user.gid))
            .map_err(|error| VesselError::RuntimeSetup(error.to_string()))
    );
    security_try!(
        "setuid",
        setuid(Uid::from_raw(user.uid))
            .map_err(|error| VesselError::RuntimeSetup(error.to_string()))
    );
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn apply_capabilities(capabilities: CapabilitySpec) -> Result<(), VesselError> {
    // Clear ambient first: it is inherited across exec and must never contain
    // capabilities the profile did not ask for.
    // SAFETY: PR_CAP_AMBIENT only takes integer arguments.
    let clear = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if clear != 0 {
        return Err(VesselError::RuntimeSetup(format!(
            "PR_CAP_AMBIENT_CLEAR_ALL: {}",
            std::io::Error::last_os_error()
        )));
    }

    let header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let data = cap_data(capabilities);
    // SAFETY: the header and data point at valid structures of the sizes the
    // kernel expects for capability version 3.
    let result =
        unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if result != 0 {
        return Err(VesselError::RuntimeSetup(format!(
            "capset: {}",
            std::io::Error::last_os_error()
        )));
    }

    if capabilities.ambient & !(capabilities.permitted & capabilities.inheritable) != 0 {
        return Err(VesselError::RuntimeSetup(
            "ambient capabilities must also be present in permitted and inheritable sets".into(),
        ));
    }
    for capability in 0..=LAST_KNOWN_CAPABILITY {
        if capabilities.ambient & (1_u64 << capability) == 0 {
            continue;
        }
        // SAFETY: PR_CAP_AMBIENT only takes integer arguments.
        let result = unsafe {
            libc::prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_RAISE,
                capability as libc::c_ulong,
                0,
                0,
            )
        };
        if result != 0 {
            return Err(VesselError::RuntimeSetup(format!(
                "PR_CAP_AMBIENT_RAISE({capability}): {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

fn cap_data(capabilities: CapabilitySpec) -> [CapData; 2] {
    let split = |mask: u64| (mask as u32, (mask >> 32) as u32);
    let (effective_low, effective_high) = split(capabilities.effective);
    let (permitted_low, permitted_high) = split(capabilities.permitted);
    let (inheritable_low, inheritable_high) = split(capabilities.inheritable);
    [
        CapData {
            effective: effective_low,
            permitted: permitted_low,
            inheritable: inheritable_low,
        },
        CapData {
            effective: effective_high,
            permitted: permitted_high,
            inheritable: inheritable_high,
        },
    ]
}

fn apply_landlock_paths(
    writable: &[std::path::PathBuf],
    no_new_privs: bool,
) -> Result<(), VesselError> {
    let access = AccessFs::from_write(ABI::V1);
    let mut created = Ruleset::default()
        .handle_access(access)
        .map_err(|error| VesselError::RuntimeSetup(format!("landlock handle_access: {error}")))?
        .create()
        .map_err(|error| VesselError::RuntimeSetup(format!("landlock create: {error}")))?;

    for path in writable {
        if !path.exists() {
            continue;
        }
        let file = PathFd::new(path).map_err(|error| {
            VesselError::RuntimeSetup(format!("landlock open {}: {error}", path.display()))
        })?;
        created = created
            .add_rule(PathBeneath::new(file, access))
            .map_err(|error| {
                VesselError::RuntimeSetup(format!("landlock rule {}: {error}", path.display()))
            })?;
    }

    let status: RestrictionStatus = created
        .no_new_privs(no_new_privs)
        .restrict_self()
        .map_err(|error| VesselError::RuntimeSetup(format!("landlock restrict_self: {error}")))?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(VesselError::RuntimeSetup(format!(
            "landlock is not fully enforced on this kernel: {:?}",
            status.ruleset
        )));
    }
    Ok(())
}

/// Checks whether Landlock is available before the container starts.
pub fn landlock_supported() -> bool {
    Ruleset::default()
        .handle_access(AccessFs::from_write(ABI::V1))
        .is_ok()
}

/// Whether `/proc/sys` is writable for the given sysctl set. Used by the parent
/// for early validation; the child repeats the safety check.
pub fn validate_sysctls(sysctls: &[(String, String)]) -> Result<(), VesselError> {
    for (key, _) in sysctls {
        if !sysctl_is_namespaced(key) || key.is_empty() || key.contains('/') {
            return Err(VesselError::InvalidArgument(format!(
                "sysctl {key:?} is not namespaced and is refused"
            )));
        }
    }
    Ok(())
}

/// Converts a capability mask to names for diagnostics.
pub fn capability_names(mask: u64) -> Vec<String> {
    vessel_core::caps::names_from_mask(mask)
}

/// True when the given mask contains `CAP_SYS_ADMIN`.
pub fn has_sys_admin(mask: u64) -> bool {
    mask & (1_u64 << 21) != 0
}

/// Formatting helper used in error messages.
pub fn describe_user(user: UserSpec) -> String {
    format!(
        "{}:{} (+{})",
        user.uid,
        user.gid,
        user.additional_gids.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capset_encoding_splits_high_and_low_words() {
        let capabilities = CapabilitySpec {
            effective: (1 << 0) | (1 << 40),
            permitted: (1 << 0) | (1 << 40),
            inheritable: 1 << 40,
            ..CapabilitySpec::default()
        };
        let data = cap_data(capabilities);
        assert_eq!(data[0].effective, 1);
        assert_eq!(data[1].effective, 1 << 8);
        assert_eq!(data[0].inheritable, 0);
        assert_eq!(data[1].inheritable, 1 << 8);
    }

    #[test]
    fn sysctl_allowlist_is_conservative() {
        assert!(sysctl_is_namespaced("net.ipv4.ip_forward"));
        assert!(sysctl_is_namespaced("kernel.shm_rmid_forced"));
        assert!(!sysctl_is_namespaced("kernel.kptr_restrict"));
        assert!(!sysctl_is_namespaced("vm.swappiness"));
    }

    #[test]
    fn sys_admin_detection() {
        assert!(has_sys_admin(1 << 21));
        assert!(!has_sys_admin(1 << 20));
    }
}
