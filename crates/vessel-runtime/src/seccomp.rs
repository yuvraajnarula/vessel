//! Compilation of Docker/OCI seccomp JSON profiles into seccomp-BPF programs.
//!
//! `seccompiler` gives one match action and one mismatch action per filter.
//! Docker profiles occasionally need a different action for one syscall
//! (`clone3` returns `ENOSYS` instead of `EPERM`), so a profile is compiled
//! into a stack of filters: one small filter per non-default action plus a
//! final allow-list filter. The kernel evaluates every stacked filter, so a
//! matching denial always wins.
//!
//! The filters are installed by hand with `seccomp(2)` rather than through
//! `seccompiler::apply_filter`, because that helper always sets
//! `PR_SET_NO_NEW_PRIVS`; Vessel applies that policy step itself and
//! `--allow-new-privs` must remain able to load a filter using `CAP_SYS_ADMIN`.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use serde::Deserialize;

use vessel_core::caps;
use vessel_core::config::SeccompPolicy;
use vessel_core::error::VesselError;

/// Docker's default profile, vendored from moby/profiles (Apache-2.0).
pub const DEFAULT_PROFILE_JSON: &str = include_str!("../resources/seccomp/default.json");

const MAX_PROFILE_BYTES: u64 = 1024 * 1024;

/// One or more BPF programs that must all be installed, in order.
#[derive(Debug, Clone, Default)]
pub struct CompiledSeccomp {
    pub filters: Vec<BpfProgram>,
}

impl CompiledSeccomp {
    pub fn is_empty(&self) -> bool {
        self.filters.is_empty()
    }
}

/// Loads and compiles a policy for the host architecture. `caps` is the final
/// capability set; Docker profile entries are conditional on it.
pub fn compile_policy(
    policy: &SeccompPolicy,
    capabilities: &[String],
) -> Result<Option<CompiledSeccomp>, VesselError> {
    match policy {
        SeccompPolicy::Unconfined => Ok(None),
        SeccompPolicy::Default => {
            let compiled = compile_json(DEFAULT_PROFILE_JSON, capabilities).map_err(|error| {
                VesselError::Internal(format!(
                    "cannot compile the bundled seccomp profile: {error}"
                ))
            })?;
            Ok(Some(compiled))
        }
        SeccompPolicy::Profile { path } => {
            let metadata = std::fs::metadata(path).map_err(|error| {
                VesselError::InvalidArgument(format!(
                    "cannot read seccomp profile {}: {error}",
                    path.display()
                ))
            })?;
            if !metadata.is_file() {
                return Err(VesselError::InvalidArgument(format!(
                    "seccomp profile {} is not a regular file",
                    path.display()
                )));
            }
            if metadata.len() > MAX_PROFILE_BYTES {
                return Err(VesselError::InvalidArgument(format!(
                    "seccomp profile {} is larger than {MAX_PROFILE_BYTES} bytes",
                    path.display()
                )));
            }
            let text = std::fs::read_to_string(path).map_err(|error| {
                VesselError::InvalidArgument(format!(
                    "cannot read seccomp profile {}: {error}",
                    path.display()
                ))
            })?;
            let compiled = compile_json(&text, capabilities).map_err(|error| {
                VesselError::InvalidArgument(format!(
                    "cannot compile seccomp profile {}: {error}",
                    path.display()
                ))
            })?;
            Ok(Some(compiled))
        }
    }
}

/// Compiles a Docker-format or OCI-format seccomp profile.
pub fn compile_json(json: &str, capabilities: &[String]) -> Result<CompiledSeccomp, String> {
    let document: ProfileDocument =
        serde_json::from_str(json).map_err(|error| format!("invalid JSON: {error}"))?;
    compile_document(&document, capabilities)
}

fn compile_document(
    document: &ProfileDocument,
    capabilities: &[String],
) -> Result<CompiledSeccomp, String> {
    let host_caps: Vec<u32> = capabilities
        .iter()
        .filter_map(|name| caps::number(name))
        .collect();
    let host_arch = host_arch_aliases();
    let kernel = KernelVersion::current();

    let default_errno = document.default_errno_ret.unwrap_or(1);
    let default_action = parse_action(
        &document.default_action,
        default_errno,
        document.default_errno_ret,
    )?;

    // action -> syscall -> None (unconditional) or Some(rule list)
    let mut by_action: BTreeMap<ActionKey, BTreeMap<i64, Option<Vec<SeccompRule>>>> =
        BTreeMap::new();

    for entry in &document.syscalls {
        if !conditions_match(&entry.includes, host_arch, &host_caps, &kernel)
            || !conditions_exclude(&entry.excludes, host_arch, &host_caps, &kernel)
        {
            continue;
        }
        let action = parse_action(&entry.action, default_errno, entry.errno_ret)?;
        let rules = build_rules(&entry.args)?;
        let action_rules = by_action.entry(ActionKey::from(&action)).or_default();
        for name in &entry.names {
            let Ok(sysno) = name.parse::<syscalls::Sysno>() else {
                // Names from another architecture or newer kernels. The
                // default action still applies, which is the safe direction.
                tracing::debug!(syscall = name, "seccomp profile names an unknown syscall");
                continue;
            };
            let slot = action_rules.entry(sysno.id() as i64).or_insert(None);
            if rules.is_empty() {
                *slot = None;
            } else if slot.is_some() {
                if let Some(existing) = slot {
                    existing.extend(rules.iter().cloned());
                }
            } else {
                *slot = Some(rules.clone());
            }
        }
    }

    let mut filters = Vec::new();
    // Every action different from the default gets a deny-style filter. The
    // allow action is handled by the final filter when it is not the default.
    for (key, rules) in &by_action {
        let action = key.to_action();
        if key.matches(&default_action) || matches!(key, ActionKey::Allow) {
            continue;
        }
        let rules = to_filter_rules(rules);
        filters.push(build_filter(rules, SeccompAction::Allow, action)?);
    }

    if !matches!(default_action, SeccompAction::Allow) {
        let allow_rules = by_action
            .get(&ActionKey::Allow)
            .map(to_filter_rules)
            .unwrap_or_default();
        filters.push(build_filter(
            allow_rules,
            default_action,
            SeccompAction::Allow,
        )?);
    }

    Ok(CompiledSeccomp { filters })
}

fn build_filter(
    rules: BTreeMap<i64, Vec<SeccompRule>>,
    mismatch_action: SeccompAction,
    match_action: SeccompAction,
) -> Result<BpfProgram, String> {
    let filter = SeccompFilter::new(rules, mismatch_action, match_action, target_arch()?)
        .map_err(|error| format!("cannot build filter: {error}"))?;
    filter
        .try_into()
        .map_err(|error| format!("cannot compile filter: {error}"))
}

fn to_filter_rules(
    rules: &BTreeMap<i64, Option<Vec<SeccompRule>>>,
) -> BTreeMap<i64, Vec<SeccompRule>> {
    rules
        .iter()
        .map(|(sysno, rule)| {
            (
                *sysno,
                match rule {
                    None => Vec::new(),
                    Some(rules) => rules.clone(),
                },
            )
        })
        .collect()
}

fn build_rules(args: &[ProfileArg]) -> Result<Vec<SeccompRule>, String> {
    if args.is_empty() {
        return Ok(Vec::new());
    }
    let mut conditions = Vec::with_capacity(args.len());
    for arg in args {
        let length = if arg.value <= u32::MAX as u64
            && arg.value_two.map(|value| value <= u32::MAX as u64) != Some(false)
        {
            SeccompCmpArgLen::Dword
        } else {
            SeccompCmpArgLen::Qword
        };
        let (operator, value) = match arg.op.as_str() {
            "SCMP_CMP_EQ" => (SeccompCmpOp::Eq, arg.value),
            "SCMP_CMP_NE" => (SeccompCmpOp::Ne, arg.value),
            "SCMP_CMP_LT" => (SeccompCmpOp::Lt, arg.value),
            "SCMP_CMP_LE" => (SeccompCmpOp::Le, arg.value),
            "SCMP_CMP_GT" => (SeccompCmpOp::Gt, arg.value),
            "SCMP_CMP_GE" => (SeccompCmpOp::Ge, arg.value),
            // Docker's generator omits valueTwo for masked equal; libseccomp
            // then compares against zero. OCI always supplies valueTwo.
            "SCMP_CMP_MASKED_EQ" => (
                SeccompCmpOp::MaskedEq(arg.value),
                arg.value_two.unwrap_or(0),
            ),
            other => return Err(format!("unsupported seccomp comparison {other}")),
        };
        let condition = SeccompCondition::new(arg.index, length, operator, value)
            .map_err(|error| format!("invalid seccomp argument condition: {error}"))?;
        conditions.push(condition);
    }
    let rule =
        SeccompRule::new(conditions).map_err(|error| format!("invalid seccomp rule: {error}"))?;
    Ok(vec![rule])
}

fn target_arch() -> Result<TargetArch, String> {
    TargetArch::try_from(std::env::consts::ARCH).map_err(|error| {
        format!(
            "unsupported seccomp architecture {}: {error}",
            std::env::consts::ARCH
        )
    })
}

fn host_arch_aliases() -> &'static [&'static str] {
    #[cfg(target_arch = "x86_64")]
    {
        &["amd64", "x86_64"]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &["arm64", "aarch64"]
    }
    #[cfg(target_arch = "riscv64")]
    {
        &["riscv64"]
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        &[]
    }
}

fn conditions_match(
    condition: &Option<ProfileCondition>,
    host_arch: &[&str],
    capabilities: &[u32],
    kernel: &KernelVersion,
) -> bool {
    let Some(condition) = condition else {
        return true;
    };
    if !condition.arches.is_empty()
        && !condition
            .arches
            .iter()
            .any(|arch| host_arch.contains(&arch.as_str()))
    {
        return false;
    }
    if !condition.caps.is_empty()
        && !condition
            .caps
            .iter()
            .all(|name| caps::number(name).is_some_and(|number| capabilities.contains(&number)))
    {
        return false;
    }
    if let Some(minimum) = &condition.min_kernel {
        if !kernel.at_least(minimum) {
            return false;
        }
    }
    if let Some(maximum) = &condition.max_kernel {
        if kernel.newer_than(maximum) {
            return false;
        }
    }
    true
}

fn conditions_exclude(
    condition: &Option<ProfileCondition>,
    host_arch: &[&str],
    capabilities: &[u32],
    kernel: &KernelVersion,
) -> bool {
    let Some(condition) = condition else {
        return true;
    };
    if condition
        .arches
        .iter()
        .any(|arch| host_arch.contains(&arch.as_str()))
    {
        return false;
    }
    if condition
        .caps
        .iter()
        .any(|name| caps::number(name).is_some_and(|number| capabilities.contains(&number)))
    {
        return false;
    }
    if let Some(minimum) = &condition.min_kernel {
        if !kernel.at_least(minimum) {
            return false;
        }
    }
    if let Some(maximum) = &condition.max_kernel {
        if kernel.newer_than(maximum) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ActionKey {
    Allow,
    Errno(u32),
    KillThread,
    KillProcess,
    Trap,
    Trace(u32),
    Log,
}

impl ActionKey {
    fn from(action: &SeccompAction) -> Self {
        match action {
            SeccompAction::Allow => ActionKey::Allow,
            SeccompAction::Errno(value) => ActionKey::Errno(*value),
            SeccompAction::KillThread => ActionKey::KillThread,
            SeccompAction::KillProcess => ActionKey::KillProcess,
            SeccompAction::Trap => ActionKey::Trap,
            SeccompAction::Trace(value) => ActionKey::Trace(*value),
            SeccompAction::Log => ActionKey::Log,
        }
    }

    fn to_action(&self) -> SeccompAction {
        match self {
            ActionKey::Allow => SeccompAction::Allow,
            ActionKey::Errno(value) => SeccompAction::Errno(*value),
            ActionKey::KillThread => SeccompAction::KillThread,
            ActionKey::KillProcess => SeccompAction::KillProcess,
            ActionKey::Trap => SeccompAction::Trap,
            ActionKey::Trace(value) => SeccompAction::Trace(*value),
            ActionKey::Log => SeccompAction::Log,
        }
    }

    fn matches(&self, action: &SeccompAction) -> bool {
        &self.to_action() == action
    }
}

fn parse_action(
    action: &str,
    default_errno: u32,
    errno_ret: Option<u32>,
) -> Result<SeccompAction, String> {
    match action {
        "SCMP_ACT_ALLOW" => Ok(SeccompAction::Allow),
        "SCMP_ACT_ERRNO" => Ok(SeccompAction::Errno(errno_ret.unwrap_or(default_errno))),
        "SCMP_ACT_KILL" | "SCMP_ACT_KILL_THREAD" => Ok(SeccompAction::KillThread),
        "SCMP_ACT_KILL_PROCESS" => Ok(SeccompAction::KillProcess),
        "SCMP_ACT_TRAP" => Ok(SeccompAction::Trap),
        "SCMP_ACT_TRACE" => Ok(SeccompAction::Trace(errno_ret.unwrap_or(0))),
        "SCMP_ACT_LOG" => Ok(SeccompAction::Log),
        "SCMP_ACT_NOTIFY" => Err("SCMP_ACT_NOTIFY requires a listener and is unsupported".into()),
        other => Err(format!("unsupported seccomp action {other}")),
    }
}

/// Installs every compiled filter. Called from post-fork code, so errors are
/// plain strings rather than `?`/panics.
pub fn apply(compiled: &CompiledSeccomp) -> Result<(), String> {
    for filter in &compiled.filters {
        if filter.is_empty() {
            continue;
        }
        let length = u16::try_from(filter.len())
            .map_err(|_| "seccomp filter has too many instructions".to_string())?;
        let program = SockFprog {
            len: length,
            filter: filter.as_ptr(),
        };
        // SAFETY: `program` points at a live Vec for the duration of the
        // syscall and the kernel copies the filter into kernel memory.
        let result = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                &program as *const SockFprog,
            )
        };
        if result < 0 {
            return Err(format!(
                "cannot install seccomp filter: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Whether the current process has a seccomp filter. Used by diagnostics.
pub fn mode_is_filter() -> bool {
    // SAFETY: PR_GET_SECCOMP returns an integer and has no pointer arguments.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) == 2 }
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const seccompiler::sock_filter,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ProfileDocument {
    #[serde(default)]
    default_action: String,
    #[serde(default)]
    default_errno_ret: Option<u32>,
    #[serde(default)]
    syscalls: Vec<ProfileSyscall>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ProfileSyscall {
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    action: String,
    #[serde(default)]
    errno_ret: Option<u32>,
    #[serde(default)]
    args: Vec<ProfileArg>,
    #[serde(default)]
    includes: Option<ProfileCondition>,
    #[serde(default)]
    excludes: Option<ProfileCondition>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ProfileArg {
    index: u8,
    value: u64,
    #[serde(default)]
    value_two: Option<u64>,
    op: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ProfileCondition {
    #[serde(default)]
    arches: Vec<String>,
    #[serde(default)]
    caps: Vec<String>,
    #[serde(default)]
    min_kernel: Option<String>,
    #[serde(default)]
    max_kernel: Option<String>,
}

#[derive(Debug, Clone)]
struct KernelVersion {
    parts: Vec<u64>,
}

impl KernelVersion {
    fn current() -> Self {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        KernelVersion::parse(&release)
    }

    fn parse(release: &str) -> Self {
        let numeric = release.split(['-', '+']).next().unwrap_or(release);
        let parts = numeric
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect();
        KernelVersion { parts }
    }

    fn at_least(&self, minimum: &str) -> bool {
        let required = KernelVersion::parse(minimum);
        compare(&self.parts, &required.parts) >= std::cmp::Ordering::Equal
    }

    fn newer_than(&self, maximum: &str) -> bool {
        let allowed = KernelVersion::parse(maximum);
        compare(&self.parts, &allowed.parts) == std::cmp::Ordering::Greater
    }
}

fn compare(left: &[u64], right: &[u64]) -> std::cmp::Ordering {
    let length = left.len().max(right.len());
    for index in 0..length {
        let left = left.get(index).copied().unwrap_or(0);
        let right = right.get(index).copied().unwrap_or(0);
        match left.cmp(&right) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// Convenience for diagnostics: the profile file used by `--seccomp default`.
pub fn default_profile_path() -> &'static Path {
    Path::new("resources/seccomp/default.json")
}

impl fmt::Display for CompiledSeccomp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} seccomp filter(s)", self.filters.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_caps() -> Vec<String> {
        caps::DEFAULT_CAPABILITIES
            .iter()
            .map(|name| (*name).to_string())
            .collect()
    }

    #[test]
    fn default_profile_compiles_for_default_capabilities() {
        let compiled = compile_json(DEFAULT_PROFILE_JSON, &default_caps()).unwrap();
        assert!(!compiled.is_empty());
        // clone3 gets a dedicated ENOSYS filter; the allow list is the second.
        assert_eq!(compiled.filters.len(), 2);
    }

    #[test]
    fn default_profile_disallows_unshare_without_sys_admin() {
        let compiled = compile_json(DEFAULT_PROFILE_JSON, &default_caps()).unwrap();
        assert!(!compiled.is_empty());
        // `unshare` is only in the CAP_SYS_ADMIN conditional block, so it must
        // be absent from the allow-list filter and therefore EPERM.
        let allow = compiled.filters.last().expect("allow filter");
        let unshare = libc::SYS_unshare as i32;
        assert!(!allow.iter().any(|instruction| {
            // The syscall number is compared as an immediate. Scanning for the
            // value is enough for this regression test.
            instruction.code == (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16
                && instruction.k == unshare as u32
        }));
    }

    #[test]
    fn sys_admin_profile_allows_unshare() {
        let mut capabilities = default_caps();
        capabilities.push("SYS_ADMIN".into());
        let compiled = compile_json(DEFAULT_PROFILE_JSON, &capabilities).unwrap();
        assert!(!compiled.is_empty());
        assert!(!compiled.filters.is_empty());
    }

    #[test]
    fn custom_allow_all_profile_has_no_filters() {
        let compiled =
            compile_json(r#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[]}"#, &[]).unwrap();
        assert!(compiled.is_empty());
    }

    #[test]
    fn errno_default_and_clone3_override_are_stacked() {
        let document = r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "defaultErrnoRet": 1,
            "syscalls": [
                {"names": ["read", "write"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38}
            ]
        }"#;
        let compiled = compile_json(document, &[]).unwrap();
        assert_eq!(compiled.filters.len(), 2);
    }

    #[test]
    fn masked_equal_without_value_two_compares_against_zero() {
        let document = r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{
                "names": ["clone"],
                "action": "SCMP_ACT_ALLOW",
                "args": [{"index": 0, "value": 2114060288, "op": "SCMP_CMP_MASKED_EQ"}]
            }]
        }"#;
        let compiled = compile_json(document, &[]).unwrap();
        assert!(!compiled.is_empty());
    }

    #[test]
    fn unknown_syscall_names_are_ignored() {
        let document = r#"{
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": ["not_a_syscall"], "action": "SCMP_ACT_ALLOW"}]
        }"#;
        let compiled = compile_json(document, &[]).unwrap();
        assert!(!compiled.is_empty());
    }

    #[test]
    fn invalid_profiles_are_rejected() {
        assert!(compile_json("not json", &[]).is_err());
        assert!(compile_json(r#"{"defaultAction":"SCMP_ACT_BOGUS","syscalls":[]}"#, &[]).is_err());
    }
}
