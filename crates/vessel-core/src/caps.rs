//! Linux capability names and sets.
//!
//! Names follow `capabilities(7)` without the `CAP_` prefix. Parsing accepts an
//! optional `CAP_` prefix and is case-insensitive, matching Docker's CLI.

use crate::error::VesselError;

/// All capabilities Vessel knows about, in numeric order.
pub const ALL_CAPABILITIES: &[(&str, u32)] = &[
    ("CHOWN", 0),
    ("DAC_OVERRIDE", 1),
    ("DAC_READ_SEARCH", 2),
    ("FOWNER", 3),
    ("FSETID", 4),
    ("KILL", 5),
    ("SETGID", 6),
    ("SETUID", 7),
    ("SETPCAP", 8),
    ("LINUX_IMMUTABLE", 9),
    ("NET_BIND_SERVICE", 10),
    ("NET_BROADCAST", 11),
    ("NET_ADMIN", 12),
    ("NET_RAW", 13),
    ("IPC_LOCK", 14),
    ("IPC_OWNER", 15),
    ("SYS_MODULE", 16),
    ("SYS_RAWIO", 17),
    ("SYS_CHROOT", 18),
    ("SYS_PTRACE", 19),
    ("SYS_PACCT", 20),
    ("SYS_ADMIN", 21),
    ("SYS_BOOT", 22),
    ("SYS_NICE", 23),
    ("SYS_RESOURCE", 24),
    ("SYS_TIME", 25),
    ("SYS_TTY_CONFIG", 26),
    ("MKNOD", 27),
    ("LEASE", 28),
    ("AUDIT_WRITE", 29),
    ("AUDIT_CONTROL", 30),
    ("SETFCAP", 31),
    ("MAC_OVERRIDE", 32),
    ("MAC_ADMIN", 33),
    ("SYSLOG", 34),
    ("WAKE_ALARM", 35),
    ("BLOCK_SUSPEND", 36),
    ("AUDIT_READ", 37),
    ("PERFMON", 38),
    ("BPF", 39),
    ("CHECKPOINT_RESTORE", 40),
];

/// Docker's default capability set (14 capabilities). Keeping ordinary images
/// working is the reason these are present; anything else is opt-in.
pub const DEFAULT_CAPABILITIES: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "FSETID",
    "FOWNER",
    "MKNOD",
    "NET_RAW",
    "SETGID",
    "SETUID",
    "SETFCAP",
    "SETPCAP",
    "NET_BIND_SERVICE",
    "SYS_CHROOT",
    "KILL",
    "AUDIT_WRITE",
];

/// Resolves `--cap-drop`/`--cap-add` values against the default set.
///
/// `ALL` is accepted in either list. Drops are applied before additions, so
/// `--cap-drop ALL --cap-add CHOWN` leaves exactly `CHOWN`.
pub fn resolve(drop: &[String], add: &[String]) -> Result<Vec<String>, VesselError> {
    let mut allowed: Vec<(String, u32)> = DEFAULT_CAPABILITIES
        .iter()
        .map(|name| ((*name).to_string(), number(name).unwrap_or(0)))
        .collect();

    for value in drop {
        if is_all(value) {
            allowed.clear();
        } else {
            let name = normalize(value)?;
            allowed.retain(|(existing, _)| existing != &name);
        }
    }
    for value in add {
        if is_all(value) {
            allowed = ALL_CAPABILITIES
                .iter()
                .map(|(name, number)| ((*name).to_string(), *number))
                .collect();
        } else {
            let name = normalize(value)?;
            if !allowed.iter().any(|(existing, _)| existing == &name) {
                let number = number(&name).ok_or_else(|| invalid(value))?;
                allowed.push((name, number));
            }
        }
    }

    allowed.sort_by_key(|(_, number)| *number);
    Ok(allowed.into_iter().map(|(name, _)| name).collect())
}

/// Parses an explicit list of names (for example from an OCI config).
pub fn resolve_names(names: &[String]) -> Result<Vec<String>, VesselError> {
    let mut parsed = Vec::with_capacity(names.len());
    for name in names {
        parsed.push((normalize(name)?, number(name).unwrap_or(0)));
    }
    parsed.sort_by_key(|(_, number)| *number);
    parsed.dedup_by(|left, right| left.0 == right.0);
    Ok(parsed.into_iter().map(|(name, _)| name).collect())
}

/// Converts names to the 64-bit capability mask used by `capset(2)`.
pub fn mask_from_names(names: &[String]) -> Result<u64, VesselError> {
    let mut mask = 0_u64;
    for name in names {
        let number = number(name).ok_or_else(|| invalid(name))?;
        mask |= 1_u64 << number;
    }
    Ok(mask)
}

/// Converts a capability mask back to sorted names. Unknown bits are ignored.
pub fn names_from_mask(mask: u64) -> Vec<String> {
    ALL_CAPABILITIES
        .iter()
        .filter(|(_, number)| mask & (1_u64 << number) != 0)
        .map(|(name, _)| (*name).to_string())
        .collect()
}

/// Numeric value for a capability name, accepting `CAP_` and any casing.
pub fn number(name: &str) -> Option<u32> {
    let normalized = name
        .trim()
        .strip_prefix("CAP_")
        .or_else(|| name.trim().strip_prefix("cap_"))
        .unwrap_or(name.trim());
    ALL_CAPABILITIES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(normalized))
        .map(|(_, number)| *number)
}

fn normalize(value: &str) -> Result<String, VesselError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid(value));
    }
    let without_prefix = trimmed
        .strip_prefix("CAP_")
        .or_else(|| trimmed.strip_prefix("cap_"))
        .unwrap_or(trimmed);
    ALL_CAPABILITIES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(without_prefix))
        .map(|(name, _)| (*name).to_string())
        .ok_or_else(|| invalid(value))
}

fn is_all(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case("ALL")
}

fn invalid(value: &str) -> VesselError {
    VesselError::InvalidArgument(format!("unknown capability: {value}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn default_mask_matches_docker() {
        let mask = mask_from_names(&strings(DEFAULT_CAPABILITIES)).unwrap();
        assert_eq!(mask, 0x0000_0000_a804_25fb);
        let mut round_trip = names_from_mask(0x0000_0000_a804_25fb);
        round_trip.sort();
        let mut expected = strings(DEFAULT_CAPABILITIES);
        expected.sort();
        assert_eq!(round_trip, expected);
    }

    #[test]
    fn drop_all_then_add_keeps_only_the_added_capability() {
        let resolved = resolve(&strings(&["ALL"]), &strings(&["cap_chown"])).unwrap();
        assert_eq!(resolved, strings(&["CHOWN"]));
    }

    #[test]
    fn drop_and_add_are_case_insensitive() {
        let resolved = resolve(&strings(&["net_raw"]), &strings(&["CAP_SYS_ADMIN"])).unwrap();
        assert!(resolved.contains(&"SYS_ADMIN".to_string()));
        assert!(!resolved.contains(&"NET_RAW".to_string()));
    }

    #[test]
    fn unknown_capabilities_are_rejected() {
        let error = resolve(&[], &strings(&["NOT_A_CAP"])).unwrap_err();
        assert_eq!(error.code(), "E_INVALID_ARGUMENT");
    }

    #[test]
    fn mask_round_trip_ignores_unknown_bits() {
        assert_eq!(names_from_mask(1_u64 << 63), Vec::<String>::new());
        let names = names_from_mask((1 << 0) | (1 << 40));
        assert_eq!(names, strings(&["CHOWN", "CHECKPOINT_RESTORE"]));
    }
}
