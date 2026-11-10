//! Small `/proc` helpers shared by the launcher and reconciliation.

use std::fs;
use std::path::Path;

/// Reads `/proc/<pid>/stat` field 22 (start time in clock ticks).
///
/// The `comm` field can contain spaces and parentheses, so parsing starts after
/// the final `)`; the remainder begins at field 3.
pub fn start_time(pid: i32) -> Option<u64> {
    let stat = fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    after_comm
        .split_whitespace()
        .nth(19)
        .and_then(|value| value.parse().ok())
}

/// True only when the PID still exists and its start time matches the record.
///
/// A missing recorded start time cannot prove identity, so it is treated as a
/// different process. That prevents a stale or hand-edited record from killing
/// an unrelated process after PID reuse.
pub fn is_same_process(pid: i32, recorded_start_time: Option<u64>) -> bool {
    match (start_time(pid), recorded_start_time) {
        (Some(actual), Some(recorded)) => actual == recorded,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_own_start_time() {
        let pid = std::process::id() as i32;
        let recorded = start_time(pid).expect("own start time");
        assert!(is_same_process(pid, Some(recorded)));
        assert!(!is_same_process(pid, Some(recorded + 1)));
        assert!(!is_same_process(pid, None));
    }

    #[test]
    fn missing_process_is_not_alive() {
        assert!(!is_same_process(i32::MAX / 2, None));
    }
}
