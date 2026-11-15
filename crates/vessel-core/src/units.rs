//! Parsing for size and CPU flags.

use crate::error::VesselError;

/// Parses Docker-style sizes: `1024`, `512k`, `32m`, `1.5g`.
pub fn parse_size(text: &str) -> Result<u64, VesselError> {
    let value = text.trim();
    if value.is_empty() {
        return Err(VesselError::InvalidArgument("size is empty".into()));
    }

    let (number, suffix) = split_number(value);
    let multiplier = match suffix.to_ascii_lowercase().as_str() {
        "" | "b" => 1_f64,
        "k" | "kb" | "kib" => 1024_f64,
        "m" | "mb" | "mib" => 1024_f64.powi(2),
        "g" | "gb" | "gib" => 1024_f64.powi(3),
        "t" | "tb" | "tib" => 1024_f64.powi(4),
        other => {
            return Err(VesselError::InvalidArgument(format!(
                "size {text:?} has unknown suffix {other:?}"
            )))
        }
    };

    let parsed = number
        .parse::<f64>()
        .map_err(|_| VesselError::InvalidArgument(format!("size {text:?} is not a number")))?;
    if !parsed.is_finite() || parsed <= 0.0 {
        return Err(VesselError::InvalidArgument(format!(
            "size {text:?} must be positive"
        )));
    }
    let bytes = parsed * multiplier;
    if bytes > u64::MAX as f64 {
        return Err(VesselError::InvalidArgument(format!(
            "size {text:?} is too large"
        )));
    }
    Ok(bytes.round() as u64)
}

fn split_number(value: &str) -> (&str, &str) {
    let boundary = value
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(value.len());
    (&value[..boundary], &value[boundary..])
}

/// Parses a duration: `30s`, `5m`, `1h`, or a bare number of seconds.
pub fn parse_duration(text: &str) -> Result<std::time::Duration, VesselError> {
    let value = text.trim();
    if value.is_empty() {
        return Err(VesselError::InvalidArgument("duration is empty".into()));
    }
    let (number, suffix) = split_number(value);
    let parsed: f64 = number
        .parse::<f64>()
        .map_err(|_| VesselError::InvalidArgument(format!("duration {text:?} is not a number")))?;
    if !parsed.is_finite() || parsed < 0.0 {
        return Err(VesselError::InvalidArgument(format!(
            "duration {text:?} must be non-negative"
        )));
    }
    let secs = match suffix.to_ascii_lowercase().as_str() {
        "" | "s" | "sec" | "secs" => parsed,
        "m" | "min" | "mins" => parsed * 60.0,
        "h" | "hr" | "hrs" => parsed * 3600.0,
        "d" | "day" | "days" => parsed * 86400.0,
        other => {
            return Err(VesselError::InvalidArgument(format!(
                "duration {text:?} has unknown suffix {other:?}"
            )))
        }
    };
    if secs > (u64::MAX as f64) / 1_000_000_000.0 {
        return Err(VesselError::InvalidArgument(format!(
            "duration {text:?} is too large"
        )));
    }
    let nanos = (secs * 1_000_000_000.0).round() as u64;
    Ok(std::time::Duration::from_nanos(nanos))
}

/// Parses `--memory-swap`: `-1` means unlimited (no limit written).
pub fn parse_memory_swap(text: &str) -> Result<Option<u64>, VesselError> {
    if text.trim() == "-1" {
        return Ok(None);
    }
    Ok(Some(parse_size(text)?))
}

/// Parses `--cpus` into a cgroup v2 quota and a 100 ms period.
pub fn parse_cpus(text: &str) -> Result<(u64, u64), VesselError> {
    let period = 100_000_u64;
    let value = text.trim();
    let cpus = value
        .parse::<f64>()
        .map_err(|_| VesselError::InvalidArgument(format!("cpus {text:?} is not a number")))?;
    if !cpus.is_finite() || cpus <= 0.0 {
        return Err(VesselError::InvalidArgument(format!(
            "cpus {text:?} must be positive"
        )));
    }
    if cpus > 1024.0 {
        return Err(VesselError::InvalidArgument(format!(
            "cpus {text:?} is unreasonably large"
        )));
    }
    let quota = ((cpus * period as f64).round() as u64).max(1_000);
    Ok((quota, period))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sizes_with_suffixes() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("1k").unwrap(), 1024);
        assert_eq!(parse_size("32M").unwrap(), 32 * 1024 * 1024);
        assert_eq!(parse_size("1.5g").unwrap(), 1_610_612_736);
        assert_eq!(parse_size("2GiB").unwrap(), 2 * 1024 * 1024 * 1024);
    }

    #[test]
    fn rejects_bad_sizes() {
        for text in ["", "abc", "12x", "0", "-1", "-5m", "1.2.3g"] {
            assert!(parse_size(text).is_err(), "{text:?} should be invalid");
        }
    }

    #[test]
    fn parses_swap_limit() {
        assert_eq!(parse_memory_swap("-1").unwrap(), None);
        assert_eq!(parse_memory_swap("64m").unwrap(), Some(64 * 1024 * 1024));
        assert!(parse_memory_swap("nope").is_err());
    }

    #[test]
    fn parses_cpus_into_quota() {
        assert_eq!(parse_cpus("0.5").unwrap(), (50_000, 100_000));
        assert_eq!(parse_cpus("2").unwrap(), (200_000, 100_000));
        assert!(parse_cpus("0").is_err());
        assert!(parse_cpus("many").is_err());
    }
}
