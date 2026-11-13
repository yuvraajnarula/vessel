//! Container labels and the `label=KEY[=VALUE]` filter syntax (roadmap 6.8).

use std::collections::BTreeMap;

use crate::error::VesselError;

/// Parses a `KEY=VALUE` or bare `KEY` label. Keys are restricted to the
/// characters Docker accepts so they stay safe in API paths and event fields.
pub fn parse(value: &str) -> Result<(String, String), VesselError> {
    let (key, value) = match value.split_once('=') {
        Some((key, value)) => (key, value),
        None => (value, ""),
    };
    validate_key(key)?;
    Ok((key.to_string(), value.to_string()))
}

/// Validates a label key (an empty value is allowed).
pub fn validate_key(key: &str) -> Result<(), VesselError> {
    if key.is_empty() {
        return Err(VesselError::InvalidArgument(
            "label key must not be empty".into(),
        ));
    }
    if !key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(VesselError::InvalidArgument(format!(
            "label key {key:?} may only contain letters, digits, '.', '_', '-' and '/'"
        )));
    }
    Ok(())
}

/// Parses a user-supplied label map, rejecting duplicates.
pub fn parse_all(values: &[String]) -> Result<BTreeMap<String, String>, VesselError> {
    let mut labels = BTreeMap::new();
    for value in values {
        let (key, value) = parse(value)?;
        if labels.insert(key.clone(), value).is_some() {
            return Err(VesselError::InvalidArgument(format!(
                "label {key:?} was given more than once"
            )));
        }
    }
    Ok(labels)
}

/// Returns true when `labels` satisfy a `KEY` (presence) or `KEY=VALUE` filter.
/// An empty `KEY=` filter matches an explicitly empty value.
pub fn matches(labels: &BTreeMap<String, String>, filter: &str) -> bool {
    let Ok((key, value)) = parse(filter) else {
        return false;
    };
    match labels.get(&key) {
        None => false,
        Some(actual) if filter.contains('=') => actual == &value,
        Some(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_keys_and_pairs() {
        assert_eq!(
            parse("task=42").unwrap(),
            ("task".to_string(), "42".to_string())
        );
        assert_eq!(parse("task").unwrap(), ("task".to_string(), String::new()));
        assert!(parse("=42").is_err());
        assert!(parse("bad key=1").is_err());
    }

    #[test]
    fn duplicate_labels_are_refused() {
        let values = vec!["a=1".to_string(), "a=2".to_string()];
        assert!(parse_all(&values).is_err());
    }

    #[test]
    fn filters_match_presence_and_value() {
        let labels = parse_all(&["task=42".to_string(), "empty=".to_string()]).unwrap();
        assert!(matches(&labels, "task"));
        assert!(matches(&labels, "task=42"));
        assert!(!matches(&labels, "task=41"));
        assert!(!matches(&labels, "missing"));
        assert!(matches(&labels, "empty="));
    }
}
