//! Redaction of secrets in agent-facing output (roadmap 6.7).
//!
//! Vessel never treats environment values as safe to show. Any variable whose
//! name suggests a credential is masked in `inspect`, `context` and the create
//! response; the values remain in the container config so the payload still
//! receives them. An admin profile that can reveal them arrives in phase 9.

/// Substrings that make an environment variable secret.
const SENSITIVE: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE",
    "SESSION",
];

/// Returns true when an environment variable's name should be masked.
pub fn is_sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    SENSITIVE.iter().any(|marker| upper.contains(marker))
}

/// Masks the value of `KEY=VALUE` while keeping the key and shape legible.
pub fn redact_env_entry(entry: &str) -> String {
    match entry.split_once('=') {
        Some((key, _)) if is_sensitive_key(key) => format!("{key}=***"),
        _ => entry.to_string(),
    }
}

/// Redacts a whole environment list, preserving order.
pub fn redact_env(env: &[String]) -> Vec<String> {
    env.iter().map(|entry| redact_env_entry(entry)).collect()
}

/// Splits a redacted `KEY=VALUE` into the shape used by `vessel context`.
pub fn env_pair(entry: &str) -> (String, String) {
    match entry.split_once('=') {
        Some((key, value)) => (key.to_string(), value.to_string()),
        None => (entry.to_string(), String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names_are_masked() {
        assert!(is_sensitive_key("DB_PASSWORD"));
        assert!(is_sensitive_key("api_token"));
        assert!(is_sensitive_key("GITHUB_SECRET"));
        assert!(is_sensitive_key("SSH_PRIVATE_KEY"));
        assert!(!is_sensitive_key("PATH"));
        assert!(!is_sensitive_key("HOSTNAME"));
    }

    #[test]
    fn only_matching_values_are_replaced() {
        let env = vec![
            "PATH=/usr/bin".to_string(),
            "DB_PASSWORD=hunter2".to_string(),
            "PLAIN=value=with=equals".to_string(),
        ];
        assert_eq!(
            redact_env(&env),
            vec![
                "PATH=/usr/bin".to_string(),
                "DB_PASSWORD=***".to_string(),
                "PLAIN=value=with=equals".to_string(),
            ]
        );
        assert_eq!(
            env_pair("DB_PASSWORD=***"),
            ("DB_PASSWORD".to_string(), "***".to_string())
        );
    }
}
