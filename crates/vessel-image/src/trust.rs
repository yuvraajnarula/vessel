//! External image-trust hooks: signature verification and vulnerability scans.
//!
//! Vessel does not embed a scanner or a sigstore implementation. When the
//! operator configures an external command, Vessel runs it with a substituted
//! argv (never through a shell) and maps the exit status to a policy decision.
//! Images and digests come from the registry and are treated as untrusted
//! *data*: they are substituted as single argv tokens, never spliced into a
//! shell command line.
//!
//! Scanner output is display-only and is truncated before it reaches a log.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;

use vessel_core::error::VesselError;

use crate::config::ScannerConfig;

const OUTPUT_LIMIT: usize = 8 * 1024;
const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(60);

/// Result of a successful (or advisory) scan.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    /// Scanner command's first argv token, for display only.
    pub scanner: String,
    /// Severity threshold passed to the scanner.
    pub severity: String,
    /// Exit status reported by the scanner.
    pub exit_code: i32,
    /// Whether the result blocked the image.
    pub blocked: bool,
    /// Truncated scanner output. Untrusted data.
    pub output: String,
}

/// Runs the configured external signature verifier.
///
/// `exit 0` means the image is trusted. Any other exit, a missing command, or
/// a timeout returns `E_REGISTRY_AUTH`.
pub fn verify_external(template: &str, image: &str, digest: &str) -> Result<(), VesselError> {
    let argv = substitute(template, image, digest, None)?;
    if argv.is_empty() {
        return Err(VesselError::RegistryAuth(
            "signature_verifier is empty".into(),
        ));
    }
    let command_name = argv[0].clone();
    match run(argv, DEFAULT_VERIFY_TIMEOUT) {
        Ok(output) if output.status == 0 => Ok(()),
        Ok(output) => Err(VesselError::RegistryAuth(format!(
            "signature verifier {command_name} rejected {digest} (exit {}): {}",
            output.status,
            output.summary()
        ))),
        Err(error) => Err(VesselError::RegistryAuth(format!(
            "signature verifier {command_name} could not run: {error}"
        ))),
    }
}

/// Runs the configured scanner hook after a pull.
///
/// Returns `Ok(None)` when no scanner is configured. A non-zero exit is a
/// policy denial when `enforce` is true and an advisory report otherwise.
pub fn run_scanner(
    config: &ScannerConfig,
    image: &str,
    digest: &str,
) -> Result<Option<ScanReport>, VesselError> {
    if config.command.trim().is_empty() {
        return Ok(None);
    }
    let argv = substitute(&config.command, image, digest, Some(&config.block_severity))?;
    if argv.is_empty() {
        return Err(VesselError::PolicyDenied("scanner command is empty".into()));
    }
    let scanner = argv[0].clone();
    let timeout = config
        .timeout_seconds
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_SCAN_TIMEOUT);
    let outcome = run(argv, timeout);
    let (exit_code, output, spawn_error) = match outcome {
        Ok(output) => (output.status, output.summary(), None),
        Err(error) => (-1, String::new(), Some(error)),
    };
    let blocked = exit_code != 0;
    let report = ScanReport {
        scanner: scanner.clone(),
        severity: config.block_severity.clone(),
        exit_code,
        blocked,
        output,
    };
    if !blocked {
        return Ok(Some(report));
    }
    if !config.enforce {
        return Ok(Some(report));
    }
    let detail = match spawn_error {
        Some(error) => format!("scanner {scanner} could not run: {error}"),
        None => format!(
            "scanner {scanner} blocked image {image} (exit {exit_code}, severity {}): {}",
            config.block_severity, report.output
        ),
    };
    Err(VesselError::PolicyDenied(detail))
}

/// Substitutes `{image}`, `{digest}` and, when present, `{severity}`.
fn substitute(
    template: &str,
    image: &str,
    digest: &str,
    severity: Option<&str>,
) -> Result<Vec<String>, VesselError> {
    let mut argv = split_command(template)?;
    for token in &mut argv {
        *token = token.replace("{image}", image).replace("{digest}", digest);
        if let Some(severity) = severity {
            *token = token.replace("{severity}", severity);
        }
    }
    Ok(argv)
}

struct Output {
    status: i32,
    stdout: String,
    stderr: String,
}

impl Output {
    fn summary(&self) -> String {
        let mut text = String::new();
        if !self.stdout.trim().is_empty() {
            text.push_str(self.stdout.trim());
        }
        if !self.stderr.trim().is_empty() {
            if !text.is_empty() {
                text.push_str(" | ");
            }
            text.push_str(self.stderr.trim());
        }
        truncate(&text, OUTPUT_LIMIT)
    }
}

fn truncate(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [truncated]", &text[..end])
}

/// Spawns a command without a shell and waits at most `timeout`.
fn run(argv: Vec<String>, timeout: Duration) -> Result<Output, String> {
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stdout.take() {
                    use std::io::Read;
                    let _ = pipe.read_to_string(&mut stdout);
                }
                if let Some(mut pipe) = child.stderr.take() {
                    use std::io::Read;
                    let _ = pipe.read_to_string(&mut stderr);
                }
                return Ok(Output {
                    status: status.code().unwrap_or(-1),
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

/// Splits a command template into argv tokens.
///
/// Whitespace separates tokens. Single and double quotes group text; a
/// backslash escapes the next character outside single quotes. No shell
/// expansion, globbing, pipes or redirection is performed.
pub fn split_command(template: &str) -> Result<Vec<String>, VesselError> {
    let mut argv = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some('\'') => current.push(ch),
            Some(_) if ch == '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch == '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                    in_token = true;
                }
            }
            None if ch.is_whitespace() => {
                if in_token {
                    argv.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None => {
                current.push(ch);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err(VesselError::InvalidArgument(
            "unterminated quote in command template".into(),
        ));
    }
    if in_token {
        argv.push(current);
    }
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
        let path = dir.join("hook.sh");
        let mut file = std::fs::File::create(&path).unwrap();
        writeln!(file, "#!/bin/sh\n{body}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn splits_quoted_templates_without_a_shell() {
        let argv = split_command("cosign verify --key '/etc/vessel/key.pem' {image}").unwrap();
        assert_eq!(
            argv,
            vec![
                "cosign",
                "verify",
                "--key",
                "/etc/vessel/key.pem",
                "{image}"
            ]
        );
        assert!(split_command("echo 'unterminated").is_err());
    }

    #[test]
    fn verifier_exit_zero_trusts_and_nonzero_denies() {
        let dir = tempfile::tempdir().unwrap();
        let good = script(&dir.path().join("."), "exit 0");
        let template = format!("{} {{digest}}", good.display());
        verify_external(&template, "alpine", "sha256:abcd").unwrap();

        let bad = script(&dir.path().join("."), "echo untrusted >&2; exit 1");
        let template = format!("{} {{image}}", bad.display());
        let error = verify_external(&template, "alpine", "sha256:abcd").unwrap_err();
        assert_eq!(error.code(), "E_REGISTRY_AUTH");
        assert!(error.to_string().contains("untrusted"));
    }

    #[test]
    fn scanner_blocks_on_nonzero_exit_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = script(&dir.path().join("."), "echo CVE-1 >&2; exit 1");
        let config = ScannerConfig {
            command: format!("{} --severity {{severity}} {{image}}", path.display()),
            block_severity: "HIGH".into(),
            timeout_seconds: Some(5),
            enforce: true,
        };
        let error = run_scanner(&config, "alpine", "sha256:abcd").unwrap_err();
        assert_eq!(error.code(), "E_POLICY_DENIED");
        assert!(error.to_string().contains("CVE-1"));
    }

    #[test]
    fn advisory_scanner_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let path = script(&dir.path().join("."), "exit 2");
        let config = ScannerConfig {
            command: format!("{} {{image}}", path.display()),
            block_severity: "CRITICAL".into(),
            timeout_seconds: Some(5),
            enforce: false,
        };
        let report = run_scanner(&config, "alpine", "sha256:abcd")
            .unwrap()
            .unwrap();
        assert!(report.blocked);
        assert_eq!(report.exit_code, 2);
    }

    #[test]
    fn missing_scanner_is_a_denial_when_enforced() {
        let config = ScannerConfig {
            command: "/nonexistent/vessel-scanner {image}".into(),
            block_severity: "HIGH".into(),
            timeout_seconds: Some(5),
            enforce: true,
        };
        let error = run_scanner(&config, "alpine", "sha256:abcd").unwrap_err();
        assert_eq!(error.code(), "E_POLICY_DENIED");
    }
}
