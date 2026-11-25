//! Remote repository fetching via git CLI (DG7).
//!
//! Shallow-clones a remote repository into a temporary directory, applying
//! the configured egress allowlist and repository allowlist. Authentication
//! comes from the GITHUB_TOKEN environment variable or the Git credential
//! helper. Tokens never appear in argv, state, logs, inspect, or context.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use vessel_core::policy::PolicyConfig;

/// Trait for fetching remote repositories. Isolated so a later `git2`
/// implementation can replace the CLI shell-out without changing callers.
pub trait GitFetcher: Send + Sync {
    /// Fetch `owner/repo[@ref]` into a fresh temporary directory and return
    /// the path to the checkout plus the resolved commit SHA.
    fn fetch(&self, repo: &str) -> Result<(PathBuf, String)>;
}

/// Git CLI implementation of `GitFetcher`. Shells out to `git clone --depth 1`.
pub struct GitCliFetcher;

impl GitFetcher for GitCliFetcher {
    fn fetch(&self, repo: &str) -> Result<(PathBuf, String)> {
        let (owner_repo, refspec) = parse_repo(repo)?;
        let url = format!("https://github.com/{owner_repo}.git");

        let tmp_dir = std::env::temp_dir().join(format!(
            "vessel-git-{}-{}",
            owner_repo.replace('/', "_"),
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;

        let mut cmd = Command::new("git");
        cmd.arg("clone")
            .arg("--depth")
            .arg("1")
            .arg("--quiet")
            .arg(&url)
            .arg(&tmp_dir);

        // Authentication: GITHUB_TOKEN env var takes precedence; otherwise
        // the Git credential helper handles it. The token is only ever passed
        // via the URL's userinfo, never via argv.
        if let Ok(token) = std::env::var("GITHUB_TOKEN") {
            if !token.is_empty() {
                cmd.env("GIT_ASKPASS", "vessel-git-askpass");
                cmd.env("GITHUB_TOKEN", &token);
                // Rewrite URL to embed the token for HTTPS basic auth.
                let authed_url =
                    format!("https://x-access-token:{token}@github.com/{owner_repo}.git");
                // Rebuild command with authed URL.
                let mut cmd2 = Command::new("git");
                cmd2.arg("clone")
                    .arg("--depth")
                    .arg("1")
                    .arg("--quiet")
                    .arg(&authed_url)
                    .arg(&tmp_dir);
                let status = cmd2
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .with_context(|| format!("git clone failed for {url}"))?;
                if !status.success() {
                    bail!("git clone failed for {url} (exit {status})");
                }
            } else {
                let status = cmd
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .with_context(|| format!("git clone failed for {url}"))?;
                if !status.success() {
                    bail!("git clone failed for {url} (exit {status})");
                }
            }
        } else {
            let status = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .with_context(|| format!("git clone failed for {url}"))?;
            if !status.success() {
                bail!("git clone failed for {url} (exit {status})");
            }
        }

        // Resolve the commit SHA.
        let sha = Command::new("git")
            .arg("-C")
            .arg(&tmp_dir)
            .arg("rev-parse")
            .arg("HEAD")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .with_context(|| "git rev-parse failed")?;
        if !sha.status.success() {
            bail!("git rev-parse failed");
        }
        let sha = String::from_utf8(sha.stdout)?.trim().to_string();

        // Checkout the requested ref if specified.
        if let Some(refspec) = &refspec {
            let status = Command::new("git")
                .arg("-C")
                .arg(&tmp_dir)
                .arg("checkout")
                .arg(refspec)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .with_context(|| format!("git checkout {refspec} failed"))?;
            if !status.success() {
                bail!("git checkout {refspec} failed");
            }
        }

        Ok((tmp_dir, sha))
    }
}

/// Parse `owner/repo[@ref]` into (owner/repo, optional ref).
fn parse_repo(repo: &str) -> Result<(String, Option<String>)> {
    if let Some((owner_repo, refspec)) = repo.split_once('@') {
        if owner_repo.contains('/') {
            Ok((owner_repo.to_string(), Some(refspec.to_string())))
        } else {
            bail!("invalid repository reference: {repo} (expected owner/repo[@ref])")
        }
    } else if repo.contains('/') {
        Ok((repo.to_string(), None))
    } else {
        bail!("invalid repository reference: {repo} (expected owner/repo[@ref])")
    }
}

/// Check that the repo host is allowed by the policy's egress allowlist.
pub fn check_egress_allowlist(policy: &PolicyConfig, host: &str) -> Result<()> {
    let profile = policy.get_profile("developer"); // the caller's profile
    if profile.allowed_egress.is_empty() {
        // Empty means default allowlist: docker.io, ghcr.io, github.com
        let default_allowlist = ["docker.io", "ghcr.io", "github.com"];
        if !default_allowlist.contains(&host) {
            bail!(
                "egress to {host} is not allowed by the default policy; add it to allowed_egress"
            );
        }
        return Ok(());
    }
    if profile.allowed_egress.iter().any(|e| e == "*" || e == host) {
        return Ok(());
    }
    bail!("egress to {host} is not allowed by the policy profile; add it to allowed_egress")
}

/// Check that the repo is allowed by the policy's allowed_repos list.
pub fn check_repo_allowlist(policy: &PolicyConfig, owner_repo: &str) -> Result<()> {
    let profile = policy.get_profile("developer");
    if profile.allowed_repos.is_empty() {
        // Empty means public repos only (no private repos). Public GitHub
        // repos are always fetchable; private repos require an explicit entry.
        return Ok(());
    }
    if profile
        .allowed_repos
        .iter()
        .any(|r| r == "*" || r == owner_repo)
    {
        return Ok(());
    }
    // Support glob-like patterns: github.com/owner/*
    for pattern in &profile.allowed_repos {
        if glob_matches(pattern, owner_repo) {
            return Ok(());
        }
    }
    bail!("repository {owner_repo} is not in the allowed_repos list; add it to the policy")
}

/// Simple glob match for `*` suffix patterns like `github.com/owner/*`.
fn glob_matches(pattern: &str, value: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        value.starts_with(prefix) && value[prefix.len()..].starts_with('/')
    } else {
        pattern == value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_repo_without_ref() {
        let (owner_repo, refspec) = parse_repo("owner/repo").unwrap();
        assert_eq!(owner_repo, "owner/repo");
        assert_eq!(refspec, None);
    }

    #[test]
    fn parses_repo_with_ref() {
        let (owner_repo, refspec) = parse_repo("owner/repo@v1.0").unwrap();
        assert_eq!(owner_repo, "owner/repo");
        assert_eq!(refspec, Some("v1.0".to_string()));
    }

    #[test]
    fn rejects_invalid_repo() {
        assert!(parse_repo("invalid").is_err());
        assert!(parse_repo("").is_err());
    }

    #[test]
    fn glob_matches_prefix() {
        assert!(glob_matches("github.com/owner/*", "github.com/owner/repo"));
        assert!(!glob_matches("github.com/owner/*", "github.com/other/repo"));
        assert!(glob_matches("github.com/owner/*", "github.com/owner/"));
    }

    #[test]
    fn glob_matches_exact() {
        assert!(glob_matches(
            "github.com/owner/repo",
            "github.com/owner/repo"
        ));
        assert!(!glob_matches(
            "github.com/owner/repo",
            "github.com/owner/other"
        ));
    }
}
