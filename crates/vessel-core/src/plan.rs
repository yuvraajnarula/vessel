//! Deterministic build-plan IR for `vessel build --auto-generate`.
//!
//! The plan is data: versioned, schema-validated, and never executed as shell.
//! It describes what to copy, what dependencies to install, how to build, and
//! how to run the resulting image.

use crate::error::VesselError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Version of the build-plan IR. Bump when the schema changes.
pub const PLAN_IR_VERSION: u32 = 1;

/// A complete, deterministic build plan produced by `vessel build --auto-generate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildPlan {
    /// IR version (currently `1`).
    pub version: u32,
    /// Created at (Unix seconds, for reproducibility notes only).
    pub created_at: u64,
    /// Source directory that was scanned.
    pub source_dir: String,
    /// Detected stack (e.g. `rust`, `node`, `python`, `go`, `java`, `polyglot`).
    pub stack: Stack,
    /// Base image to use (e.g. `alpine:3.20`, `ubuntu:22.04`, `rust:1.75`).
    pub base_image: String,
    /// Files/directories to copy into the image, source -> destination.
    pub copy: Vec<CopyEntry>,
    /// Dependency installation step.
    pub deps: Option<DepInstall>,
    /// Build step (compile the application).
    pub build: Option<BuildStep>,
    /// Runtime configuration for the resulting container.
    pub runtime: RuntimeStage,
    /// Cache key for dependency layers (hash of lockfiles + base + install cmd).
    pub cache_key: String,
    /// Entrypoint and command for containers started from this image.
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    /// Environment variables to set in the container.
    pub env: BTreeMap<String, String>,
    /// Labels to set on the image.
    pub labels: BTreeMap<String, String>,
    /// SBOM/provenance hooks (external tools, never executed directly).
    pub provenance: Option<ProvenanceHooks>,
}

/// Detected project stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stack {
    Rust,
    Node,
    Python,
    Go,
    Java,
    Polyglot,
    Unknown,
}

/// A single copy operation: source path relative to the context dir, destination
/// inside the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyEntry {
    /// Source path (relative to build context, no `..` or absolute paths).
    pub src: String,
    /// Destination path inside the image (absolute).
    pub dest: String,
}

/// Dependency installation step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepInstall {
    /// Dependency manager (`cargo`, `npm`, `pip`, `uv`, `go`, `maven`, `gradle`).
    pub manager: String,
    /// Lockfile path(s) used to compute the cache key.
    pub lockfiles: Vec<String>,
    /// Install command (argv, never executed via shell).
    pub command: Vec<String>,
    /// Cache key for this layer.
    pub cache_key: String,
}

/// Build step (compile the application into the runtime image).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildStep {
    /// Build command (argv, never executed via shell).
    pub command: Vec<String>,
    /// Working directory for the build (relative to image root).
    pub workdir: Option<String>,
    /// Environment variables for the build step.
    pub env: BTreeMap<String, String>,
}

/// Runtime stage configuration for containers started from the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStage {
    /// Working directory inside the container.
    pub workdir: Option<String>,
    /// User to run as.
    pub user: Option<String>,
    /// Exposed ports (informational; publishing is done at run time).
    pub expose: Vec<u16>,
    /// Health check command.
    pub health_check: Option<Vec<String>>,
    /// Read-only rootfs (default true for agent-safe builds).
    pub read_only_rootfs: bool,
    /// Memory limit (informational; enforced at run time).
    pub memory: Option<String>,
}

/// SBOM and provenance hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceHooks {
    /// External SBOM generator command (e.g. `syft`, `cyclonedx-bom`).
    pub sbom_command: Option<Vec<String>>,
    /// External provenance signer command (e.g. `cosign`, `sigstore`).
    pub sign_command: Option<Vec<String>>,
}

impl BuildPlan {
    /// Creates a minimal, empty plan for a given source directory.
    pub fn new(source_dir: &str) -> Self {
        BuildPlan {
            version: PLAN_IR_VERSION,
            created_at: crate::time::now_unix(),
            source_dir: source_dir.to_string(),
            stack: Stack::Unknown,
            base_image: String::new(),
            copy: Vec::new(),
            deps: None,
            build: None,
            runtime: RuntimeStage {
                workdir: None,
                user: None,
                expose: Vec::new(),
                health_check: None,
                read_only_rootfs: true,
                memory: None,
            },
            cache_key: String::new(),
            entrypoint: Vec::new(),
            cmd: Vec::new(),
            env: BTreeMap::new(),
            labels: BTreeMap::new(),
            provenance: None,
        }
    }
}

/// Validates that all copy sources are safe (no `..`, no absolute paths).
pub fn validate_copy_entries(copy: &[CopyEntry]) -> Result<(), VesselError> {
    for entry in copy {
        if entry.src.contains("..") || entry.src.starts_with('/') || entry.src.contains("\\..\\") {
            return Err(VesselError::InvalidArgument(format!(
                "unsafe copy source {:?}: path traversal or absolute path not allowed",
                entry.src
            )));
        }
        if !entry.dest.starts_with('/') {
            return Err(VesselError::InvalidArgument(format!(
                "copy destination {:?} must be an absolute path",
                entry.dest
            )));
        }
    }
    Ok(())
}

/// Result of stack detection: the detected stack and the lockfiles found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackDetection {
    pub stack: Stack,
    pub lockfiles: Vec<String>,
    pub manifests: Vec<String>,
    pub ambiguous: bool,
}

/// Detects the project stack from a directory's contents.
///
/// Returns `Ok(StackDetection)` when exactly one stack is detected.
/// Returns `Err(E_AMBIGUOUS_STACK)` when multiple conflicting stacks are found
/// and no plan file is provided to disambiguate.
/// Returns `Err(E_INVALID_ARGUMENT)` when no recognizable stack is found.
pub fn detect_stack(dir: &std::path::Path) -> Result<StackDetection, VesselError> {
    let mut detected: Vec<(Stack, Vec<String>, Vec<String>)> = Vec::new();

    // Rust
    let has_cargo_toml = dir.join("Cargo.toml").is_file();
    let cargo_lock = dir.join("Cargo.lock");
    if has_cargo_toml {
        let mut lockfiles = Vec::new();
        if cargo_lock.is_file() {
            lockfiles.push("Cargo.lock".to_string());
        }
        detected.push((Stack::Rust, lockfiles, vec!["Cargo.toml".to_string()]));
    }

    // Node.js
    let has_package_json = dir.join("package.json").is_file();
    let node_lockfiles: Vec<String> = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"]
        .iter()
        .filter(|lf| dir.join(lf).is_file())
        .map(|s| s.to_string())
        .collect();
    if has_package_json {
        detected.push((
            Stack::Node,
            node_lockfiles.clone(),
            vec!["package.json".to_string()],
        ));
    }

    // Python
    let has_requirements = dir.join("requirements.txt").is_file();
    let python_lockfiles: Vec<String> = ["uv.lock", "poetry.lock"]
        .iter()
        .filter(|lf| dir.join(lf).is_file())
        .map(|s| s.to_string())
        .collect();
    if has_requirements || dir.join("pyproject.toml").is_file() {
        detected.push((
            Stack::Python,
            python_lockfiles,
            vec!["requirements.txt".to_string(), "pyproject.toml".to_string()],
        ));
    }

    // Go
    let has_go_mod = dir.join("go.mod").is_file();
    let go_sum = dir.join("go.sum");
    if has_go_mod {
        let mut lockfiles = Vec::new();
        if go_sum.is_file() {
            lockfiles.push("go.sum".to_string());
        }
        detected.push((Stack::Go, lockfiles, vec!["go.mod".to_string()]));
    }

    // Java
    let has_pom = dir.join("pom.xml").is_file();
    let has_gradle = dir.join("gradle.lockfile").is_file();
    if has_pom || has_gradle {
        let mut manifests = Vec::new();
        if has_pom {
            manifests.push("pom.xml".to_string());
        }
        if has_gradle {
            manifests.push("gradle.lockfile".to_string());
        }
        detected.push((Stack::Java, Vec::new(), manifests));
    }

    let count = detected.len();
    if count == 0 {
        return Err(VesselError::InvalidArgument(
            "no recognized build stack found in directory".to_string(),
        ));
    }
    if count > 1 {
        let stacks: Vec<String> = detected
            .iter()
            .map(|(s, _, _)| format!("{:?}", s))
            .collect();
        return Err(VesselError::AmbiguousStack(format!(
            "ambiguous stack: multiple build systems detected ({}); use --plan to disambiguate",
            stacks.join(", ")
        )));
    }

    let (stack, lockfiles, manifests) = detected.into_iter().next().unwrap();
    Ok(StackDetection {
        stack,
        lockfiles,
        manifests,
        ambiguous: false,
    })
}

/// Maps a detected stack to a base image, dependency manager, build command,
/// and runtime configuration.
pub fn stack_to_plan_defaults(stack: &Stack) -> (String, String, Vec<String>, Vec<String>) {
    match stack {
        Stack::Rust => (
            "rust:1.75-slim".to_string(),
            "cargo".to_string(),
            vec![
                "cargo".to_string(),
                "build".to_string(),
                "--release".to_string(),
            ],
            vec!["./target/release/app".to_string()],
        ),
        Stack::Node => (
            "node:20-slim".to_string(),
            "npm".to_string(),
            vec![
                "npm".to_string(),
                "install".to_string(),
                "--production".to_string(),
            ],
            vec!["node".to_string(), "index.js".to_string()],
        ),
        Stack::Python => (
            "python:3.12-slim".to_string(),
            "pip".to_string(),
            vec![
                "pip".to_string(),
                "install".to_string(),
                "-r".to_string(),
                "requirements.txt".to_string(),
            ],
            vec!["python".to_string(), "app.py".to_string()],
        ),
        Stack::Go => (
            "golang:1.22-slim".to_string(),
            "go".to_string(),
            vec![
                "go".to_string(),
                "build".to_string(),
                "-o".to_string(),
                "/app".to_string(),
                ".".to_string(),
            ],
            vec!["/app".to_string()],
        ),
        Stack::Java => (
            "eclipse-temurin:21-jre-alpine".to_string(),
            "maven".to_string(),
            vec![
                "mvn".to_string(),
                "package".to_string(),
                "-DskipTests".to_string(),
            ],
            vec![
                "java".to_string(),
                "-jar".to_string(),
                "app.jar".to_string(),
            ],
        ),
        Stack::Polyglot | Stack::Unknown => (
            "alpine:3.20".to_string(),
            "sh".to_string(),
            Vec::new(),
            Vec::new(),
        ),
    }
}
