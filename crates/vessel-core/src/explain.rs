//! Human-readable explanations for stable `E_*` error codes.
//!
//! The table is the single source of truth used by `vessel explain`, the
//! embedded guide and the anti-rot tests. Add an entry for every new code.

use serde::Serialize;

/// Cause, usual fix and a runnable example for one error code.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorExplanation {
    pub code: &'static str,
    pub summary: &'static str,
    pub cause: &'static str,
    pub fix: &'static str,
    pub example: &'static str,
}

const EXPLANATIONS: &[ErrorExplanation] = &[
    ErrorExplanation {
        code: "E_IMAGE_NOT_FOUND",
        summary: "The image reference does not exist locally or in the registry.",
        cause: "The name or tag is wrong, or the image was removed.",
        fix: "Check the reference and pull it with `vessel pull`.",
        example: "vessel pull alpine:3.20",
    },
    ErrorExplanation {
        code: "E_IMAGE_PULL_FAILED",
        summary: "Layers or manifests could not be downloaded or verified.",
        cause: "Network failure, a bad mirror, or a digest mismatch.",
        fix: "Retry, check `vessel doctor`, and verify mirrors in the config.",
        example: "vessel pull nginx:1.27",
    },
    ErrorExplanation {
        code: "E_REGISTRY_AUTH",
        summary: "The registry rejected the credentials or the signature policy.",
        cause: "Missing login, expired token, or an unsigned/unpinned image.",
        fix: "Run `vessel login <registry>`; sign or pin the image if required.",
        example: "vessel login ghcr.io",
    },
    ErrorExplanation {
        code: "E_CONTAINER_NOT_FOUND",
        summary: "No container matches the id or name.",
        cause: "It was removed, or the caller is not allowed to see it.",
        fix: "List containers with `vessel ps -a` and use the exact id or name.",
        example: "vessel ps -a",
    },
    ErrorExplanation {
        code: "E_CONTAINER_NAME_CONFLICT",
        summary: "The requested container name is already in use.",
        cause: "Names are unique until the container record is removed.",
        fix: "Remove the old container or choose another `--name`.",
        example: "vessel rm -f old-name",
    },
    ErrorExplanation {
        code: "E_CONTAINER_NOT_RUNNING",
        summary: "The operation needs a running container.",
        cause: "The container exited, was stopped, or is checkpointed.",
        fix: "Start it first, or inspect the exit reason with `vessel context`.",
        example: "vessel start my-container",
    },
    ErrorExplanation {
        code: "E_RUNTIME_SETUP",
        summary: "The runtime could not prepare the container process.",
        cause: "Missing binary, permission problem, or an unsupported option.",
        fix: "Check the command and `vessel doctor`; see the message for details.",
        example: "vessel run --rm alpine /bin/true",
    },
    ErrorExplanation {
        code: "E_NAMESPACE",
        summary: "Creating or entering a Linux namespace failed.",
        cause: "Kernel policy, missing privileges, or an incompatible mount.",
        fix: "Run `vessel doctor`; rootless mode has narrower namespace support.",
        example: "vessel doctor",
    },
    ErrorExplanation {
        code: "E_CGROUP",
        summary: "The cgroup could not be created or configured.",
        cause: "cgroup v2 is unavailable, or the delegated subtree is missing.",
        fix: "Check delegation with `vessel doctor`; use `-d` for rootless limits.",
        example: "vessel run -d --memory 64m alpine sleep 60",
    },
    ErrorExplanation {
        code: "E_FILESYSTEM",
        summary: "A filesystem operation failed.",
        cause: "Missing paths, permissions, or a data root on an unsupported FS.",
        fix: "Keep the data root on ext4/xfs; check ownership of the data root.",
        example: "vessel doctor",
    },
    ErrorExplanation {
        code: "E_NETWORK",
        summary: "Network setup or policy failed.",
        cause: "Missing bridge/nftables support, a bad port, or a denied mode.",
        fix: "Run `vessel doctor`; use `--network none` to isolate the workload.",
        example: "vessel run --network none alpine ip link",
    },
    ErrorExplanation {
        code: "E_POLICY_DENIED",
        summary: "The security policy refused the request.",
        cause: "The caller profile forbids privileged mode, a mount, a resource ceiling, or a registry.",
        fix: "Run `vessel policy check --as <uid> ...` to see the rule, then use an allowed alternative.",
        example: "vessel policy check --as 1001 run --privileged alpine true",
    },
    ErrorExplanation {
        code: "E_INVALID_ARGUMENT",
        summary: "A flag or value is malformed or unsafe.",
        cause: "Bad size syntax, an invalid name, a path traversal attempt, or a conflicting option.",
        fix: "Check `vessel <command> --help` and the error detail.",
        example: "vessel run --memory 32m alpine true",
    },
    ErrorExplanation {
        code: "E_DAEMON_UNAVAILABLE",
        summary: "The Vessel daemon could not be reached.",
        cause: "The socket is missing, permissions are wrong, or the daemon failed to start.",
        fix: "Start the daemon or socket unit and check `vessel daemon status`.",
        example: "vessel daemon start",
    },
    ErrorExplanation {
        code: "E_DISK_FULL",
        summary: "The data root is below the configured free-space threshold.",
        cause: "Images, layers or containers filled the disk.",
        fix: "Free space with `vessel system df` and `vessel system prune`.",
        example: "vessel system prune --volumes",
    },
    ErrorExplanation {
        code: "E_BUILD_FAILED",
        summary: "A build step failed.",
        cause: "A RUN command exited non-zero or a COPY source is missing.",
        fix: "Read the build log; use `--dry-run` for auto-generated plans.",
        example: "vessel build --auto-generate . --dry-run",
    },
    ErrorExplanation {
        code: "E_AMBIGUOUS_STACK",
        summary: "More than one project stack was detected.",
        cause: "Multiple lockfiles or manifests conflict in the same directory.",
        fix: "Provide `--plan`, or keep one lockfile set.",
        example: "vessel build --auto-generate . --plan vessel.plan.json",
    },
    ErrorExplanation {
        code: "E_REPO_NOT_FOUND",
        summary: "The remote repository or commit could not be resolved.",
        cause: "A typo, a private repo without credentials, or an unknown ref.",
        fix: "Check `owner/repo[@ref]` and authenticate with GITHUB_TOKEN.",
        example: "vessel run --github owner/repo@main --auto-generate -- true",
    },
    ErrorExplanation {
        code: "E_REPO_DENIED",
        summary: "The repository is not on the policy allowlist.",
        cause: "Private repositories require `allowed_repos` in the policy.",
        fix: "Add the repository pattern to the caller profile's `allowed_repos`.",
        example: "vessel policy show --as me",
    },
    ErrorExplanation {
        code: "E_EGRESS_DENIED",
        summary: "Outbound network access to that host is not allowed.",
        cause: "The agent profile applies a default-deny egress allowlist.",
        fix: "Add the host to `allowed_egress`, or run without remote execution.",
        example: "vessel run --network none alpine true",
    },
    ErrorExplanation {
        code: "E_INTERNAL",
        summary: "An unexpected internal failure.",
        cause: "A bug or an unclassified I/O error.",
        fix: "Re-run with `-vv` and collect `vessel doctor --bundle`.",
        example: "vessel doctor --bundle",
    },
];

/// Looks up an explanation by code.
pub fn explain(code: &str) -> Option<&'static ErrorExplanation> {
    EXPLANATIONS.iter().find(|entry| entry.code == code)
}

/// All known explanations, in table order.
pub fn all() -> &'static [ErrorExplanation] {
    EXPLANATIONS
}

/// Every stable code from roadmap section 2, including codes that are mapped
/// dynamically by the CLI rather than by an enum variant.
pub const ALL_CODES: &[&str] = &[
    "E_IMAGE_NOT_FOUND",
    "E_IMAGE_PULL_FAILED",
    "E_REGISTRY_AUTH",
    "E_CONTAINER_NOT_FOUND",
    "E_CONTAINER_NAME_CONFLICT",
    "E_CONTAINER_NOT_RUNNING",
    "E_RUNTIME_SETUP",
    "E_NAMESPACE",
    "E_CGROUP",
    "E_FILESYSTEM",
    "E_NETWORK",
    "E_POLICY_DENIED",
    "E_INVALID_ARGUMENT",
    "E_DAEMON_UNAVAILABLE",
    "E_BUILD_FAILED",
    "E_AMBIGUOUS_STACK",
    "E_REPO_NOT_FOUND",
    "E_REPO_DENIED",
    "E_EGRESS_DENIED",
    "E_DISK_FULL",
    "E_INTERNAL",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_has_an_explanation() {
        for code in ALL_CODES {
            assert!(explain(code).is_some(), "missing explanation for {code}");
        }
        for entry in all() {
            assert!(
                ALL_CODES.contains(&entry.code),
                "explanation for unknown code {}",
                entry.code
            );
        }
    }
}
