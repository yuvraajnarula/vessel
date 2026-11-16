//! `vessel cp` - copy files between a container and the host.
//!
//! Container paths are resolved through [`crate::commands::rootfs`], which
//! handles running containers through `/proc/<pid>/root` and stopped overlay
//! containers through a temporary mount in a private mount namespace. A
//! symlink inside the image can never redirect a copy onto the host.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use vessel_core::policy::Principal;
use vessel_engine::PolicyEngine;

use crate::client::Client;
use crate::commands::rootfs;

/// Executes `vessel cp`.
pub fn execute(
    source: &str,
    dest: &str,
    archive: bool,
    follow_link: bool,
    json_output: bool,
) -> Result<i32> {
    let (container_id, container_path, host_path, to_container) = parse_cp_args(source, dest)?;
    let container = resolve_container(&container_id)?;

    let engine = PolicyEngine::global();
    let current_uid = nix::unistd::Uid::current().as_raw();
    let current_gid = nix::unistd::Gid::current().as_raw();
    let principal = Principal {
        uid: current_uid,
        gid: current_gid,
        profile: engine
            .resolve_profile_name(current_uid, current_gid)
            .to_string(),
        on_behalf_of: None,
    };
    let decision = engine.check_cp(&principal, container.config.creator_uid);
    if let vessel_engine::policy::PolicyDecision::Deny { ref rule } = decision {
        engine.audit(
            &principal,
            "cp".to_string(),
            serde_json::json!({
                "container": &container_id,
                "to_container": to_container,
            }),
            &decision,
        );
        bail!("policy denied: {}", rule);
    }
    engine.audit(
        &principal,
        "cp".to_string(),
        serde_json::json!({
            "container": &container_id,
            "to_container": to_container,
        }),
        &decision,
    );

    if to_container {
        rootfs::copy_to_container(
            &container,
            &container_path,
            &host_path,
            archive,
            follow_link,
        )?;
    } else {
        rootfs::copy_from_container(
            &container,
            &container_path,
            &host_path,
            archive,
            follow_link,
        )?;
    }

    if json_output {
        println!("{}", serde_json::json!({ "copied": true }));
    }
    Ok(0)
}

fn parse_cp_args(source: &str, dest: &str) -> Result<(String, String, PathBuf, bool)> {
    let source_has_colon = source.contains(':');
    let dest_has_colon = dest.contains(':');

    if source_has_colon && dest_has_colon {
        bail!("cp: only one of source and dest can be a container path");
    }
    if !source_has_colon && !dest_has_colon {
        bail!(
            "cp: at least one of source and dest must be a container path (format: container:path)"
        );
    }

    if source_has_colon {
        let (container_id, container_path) = source.split_once(':').unwrap_or_default();
        if container_id.is_empty() || container_path.is_empty() {
            bail!("cp: container path must use the form CONTAINER:PATH");
        }
        Ok((
            container_id.to_string(),
            container_path.to_string(),
            PathBuf::from(dest),
            false,
        ))
    } else {
        let (container_id, container_path) = dest.split_once(':').unwrap_or_default();
        if container_id.is_empty() || container_path.is_empty() {
            bail!("cp: container path must use the form CONTAINER:PATH");
        }
        Ok((
            container_id.to_string(),
            container_path.to_string(),
            PathBuf::from(source),
            true,
        ))
    }
}

fn resolve_container(selector: &str) -> Result<vessel_core::config::Container> {
    let client = Client::new();
    let value = client.request("GET", &format!("/v1/containers/{selector}"), None)?;
    let container: vessel_core::config::Container =
        serde_json::from_value(value).context("daemon returned invalid container data")?;
    Ok(container)
}
