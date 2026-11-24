//! `vessel policy`: inspect and check security policy.

use anyhow::{bail, Result};
use serde_json::json;
use vessel_core::policy::{PolicyConfig, Principal};
use vessel_engine::PolicyEngine;

pub fn execute(command: crate::cli::PolicyCommands, json_output: bool) -> Result<i32> {
    match command {
        crate::cli::PolicyCommands::Show { as_uid, json } => {
            show_policy(as_uid.as_deref(), json || json_output)
        }
        crate::cli::PolicyCommands::Check {
            as_uid,
            operation,
            args,
        } => check_policy(as_uid, operation, args, json_output),
        crate::cli::PolicyCommands::Audit {
            limit,
            json,
            denials,
            since,
            profile,
        } => show_audit(limit, json || json_output, denials, since, profile),
    }
}

fn show_policy(as_uid: Option<&str>, json_output: bool) -> Result<i32> {
    let config = PolicyConfig::load()?;

    let current_uid = nix::unistd::Uid::current().as_raw();
    let current_gid = nix::unistd::Gid::current().as_raw();
    let uid = match as_uid {
        None | Some("me") => current_uid,
        Some(value) => value
            .parse::<u32>()
            .map_err(|_| anyhow::anyhow!("--as must be `me` or a numeric uid, got {value:?}"))?,
    };
    let gid = if uid == current_uid {
        current_gid
    } else {
        config
            .uid_map
            .get(&uid)
            .and_then(|profile| config.gid_map.iter().find(|(_, p)| *p == profile))
            .map(|(gid, _)| *gid)
            .unwrap_or(current_gid)
    };
    let profile_name = config.resolve_profile(uid, gid);
    let profile = config.get_profile(profile_name);

    if json_output {
        let output = json!({
            "gateway_uid": config.gateway_uid,
            "require_signed_images": config.require_signed_images,
            "require_digest_pinned": config.require_digest_pinned,
            "current_user": {
                "uid": current_uid,
                "gid": current_gid,
            },
            "inspected_user": {
                "uid": uid,
                "gid": gid,
                "profile": profile_name,
            },
            "effective_profile": profile,
            "you_may": {
                "privileged": profile.allow_privileged,
                "host_network": profile.allow_host_network,
                "bind_mounts_under": profile.allowed_bind_mounts,
                "pull_from": profile.allowed_registries,
                "run_images": profile.allowed_images,
                "max_memory_bytes": profile.max_memory,
                "max_cpus": profile.max_cpus,
                "max_pids": profile.max_pids,
                "max_containers": profile.max_containers,
            },
            "profiles": config.profiles,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Gateway UID: {:?}", config.gateway_uid);
        println!("Current user: uid={}, gid={}", current_uid, current_gid);
        println!(
            "Inspected user: uid={}, gid={}, profile={}",
            uid, gid, profile_name
        );
        println!();
        println!("What you may do:");
        println!("  privileged:        {}", profile.allow_privileged);
        println!("  host network:      {}", profile.allow_host_network);
        println!("  bind mounts under: {:?}", profile.allowed_bind_mounts);
        println!("  pull from:         {:?}", profile.allowed_registries);
        println!("  run images:        {:?}", profile.allowed_images);
        println!("  max memory:        {:?}", profile.max_memory);
        println!("  max cpus:          {:?}", profile.max_cpus);
        println!("  max pids:          {:?}", profile.max_pids);
        println!("  max containers:    {:?}", profile.max_containers);
        println!();
        println!("Profile '{}':", profile_name);
        println!("  cap_add_allowlist: {:?}", profile.cap_add_allowlist);
        println!(
            "  require_read_only_rootfs: {}",
            profile.require_read_only_rootfs
        );
        println!("  require_no_new_privs: {}", profile.require_no_new_privs);
        println!("  allowed_devices: {:?}", profile.allowed_devices);
        println!("  allowed_repos: {:?}", profile.allowed_repos);
        println!("  allowed_egress: {:?}", profile.allowed_egress);
    }
    Ok(0)
}

fn check_policy(
    as_uid: Option<u32>,
    operation: String,
    args: Vec<String>,
    json_output: bool,
) -> Result<i32> {
    let engine = PolicyEngine::global();
    let config = PolicyConfig::load()?;

    // Parse arguments
    let mut arg_map = std::collections::BTreeMap::new();
    for arg in &args {
        if let Some((k, v)) = arg.split_once('=') {
            arg_map.insert(k.to_string(), v.to_string());
        }
    }

    // Determine the principal to check as
    let principal = if let Some(uid) = as_uid {
        // Only admin can check as another user
        let current_uid = nix::unistd::Uid::current().as_raw();
        let current_gid = nix::unistd::Gid::current().as_raw();
        let current_profile = config.resolve_profile(current_uid, current_gid);
        if current_profile != "admin" {
            bail!("only admin can check policy as another user");
        }
        let gid = nix::unistd::Gid::current().as_raw(); // approximate
        let profile_name = config.resolve_profile(uid, gid);
        Principal {
            uid,
            gid,
            profile: profile_name.to_string(),
            on_behalf_of: None,
        }
    } else {
        let current_uid = nix::unistd::Uid::current().as_raw();
        let current_gid = nix::unistd::Gid::current().as_raw();
        let profile_name = config.resolve_profile(current_uid, current_gid);
        Principal {
            uid: current_uid,
            gid: current_gid,
            profile: profile_name.to_string(),
            on_behalf_of: None,
        }
    };

    let profile = engine.resolve_profile(&principal);

    let decision = match operation.as_str() {
        "create" => {
            // Parse create arguments
            let security = vessel_core::config::ContainerSecurity::default();
            let network = vessel_core::config::NetworkMode::Bridge;
            let mounts = Vec::new();
            let limits = vessel_core::config::CgroupLimits::default();
            let image = arg_map.get("image").map(|s| s.as_str()).unwrap_or("alpine");

            engine.check_create(&principal, &security, &network, &mounts, &limits, image)
        }
        "exec" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            engine.check_exec(&principal, container_creator_uid)
        }
        "cp" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            engine.check_cp(&principal, container_creator_uid)
        }
        "commit" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            engine.check_commit(&principal, container_creator_uid)
        }
        "diff" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            engine.check_diff(&principal, container_creator_uid)
        }
        "network" => {
            let network = vessel_core::config::NetworkMode::Bridge;
            engine.check_network(&principal, &network)
        }
        "volume" => engine.check_volume(&principal, "create"),
        _ => {
            bail!("unknown operation: {}", operation);
        }
    };

    match decision {
        vessel_engine::policy::PolicyDecision::Allow => {
            if json_output {
                println!("{}", json!({"allowed": true, "profile": profile.name}));
            } else {
                println!("ALLOWED (profile: {})", profile.name);
            }
        }
        vessel_engine::policy::PolicyDecision::Deny { rule: r } => {
            if json_output {
                println!(
                    "{}",
                    json!({"allowed": false, "profile": profile.name, "rule": r})
                );
            } else {
                println!("DENIED (profile: {}, rule: {})", profile.name, r);
            }
        }
    }

    Ok(0)
}

/// Parses `--since 7d` into seconds for the audit filter.
pub fn parse_since(value: Option<&str>) -> Result<Option<u64>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let duration = vessel_core::units::parse_duration(value)?;
    Ok(Some(duration.as_secs()))
}

/// Prints audit entries. Shared by `vessel audit` and `vessel policy audit`.
pub fn show_audit(
    limit: usize,
    json_output: bool,
    denials: bool,
    since: Option<u64>,
    profile: Option<String>,
) -> Result<i32> {
    let engine = PolicyEngine::global();
    let entries = engine.audit_entries_filtered(limit, denials, since, profile.as_deref());

    if json_output {
        let output = json!({
            "entries": entries,
            "denials_only": denials,
            "since_seconds": since,
            "profile": profile,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        for entry in entries {
            let decision_str = if entry.decision == "allow" {
                "ALLOW"
            } else {
                "DENY"
            };
            println!(
                "{} {} {} uid={} gid={} profile={} rule={}",
                entry.timestamp,
                entry.seq,
                decision_str,
                entry.principal.uid,
                entry.principal.gid,
                entry.principal.profile,
                entry.rule
            );
        }
    }
    Ok(0)
}
