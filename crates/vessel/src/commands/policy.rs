//! `vessel policy`: inspect and check security policy.

use anyhow::{bail, Result};
use serde_json::json;
use vessel_core::policy::{PolicyEngine, Principal};
use vessel_engine::PolicyEngine as EnginePolicyEngine;

pub fn execute(command: crate::cli::PolicyCommands, json_output: bool) -> Result<i32> {
    match command {
        crate::cli::PolicyCommands::Show { json } => show_policy(json || json_output),
        crate::cli::PolicyCommands::Check {
            as_uid,
            operation,
            args,
        } => check_policy(as_uid, operation, args, json_output),
        crate::cli::PolicyCommands::Audit { limit, json } => show_audit(limit, json || json_output),
    }
}

fn show_policy(json_output: bool) -> Result<i32> {
    let engine = EnginePolicyEngine::global();
    let config = &engine.config;

    // Get current user's profile
    let current_uid = nix::unistd::Uid::current().as_raw();
    let current_gid = nix::unistd::Gid::current().as_raw();
    let profile_name = config.resolve_profile(current_uid, current_gid);
    let profile = config.get_profile(profile_name);

    if json_output {
        let output = json!({
            "gateway_uid": config.gateway_uid,
            "current_user": {
                "uid": current_uid,
                "gid": current_gid,
                "profile": profile_name,
            },
            "profiles": config.profiles,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Gateway UID: {:?}", config.gateway_uid);
        println!("Current user: uid={}, gid={}, profile={}", current_uid, current_gid, profile_name);
        println!();
        println!("Profile '{}':", profile_name);
        println!("  allow_privileged: {}", profile.allow_privileged);
        println!("  allow_host_network: {}", profile.allow_host_network);
        println!("  allowed_bind_mounts: {:?}", profile.allowed_bind_mounts);
        println!("  allowed_registries: {:?}", profile.allowed_registries);
        println!("  allowed_images: {:?}", profile.allowed_images);
        println!("  cap_add_allowlist: {:?}", profile.cap_add_allowlist);
        println!("  require_read_only_rootfs: {}", profile.require_read_only_rootfs);
        println!("  require_no_new_privs: {}", profile.require_no_new_privs);
        println!("  max_memory: {:?}", profile.max_memory);
        println!("  max_cpus: {:?}", profile.max_cpus);
        println!("  max_pids: {:?}", profile.max_pids);
        println!("  max_containers: {:?}", profile.max_containers);
        println!("  allowed_devices: {:?}", profile.allowed_devices);
    }
    Ok(0)
}

fn check_policy(
    as_uid: Option<u32>,
    operation: String,
    args: Vec<String>,
    json_output: bool,
) -> Result<i32> {
    let engine = EnginePolicyEngine::global();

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
        let current_profile = engine.config.resolve_profile(current_uid, current_gid);
        if current_profile != "admin" {
            bail!("only admin can check policy as another user");
        }
        let gid = nix::unistd::Gid::current().as_raw(); // approximate
        let profile_name = engine.config.resolve_profile(uid, gid);
        Principal {
            uid,
            gid,
            profile: profile_name.to_string(),
            on_behalf_of: None,
        }
    } else {
        let current_uid = nix::unistd::Uid::current().as_raw();
        let current_gid = nix::unistd::Gid::current().as_raw();
        let profile_name = engine.config.resolve_profile(current_uid, current_gid);
        Principal {
            uid: current_uid,
            gid: current_gid,
            profile: profile_name.to_string(),
            on_behalf_of: None,
        }
    };

    let profile = engine.resolve_profile(&principal);
    let mut decision = vessel_engine::policy::PolicyDecision::Allow;
    let mut rule = "unknown".to_string();

    match operation.as_str() {
        "create" => {
            // Parse create arguments
            let security = vessel_core::config::ContainerSecurity::default();
            let network = vessel_core::config::NetworkMode::Bridge;
            let mounts = Vec::new();
            let limits = vessel_core::config::CgroupLimits::default();
            let image = arg_map.get("image").map(|s| s.as_str()).unwrap_or("alpine");

            decision = engine.check_create(&principal, &security, &network, &mounts, &limits, image);
        }
        "exec" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            decision = engine.check_exec(&principal, container_creator_uid);
        }
        "cp" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            decision = engine.check_cp(&principal, container_creator_uid);
        }
        "commit" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            decision = engine.check_commit(&principal, container_creator_uid);
        }
        "diff" => {
            let container_creator_uid = arg_map.get("creator_uid").and_then(|s| s.parse().ok());
            decision = engine.check_diff(&principal, container_creator_uid);
        }
        "network" => {
            let network = vessel_core::config::NetworkMode::Bridge;
            decision = engine.check_network(&principal, &network);
        }
        "volume" => {
            decision = engine.check_volume(&principal, "create");
        }
        _ => {
            bail!("unknown operation: {}", operation);
        }
    }

    match decision {
        vessel_engine::policy::PolicyDecision::Allow => {
            if json_output {
                println!("{}", json!({"allowed": true, "profile": profile.name}));
            } else {
                println!("ALLOWED (profile: {})", profile.name);
            }
        }
        vessel_engine::policy::PolicyDecision::Deny { rule: r } => {
            rule = r;
            if json_output {
                println!("{}", json!({"allowed": false, "profile": profile.name, "rule": rule}));
            } else {
                println!("DENIED (profile: {}, rule: {})", profile.name, rule);
            }
        }
    }

    Ok(0)
}

fn show_audit(limit: usize, json_output: bool) -> Result<i32> {
    let engine = EnginePolicyEngine::global();
    let entries = engine.audit_entries(limit);

    if json_output {
        let output = json!({
            "entries": entries,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        for entry in entries {
            let decision_str = if entry.decision == "allow" { "ALLOW" } else { "DENY" };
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