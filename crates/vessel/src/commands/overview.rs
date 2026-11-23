//! `vessel overview`: compact system summary, the first call an agent makes.

use anyhow::Result;
use serde_json::{json, Value};

use vessel_core::paths;
use vessel_core::policy::PolicyConfig;
use vessel_core::EventLog;
use vessel_engine::Engine;

use crate::commands::system::DiskUsage;

pub fn execute(depth: u8, json_output: bool) -> Result<()> {
    if depth > 2 {
        return Err(vessel_core::VesselError::InvalidArgument(format!(
            "overview depth must be 0, 1 or 2 (got {depth})"
        ))
        .into());
    }
    let rootless = crate::commands::is_rootless();
    let engine = Engine::open_for(rootless);
    let overview = engine.overview(depth >= 1)?;
    let config = PolicyConfig::load().unwrap_or_default();
    let uid = nix::unistd::Uid::current().as_raw();
    let gid = nix::unistd::Gid::current().as_raw();
    let profile_name = config.resolve_profile(uid, gid);
    let profile = config.get_profile(profile_name);

    // Disk pressure is an attention item even when no container is at fault.
    let data_root = paths::data_root_for(rootless);
    let disk = vessel_core::disk::statvfs_for(&data_root).ok();
    let mut attention = overview.attention.clone();
    let mut low_disk = false;
    if let Some((total, available)) = disk {
        if total > 0 && (available < 1024 * 1024 * 1024 || available * 100 / total < 10) {
            low_disk = true;
            attention.push(vessel_engine::Attention {
                severity: vessel_engine::Severity::Warn,
                kind: "low_disk".into(),
                message: format!(
                    "only {} free on the data root ({}%)",
                    format_bytes(available),
                    available * 100 / total
                ),
            });
        }
    }

    let mut next_steps = vec![
        json!({
            "command": "vessel ps -a --json",
            "why": "list containers, including stopped ones",
        }),
        json!({
            "command": "vessel guide quickstart",
            "why": "short usage guide embedded in this binary",
        }),
    ];
    if low_disk {
        next_steps.insert(
            0,
            json!({
                "command": "vessel system prune --volumes",
                "why": "free disk space by removing unreferenced data",
            }),
        );
    }
    if overview.counts.dead > 0 {
        next_steps.insert(
            0,
            json!({
                "command": "vessel events --tail 20 --json",
                "why": "recent lifecycle events explain dead containers",
            }),
        );
    }
    if depth >= 1 {
        next_steps.push(json!({
            "command": "vessel doctor --json",
            "why": "host capability report (cgroups, overlayfs, networking)",
        }));
    }
    if depth >= 2 {
        next_steps.push(json!({
            "command": "vessel commands --json",
            "why": "full command tree with flags and mutation markers",
        }));
    }

    let daemon = json!({
        "version": overview.daemon.version,
        "rootless": overview.daemon.rootless,
        "socket": paths::daemon_socket_for(rootless).display().to_string(),
        "socket_present": paths::daemon_socket_for(rootless).exists(),
        "profile": profile_name,
        "uid": uid,
        "gid": gid,
    });
    let counts = json!({
        "total": overview.counts.total,
        "running": overview.counts.running,
        "exited": overview.counts.exited,
        "dead": overview.counts.dead,
        "checkpointed": overview.counts.checkpointed,
        "created": overview.counts.created,
    });

    if depth == 0 {
        let out = json!({
            "daemon": daemon,
            "counts": counts,
            "attention": attention,
            "next_steps": next_steps,
        });
        if json_output {
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else {
            print_depth0(&out);
        }
        return Ok(());
    }

    let containers: Vec<Value> = overview
        .containers
        .iter()
        .map(|container| {
            json!({
                "id": container.id,
                "short_id": &container.id[..12.min(container.id.len())],
                "name": container.name,
                "image": container.config.image,
                "status": container.state.status.as_str(),
                "exit_code": container.state.exit_code,
                "reason": container.state.reason,
                "restart_count": container.state.restart_count,
                "oom_killed": container.state.oom_killed,
                "health": container.state.health,
                "created_at": container.config.created_at,
            })
        })
        .collect();

    let networks = vessel_runtime::network::list_networks()
        .unwrap_or_default()
        .into_iter()
        .map(|network| {
            json!({
                "name": network.name,
                "subnet": network.subnet,
                "gateway": network.gateway,
                "containers": network.containers,
            })
        })
        .collect::<Vec<_>>();

    let recent_events = EventLog::open_for(rootless)
        .since(0)
        .unwrap_or_default()
        .into_iter()
        .rev()
        .take(5)
        .collect::<Vec<_>>();
    let recent_events: Vec<Value> = recent_events
        .into_iter()
        .rev()
        .map(|event| serde_json::to_value(event).unwrap_or(Value::Null))
        .collect();

    let report = crate::commands::doctor::collect();
    let doctor_warnings: Vec<Value> = report
        .checks
        .iter()
        .filter(|check| check.status != crate::commands::doctor::Status::Ok)
        .map(|check| {
            json!({
                "check": check.name,
                "status": check.status,
                "detail": check.detail,
            })
        })
        .collect();

    let disk_usage = DiskUsage::for_rootless(rootless);
    let mut out = json!({
        "daemon": daemon,
        "counts": counts,
        "resources": {
            "memory_limit_bytes": overview.resources.memory_limit_bytes,
            "memory_usage_bytes": overview.resources.memory_usage_bytes,
            "pids_current": overview.resources.pids_current,
            "pids_limit": overview.resources.pids_limit,
        },
        "disk": {
            "path": data_root.display().to_string(),
            "total_bytes": disk.map(|(total, _)| total),
            "free_bytes": disk.map(|(_, available)| available),
            "images_bytes": disk_usage.images,
            "containers_bytes": disk_usage.containers,
            "volumes_bytes": disk_usage.volumes,
        },
        "containers": containers,
        "networks": networks,
        "recent_events": recent_events,
        "policy": {
            "profile": profile_name,
            "limits": {
                "max_memory": profile.max_memory,
                "max_cpus": profile.max_cpus,
                "max_pids": profile.max_pids,
                "max_containers": profile.max_containers,
            },
            "allow_privileged": profile.allow_privileged,
            "allow_host_network": profile.allow_host_network,
            "allowed_bind_mounts": profile.allowed_bind_mounts,
        },
        "doctor_warnings": doctor_warnings,
        "attention": attention,
        "next_steps": next_steps,
    });

    if depth >= 2 {
        let topics: Vec<_> = crate::commands::guide::topic_names();
        out["commands"] = json!(crate::commands::guide::command_map());
        out["guide_topics"] = json!(topics);
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print_depth1(&out);
    }
    Ok(())
}

fn print_depth0(value: &Value) {
    let daemon = &value["daemon"];
    println!(
        "Vessel {} (rootless: {}) profile={}",
        daemon["version"].as_str().unwrap_or("?"),
        daemon["rootless"].as_bool().unwrap_or(false),
        daemon["profile"].as_str().unwrap_or("?")
    );
    let counts = &value["counts"];
    println!(
        "Containers: total={} running={} exited={} dead={}",
        counts["total"], counts["running"], counts["exited"], counts["dead"]
    );
    print_attention(value);
    print_next_steps(value);
}

fn print_depth1(value: &Value) {
    print_depth0(value);
    println!();
    println!("Containers:");
    for container in value["containers"].as_array().into_iter().flatten() {
        println!(
            "  {:<12} {:<10} {:<12} {}",
            container["short_id"].as_str().unwrap_or("-"),
            container["status"].as_str().unwrap_or("-"),
            container["name"].as_str().unwrap_or("-"),
            container["image"].as_str().unwrap_or("-")
        );
    }
    if value["containers"]
        .as_array()
        .map(Vec::is_empty)
        .unwrap_or(true)
    {
        println!("  (none)");
    }
    println!();
    println!(
        "Memory: {} / {}",
        format_bytes(
            value["resources"]["memory_usage_bytes"]
                .as_u64()
                .unwrap_or(0)
        ),
        format_bytes(
            value["resources"]["memory_limit_bytes"]
                .as_u64()
                .unwrap_or(0)
        )
    );
    println!(
        "Disk: {} free of {} at {}",
        value["disk"]["free_bytes"]
            .as_u64()
            .map(format_bytes)
            .unwrap_or_else(|| "-".into()),
        value["disk"]["total_bytes"]
            .as_u64()
            .map(format_bytes)
            .unwrap_or_else(|| "-".into()),
        value["disk"]["path"].as_str().unwrap_or("-")
    );
    if let Some(events) = value["recent_events"].as_array() {
        if !events.is_empty() {
            println!();
            println!("Recent events:");
            for event in events {
                println!(
                    "  #{} {} {}",
                    event["seq"],
                    event["kind"],
                    event["name"].as_str().unwrap_or("")
                );
            }
        }
    }
    if let Some(warnings) = value["doctor_warnings"].as_array() {
        if !warnings.is_empty() {
            println!();
            println!("Doctor warnings:");
            for warning in warnings {
                println!(
                    "  [{}] {}: {}",
                    warning["status"].as_str().unwrap_or("?"),
                    warning["check"].as_str().unwrap_or("?"),
                    warning["detail"].as_str().unwrap_or("")
                );
            }
        }
    }
    print_next_steps(value);
}

fn print_attention(value: &Value) {
    match value["attention"].as_array() {
        Some(items) if !items.is_empty() => {
            println!("Attention:");
            for item in items {
                println!(
                    "  [{}] {}: {}",
                    item["severity"].as_str().unwrap_or("warn"),
                    item["kind"].as_str().unwrap_or("?"),
                    item["message"].as_str().unwrap_or("")
                );
            }
        }
        _ => println!("Attention: none"),
    }
}

fn print_next_steps(value: &Value) {
    if let Some(steps) = value["next_steps"].as_array() {
        if !steps.is_empty() {
            println!("Next steps:");
            for step in steps {
                println!(
                    "  {}  ({})",
                    step["command"].as_str().unwrap_or(""),
                    step["why"].as_str().unwrap_or("")
                );
            }
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}
