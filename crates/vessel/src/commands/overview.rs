//! `vessel overview`: compact system summary.

use anyhow::Result;
use serde_json::json;

use vessel_engine::Engine;

pub fn execute(json_output: bool) -> Result<()> {
    let overview = Engine::open_for(crate::commands::is_rootless()).overview()?;
    if json_output {
        print_json(&overview)?;
    } else {
        print_table(&overview)?;
    }
    Ok(())
}

fn print_json(overview: &vessel_engine::Overview) -> Result<()> {
    let out = json!({
        "daemon": {
            "version": overview.daemon.version,
            "rootless": overview.daemon.rootless,
        },
        "counts": {
            "total": overview.counts.total,
            "running": overview.counts.running,
            "exited": overview.counts.exited,
            "dead": overview.counts.dead,
            "checkpointed": overview.counts.checkpointed,
            "created": overview.counts.created,
        },
        "resources": {
            "memory_limit_bytes": overview.resources.memory_limit_bytes,
            "memory_usage_bytes": overview.resources.memory_usage_bytes,
            "pids_current": overview.resources.pids_current,
            "pids_limit": overview.resources.pids_limit,
        },
        "attention": overview.attention,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn print_table(overview: &vessel_engine::Overview) -> Result<()> {
    println!("Daemon");
    println!("  version: {}", overview.daemon.version);
    println!("  rootless: {}", overview.daemon.rootless);
    println!();
    println!("Containers");
    println!("  total:        {}", overview.counts.total);
    println!("  running:      {}", overview.counts.running);
    println!("  exited:       {}", overview.counts.exited);
    println!("  dead:         {}", overview.counts.dead);
    println!("  checkpointed: {}", overview.counts.checkpointed);
    println!("  created:      {}", overview.counts.created);
    println!();
    println!("Resources");
    println!(
        "  memory limit:  {} bytes",
        overview.resources.memory_limit_bytes
    );
    println!(
        "  memory usage: {} bytes",
        overview.resources.memory_usage_bytes
    );
    println!(
        "  pids current: {}",
        overview.resources.pids_current
    );
    println!(
        "  pids limit:    {}",
        overview.resources.pids_limit
    );
    println!();
    if overview.attention.is_empty() {
        println!("Attention: none");
    } else {
        println!("Attention:");
        for a in &overview.attention {
            println!(
                "  [{}] {}: {}",
                severity_str(&a.severity),
                a.kind,
                a.message
            );
        }
    }
    Ok(())
}

fn severity_str(s: &vessel_engine::Severity) -> &'static str {
    match s {
        vessel_engine::Severity::Info => "info",
        vessel_engine::Severity::Warn => "warn",
        vessel_engine::Severity::Error => "error",
    }
}