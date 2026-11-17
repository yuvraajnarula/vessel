//! `vessel ps`: list containers.

use anyhow::Result;
use serde_json::json;

use vessel_core::config::{Container, ContainerStatus};
use vessel_core::labels;
use vessel_engine::Engine;

pub fn execute(all: bool, filters: &[String], json_output: bool) -> Result<()> {
    let label_filter = crate::commands::filter::label(filters)?;
    let containers: Vec<Container> = Engine::open_for(crate::commands::is_rootless())
        .list(all)?
        .into_iter()
        .filter(|container| {
            label_filter
                .as_deref()
                .map(|filter| labels::matches(&container.config.labels, filter))
                .unwrap_or(true)
        })
        .collect();
    if json_output {
        print_json(&containers)?;
    } else {
        print_table(&containers);
    }
    Ok(())
}

fn print_json(containers: &[Container]) -> Result<()> {
    let entries: Vec<_> = containers
        .iter()
        .map(|container| {
            json!({
                "id": container.id,
                "name": container.name,
                "image": container.config.image,
                "command": container.config.command,
                "status": container.state.status.as_str(),
                "exit_code": container.state.exit_code,
                "oom_killed": container.state.oom_killed,
                "reason": container.state.reason,
                "created_at": container.config.created_at,
                "started_at": container.state.started_at,
                "finished_at": container.state.finished_at,
                "labels": container.config.labels,
            })
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&entries)?);
    Ok(())
}

fn print_table(containers: &[Container]) {
    println!(
        "{:<12}  {:<20}  {:<20}  {:<16}  {:<10}  COMMAND",
        "CONTAINER ID", "NAME", "IMAGE", "STATUS", "CREATED"
    );
    for container in containers {
        let status = match container.state.status {
            ContainerStatus::Exited => match container.state.exit_code {
                Some(code) => format!("exited ({code})"),
                None => "exited".into(),
            },
            status => status.to_string(),
        };
        println!(
            "{:<12}  {:<20}  {:<20}  {:<16}  {:<10}  {}",
            short_id(&container.id),
            container.name,
            container.config.image,
            status,
            container.config.created_at,
            container.config.command.join(" ")
        );
    }
}

fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}
