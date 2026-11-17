//! `vessel inspect`: one container's configuration and state.

use anyhow::Result;

use vessel_core::redact;
use vessel_engine::Engine;

pub fn execute(selector: &str, json_output: bool) -> Result<()> {
    let mut container = Engine::open_for(crate::commands::is_rootless()).inspect(selector)?;
    // `inspect` reads the store directly, so redaction happens here rather
    // than only in the daemon route.
    container.config.env = redact::redact_env(&container.config.env);
    if json_output {
        println!("{}", serde_json::to_string_pretty(&container)?);
    } else {
        let state = &container.state;
        println!("ID:          {}", container.id);
        println!("Name:        {}", container.name);
        println!("Image:       {}", container.config.image);
        println!("Status:      {}", state.status);
        println!(
            "Exit code:   {}",
            state
                .exit_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "-".into())
        );
        println!("OOM killed:  {}", state.oom_killed);
        println!(
            "Reason:      {}{}",
            state.reason.as_deref().unwrap_or("-"),
            state
                .reason_detail
                .as_deref()
                .map(|detail| format!(" ({detail})"))
                .unwrap_or_default()
        );
        println!(
            "Pid:         {}",
            state
                .pid
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| "-".into())
        );
        println!("Hostname:    {}", container.config.hostname);
        println!("Command:     {}", container.config.command.join(" "));
        println!("Rootfs:      {}", container.config.rootfs.display());
        println!("Created:     {}", container.config.created_at);
        println!(
            "Started:     {}",
            state
                .started_at
                .map(|time| time.to_string())
                .unwrap_or_else(|| "-".into())
        );
        println!(
            "Finished:    {}",
            state
                .finished_at
                .map(|time| time.to_string())
                .unwrap_or_else(|| "-".into())
        );
    }
    Ok(())
}
