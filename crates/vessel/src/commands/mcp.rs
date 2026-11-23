//! `vessel mcp --print-config`: prints ready-to-paste MCP client configuration.

use anyhow::Result;
use serde_json::json;

/// Prints MCP client configuration for connecting to `vessel-mcp`.
pub fn print_config() -> Result<()> {
    let config = json!({
        "mcpServers": {
            "vessel": {
                "command": "vessel-mcp",
                "env": {
                    "VESSEL_SOCKET": "/run/vessel/vessel.sock"
                },
                "description": "Vessel container engine - observe and control containers via MCP"
            }
        }
    });
    println!("{}", serde_json::to_string_pretty(&config)?);
    Ok(())
}
