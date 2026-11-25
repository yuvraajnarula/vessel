//! Self-describing CLI: `commands`, `schema` and `explain`.

use anyhow::{bail, Result};
use clap::CommandFactory;
use serde_json::{json, Value};

use crate::cli::Cli;

/// `vessel commands [--json]`.
pub fn commands(json_output: bool) -> Result<()> {
    let root = Cli::command();
    if json_output {
        let commands: Vec<Value> = root
            .get_subcommands()
            .map(|command| command_node(command, command.get_name()))
            .collect();
        let output = json!({
            "name": "vessel",
            "version": env!("CARGO_PKG_VERSION"),
            "commands": commands,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        print!("{}", crate::commands::guide::command_map());
    }
    Ok(())
}

fn command_node(command: &clap::Command, path: &str) -> Value {
    let args: Vec<Value> = command
        .get_arguments()
        .filter(|arg| arg.get_id() != "help" && arg.get_id() != "version")
        .map(|arg| {
            json!({
                "name": arg.get_id().to_string(),
                "short": arg.get_short().map(|c| c.to_string()),
                "long": arg.get_long().map(str::to_string),
                "value_name": arg
                    .get_value_names()
                    .map(|names| names.iter().map(ToString::to_string).collect::<Vec<_>>()),
                "required": arg.is_required_set(),
                "takes_value": arg.get_num_args().map(|range| range.takes_values()).unwrap_or(false),
                "multiple": arg.get_num_args().map(|range| range.max_values() > 1).unwrap_or(false),
                "default": arg
                    .get_default_values()
                    .first()
                    .map(|value| value.to_string_lossy().to_string()),
                "possible_values": arg
                    .get_possible_values()
                    .iter()
                    .map(|value| value.get_name().to_string())
                    .collect::<Vec<_>>(),
                "help": arg.get_help().map(|help| help.to_string()),
            })
        })
        .collect();

    let subcommands: Vec<Value> = command
        .get_subcommands()
        .map(|sub| command_node(sub, &format!("{path} {}", sub.get_name())))
        .collect();

    let mut node = json!({
        "name": path,
        "about": command.get_about().map(|about| about.to_string()),
        "usage": String::new(),
        "mutates_state": mutates_state(path),
        "permission": permission(path),
        "args": args,
        "examples": examples(path),
    });
    if !subcommands.is_empty() {
        node["subcommands"] = json!(subcommands);
    }
    node
}

fn top_level(path: &str) -> &str {
    path.split_whitespace().next().unwrap_or(path)
}

fn mutates_state(path: &str) -> bool {
    let top = top_level(path);
    matches!(
        top,
        "run"
            | "start"
            | "stop"
            | "kill"
            | "restart"
            | "rm"
            | "pause"
            | "unpause"
            | "exec"
            | "attach"
            | "cp"
            | "commit"
            | "checkpoint"
            | "restore"
            | "pull"
            | "push"
            | "login"
            | "rmi"
            | "tag"
            | "save"
            | "load"
            | "import"
            | "build"
            | "image"
            | "network"
            | "volume"
            | "secret"
            | "system"
            | "daemon"
            | "policy"
            | "sandbox"
            | "proxy"
            | "agent"
            | "remote"
    )
}

fn permission(path: &str) -> &'static str {
    let top = top_level(path);
    match top {
        "policy" | "daemon" | "secret" | "agent" | "proxy" => "admin",
        "system" | "remote" => "admin",
        _ if mutates_state(path) => "developer",
        _ => "readonly",
    }
}

fn examples(path: &str) -> Vec<&'static str> {
    let top = top_level(path);
    match top {
        "run" => vec!["vessel run --rm alpine echo hello"],
        "ps" => vec!["vessel ps -a --json"],
        "logs" => vec!["vessel logs --tail 50 --errors-only web"],
        "exec" => vec!["vessel exec -it web sh"],
        "pull" => vec!["vessel pull alpine:3.20"],
        "build" => vec!["vessel build --auto-generate . --dry-run --json"],
        "overview" => vec!["vessel overview --depth 0 --json"],
        "guide" => vec!["vessel guide recipes/debug-crashed-container"],
        "schema" => vec!["vessel schema ps"],
        "explain" => vec!["vessel explain E_POLICY_DENIED"],
        "sandbox" => vec!["vessel sandbox run --net none -- cargo test"],
        "proxy" => vec!["vessel proxy ca --json"],
        "network" => vec!["vessel network create dev"],
        "system" => vec!["vessel system df --json"],
        "policy" => vec!["vessel policy show --as me"],
        _ => Vec::new(),
    }
}

/// `vessel schema <command>`.
pub fn schema(command: &str, _json: bool) -> Result<()> {
    let name = command
        .trim()
        .trim_start_matches("vessel ")
        .split_whitespace()
        .next()
        .unwrap_or("");
    let schema = match name {
        "overview" => overview_schema(),
        "ps" => ps_schema(),
        "inspect" => inspect_schema(),
        "stats" => stats_schema(),
        "events" => events_schema(),
        "logs" => logs_schema(),
        "context" => context_schema(),
        "images" => images_schema(),
        "doctor" => doctor_schema(),
        "system" => system_df_schema(),
        "audit" => audit_schema(),
        "commands" => commands_schema(),
        "build-plan" => build_plan_schema(),
        other => bail!(
            "no JSON Schema for {other:?}; available: overview, ps, inspect, stats, events, \
             logs, context, images, doctor, system, audit, commands, build-plan"
        ),
    };
    println!("{}", serde_json::to_string_pretty(&schema)?);
    Ok(())
}

fn base(title: &str) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": title,
        "x-vessel-version": env!("CARGO_PKG_VERSION"),
    })
}

fn overview_schema() -> Value {
    let mut schema = base("vessel overview --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["daemon", "counts", "attention", "next_steps"]);
    schema["properties"] = json!({
        "daemon": {
            "type": "object",
            "required": ["version", "rootless", "profile"],
            "properties": {
                "version": { "type": "string" },
                "rootless": { "type": "boolean" },
                "profile": { "type": "string" },
                "socket": { "type": "string" },
                "socket_present": { "type": "boolean" },
                "uid": { "type": "integer" },
                "gid": { "type": "integer" }
            }
        },
        "counts": {
            "type": "object",
            "required": ["total", "running", "exited", "dead"],
            "properties": {
                "total": { "type": "integer", "minimum": 0 },
                "running": { "type": "integer", "minimum": 0 },
                "exited": { "type": "integer", "minimum": 0 },
                "dead": { "type": "integer", "minimum": 0 },
                "checkpointed": { "type": "integer", "minimum": 0 },
                "created": { "type": "integer", "minimum": 0 }
            }
        },
        "resources": { "type": "object" },
        "containers": { "type": "array", "items": { "type": "object" } },
        "networks": { "type": "array", "items": { "type": "object" } },
        "attention": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["severity", "kind", "message"],
                "properties": {
                    "severity": { "enum": ["info", "warn", "error"] },
                    "kind": { "type": "string" },
                    "message": { "type": "string" }
                }
            }
        },
        "next_steps": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["command", "why"],
                "properties": {
                    "command": { "type": "string" },
                    "why": { "type": "string" }
                }
            }
        }
    });
    schema
}

fn ps_schema() -> Value {
    let mut schema = base("vessel ps --json");
    schema["type"] = json!("array");
    schema["items"] = json!({
        "type": "object",
        "required": ["id", "name", "image", "status", "created_at"],
        "properties": {
            "id": { "type": "string" },
            "name": { "type": "string" },
            "image": { "type": "string" },
            "command": { "type": "array", "items": { "type": "string" } },
            "status": { "enum": ["created", "running", "exited", "dead", "checkpointed"] },
            "exit_code": { "type": ["integer", "null"] },
            "oom_killed": { "type": "boolean" },
            "reason": { "type": ["string", "null"] },
            "created_at": { "type": "integer" },
            "started_at": { "type": ["integer", "null"] },
            "finished_at": { "type": ["integer", "null"] },
            "labels": { "type": "object", "additionalProperties": { "type": "string" } }
        }
    });
    schema
}

fn inspect_schema() -> Value {
    let mut schema = base("vessel inspect --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["id", "name", "config", "state"]);
    schema["properties"] = json!({
        "id": { "type": "string" },
        "name": { "type": "string" },
        "config": { "type": "object" },
        "state": { "type": "object" }
    });
    schema
}

fn stats_schema() -> Value {
    let mut schema = base("vessel stats --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["name", "memory", "cpu", "pids"]);
    schema["properties"] = json!({
        "name": { "type": "string" },
        "memory": { "type": "object" },
        "cpu": { "type": "object" },
        "pids": { "type": "object" },
        "io": { "type": "object" },
        "network": { "type": "object" }
    });
    schema
}

fn events_schema() -> Value {
    let mut schema = base("vessel events --json");
    schema["type"] = json!("array");
    schema["items"] = json!({
        "type": "object",
        "required": ["seq", "time", "kind"],
        "properties": {
            "seq": { "type": "integer", "minimum": 1 },
            "time": { "type": "integer" },
            "kind": { "type": "string" },
            "container": { "type": ["string", "null"] },
            "name": { "type": ["string", "null"] },
            "attributes": { "type": "object", "additionalProperties": { "type": "string" } }
        }
    });
    schema
}

fn logs_schema() -> Value {
    let mut schema = base("vessel logs --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["lines", "truncated", "cursor"]);
    schema["properties"] = json!({
        "lines": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["line", "untrusted"],
                "properties": {
                    "line": { "type": "string" },
                    "untrusted": { "type": "boolean" }
                }
            }
        },
        "truncated": { "type": "boolean" },
        "cursor": { "type": ["integer", "null"] }
    });
    schema
}

fn context_schema() -> Value {
    let mut schema = base("vessel context --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["container", "logs"]);
    schema["properties"] = json!({
        "container": { "type": "object" },
        "logs": { "type": "object" },
        "untrusted": { "type": "boolean" }
    });
    schema
}

fn build_plan_schema() -> Value {
    let mut schema = base("vessel build --auto-generate --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["version", "stack", "base_image", "cache_key", "runtime"]);
    schema["properties"] = json!({
        "version": { "type": "integer" },
        "created_at": { "type": "integer" },
        "source_dir": { "type": "string" },
        "stack": {
            "type": "string",
            "enum": ["rust", "node", "python", "go", "java", "polyglot", "unknown"]
        },
        "base_image": { "type": "string" },
        "copy": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["src", "dest"],
                "properties": {
                    "src": { "type": "string" },
                    "dest": { "type": "string" }
                }
            }
        },
        "deps": {
            "type": "object",
            "properties": {
                "manager": { "type": "string" },
                "lockfiles": { "type": "array", "items": { "type": "string" } },
                "command": { "type": "array", "items": { "type": "string" } },
                "cache_key": { "type": "string" }
            }
        },
        "build": {
            "type": "object",
            "properties": {
                "command": { "type": "array", "items": { "type": "string" } },
                "workdir": { "type": "string" },
                "env": { "type": "object" }
            }
        },
        "runtime": {
            "type": "object",
            "required": ["read_only_rootfs"],
            "properties": {
                "workdir": { "type": "string" },
                "user": { "type": "string" },
                "expose": { "type": "array", "items": { "type": "integer" } },
                "health_check": { "type": "array", "items": { "type": "string" } },
                "read_only_rootfs": { "type": "boolean" },
                "memory": { "type": "string" }
            }
        },
        "cache_key": { "type": "string" },
        "entrypoint": { "type": "array", "items": { "type": "string" } },
        "cmd": { "type": "array", "items": { "type": "string" } },
        "env": { "type": "object" },
        "labels": { "type": "object" },
        "provenance": {
            "type": "object",
            "properties": {
                "sbom_command": { "type": "array", "items": { "type": "string" } },
                "sign_command": { "type": "array", "items": { "type": "string" } }
            }
        }
    });
    schema
}

fn images_schema() -> Value {
    let mut schema = base("vessel images --json");
    schema["type"] = json!("array");
    schema["items"] = json!({
        "type": "object",
        "required": ["reference", "digest", "size"],
        "properties": {
            "reference": { "type": "string" },
            "digest": { "type": "string" },
            "size": { "type": "integer" }
        }
    });
    schema
}

fn doctor_schema() -> Value {
    let mut schema = base("vessel doctor --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["vessel_version", "checks", "summary"]);
    schema["properties"] = json!({
        "vessel_version": { "type": "string" },
        "checks": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["name", "status", "detail"],
                "properties": {
                    "name": { "type": "string" },
                    "status": { "enum": ["ok", "warn", "fail"] },
                    "detail": { "type": "string" }
                }
            }
        },
        "summary": { "type": "object" }
    });
    schema
}

fn system_df_schema() -> Value {
    let mut schema = base("vessel system df --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["images", "containers", "volumes", "total"]);
    schema["properties"] = json!({
        "images": { "type": "integer", "minimum": 0 },
        "containers": { "type": "integer", "minimum": 0 },
        "volumes": { "type": "integer", "minimum": 0 },
        "total": { "type": "integer", "minimum": 0 }
    });
    schema
}

fn audit_schema() -> Value {
    let mut schema = base("vessel audit --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["entries"]);
    schema["properties"] = json!({
        "entries": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["seq", "timestamp", "principal", "operation", "decision", "rule"],
                "properties": {
                    "seq": { "type": "integer" },
                    "timestamp": { "type": "integer" },
                    "principal": { "type": "object" },
                    "operation": { "type": "string" },
                    "decision": { "type": "string" },
                    "rule": { "type": "string" },
                    "args": { "type": "object" }
                }
            }
        },
        "denials_only": { "type": "boolean" },
        "since_seconds": { "type": "integer" },
        "profile": { "type": "string" }
    });
    schema
}

fn commands_schema() -> Value {
    let mut schema = base("vessel commands --json");
    schema["type"] = json!("object");
    schema["required"] = json!(["name", "version", "commands"]);
    schema["properties"] = json!({
        "name": { "type": "string" },
        "version": { "type": "string" },
        "commands": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["name", "args", "mutates_state", "permission"],
                "properties": {
                    "name": { "type": "string" },
                    "about": { "type": ["string", "null"] },
                    "usage": { "type": "string" },
                    "mutates_state": { "type": "boolean" },
                    "permission": { "enum": ["admin", "developer", "readonly"] },
                    "args": { "type": "array", "items": { "type": "object" } },
                    "examples": { "type": "array", "items": { "type": "string" } },
                    "subcommands": { "type": "array", "items": { "type": "object" } }
                }
            }
        }
    });
    schema
}

/// `vessel explain <CODE>`.
pub fn explain(code: &str, json_output: bool) -> Result<()> {
    let Some(entry) = vessel_core::explain::explain(code) else {
        bail!(
            "unknown error code {code:?}; known codes: {}",
            vessel_core::explain::ALL_CODES.join(", ")
        );
    };
    if json_output {
        println!("{}", serde_json::to_string_pretty(entry)?);
    } else {
        println!("{}: {}", entry.code, entry.summary);
        println!();
        println!("Cause: {}", entry.cause);
        println!("Fix:   {}", entry.fix);
        println!("Example: {}", entry.example);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn every_top_level_command_has_a_permission() {
        let root = Cli::command();
        for command in root.get_subcommands() {
            let permission = permission(command.get_name());
            assert!(
                matches!(permission, "admin" | "developer" | "readonly"),
                "bad permission for {}",
                command.get_name()
            );
        }
    }

    #[test]
    fn schemas_are_json_schema_documents() {
        for (name, schema) in [
            ("overview", overview_schema()),
            ("ps", ps_schema()),
            ("inspect", inspect_schema()),
            ("stats", stats_schema()),
            ("events", events_schema()),
            ("logs", logs_schema()),
            ("context", context_schema()),
            ("images", images_schema()),
            ("doctor", doctor_schema()),
            ("system", system_df_schema()),
            ("audit", audit_schema()),
            ("commands", commands_schema()),
            ("build-plan", build_plan_schema()),
        ] {
            assert_eq!(
                schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
                "{name}"
            );
            assert!(schema["type"].is_string(), "{name}");
        }
    }

    #[test]
    fn command_tree_marks_mutation_and_examples() {
        let root = Cli::command();
        let run = root
            .get_subcommands()
            .find(|command| command.get_name() == "run")
            .unwrap();
        let node = command_node(run, "run");
        assert_eq!(node["mutates_state"], true);
        assert_eq!(node["permission"], "developer");
        assert!(!node["examples"].as_array().unwrap().is_empty());
        assert!(!node["args"].as_array().unwrap().is_empty());
    }

    #[test]
    fn explain_rejects_unknown_codes() {
        assert!(explain("E_MADE_UP", false).is_err());
    }

    // Phase 15.16 anti-rot: every top-level command appears in the guide's
    // command map so the guide cannot omit a command that exists.
    #[test]
    fn every_command_is_in_the_guide_command_map() {
        let root = Cli::command();
        let map = crate::commands::guide::command_map();
        for sub in root.get_subcommands() {
            let name = sub.get_name();
            assert!(
                map.contains(&format!("`{name}`")),
                "command `{name}` is missing from the guide command map"
            );
        }
    }

    // Phase 15.16 anti-rot: every stable error code has an explain entry.
    #[test]
    fn every_error_code_has_an_explanation() {
        for code in vessel_core::explain::ALL_CODES {
            assert!(
                vessel_core::explain::explain(code).is_some(),
                "missing explanation for {code}"
            );
        }
    }

    // Phase 15.16 anti-rot: CLAUDE.md is loaded every session; keep it short.
    #[test]
    fn claude_md_stays_within_line_budget() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let claude = manifest_dir.join("../../CLAUDE.md");
        let content = fs::read_to_string(&claude).expect("CLAUDE.md must exist");
        let lines = content.lines().count();
        assert!(
            lines <= 150,
            "CLAUDE.md is {lines} lines, over the 150 line budget"
        );
    }

    // Phase 15.16 anti-rot: docs/CODEMAP.md must match `make codemap`.
    #[test]
    fn codemap_is_up_to_date() {
        let expected = generate_codemap();
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let path = manifest_dir.join("../../docs/CODEMAP.md");
        let actual = fs::read_to_string(&path).expect("docs/CODEMAP.md must exist");
        assert_eq!(
            actual, expected,
            "docs/CODEMAP.md is out of date; run 'make codemap'"
        );
    }

    fn generate_codemap() -> String {
        let mut out = String::from("# Vessel code map\n\n");
        for crate_name in [
            "vessel-core",
            "vessel-image",
            "vessel-runtime",
            "vessel-engine",
            "vessel",
            "vessel-oci",
            "vessel-shim",
            "vessel-compat",
            "vessel-mcp",
        ] {
            out.push_str(&format!("## {crate_name}\n\n"));
            let lib = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../crates/{crate_name}/src/lib.rs"));
            let doc = fs::read_to_string(&lib)
                .ok()
                .and_then(|content| {
                    content
                        .lines()
                        .find(|line| line.starts_with("//! "))
                        .map(|line| line.trim_start_matches("//! ").trim().to_string())
                })
                .unwrap_or_else(|| "_No crate-level documentation yet._".to_string());
            out.push_str(&format!("{doc}\n\n"));
        }
        out
    }
}
