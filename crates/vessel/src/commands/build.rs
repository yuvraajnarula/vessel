//! `vessel build`: build an image from a Dockerfile or auto-generate a plan.

use anyhow::Result;
use serde_json::json;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

use vessel_core::plan::{detect_stack, BuildPlan, CopyEntry};

use vessel_image::build::{build, build_plan};

pub fn execute(
    dockerfile: &str,
    context: &str,
    tag: Option<&str>,
    auto_generate: bool,
    plan: Option<&str>,
    dry_run: bool,
    json_output: bool,
) -> Result<()> {
    if auto_generate {
        return execute_auto_generate(context, tag, dry_run, json_output);
    }
    if let Some(plan_file) = plan {
        return execute_plan(plan_file, json_output);
    }
    execute_dockerfile(dockerfile, context, tag, json_output)
}

fn execute_dockerfile(
    dockerfile: &str,
    context: &str,
    tag: Option<&str>,
    json_output: bool,
) -> Result<()> {
    let result = build(
        std::path::Path::new(dockerfile),
        std::path::Path::new(context),
        tag,
    )?;

    if json_output {
        let output = json!({
            "reference": result.reference,
            "manifest_digest": result.manifest_digest,
            "config_digest": result.config_digest,
        });
        println!("{}", serde_json::to_string(&output)?);
    } else {
        println!("Built {} ({})", result.reference, result.manifest_digest);
    }
    Ok(())
}

/// Auto-generates a build plan from a directory and outputs it as JSON.
/// Does not build the image (DG3: native builder vs BuildKit is undecided).
fn execute_auto_generate(
    context: &str,
    tag: Option<&str>,
    dry_run: bool,
    json_output: bool,
) -> Result<()> {
    let dir = PathBuf::from(context);
    let detection = detect_stack(&dir)?;

    let (base_image, dep_manager, build_cmd, entrypoint) =
        vessel_core::plan::stack_to_plan_defaults(&detection.stack);

    let mut plan = BuildPlan::new(context);
    plan.stack = detection.stack.clone();
    let base_image_clone = base_image.clone();

    // Simple cache key: hash of lockfiles + base image
    let mut hasher = DefaultHasher::new();
    base_image_clone.hash(&mut hasher);
    for lf in &detection.lockfiles {
        lf.hash(&mut hasher);
    }
    plan.cache_key = format!("{:x}", hasher.finish());

    plan.base_image = base_image_clone;

    // Copy application source (excluding lockfiles which are handled by deps)
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "target" || name == ".git" || name == "node_modules" {
            continue;
        }
        plan.copy.push(CopyEntry {
            src: name.clone(),
            dest: format!("/app/{}", name),
        });
    }

    // Dependency install step
    if !detection.lockfiles.is_empty() {
        plan.deps = Some(vessel_core::plan::DepInstall {
            manager: dep_manager.clone(),
            lockfiles: detection.lockfiles.clone(),
            command: vec![dep_manager, "install".to_string()],
            cache_key: plan.cache_key.clone(),
        });
    }

    // Build step
    if !build_cmd.is_empty() {
        plan.build = Some(vessel_core::plan::BuildStep {
            command: build_cmd,
            workdir: Some("/app".to_string()),
            env: std::collections::BTreeMap::new(),
        });
    }

    // Runtime stage
    plan.runtime.workdir = Some("/app".to_string());
    plan.runtime.read_only_rootfs = true;
    plan.entrypoint = entrypoint;

    if json_output || dry_run {
        let output = json!({
            "plan": plan,
            "stack": format!("{:?}", detection.stack),
            "cache_key": plan.cache_key,
            "dry_run": dry_run,
        });
        println!("{}", serde_json::to_string(&output)?);
    }

    // Unless --dry-run was given, actually build the image via the native
    // builder (DG3: native image builder, in-process).
    if !dry_run {
        let result = build_plan(&plan, tag)?;
        if json_output {
            let output = json!({
                "reference": result.reference,
                "manifest_digest": result.manifest_digest,
                "config_digest": result.config_digest,
                "built_from_plan": true,
            });
            println!("{}", serde_json::to_string(&output)?);
        } else {
            println!("Built {} ({})", result.reference, result.manifest_digest);
        }
    }

    Ok(())
}

/// Validates a pre-written plan file.
fn execute_plan(plan_file: &str, json_output: bool) -> Result<()> {
    let content = std::fs::read_to_string(plan_file)?;
    let plan: BuildPlan = serde_json::from_str(&content)?;

    // Validate copy entries
    vessel_core::plan::validate_copy_entries(&plan.copy)?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "valid": true,
                "plan": plan,
            }))?
        );
    } else {
        println!("Plan {} is valid", plan_file);
        println!("  stack: {:?}", plan.stack);
        println!("  base: {}", plan.base_image);
        println!("  cache_key: {}", plan.cache_key);
        println!("  copy entries: {}", plan.copy.len());
    }
    Ok(())
}
