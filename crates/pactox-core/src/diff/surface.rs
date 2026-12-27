//! Tool, annotation, resource, and prompt surface diffing.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{PromptContract, ResourceContract, ToolAnnotations, ToolContract};

use super::schema::{compare_output_schema, diff_input_schema};
use super::{DiffCtx, DiffOptions};

pub(crate) fn compare_tool(
    old_tool: &ToolContract,
    new_tool: &ToolContract,
    options: &DiffOptions,
    ctx: &mut DiffCtx,
) {
    let target = format!("tool:{}", new_tool.name);

    if old_tool.input_schema != new_tool.input_schema {
        let mut breaking = false;
        diff_input_schema(
            &old_tool.input_schema,
            &new_tool.input_schema,
            "inputSchema",
            &target,
            0,
            &mut breaking,
            ctx,
        );
        if !breaking {
            ctx.push_additive(
                &target,
                "inputSchema updated without breaking existing callers".to_string(),
            );
        }
    }

    compare_output_schema(
        old_tool.output_schema.as_ref(),
        new_tool.output_schema.as_ref(),
        &target,
        ctx,
    );

    compare_annotations(
        old_tool.annotations.as_ref(),
        new_tool.annotations.as_ref(),
        &target,
        ctx,
    );

    if old_tool.description != new_tool.description {
        ctx.push_behavioral(
            &target,
            "tool description text changed between snapshots".to_string(),
            options.detect_description_drift,
        );
    }
}

fn compare_annotations(
    old: Option<&ToolAnnotations>,
    new: Option<&ToolAnnotations>,
    target: &str,
    ctx: &mut DiffCtx,
) {
    if old == new {
        return;
    }

    let old_ro = old.and_then(|a| a.read_only_hint);
    let new_ro = new.and_then(|a| a.read_only_hint);
    let old_des = old.and_then(|a| a.destructive_hint);
    let new_des = new.and_then(|a| a.destructive_hint);
    let old_idem = old.and_then(|a| a.idempotent_hint);
    let new_idem = new.and_then(|a| a.idempotent_hint);
    let old_ow = old.and_then(|a| a.open_world_hint);
    let new_ow = new.and_then(|a| a.open_world_hint);

    let mut broke = false;
    if old_ro == Some(true) && new_ro != Some(true) {
        broke = true;
        ctx.push_surface_break(target, "readOnlyHint changed away from true".to_string());
    }
    if old_des != Some(true) && new_des == Some(true) {
        broke = true;
        ctx.push_surface_break(target, "destructiveHint became true".to_string());
    }
    if old_idem == Some(true) && new_idem == Some(false) {
        broke = true;
        ctx.push_surface_break(
            target,
            "idempotentHint changed from true to false".to_string(),
        );
    }
    if old_ow == Some(false) && new_ow == Some(true) {
        broke = true;
        ctx.push_surface_break(
            target,
            "openWorldHint changed from false to true".to_string(),
        );
    }

    if !broke {
        ctx.push_behavioral(target, "ToolAnnotations updated".to_string(), false);
    }
}

pub(crate) fn diff_resources(
    base: &[ResourceContract],
    head: &[ResourceContract],
    options: &DiffOptions,
    ctx: &mut DiffCtx,
) {
    let base_map: BTreeMap<&str, &ResourceContract> =
        base.iter().map(|r| (r.uri.as_str(), r)).collect();
    let head_map: BTreeMap<&str, &ResourceContract> =
        head.iter().map(|r| (r.uri.as_str(), r)).collect();

    for (uri, old_res) in &base_map {
        let target = format!("resource:{uri}");
        match head_map.get(uri) {
            None => ctx.push_surface_break(&target, format!("resource `{uri}` was removed")),
            Some(new_res) => {
                if old_res.mime_type.is_some() && old_res.mime_type != new_res.mime_type {
                    ctx.push_surface_break(&target, format!("resource `{uri}` changed mimeType"));
                }
                if old_res.name != new_res.name {
                    ctx.push_behavioral(&target, format!("resource `{uri}` renamed"), false);
                }
                if old_res.description != new_res.description {
                    ctx.push_behavioral(
                        &target,
                        "resource description text changed between snapshots".to_string(),
                        options.detect_description_drift,
                    );
                }
            }
        }
    }

    for uri in head_map.keys() {
        if !base_map.contains_key(uri) {
            ctx.push_additive(
                &format!("resource:{uri}"),
                format!("resource `{uri}` was added"),
            );
        }
    }
}

pub(crate) fn diff_prompts(
    base: &[PromptContract],
    head: &[PromptContract],
    options: &DiffOptions,
    ctx: &mut DiffCtx,
) {
    let base_map: BTreeMap<&str, &PromptContract> =
        base.iter().map(|p| (p.name.as_str(), p)).collect();
    let head_map: BTreeMap<&str, &PromptContract> =
        head.iter().map(|p| (p.name.as_str(), p)).collect();

    for (name, old_prompt) in &base_map {
        let target = format!("prompt:{name}");
        match head_map.get(name) {
            None => ctx.push_surface_break(&target, format!("prompt `{name}` was removed")),
            Some(new_prompt) => {
                let old_args: BTreeSet<&str> = old_prompt
                    .required_arguments
                    .iter()
                    .map(String::as_str)
                    .collect();
                let new_args: BTreeSet<&str> = new_prompt
                    .required_arguments
                    .iter()
                    .map(String::as_str)
                    .collect();
                for added in new_args.difference(&old_args) {
                    ctx.push_surface_break(
                        &target,
                        format!("prompt `{name}` added required argument `{added}`"),
                    );
                }
                if old_args.difference(&new_args).next().is_some() {
                    ctx.push_additive(
                        &target,
                        format!("prompt `{name}` relaxed required arguments"),
                    );
                }
                if old_prompt.description != new_prompt.description {
                    ctx.push_behavioral(
                        &target,
                        "prompt description text changed between snapshots".to_string(),
                        options.detect_description_drift,
                    );
                }
            }
        }
    }

    for name in head_map.keys() {
        if !base_map.contains_key(name) {
            ctx.push_additive(
                &format!("prompt:{name}"),
                format!("prompt `{name}` was added"),
            );
        }
    }
}
