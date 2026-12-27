//! Recursive JSON Schema diffing for MCP tool inputs and outputs.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::DiffCtx;

const MAX_SCHEMA_DEPTH: usize = 64;

pub(crate) fn diff_input_schema(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    depth: usize,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    if depth > MAX_SCHEMA_DEPTH || old == new {
        return;
    }

    let old_required = required_keys(old);
    let new_required = required_keys(new);
    for key in new_required.difference(&old_required) {
        *breaking = true;
        ctx.push_required_param(target, key, path);
    }

    check_input_type_change(old, new, path, target, breaking, ctx);
    check_input_enum_narrowing(old, new, path, target, breaking, ctx);
    check_input_constraints(old, new, path, target, breaking, ctx);

    let old_props = property_map(old);
    let new_props = property_map(new);
    for (prop, old_def) in old_props {
        let child_path = format!("{path}.properties.{prop}");
        match new_props.get(prop) {
            None => {
                ctx.push_schema_break(
                    target,
                    format!("removed input property `{prop}` at `{child_path}`"),
                    breaking,
                );
            }
            Some(new_def) => {
                diff_input_schema(
                    old_def,
                    new_def,
                    &child_path,
                    target,
                    depth + 1,
                    breaking,
                    ctx,
                );
            }
        }
    }

    if let (Some(old_items), Some(new_items)) = (old.get("items"), new.get("items"))
        && old_items.is_object()
        && new_items.is_object()
    {
        diff_input_schema(
            old_items,
            new_items,
            &format!("{path}.items"),
            target,
            depth + 1,
            breaking,
            ctx,
        );
    }
}

pub(crate) fn compare_output_schema(
    old: Option<&Value>,
    new: Option<&Value>,
    target: &str,
    ctx: &mut DiffCtx,
) {
    match (old, new) {
        (None, None) => {}
        (None, Some(_)) => ctx.push_additive(target, "outputSchema added".to_string()),
        (Some(_), None) => {
            let mut breaking = false;
            ctx.push_schema_break(
                target,
                "outputSchema was removed".to_string(),
                &mut breaking,
            );
        }
        (Some(old_schema), Some(new_schema)) if old_schema != new_schema => {
            let mut breaking = false;
            diff_output_schema(
                old_schema,
                new_schema,
                "outputSchema",
                target,
                0,
                &mut breaking,
                ctx,
            );
            if !breaking {
                ctx.push_additive(target, "outputSchema extended compatibly".to_string());
            }
        }
        (Some(_), Some(_)) => {}
    }
}

fn diff_output_schema(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    depth: usize,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    if depth > MAX_SCHEMA_DEPTH || old == new {
        return;
    }

    let old_required = required_keys(old);
    let new_required = required_keys(new);
    for key in old_required.difference(&new_required) {
        ctx.push_schema_break(
            target,
            format!("outputSchema dropped required field guarantee `{key}` at `{path}`"),
            breaking,
        );
    }

    check_output_type_change(old, new, path, target, breaking, ctx);
    check_output_enum_widening(old, new, path, target, breaking, ctx);

    let old_props = property_map(old);
    let new_props = property_map(new);
    for (prop, old_def) in old_props {
        let child_path = format!("{path}.properties.{prop}");
        match new_props.get(prop) {
            None => {
                ctx.push_schema_break(
                    target,
                    format!("outputSchema removed property `{prop}` at `{child_path}`"),
                    breaking,
                );
            }
            Some(new_def) => {
                diff_output_schema(
                    old_def,
                    new_def,
                    &child_path,
                    target,
                    depth + 1,
                    breaking,
                    ctx,
                );
            }
        }
    }

    if let (Some(old_items), Some(new_items)) = (old.get("items"), new.get("items"))
        && old_items.is_object()
        && new_items.is_object()
    {
        diff_output_schema(
            old_items,
            new_items,
            &format!("{path}.items"),
            target,
            depth + 1,
            breaking,
            ctx,
        );
    }
}

fn check_input_type_change(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    match (old.get("type"), new.get("type")) {
        (None, Some(_)) => {
            ctx.push_schema_break(
                target,
                format!("added JSON Schema type restriction at `{path}`"),
                breaking,
            );
        }
        (Some(old_ty), Some(new_ty)) if !is_type_widening(old_ty, new_ty) => {
            ctx.push_schema_break(
                target,
                format!("incompatible JSON Schema type change at `{path}`"),
                breaking,
            );
        }
        _ => {}
    }
}

fn check_output_type_change(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    match (old.get("type"), new.get("type")) {
        (Some(_), None) => {
            ctx.push_schema_break(
                target,
                format!("outputSchema removed JSON Schema type guarantee at `{path}`"),
                breaking,
            );
        }
        (Some(old_ty), Some(new_ty)) if old_ty != new_ty => {
            ctx.push_schema_break(
                target,
                format!("outputSchema changed JSON Schema type at `{path}`"),
                breaking,
            );
        }
        _ => {}
    }
}

fn check_output_enum_widening(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    if let (Some(Value::Array(old_enum)), Some(Value::Array(new_enum))) =
        (old.get("enum"), new.get("enum"))
        && new_enum.iter().any(|item| !old_enum.contains(item))
    {
        ctx.push_schema_break(
            target,
            format!("outputSchema widened enum values at `{path}`"),
            breaking,
        );
    }
}

fn check_input_enum_narrowing(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    match (old.get("enum"), new.get("enum")) {
        (None, Some(_)) => {
            ctx.push_schema_break(
                target,
                format!("restricted input values with new enum at `{path}`"),
                breaking,
            );
        }
        (Some(Value::Array(old_vals)), Some(Value::Array(new_vals)))
            if old_vals.iter().any(|item| !new_vals.contains(item)) =>
        {
            ctx.push_schema_break(
                target,
                format!("removed allowed enum value at `{path}`"),
                breaking,
            );
        }
        _ => {}
    }
}

fn check_input_constraints(
    old: &Value,
    new: &Value,
    path: &str,
    target: &str,
    breaking: &mut bool,
    ctx: &mut DiffCtx,
) {
    let old_add = old.get("additionalProperties").and_then(Value::as_bool);
    let new_add = new.get("additionalProperties").and_then(Value::as_bool);
    if old_add != Some(false) && new_add == Some(false) {
        ctx.push_schema_break(
            target,
            format!("tightened additionalProperties to false at `{path}`"),
            breaking,
        );
    }

    for min_key in ["minLength", "minimum", "minItems"] {
        if let (Some(a), Some(b)) = (
            old.get(min_key).and_then(Value::as_f64),
            new.get(min_key).and_then(Value::as_f64),
        ) && b > a
        {
            ctx.push_schema_break(
                target,
                format!("increased `{min_key}` from {a} to {b} at `{path}`"),
                breaking,
            );
        }
    }

    for max_key in ["maxLength", "maximum", "maxItems"] {
        if let (Some(a), Some(b)) = (
            old.get(max_key).and_then(Value::as_f64),
            new.get(max_key).and_then(Value::as_f64),
        ) && b < a
        {
            ctx.push_schema_break(
                target,
                format!("decreased `{max_key}` from {a} to {b} at `{path}`"),
                breaking,
            );
        }
    }
}

fn is_type_widening(old_ty: &Value, new_ty: &Value) -> bool {
    if old_ty == new_ty {
        return true;
    }
    match (old_ty, new_ty) {
        (Value::String(old_s), Value::Array(new_arr)) => {
            new_arr.iter().any(|v| v.as_str() == Some(old_s.as_str()))
        }
        (Value::Array(old_arr), Value::Array(new_arr)) => {
            old_arr.iter().all(|v| new_arr.contains(v))
        }
        _ => false,
    }
}

fn required_keys(schema: &Value) -> BTreeSet<String> {
    schema
        .get("required")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn property_map(schema: &Value) -> BTreeMap<&str, &Value> {
    schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|map| map.iter().map(|(k, v)| (k.as_str(), v)).collect())
        .unwrap_or_default()
}
