//! Safety selection and argument construction for live MCP smoke tests.

use pactox_core::{ContractSnapshot, ToolContract};
use serde_json::{Map, Value};

/// Selects only tools explicitly annotated with `readOnlyHint: true` and not `destructiveHint: true`.
#[must_use]
pub fn select_safe_smoke_tools(snapshot: &ContractSnapshot) -> Vec<&ToolContract> {
    snapshot
        .tools
        .iter()
        .filter(|tool| {
            tool.annotations.as_ref().is_some_and(|ann| {
                ann.read_only_hint == Some(true) && ann.destructive_hint != Some(true)
            })
        })
        .collect()
}

/// Builds safe arguments for a smoke invocation without inventing arbitrary values.
///
/// Returns `Ok(object)` when every required parameter provides a schema `const` or `default`,
/// or when the tool has no required parameters. Returns `Err(missing_keys)` otherwise.
pub fn build_safe_smoke_arguments(tool: &ToolContract) -> Result<Value, Vec<String>> {
    let required = tool
        .input_schema
        .get("required")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut args = Map::new();
    let properties = tool
        .input_schema
        .get("properties")
        .and_then(Value::as_object);
    let mut missing = Vec::new();

    for key in required {
        let prop = properties.and_then(|map| map.get(&key));
        if let Some(val) = prop
            .and_then(|schema| schema.get("const").or_else(|| schema.get("default")))
            .cloned()
        {
            args.insert(key, val);
        } else {
            missing.push(key);
        }
    }

    if missing.is_empty() {
        Ok(Value::Object(args))
    } else {
        Err(missing)
    }
}

pub(super) fn select_target_tools(
    snapshot: &ContractSnapshot,
    read_only_only: bool,
) -> Vec<&ToolContract> {
    if read_only_only {
        select_safe_smoke_tools(snapshot)
    } else {
        snapshot.tools.iter().collect()
    }
}

pub(super) fn find_invalid_args_probe(snapshot: &ContractSnapshot) -> Option<(String, Value)> {
    for tool in select_safe_smoke_tools(snapshot) {
        let Some(required) = tool.input_schema.get("required").and_then(Value::as_array) else {
            continue;
        };
        let Some(properties) = tool
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
        else {
            continue;
        };

        for req_val in required {
            let Some(req_key) = req_val.as_str() else {
                continue;
            };
            let Some(prop_schema) = properties.get(req_key) else {
                continue;
            };
            let Some(bad_value) = mismatched_value_for_schema(prop_schema) else {
                continue;
            };
            let mut args = Map::new();
            for other_val in required {
                if let Some(other_key) = other_val.as_str()
                    && other_key != req_key
                    && let Some(default_val) = properties
                        .get(other_key)
                        .and_then(|s| s.get("const").or_else(|| s.get("default")))
                        .cloned()
                {
                    args.insert(other_key.to_string(), default_val);
                }
            }
            args.insert(req_key.to_string(), bad_value);
            return Some((tool.name.clone(), Value::Object(args)));
        }
    }
    None
}

fn mismatched_value_for_schema(schema: &Value) -> Option<Value> {
    let ty = schema.get("type").and_then(Value::as_str)?;
    match ty {
        "string" => Some(Value::from(12345)),
        "integer" | "number" | "boolean" | "array" | "object" => {
            Some(Value::from("invalid_type_probe"))
        }
        _ => None,
    }
}
