//! Canonical MCP `2026-07-28` contract snapshot model and deterministic hashing.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Identifying metadata for an audited MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerIdentity {
    /// Server name reported during `initialize`.
    pub name: String,
    /// Server version reported during `initialize`.
    pub version: String,
    /// Negotiated MCP protocol revision, such as `2026-07-28`.
    #[serde(default = "default_protocol_version")]
    pub protocol_version: String,
}

fn default_protocol_version() -> String {
    "2026-07-28".to_string()
}

/// Optional behavioral hints advertised by an MCP tool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    /// Indicates the tool does not modify environment state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_hint: Option<bool>,
    /// Indicates the tool may perform irreversible or destructive changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive_hint: Option<bool>,
    /// Indicates repeated calls with identical inputs have no extra effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent_hint: Option<bool>,
    /// Indicates the tool interacts with external, open-world systems.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_world_hint: Option<bool>,
}

/// Contract definition of a single MCP tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolContract {
    /// Unique tool identifier exposed in `tools/list`.
    pub name: String,
    /// Human- and model-facing tool description.
    #[serde(default)]
    pub description: String,
    /// JSON Schema describing tool arguments.
    pub input_schema: Value,
    /// Optional JSON Schema describing structured tool output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    /// Optional behavioral annotations defined by MCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
}

/// Contract definition of a single MCP resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceContract {
    /// Unique resource URI or URI template.
    pub uri: String,
    /// Human-readable resource name.
    pub name: String,
    /// Optional description of the resource payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional MIME type of the resource payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Contract definition of a single MCP prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptContract {
    /// Unique prompt identifier.
    pub name: String,
    /// Optional prompt description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Names of required prompt arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_arguments: Vec<String>,
}

/// Canonical snapshot saved in `mcp.lock.json` and compared across branches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContractSnapshot {
    /// Snapshot format version.
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    /// Server identity and protocol revision.
    pub server: ServerIdentity,
    /// Exposed tools.
    #[serde(default)]
    pub tools: Vec<ToolContract>,
    /// Exposed resources.
    #[serde(default)]
    pub resources: Vec<ResourceContract>,
    /// Exposed prompts.
    #[serde(default)]
    pub prompts: Vec<PromptContract>,
}

fn default_schema_version() -> String {
    "1".to_string()
}

impl ContractSnapshot {
    /// Returns a normalized clone where tools, resources, prompts, and JSON keys are sorted.
    #[must_use]
    pub fn canonicalized(&self) -> Self {
        let mut tools: Vec<ToolContract> = self
            .tools
            .iter()
            .cloned()
            .map(|mut tool| {
                tool.input_schema = canonicalize_json(&tool.input_schema);
                tool.output_schema = tool.output_schema.as_ref().map(canonicalize_json);
                tool
            })
            .collect();
        tools.sort_by(|a, b| a.name.cmp(&b.name));

        let mut resources = self.resources.clone();
        resources.sort_by(|a, b| a.uri.cmp(&b.uri));

        let mut prompts: Vec<PromptContract> = self
            .prompts
            .iter()
            .cloned()
            .map(|mut prompt| {
                prompt.required_arguments.sort();
                prompt
            })
            .collect();
        prompts.sort_by(|a, b| a.name.cmp(&b.name));

        Self {
            schema_version: self.schema_version.clone(),
            server: self.server.clone(),
            tools,
            resources,
            prompts,
        }
    }

    /// Computes a deterministic SHA-256 hex digest of the canonicalized contract.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Serialization`] if the canonical snapshot cannot be encoded.
    pub fn compute_digest(&self) -> Result<String, CoreError> {
        let canonical = self.canonicalized();
        let bytes = serde_json::to_vec(&canonical)?;
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        Ok(out)
    }
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut next = Map::with_capacity(map.len());
            for (k, v) in sorted {
                next.insert(k.clone(), canonicalize_json(v));
            }
            Value::Object(next)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        _ => value.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_tool(name: &str, schema: Value) -> ToolContract {
        ToolContract {
            name: name.to_string(),
            description: format!("Run {name}"),
            input_schema: schema,
            output_schema: None,
            annotations: None,
        }
    }

    #[test]
    fn digest_is_independent_of_tool_and_key_order() {
        let a = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "demo".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                sample_tool(
                    "z_tool",
                    json!({"type": "object", "properties": {"b": {}, "a": {}}}),
                ),
                sample_tool(
                    "a_tool",
                    json!({"properties": {"x": {"type": "string"}}, "type": "object"}),
                ),
            ],
            resources: vec![],
            prompts: vec![],
        };

        let b = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "demo".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                sample_tool(
                    "a_tool",
                    json!({"type": "object", "properties": {"x": {"type": "string"}}}),
                ),
                sample_tool(
                    "z_tool",
                    json!({"properties": {"a": {}, "b": {}}, "type": "object"}),
                ),
            ],
            resources: vec![],
            prompts: vec![],
        };

        assert_eq!(a.compute_digest().unwrap(), b.compute_digest().unwrap());
    }
}
