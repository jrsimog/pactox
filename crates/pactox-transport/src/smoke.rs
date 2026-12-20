//! Safety filters for live MCP smoke tests.

use pactox_core::{ContractSnapshot, ToolContract};

/// Selects only tools explicitly annotated with `readOnlyHint: true` for safe smoke testing.
#[must_use]
pub fn select_safe_smoke_tools(snapshot: &ContractSnapshot) -> Vec<&ToolContract> {
    snapshot
        .tools
        .iter()
        .filter(|tool| {
            tool.annotations
                .as_ref()
                .is_some_and(|ann| ann.read_only_hint == Some(true))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use pactox_core::{ServerIdentity, ToolAnnotations};

    #[test]
    fn only_selects_explicit_read_only_tools() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "s".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                ToolContract {
                    name: "read_doc".to_string(),
                    description: "Read".to_string(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    annotations: Some(ToolAnnotations {
                        read_only_hint: Some(true),
                        ..ToolAnnotations::default()
                    }),
                },
                ToolContract {
                    name: "delete_doc".to_string(),
                    description: "Delete".to_string(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    annotations: Some(ToolAnnotations {
                        read_only_hint: Some(false),
                        destructive_hint: Some(true),
                        ..ToolAnnotations::default()
                    }),
                },
                ToolContract {
                    name: "unannotated".to_string(),
                    description: "Unknown".to_string(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    annotations: None,
                },
            ],
            resources: vec![],
            prompts: vec![],
        };

        let safe = select_safe_smoke_tools(&snap);
        assert_eq!(safe.len(), 1);
        assert_eq!(safe[0].name, "read_doc");
    }
}
