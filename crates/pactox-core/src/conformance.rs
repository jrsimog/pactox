//! Pure runtime conformance and error-leakage evaluation for MCP servers.

use serde::Serialize;
use serde_json::Value;

use crate::rules::{Finding, find_rule};

const STACK_TRACE_MARKERS: &[&str] = &[
    "panicked at ",
    "stack backtrace:",
    "traceback (most recent call last):",
    "\n    at ",
    "goroutine ",
    "exception in thread ",
    "nullpointerexception",
];

const HOST_PATH_MARKERS: &[&str] = &["c:\\users\\", "/var/www/", "/etc/", "/private/var/"];

const AMBIGUOUS_HOST_PATH_MARKERS: &[&str] = &["/users/", "/home/"];

/// Classified outcome of a single runtime conformance probe call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProbeOutcome {
    /// Server rejected the call with a JSON-RPC error object.
    RejectedJsonRpc {
        /// JSON-RPC error code returned by the server.
        code: i64,
        /// JSON-RPC error message returned by the server.
        message: String,
    },
    /// Server rejected the call using an MCP `isError: true` result.
    RejectedToolError {
        /// Error text extracted from the tool response.
        message: String,
    },
    /// Server accepted the probe and returned a non-error result.
    Accepted {
        /// Short summary of the acceptance.
        preview: String,
    },
    /// Transport or protocol failure occurred while executing the probe.
    TransportFailure {
        /// Failure description.
        message: String,
    },
}

/// Metadata observed during the `initialize` handshake for conformance checks (`PX-CONF-005`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct InitConformanceMeta {
    /// Whether `initialize` returned a non-empty `protocolVersion` string.
    pub protocol_version_present: bool,
    /// Whether `initialize` returned a non-empty `serverInfo.name` string.
    pub server_name_present: bool,
    /// Whether `initialize` declared `capabilities.tools`.
    pub declares_tools_capability: bool,
    /// Total tools enumerated from `tools/list`.
    pub exposed_tools: usize,
}

/// Live tool result captured alongside its declared `outputSchema` (`PX-CONF-006`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OutputSchemaCheck {
    /// Name of the invoked tool.
    pub tool: String,
    /// Declared `outputSchema` from `tools/list`.
    pub output_schema: Value,
    /// Raw `tools/call` JSON result returned by the server.
    pub response_payload: Value,
}

/// Collected runtime observations evaluated by [`evaluate_conformance`].
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ConformanceObservation {
    /// Outcome of invoking a nonexistent tool name (`PX-CONF-001`).
    pub unknown_tool: Option<ProbeOutcome>,
    /// Tool name and outcome from invoking a read-only tool with invalid arguments (`PX-CONF-002`).
    pub invalid_args: Option<(String, ProbeOutcome)>,
    /// Error texts returned across smoke calls and probes for leakage inspection (`PX-CONF-003`).
    pub error_messages: Vec<(String, String)>,
    /// Outcome of sending an MCP `ping` liveness probe (`PX-CONF-004`).
    pub ping: Option<ProbeOutcome>,
    /// Metadata captured during `initialize` (`PX-CONF-005`).
    pub init_meta: Option<InitConformanceMeta>,
    /// Live tool payloads validated against declared `outputSchema` (`PX-CONF-006`).
    pub output_checks: Vec<OutputSchemaCheck>,
}

/// Detects stack trace frames or host filesystem path patterns inside error text.
#[must_use]
pub fn detect_error_leak(text: &str) -> Option<&'static str> {
    if text.is_empty() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    if STACK_TRACE_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some("stack trace");
    }
    if HOST_PATH_MARKERS.iter().any(|m| lower.contains(m)) || contains_non_url_host_path(&lower) {
        return Some("host filesystem path");
    }
    None
}

fn contains_non_url_host_path(lower: &str) -> bool {
    for marker in AMBIGUOUS_HOST_PATH_MARKERS {
        let mut start = 0;
        while let Some(offset) = lower[start..].find(marker) {
            let idx = start + offset;
            let token_start = lower[..idx]
                .char_indices()
                .rev()
                .find(|(_, c)| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '{'))
                .map_or(0, |(pos, c)| pos + c.len_utf8());
            let prefix = &lower[token_start..idx];
            if !prefix.contains("http://") && !prefix.contains("https://") {
                return true;
            }
            start = idx + marker.len();
        }
    }
    false
}

/// Evaluates runtime probe outcomes, handshake metadata, output schemas, and error texts into `PX-CONF-*` findings.
#[must_use]
pub fn evaluate_conformance(obs: &ConformanceObservation) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(outcome) = &obs.unknown_tool {
        match outcome {
            ProbeOutcome::Accepted { .. } => {
                if let Some(spec) = find_rule("PX-CONF-001") {
                    findings.push(Finding::from_spec(
                        spec,
                        "server:unknown_tool",
                        "server accepted an unknown tool call without returning a JSON-RPC or isError failure",
                    ));
                }
            }
            ProbeOutcome::TransportFailure { message } => {
                if let Some(spec) = find_rule("PX-CONF-001") {
                    findings.push(Finding::from_spec(
                        spec,
                        "server:unknown_tool",
                        format!("unknown tool probe caused a transport failure: {message}"),
                    ));
                }
            }
            ProbeOutcome::RejectedJsonRpc { .. } | ProbeOutcome::RejectedToolError { .. } => {}
        }
    }

    if let Some((tool_name, outcome)) = &obs.invalid_args {
        match outcome {
            ProbeOutcome::Accepted { .. } => {
                if let Some(spec) = find_rule("PX-CONF-002") {
                    findings.push(Finding::from_spec(
                        spec,
                        format!("tool:{tool_name}"),
                        format!(
                            "tool `{tool_name}` accepted type-mismatched required arguments without returning an error"
                        ),
                    ));
                }
            }
            ProbeOutcome::TransportFailure { message } => {
                if let Some(spec) = find_rule("PX-CONF-002") {
                    findings.push(Finding::from_spec(
                        spec,
                        format!("tool:{tool_name}"),
                        format!(
                            "invalid arguments probe for `{tool_name}` caused a transport failure: {message}"
                        ),
                    ));
                }
            }
            ProbeOutcome::RejectedJsonRpc { .. } | ProbeOutcome::RejectedToolError { .. } => {}
        }
    }

    if let Some(spec) = find_rule("PX-CONF-003") {
        for (target, message) in &obs.error_messages {
            if let Some(kind) = detect_error_leak(message) {
                findings.push(Finding::from_spec(
                    spec,
                    target.clone(),
                    format!("error response leaked internal {kind} details"),
                ));
            }
        }
    }

    if let Some(ping) = &obs.ping {
        match ping {
            ProbeOutcome::Accepted { .. } => {}
            ProbeOutcome::RejectedJsonRpc { code, .. } => {
                if let Some(spec) = find_rule("PX-CONF-004") {
                    findings.push(Finding::from_spec(
                        spec,
                        "server:ping",
                        format!("server rejected MCP `ping` probe with JSON-RPC code {code}"),
                    ));
                }
            }
            ProbeOutcome::RejectedToolError { message }
            | ProbeOutcome::TransportFailure { message } => {
                if let Some(spec) = find_rule("PX-CONF-004") {
                    findings.push(Finding::from_spec(
                        spec,
                        "server:ping",
                        format!("MCP `ping` probe failed: {message}"),
                    ));
                }
            }
        }
    }

    if let Some(meta) = &obs.init_meta
        && let Some(spec) = find_rule("PX-CONF-005")
    {
        if !meta.protocol_version_present {
            findings.push(Finding::from_spec(
                spec,
                "server:initialize",
                "`initialize` response omitted non-empty `protocolVersion`",
            ));
        }
        if !meta.server_name_present {
            findings.push(Finding::from_spec(
                spec,
                "server:initialize",
                "`initialize` response omitted non-empty `serverInfo.name`",
            ));
        }
        if meta.exposed_tools > 0 && !meta.declares_tools_capability {
            findings.push(Finding::from_spec(
                spec,
                "server:initialize",
                "server exposes tools via `tools/list` without declaring `capabilities.tools` in `initialize`",
            ));
        }
    }

    if let Some(spec) = find_rule("PX-CONF-006") {
        for check in &obs.output_checks {
            if let Some(violation) =
                validate_structured_output(&check.output_schema, &check.response_payload)
            {
                findings.push(Finding::from_spec(
                    spec,
                    format!("tool:{}", check.tool),
                    violation,
                ));
            }
        }
    }

    findings
}

fn validate_structured_output(output_schema: &Value, response_payload: &Value) -> Option<String> {
    if response_payload.get("isError").and_then(Value::as_bool) == Some(true) {
        return None;
    }

    let Some(structured) = response_payload.get("structuredContent") else {
        return Some(
            "tool declares `outputSchema` but response omitted `structuredContent`".to_string(),
        );
    };

    if let Some(expected_type) = output_schema.get("type") {
        if !value_matches_schema_type(structured, expected_type) {
            return Some(format!(
                "`structuredContent` does not match declared `outputSchema.type` ({expected_type})"
            ));
        }
    } else if (output_schema.get("properties").is_some() || output_schema.get("required").is_some())
        && !structured.is_object()
    {
        return Some(
            "`structuredContent` must be a JSON object to satisfy declared `outputSchema` properties"
                .to_string(),
        );
    }

    if let Some(obj) = structured.as_object() {
        if let Some(required) = output_schema.get("required").and_then(Value::as_array) {
            for req in required.iter().filter_map(Value::as_str) {
                if !obj.contains_key(req) {
                    return Some(format!(
                        "`structuredContent` is missing required outputSchema field `{req}`"
                    ));
                }
            }
        }
        if let Some(props) = output_schema.get("properties").and_then(Value::as_object) {
            for (key, prop_schema) in props {
                if let Some(actual_val) = obj.get(key)
                    && let Some(expected_type) = prop_schema.get("type")
                    && !value_matches_schema_type(actual_val, expected_type)
                {
                    return Some(format!(
                        "`structuredContent.{key}` does not match declared type ({expected_type})"
                    ));
                }
            }
        }
    }

    None
}

fn value_matches_schema_type(val: &Value, expected: &Value) -> bool {
    match expected {
        Value::String(s) => value_matches_json_type(val, s),
        Value::Array(types) => types
            .iter()
            .filter_map(Value::as_str)
            .any(|t| value_matches_json_type(val, t)),
        _ => true,
    }
}

fn value_matches_json_type(val: &Value, expected: &str) -> bool {
    match expected {
        "object" => val.is_object(),
        "array" => val.is_array(),
        "string" => val.is_string(),
        "boolean" => val.is_boolean(),
        "integer" => {
            val.is_i64()
                || val.is_u64()
                || val
                    .as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        "number" => val.is_number(),
        "null" => val.is_null(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn compliant_rejections_and_clean_errors_produce_no_findings() {
        let obs = ConformanceObservation {
            unknown_tool: Some(ProbeOutcome::RejectedJsonRpc {
                code: -32601,
                message: "tool not found".to_string(),
            }),
            invalid_args: Some((
                "search_docs".to_string(),
                ProbeOutcome::RejectedToolError {
                    message: "parameter `query` must be a string".to_string(),
                },
            )),
            error_messages: vec![(
                "tool:search_docs".to_string(),
                "invalid query parameter".to_string(),
            )],
            ping: Some(ProbeOutcome::Accepted {
                preview: "{}".to_string(),
            }),
            init_meta: Some(InitConformanceMeta {
                protocol_version_present: true,
                server_name_present: true,
                declares_tools_capability: true,
                exposed_tools: 1,
            }),
            output_checks: vec![OutputSchemaCheck {
                tool: "status".to_string(),
                output_schema: json!({
                    "type": "object",
                    "properties": {"ok": {"type": "boolean"}},
                    "required": ["ok"]
                }),
                response_payload: json!({
                    "content": [{"type": "text", "text": "ok"}],
                    "structuredContent": {"ok": true}
                }),
            }],
        };
        assert!(evaluate_conformance(&obs).is_empty());
    }

    #[test]
    fn flags_all_six_conformance_rules() {
        let obs = ConformanceObservation {
            unknown_tool: Some(ProbeOutcome::Accepted {
                preview: "ok".to_string(),
            }),
            invalid_args: Some((
                "lookup".to_string(),
                ProbeOutcome::Accepted {
                    preview: "ok".to_string(),
                },
            )),
            error_messages: vec![(
                "tool:broken".to_string(),
                "thread panicked at /home/alice/app/src/main.rs:42".to_string(),
            )],
            ping: Some(ProbeOutcome::RejectedJsonRpc {
                code: -32601,
                message: "method not found".to_string(),
            }),
            init_meta: Some(InitConformanceMeta {
                protocol_version_present: false,
                server_name_present: true,
                declares_tools_capability: false,
                exposed_tools: 2,
            }),
            output_checks: vec![OutputSchemaCheck {
                tool: "metrics".to_string(),
                output_schema: json!({
                    "type": "object",
                    "properties": {"count": {"type": "integer"}},
                    "required": ["count"]
                }),
                response_payload: json!({
                    "content": [{"type": "text", "text": "done"}],
                    "structuredContent": {"count": "not-an-int"}
                }),
            }],
        };
        let findings = evaluate_conformance(&obs);
        for id in [
            "PX-CONF-001",
            "PX-CONF-002",
            "PX-CONF-003",
            "PX-CONF-004",
            "PX-CONF-005",
            "PX-CONF-006",
        ] {
            assert!(
                findings.iter().any(|f| f.rule_id.0 == id),
                "expected finding {id}, got: {findings:?}"
            );
        }
    }

    #[test]
    fn detect_error_leak_identifies_stack_traces_and_paths() {
        assert_eq!(
            detect_error_leak("Traceback (most recent call last):\n  File x"),
            Some("stack trace")
        );
        assert_eq!(
            detect_error_leak("TypeError: bad\n    at Object.run (index.js:12:4)"),
            Some("stack trace")
        );
        assert_eq!(
            detect_error_leak("open /etc/nginx/nginx.conf failed"),
            Some("host filesystem path")
        );
        assert_eq!(detect_error_leak("missing required field `id`"), None);
        assert_eq!(
            detect_error_leak("HTTP 404 for GET https://api.example.com/v1/users/42"),
            None
        );
        assert_eq!(
            detect_error_leak("permission denied reading /Users/alice/secret.key"),
            Some("host filesystem path")
        );
    }

    #[test]
    fn output_schema_handles_union_types_missing_type_and_is_error() {
        let union_schema = json!({
            "type": "object",
            "properties": {
                "note": {"type": ["string", "null"]},
                "count": {"type": "integer"}
            },
            "required": ["note"]
        });
        assert!(
            validate_structured_output(
                &union_schema,
                &json!({"structuredContent": {"note": null, "count": 2.0}})
            )
            .is_none()
        );
        assert!(
            validate_structured_output(&union_schema, &json!({"structuredContent": {"note": 123}}))
                .is_some()
        );
        assert!(
            validate_structured_output(
                &json!({"properties": {"id": {"type": "string"}}, "required": ["id"]}),
                &json!({"structuredContent": null})
            )
            .is_some()
        );
        assert!(
            validate_structured_output(
                &union_schema,
                &json!({"isError": true, "content": [{"type": "text", "text": "failed"}]})
            )
            .is_none()
        );
    }

    #[test]
    fn detect_error_leak_handles_multibyte_whitespace_without_panicking() {
        assert_eq!(
            detect_error_leak("error:\u{00a0}/users/alice/secret.key"),
            Some("host filesystem path")
        );
        assert_eq!(
            detect_error_leak("GET\u{2003}https://api.example.com/users/42"),
            None
        );
    }
}
