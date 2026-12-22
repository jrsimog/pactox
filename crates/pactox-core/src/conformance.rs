//! Pure runtime conformance and error-leakage evaluation for MCP servers.

use serde::Serialize;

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

const HOST_PATH_MARKERS: &[&str] = &[
    "/users/",
    "/home/",
    "c:\\users\\",
    "/var/www/",
    "/etc/",
    "/private/var/",
];

/// Classified outcome of a single runtime conformance probe call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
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
    /// Server accepted the invalid probe and returned a non-error result.
    Accepted {
        /// Short summary of the unexpected acceptance.
        preview: String,
    },
    /// Transport or protocol failure occurred while executing the probe.
    TransportFailure {
        /// Failure description.
        message: String,
    },
}

/// Collected runtime observations evaluated by [`evaluate_conformance`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConformanceObservation {
    /// Outcome of invoking a nonexistent tool name.
    pub unknown_tool: Option<ProbeOutcome>,
    /// Tool name and outcome from invoking a read-only tool with type-mismatched arguments.
    pub invalid_args: Option<(String, ProbeOutcome)>,
    /// Error texts returned across smoke calls and probes for leakage inspection.
    pub error_messages: Vec<(String, String)>,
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
    if HOST_PATH_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some("host filesystem path");
    }
    None
}

/// Evaluates runtime probe outcomes and error texts into `PX-CONF-*` findings.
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

    findings
}

#[cfg(test)]
mod tests {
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
        };
        assert!(evaluate_conformance(&obs).is_empty());
    }

    #[test]
    fn flags_accepted_probes_and_sanitized_leak_findings() {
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
            error_messages: vec![
                (
                    "tool:broken".to_string(),
                    "thread panicked at /home/alice/app/src/main.rs:42".to_string(),
                ),
                (
                    "tool:fs".to_string(),
                    "cannot open C:\\Users\\alice\\secret.txt".to_string(),
                ),
            ],
        };
        let findings = evaluate_conformance(&obs);
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-CONF-001"));
        assert!(findings.iter().any(|f| f.rule_id.0 == "PX-CONF-002"));
        let leaks: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id.0 == "PX-CONF-003")
            .collect();
        assert_eq!(leaks.len(), 2);
        assert!(!leaks[0].message.contains("/home/alice"));
        assert!(!leaks[1].message.contains("alice"));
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
    }
}
