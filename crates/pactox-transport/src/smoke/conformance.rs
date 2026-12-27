//! Safe live runtime conformance probes (`PX-CONF-001..006`).

use pactox_core::{
    ConformanceObservation, ContractSnapshot, Finding, OutputSchemaCheck, ProbeOutcome,
    evaluate_conformance,
};
use serde_json::{Map, Value};

use crate::error::TransportError;

use super::plan::find_invalid_args_probe;
use super::{SmokeCaller, SmokeStatus, SmokeToolResult, extract_error_message};

pub(super) const UNKNOWN_PROBE_TOOL: &str = "__pactox_nonexistent_tool__";

pub(super) async fn run_conformance_probes<C: SmokeCaller>(
    caller: &mut C,
    snapshot: &ContractSnapshot,
    smoke_results: &[SmokeToolResult],
    output_checks: Vec<OutputSchemaCheck>,
) -> Vec<Finding> {
    let mut error_messages = Vec::new();
    for item in smoke_results {
        if item.status == SmokeStatus::Failed
            && let Some(msg) = &item.message
        {
            error_messages.push((format!("tool:{}", item.tool), msg.clone()));
        }
    }

    let empty_args = Value::Object(Map::new());
    let unknown_outcome =
        classify_probe_outcome(caller.call_tool(UNKNOWN_PROBE_TOOL, &empty_args).await);
    record_probe_error("server:unknown_tool", &unknown_outcome, &mut error_messages);

    let invalid_args = match find_invalid_args_probe(snapshot) {
        Some((tool_name, bad_args)) => {
            let outcome = classify_probe_outcome(caller.call_tool(&tool_name, &bad_args).await);
            record_probe_error(&format!("tool:{tool_name}"), &outcome, &mut error_messages);
            Some((tool_name, outcome))
        }
        None => None,
    };

    let ping_outcome = classify_ping_outcome(caller.ping().await);
    record_probe_error("server:ping", &ping_outcome, &mut error_messages);

    evaluate_conformance(&ConformanceObservation {
        unknown_tool: Some(unknown_outcome),
        invalid_args,
        error_messages,
        ping: Some(ping_outcome),
        init_meta: Some(caller.init_meta()),
        output_checks,
    })
}

pub(super) fn classify_ping_outcome(result: Result<Option<Value>, TransportError>) -> ProbeOutcome {
    match result {
        Ok(None) => ProbeOutcome::RejectedJsonRpc {
            code: -32601,
            message: "method not found".to_string(),
        },
        Ok(Some(Value::Object(map))) => {
            if map.get("isError").and_then(Value::as_bool) == Some(true) {
                ProbeOutcome::RejectedToolError {
                    message: extract_error_message(&Value::Object(map)),
                }
            } else {
                ProbeOutcome::Accepted {
                    preview: "{}".to_string(),
                }
            }
        }
        Ok(Some(_)) => ProbeOutcome::TransportFailure {
            message: "MCP `ping` returned non-object result".to_string(),
        },
        Err(TransportError::RpcError { code, message, .. }) => {
            ProbeOutcome::RejectedJsonRpc { code, message }
        }
        Err(err) => ProbeOutcome::TransportFailure {
            message: err.to_string(),
        },
    }
}

fn classify_probe_outcome(result: Result<Option<Value>, TransportError>) -> ProbeOutcome {
    match result {
        Ok(None) => ProbeOutcome::RejectedJsonRpc {
            code: -32601,
            message: "method not found".to_string(),
        },
        Ok(Some(payload)) => {
            if payload.get("isError").and_then(Value::as_bool) == Some(true) {
                ProbeOutcome::RejectedToolError {
                    message: extract_error_message(&payload),
                }
            } else {
                ProbeOutcome::Accepted {
                    preview: "unexpected non-error tool result".to_string(),
                }
            }
        }
        Err(TransportError::RpcError { code, message, .. }) => {
            ProbeOutcome::RejectedJsonRpc { code, message }
        }
        Err(err) => ProbeOutcome::TransportFailure {
            message: err.to_string(),
        },
    }
}

fn record_probe_error(
    target: &str,
    outcome: &ProbeOutcome,
    error_messages: &mut Vec<(String, String)>,
) {
    match outcome {
        ProbeOutcome::RejectedJsonRpc { message, .. }
        | ProbeOutcome::RejectedToolError { message }
        | ProbeOutcome::TransportFailure { message } => {
            error_messages.push((target.to_string(), message.clone()));
        }
        ProbeOutcome::Accepted { .. } | _ => {}
    }
}
