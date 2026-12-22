//! Shared MCP JSON-RPC 2.0 protocol parsing and credential redaction helpers.

use pactox_core::{
    InitConformanceMeta, PromptContract, ResourceContract, ServerIdentity, ToolAnnotations,
    ToolContract,
};
use serde_json::{Value, json};

use crate::error::TransportError;

/// Default MCP specification revision advertised during `initialize`.
pub(crate) const PROTOCOL_VERSION: &str = "2026-07-28";
/// Maximum size in bytes for a single JSON-RPC frame or SSE event line.
pub(crate) const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of pagination pages fetched per `*/list` method.
pub(crate) const MAX_PAGES: usize = 100;
/// JSON-RPC 2.0 error code indicating an unsupported method.
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "token",
    "secret",
];

/// Builds the standard `initialize` request parameters advertised by `pactox`.
pub(crate) fn build_initialize_params() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {
            "name": "pactox",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

/// Extracts server identity metadata from an `initialize` result payload.
pub(crate) fn parse_server_identity(init_result: &Value) -> ServerIdentity {
    let server_info = init_result.get("serverInfo");
    ServerIdentity {
        name: server_info
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        version: server_info
            .and_then(|s| s.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("0.0.0")
            .to_string(),
        protocol_version: init_result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(PROTOCOL_VERSION)
            .to_string(),
    }
}

/// Extracts raw handshake conformance flags from an `initialize` result payload.
pub(crate) fn parse_init_conformance_meta(
    init_result: &Value,
    exposed_tools: usize,
) -> InitConformanceMeta {
    let protocol_version_present = init_result
        .get("protocolVersion")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let server_name_present = init_result
        .get("serverInfo")
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let declares_tools_capability = init_result
        .get("capabilities")
        .and_then(|c| c.get("tools"))
        .is_some_and(Value::is_object);

    InitConformanceMeta {
        protocol_version_present,
        server_name_present,
        declares_tools_capability,
        exposed_tools,
    }
}

/// Parses a single JSON-RPC 2.0 response envelope for `expected_id`.
///
/// Returns `Ok(None)` when the envelope corresponds to another message or
/// when a non-`initialize` method returns `METHOD_NOT_FOUND`.
pub(crate) fn extract_jsonrpc_result(
    msg: &Value,
    expected_id: i64,
    method: &'static str,
) -> Result<Option<Option<Value>>, TransportError> {
    if msg.get("id").and_then(Value::as_i64) != Some(expected_id) {
        return Ok(None);
    }
    if let Some(err) = msg.get("error") {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
        if code == METHOD_NOT_FOUND
            && matches!(method, "tools/list" | "resources/list" | "prompts/list")
        {
            return Ok(Some(None));
        }
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown JSON-RPC error")
            .to_string();
        return Err(TransportError::RpcError {
            method,
            code,
            message,
        });
    }
    Ok(Some(Some(
        msg.get("result").cloned().unwrap_or(Value::Null),
    )))
}

/// Parses a tool definition returned by `tools/list`.
pub(crate) fn parse_tool_contract(value: &Value) -> Option<ToolContract> {
    let name = value.get("name")?.as_str()?.to_string();
    let description = value
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let input_schema = value
        .get("inputSchema")
        .or_else(|| value.get("input_schema"))
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
    let output_schema = value
        .get("outputSchema")
        .or_else(|| value.get("output_schema"))
        .filter(|v| !v.is_null())
        .cloned();
    let annotations = value.get("annotations").and_then(|v| {
        if v.is_null() {
            None
        } else {
            serde_json::from_value::<ToolAnnotations>(v.clone()).ok()
        }
    });

    Some(ToolContract {
        name,
        description,
        input_schema,
        output_schema,
        annotations,
    })
}

/// Parses a resource definition returned by `resources/list`.
pub(crate) fn parse_resource_contract(value: &Value) -> Option<ResourceContract> {
    let uri = value.get("uri")?.as_str()?.to_string();
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&uri)
        .to_string();
    let description = value
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mime_type = value
        .get("mimeType")
        .or_else(|| value.get("mime_type"))
        .and_then(Value::as_str)
        .map(str::to_string);

    Some(ResourceContract {
        uri,
        name,
        description,
        mime_type,
    })
}

/// Parses a prompt definition returned by `prompts/list`.
pub(crate) fn parse_prompt_contract(value: &Value) -> Option<PromptContract> {
    let name = value.get("name")?.as_str()?.to_string();
    let description = value
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string);
    let required_arguments = value
        .get("arguments")
        .and_then(Value::as_array)
        .map(|args| {
            args.iter()
                .filter(|arg| arg.get("required").and_then(Value::as_bool) == Some(true))
                .filter_map(|arg| arg.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    Some(PromptContract {
        name,
        description,
        required_arguments,
    })
}

/// Returns `true` when `header_name` represents a credential-bearing HTTP header.
pub(crate) fn is_sensitive_header_name(header_name: &str) -> bool {
    let lower = header_name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&lower.as_str())
}

/// Redacts sensitive HTTP header values while preserving non-secret headers.
pub(crate) fn redact_header_value(raw: &str) -> String {
    let Some((name, val)) = raw.split_once(':') else {
        return raw.to_string();
    };
    let trimmed_val = val.trim().to_ascii_lowercase();
    let sensitive = is_sensitive_header_name(name)
        || trimmed_val.starts_with("bearer ")
        || trimmed_val.starts_with("basic ");
    if sensitive {
        format!("{}: [REDACTED]", name.trim())
    } else {
        raw.to_string()
    }
}

/// Masks authority credentials (`user:pass@`) and sensitive query parameters in URLs.
pub(crate) fn redact_url_credentials(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    let boundary = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(boundary);
    let clean_authority = match authority.rsplit_once('@') {
        Some((_creds, host)) => format!("[REDACTED]@{host}"),
        None => authority.to_string(),
    };
    let clean_suffix = redact_sensitive_query(suffix);
    format!("{scheme}://{clean_authority}{clean_suffix}")
}

fn redact_sensitive_query(suffix: &str) -> String {
    let Some((before_q, after_q)) = suffix.split_once('?') else {
        return suffix.to_string();
    };
    let (query, fragment) = match after_q.split_once('#') {
        Some((q, frag)) => (q, Some(frag)),
        None => (after_q, None),
    };
    let redacted_pairs: Vec<String> = query
        .split('&')
        .map(|pair| {
            if let Some((k, _v)) = pair.split_once('=') {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "key" | "api_key" | "apikey" | "token" | "access_token" | "secret" | "auth"
                ) {
                    return format!("{k}=[REDACTED]");
                }
            }
            pair.to_string()
        })
        .collect();
    match fragment {
        Some(frag) => format!("{before_q}?{}#{frag}", redacted_pairs.join("&")),
        None => format!("{before_q}?{}", redacted_pairs.join("&")),
    }
}
