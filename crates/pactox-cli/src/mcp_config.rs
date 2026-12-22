//! Parser for multi-server MCP client configurations (`mcp.json`, Claude Desktop, Cursor, VS Code).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};

/// Transport configuration parsed for a single named MCP server entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum McpServerTransport {
    Stdio {
        command: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
    },
    Http {
        url: String,
        headers: BTreeMap<String, String>,
    },
}

/// Named MCP server loaded from a client configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfiguredServer {
    pub(crate) id: String,
    pub(crate) transport: McpServerTransport,
}

/// Loads and parses all enabled MCP servers from a JSON configuration file.
pub(crate) fn load_mcp_config(path: &Path) -> Result<Vec<ConfiguredServer>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    parse_mcp_config_str(trimmed)
        .with_context(|| format!("invalid MCP client config in {}", path.display()))
}

/// Parses an MCP client configuration JSON document supporting `mcpServers` and `servers`.
pub(crate) fn parse_mcp_config_str(raw: &str) -> Result<Vec<ConfiguredServer>> {
    let root: Value = serde_json::from_str(raw).context("failed to parse JSON")?;
    let Some(obj) = root.as_object() else {
        bail!("MCP config root must be a JSON object");
    };

    let servers_map = obj
        .get("mcpServers")
        .or_else(|| obj.get("servers"))
        .and_then(Value::as_object)
        .context("expected top-level `mcpServers` or `servers` object")?;

    let mut entries = Vec::new();
    for (id, value) in servers_map {
        let Some(cfg) = value.as_object() else {
            bail!("server entry `{id}` must be a JSON object");
        };
        if cfg.get("disabled").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let transport = parse_server_transport(id, cfg)?;
        entries.push(ConfiguredServer {
            id: id.clone(),
            transport,
        });
    }
    Ok(entries)
}

fn parse_server_transport(id: &str, cfg: &Map<String, Value>) -> Result<McpServerTransport> {
    let explicit_type = cfg
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase());
    let url_field = cfg
        .get("url")
        .or_else(|| cfg.get("serverUrl"))
        .and_then(Value::as_str);

    if let Some(raw_url) = url_field {
        let url = expand_env_placeholders(raw_url);
        let headers = parse_string_map(cfg.get("headers"), id, "headers")?;
        return Ok(McpServerTransport::Http { url, headers });
    }

    if matches!(explicit_type.as_deref(), Some("http" | "sse")) {
        bail!("server entry `{id}` specifies HTTP/SSE transport but omits `url`");
    }

    let Some(raw_command) = cfg.get("command").and_then(Value::as_str) else {
        bail!("server entry `{id}` must define either `command` or `url`");
    };
    let command = expand_env_placeholders(raw_command);
    let args = parse_args(cfg.get("args"), id)?;
    let env = parse_string_map(cfg.get("env"), id, "env")?;

    Ok(McpServerTransport::Stdio { command, args, env })
}

fn parse_args(value: Option<&Value>, id: &str) -> Result<Vec<String>> {
    let Some(raw) = value else {
        return Ok(Vec::new());
    };
    let Some(items) = raw.as_array() else {
        bail!("server entry `{id}` has non-array `args`");
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(text) = item.as_str() else {
            bail!("server entry `{id}` contains a non-string entry in `args`");
        };
        out.push(expand_env_placeholders(text));
    }
    Ok(out)
}

fn parse_string_map(
    value: Option<&Value>,
    id: &str,
    field: &str,
) -> Result<BTreeMap<String, String>> {
    let Some(raw) = value else {
        return Ok(BTreeMap::new());
    };
    let Some(map) = raw.as_object() else {
        bail!("server entry `{id}` has non-object `{field}`");
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let Some(text) = v.as_str() else {
            bail!("server entry `{id}` has non-string value in `{field}` for key `{k}`");
        };
        out.insert(k.clone(), expand_env_placeholders(text));
    }
    Ok(out)
}

fn expand_env_placeholders(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key_expr = &after_open[..end];
        let var_name = key_expr.strip_prefix("env:").unwrap_or(key_expr);
        if !var_name.is_empty()
            && let Ok(val) = std::env::var(var_name)
        {
            out.push_str(&val);
        } else {
            out.push_str("${");
            out.push_str(key_expr);
            out.push('}');
        }
        rest = &after_open[end + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mcp_servers_stdio_http_and_skips_disabled() {
        let raw = r#"{
            "mcpServers": {
                "local": {
                    "command": "pactox",
                    "args": ["mcp"],
                    "env": {"LOG_LEVEL": "info"}
                },
                "remote": {
                    "url": "https://mcp.example.com/mcp",
                    "headers": {"Authorization": "Bearer ${PACTOX_UNSET_TEST_TOKEN}"}
                },
                "skip_me": {
                    "command": "ignored",
                    "disabled": true
                }
            }
        }"#;
        let parsed = parse_mcp_config_str(raw).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "local");
        assert!(matches!(
            &parsed[0].transport,
            McpServerTransport::Stdio { command, args, env }
                if command == "pactox" && args == &vec!["mcp"] && env.get("LOG_LEVEL").map(String::as_str) == Some("info")
        ));
        assert_eq!(parsed[1].id, "remote");
        assert!(matches!(
            &parsed[1].transport,
            McpServerTransport::Http { url, headers }
                if url == "https://mcp.example.com/mcp"
                    && headers.get("Authorization").map(String::as_str) == Some("Bearer ${PACTOX_UNSET_TEST_TOKEN}")
        ));
    }

    #[test]
    fn parses_vscode_servers_key_and_server_url() {
        let raw = r#"{
            "servers": {
                "vscode_http": {
                    "type": "http",
                    "serverUrl": "https://example.org/mcp"
                }
            }
        }"#;
        let parsed = parse_mcp_config_str(raw).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "vscode_http");
        assert!(matches!(
            &parsed[0].transport,
            McpServerTransport::Http { url, .. } if url == "https://example.org/mcp"
        ));
    }

    #[test]
    fn rejects_malformed_mcp_config() {
        assert!(parse_mcp_config_str("not json").is_err());
        assert!(parse_mcp_config_str("{}").is_err());
        assert!(parse_mcp_config_str(r#"{"mcpServers": {"bad": {}}}"#).is_err());
        assert!(parse_mcp_config_str(r#"{"mcpServers": {"bad": {"type": "http"}}}"#).is_err());
    }
}
