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

/// Parses an MCP client configuration JSON document, expanding `${VAR}` placeholders.
pub(crate) fn parse_mcp_config_str(raw: &str) -> Result<Vec<ConfiguredServer>> {
    parse_mcp_config_inner(raw, true)
}

/// Parses an MCP client configuration JSON document without expanding `${VAR}` placeholders.
pub(crate) fn parse_mcp_config_str_raw(raw: &str) -> Result<Vec<ConfiguredServer>> {
    parse_mcp_config_inner(raw, false)
}

fn parse_mcp_config_inner(raw: &str, expand_env: bool) -> Result<Vec<ConfiguredServer>> {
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
        let transport = parse_server_transport(id, cfg, expand_env)?;
        entries.push(ConfiguredServer {
            id: id.clone(),
            transport,
        });
    }
    Ok(entries)
}

fn parse_server_transport(
    id: &str,
    cfg: &Map<String, Value>,
    expand_env: bool,
) -> Result<McpServerTransport> {
    let explicit_type = cfg
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase());
    let url_field = cfg
        .get("url")
        .or_else(|| cfg.get("serverUrl"))
        .and_then(Value::as_str);

    if let Some(raw_url) = url_field {
        let url = maybe_expand(raw_url, expand_env);
        let headers = parse_string_map(cfg.get("headers"), id, "headers", expand_env)?;
        return Ok(McpServerTransport::Http { url, headers });
    }

    if matches!(explicit_type.as_deref(), Some("http" | "sse")) {
        bail!("server entry `{id}` specifies HTTP/SSE transport but omits `url`");
    }

    let Some(raw_command) = cfg.get("command").and_then(Value::as_str) else {
        bail!("server entry `{id}` must define either `command` or `url`");
    };
    let command = maybe_expand(raw_command, expand_env);
    let args = parse_args(cfg.get("args"), id, expand_env)?;
    let env = parse_string_map(cfg.get("env"), id, "env", expand_env)?;

    Ok(McpServerTransport::Stdio { command, args, env })
}

fn maybe_expand(raw: &str, expand_env: bool) -> String {
    if expand_env {
        expand_env_placeholders(raw)
    } else {
        raw.to_string()
    }
}

fn parse_args(value: Option<&Value>, id: &str, expand_env: bool) -> Result<Vec<String>> {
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
        out.push(maybe_expand(text, expand_env));
    }
    Ok(out)
}

fn parse_string_map(
    value: Option<&Value>,
    id: &str,
    field: &str,
    expand_env: bool,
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
        out.insert(k.clone(), maybe_expand(text, expand_env));
    }
    Ok(out)
}

fn expand_env_placeholders(input: &str) -> String {
    expand_env_placeholders_with(input, |name| std::env::var(name).ok())
}

/// Expands `${VAR}` and `${env:VAR}` placeholders using the supplied lookup closure.
pub(crate) fn expand_env_placeholders_with<F: Fn(&str) -> Option<String>>(
    input: &str,
    lookup: F,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        if let Some(nested) = after_open[..end].find("${") {
            out.push_str("${");
            out.push_str(&after_open[..nested]);
            rest = &after_open[nested..];
            continue;
        }
        let key_expr = &after_open[..end];
        let var_name = key_expr.strip_prefix("env:").unwrap_or(key_expr);
        if !var_name.is_empty()
            && let Some(val) = lookup(var_name)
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

    #[test]
    fn expands_placeholders_deterministically_with_lookup_map() {
        let mut vars = BTreeMap::new();
        vars.insert("API_TOKEN".to_string(), "tok-123".to_string());
        vars.insert("HOST".to_string(), "mcp.local".to_string());

        let expanded = expand_env_placeholders_with(
            "https://${HOST}/v1?auth=${env:API_TOKEN}&missing=${UNKNOWN}&prefix=${OPEN_${HOST}&tail=${UNCLOSED",
            |name| vars.get(name).cloned(),
        );
        assert_eq!(
            expanded,
            "https://mcp.local/v1?auth=tok-123&missing=${UNKNOWN}&prefix=${OPEN_mcp.local&tail=${UNCLOSED"
        );
        assert_eq!(
            expand_env_placeholders_with("${}${env:}", |name| vars.get(name).cloned()),
            "${}${env:}"
        );
    }
}
