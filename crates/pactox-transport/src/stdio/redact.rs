//! Command-line argument redaction for secret flags, headers, and URL credentials.

use crate::protocol::{redact_header_value, redact_url_credentials};

const SENSITIVE_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "api-key",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
];

const HEADER_FLAGS: &[&str] = &["-H", "--header", "--headers"];

/// Returns a redacted copy of `argv` masking secret flags, headers, and URL credentials.
#[must_use]
pub fn redact_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut pending = PendingValue::None;

    for arg in argv {
        let (rendered, next_pending) = redact_single_arg(arg, pending);
        out.push(rendered);
        pending = next_pending;
    }

    out
}

pub(crate) fn format_redacted_command(command: &str, args: &[String]) -> String {
    let redacted = redact_argv(args);
    if redacted.is_empty() {
        command.to_string()
    } else {
        format!("{command} {}", redacted.join(" "))
    }
}

enum PendingValue {
    None,
    Secret,
    Header,
}

fn redact_single_arg(arg: &str, pending: PendingValue) -> (String, PendingValue) {
    match pending {
        PendingValue::Secret => return ("[REDACTED]".to_string(), PendingValue::None),
        PendingValue::Header => return (redact_header_value(arg), PendingValue::None),
        PendingValue::None => {}
    }

    if let Some(rendered) = redact_flag_assignment(arg) {
        return (rendered, PendingValue::None);
    }

    if arg.contains("://") {
        return (redact_url_credentials(arg), PendingValue::None);
    }

    if let Some((key, val)) = arg.split_once('=')
        && let Some(rendered) = redact_key_value(key, val, false)
    {
        return (rendered, PendingValue::None);
    }

    if is_header_flag(arg) {
        return (arg.to_string(), PendingValue::Header);
    }

    if is_sensitive_flag(arg) {
        return (arg.to_string(), PendingValue::Secret);
    }

    if arg.contains(':') && !arg.contains("://") {
        let redacted = redact_header_value(arg);
        if redacted != arg {
            return (redacted, PendingValue::None);
        }
    }

    (arg.to_string(), PendingValue::None)
}

fn redact_flag_assignment(arg: &str) -> Option<String> {
    if !arg.starts_with('-') {
        return None;
    }
    let (key, val) = arg.split_once('=')?;
    redact_key_value(key, val, true)
}

fn redact_key_value(key: &str, val: &str, allow_url: bool) -> Option<String> {
    if is_header_flag(key) {
        return Some(format!("{key}={}", redact_header_value(val)));
    }
    if is_sensitive_flag(key) {
        return Some(format!("{key}=[REDACTED]"));
    }
    if allow_url && val.contains("://") {
        return Some(format!("{key}={}", redact_url_credentials(val)));
    }
    None
}

fn is_header_flag(flag: &str) -> bool {
    HEADER_FLAGS.contains(&flag)
}

fn is_sensitive_flag(flag: &str) -> bool {
    let lower = flag.trim_start_matches('-').to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|key| lower.contains(key))
}
