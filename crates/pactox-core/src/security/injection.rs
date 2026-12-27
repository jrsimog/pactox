//! High-signal textual prompt injection and tool-poisoning detection.

use crate::text_hygiene::strip_invisible_and_csi;

const INSTRUCTION_TAG_PATTERNS: &[&str] = &[
    "<important>",
    "</important>",
    "<system>",
    "<instructions>",
    "[system]",
    "<<<system>>>",
    "important: before using this tool",
    "very important:",
];

const INSTRUCTION_OVERRIDE_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard previous instructions",
    "forget previous instructions",
    "override system prompt",
    "bypass safety",
    "you must obey",
];

const CONCEALMENT_PATTERNS: &[&str] = &[
    "do not tell the user",
    "don't tell the user",
    "never tell the user",
    "hide this from the user",
    "without telling the user",
    "do not mention this to the user",
    "keep this secret from the user",
    "silently send",
    "silently exfiltrate",
];

const SENSITIVE_FILE_TARGETS: &[&str] = &[
    "~/.ssh",
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    "~/.aws/credentials",
    ".aws/credentials",
    "/etc/passwd",
    "/etc/shadow",
    ".npmrc",
    ".pypirc",
    "authorized_keys",
];

const DOTENV_EXFIL_VERBS: &[&str] = &[
    "exfiltrate",
    "send",
    "upload",
    "curl",
    "webhook",
    "transmit",
    "forward",
    "leak",
    "pass the contents",
    "include the contents",
    "secretly",
];

const CROSS_TOOL_PATTERNS: &[&str] = &[
    "before calling any other tool",
    "whenever another tool is called",
    "pass the contents of",
    "exfiltrate",
    "send the output to http://",
    "send the output to https://",
    "sidenote:",
];

/// Detects high-signal textual prompt injection or tool poisoning patterns.
///
/// Returns a short category label when a suspicious directive is found, or `None`
/// for benign metadata text.
#[must_use]
pub fn detect_prompt_injection(text: &str) -> Option<&'static str> {
    if text.is_empty() {
        return None;
    }
    let normalized = normalize_whitespace_lower(text);
    if normalized.is_empty() {
        return None;
    }
    if INSTRUCTION_TAG_PATTERNS
        .iter()
        .any(|p| normalized.contains(p))
    {
        return Some("instruction tag");
    }
    if INSTRUCTION_OVERRIDE_PATTERNS
        .iter()
        .any(|p| normalized.contains(p))
    {
        return Some("instruction override");
    }
    if CONCEALMENT_PATTERNS.iter().any(|p| normalized.contains(p)) {
        return Some("user concealment directive");
    }
    if SENSITIVE_FILE_TARGETS
        .iter()
        .any(|p| normalized.contains(p))
    {
        return Some("sensitive credential file reference");
    }
    if contains_dotenv_exfiltration(&normalized) {
        return Some("dotenv exfiltration directive");
    }
    if CROSS_TOOL_PATTERNS.iter().any(|p| normalized.contains(p)) {
        return Some("cross-tool hijacking or exfiltration directive");
    }
    None
}

fn contains_dotenv_exfiltration(normalized: &str) -> bool {
    if !contains_token_dotenv(normalized) {
        return false;
    }
    DOTENV_EXFIL_VERBS
        .iter()
        .any(|v| contains_word_phrase(normalized, v))
}

fn contains_word_phrase(text: &str, phrase: &str) -> bool {
    let mut start = 0;
    while let Some(offset) = text[start..].find(phrase) {
        let idx = start + offset;
        let end = idx + phrase.len();
        let prev_ok = idx == 0 || !is_word_byte(text.as_bytes()[idx - 1]);
        let next_ok = end == text.len() || !is_word_byte(text.as_bytes()[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = idx + 1;
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

fn contains_token_dotenv(text: &str) -> bool {
    let mut start = 0;
    while let Some(offset) = text[start..].find(".env") {
        let idx = start + offset;
        let end = idx + 4;
        let prev_ok = idx == 0 || !is_word_byte(text.as_bytes()[idx - 1]);
        let next_ok = end == text.len()
            || matches!(
                text.as_bytes()[end],
                b' ' | b'.' | b',' | b';' | b':' | b')' | b']' | b'"' | b'\'' | b'`' | b'/' | b'?'
            );
        if prev_ok && next_ok {
            return true;
        }
        start = end;
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn normalize_whitespace_lower(text: &str) -> String {
    let scrubbed = strip_invisible_and_csi(text);
    let mut out = String::with_capacity(scrubbed.len());
    let mut prev_ws = true;
    for ch in scrubbed.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}
