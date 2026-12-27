//! Internal Unicode smuggling, ANSI escape, and mutating-name hygiene helpers.

use std::iter::Peekable;
use std::str::Chars;

const MUTATING_PREFIXES: &[&str] = &[
    "delete_", "remove_", "drop_", "destroy_", "write_", "update_", "create_", "send_", "exec_",
    "execute_", "run_",
];

pub(crate) fn is_suspicious_unicode_char(ch: char) -> bool {
    let code = ch as u32;
    matches!(
        code,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

pub(crate) fn has_suspicious_unicode(text: &str) -> bool {
    text.chars().any(is_suspicious_unicode_char)
}

pub(crate) fn has_ansi_escape(text: &str) -> bool {
    text.contains('\x1b')
}

pub(crate) fn looks_mutating(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    MUTATING_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

pub(crate) fn scrub_ansi_and_unicode(text: &str) -> (String, bool, bool) {
    let mut had_unicode = false;
    let mut had_ansi = false;
    let mut no_string_terminator = false;
    let mut cleaned = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            had_ansi = true;
            skip_ansi_for_scrub(&mut chars, &mut no_string_terminator, &mut had_unicode);
            continue;
        }
        if is_suspicious_unicode_char(ch) {
            had_unicode = true;
            continue;
        }
        cleaned.push(ch);
    }

    (cleaned, had_unicode, had_ansi)
}

pub(crate) fn strip_invisible_and_csi(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => skip_csi_sequence(&mut chars),
                Some('(' | ')' | '*' | '+') => skip_charset_sequence(&mut chars),
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                }
                Some(c) if ('0'..='~').contains(&c) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if ch == '\x07' || is_suspicious_unicode_char(ch) {
            continue;
        }
        cleaned.push(ch);
    }

    cleaned
}

fn skip_ansi_for_scrub(
    chars: &mut Peekable<Chars<'_>>,
    no_string_terminator: &mut bool,
    had_unicode: &mut bool,
) {
    match chars.peek().copied() {
        Some('[') => skip_csi_sequence(chars),
        Some(']' | 'P' | 'X' | '^' | '_') => {
            if !*no_string_terminator && !skip_terminated_string_sequence(chars, had_unicode) {
                *no_string_terminator = true;
            }
        }
        Some('(' | ')' | '*' | '+') => skip_charset_sequence(chars),
        Some(c) if ('0'..='~').contains(&c) => {
            let _ = chars.next();
        }
        _ => {}
    }
}

fn skip_csi_sequence(chars: &mut Peekable<Chars<'_>>) {
    let _ = chars.next();
    while let Some(&c) = chars.peek() {
        if ('0'..='?').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    while let Some(&c) = chars.peek() {
        if ('!'..='/').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    if let Some(&c) = chars.peek()
        && ('@'..='~').contains(&c)
    {
        let _ = chars.next();
    }
}

fn skip_charset_sequence(chars: &mut Peekable<Chars<'_>>) {
    let _ = chars.next();
    if let Some(&c) = chars.peek()
        && (' '..='~').contains(&c)
    {
        let _ = chars.next();
    }
}

fn skip_terminated_string_sequence(
    chars: &mut Peekable<Chars<'_>>,
    had_unicode: &mut bool,
) -> bool {
    let mut lookahead = chars.clone();
    let _ = lookahead.next();
    let mut found_terminator = false;
    let mut inner_unicode = false;
    while let Some(seq) = lookahead.next() {
        if seq == '\x07' {
            found_terminator = true;
            break;
        }
        if seq == '\x1b' && lookahead.peek() == Some(&'\\') {
            let _ = lookahead.next();
            found_terminator = true;
            break;
        }
        if is_suspicious_unicode_char(seq) {
            inner_unicode = true;
        }
    }
    if found_terminator {
        *chars = lookahead;
        if inner_unicode {
            *had_unicode = true;
        }
    }
    found_terminator
}
