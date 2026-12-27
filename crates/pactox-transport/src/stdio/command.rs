//! POSIX-style command tokenization for `stdio` MCP server configurations.

use std::collections::BTreeMap;
use std::iter::Peekable;
use std::str::Chars;
use std::time::Duration;

use crate::error::TransportError;

use super::StdioConfig;

/// Splits a raw command string into executable and arguments using POSIX-style quoting.
///
/// # Errors
///
/// Returns [`TransportError::InvalidConfig`] when the command is empty or contains an unterminated quote.
pub fn parse_stdio_command(raw: &str, timeout: Duration) -> Result<StdioConfig, TransportError> {
    let mut state = TokenState::default();
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        state.consume(ch, &mut chars)?;
    }

    let parts = state.finish()?;
    let mut iter = parts.into_iter();
    let Some(command) = iter.next() else {
        return Err(TransportError::InvalidConfig(
            "stdio command must not be empty".to_string(),
        ));
    };

    Ok(StdioConfig {
        command,
        args: iter.collect(),
        env: BTreeMap::new(),
        timeout,
    })
}

#[derive(Default)]
struct TokenState {
    parts: Vec<String>,
    current: String,
    in_token: bool,
    quote: Option<char>,
}

impl TokenState {
    fn consume(&mut self, ch: char, chars: &mut Peekable<Chars<'_>>) -> Result<(), TransportError> {
        match self.quote {
            Some('\'') => {
                if ch == '\'' {
                    self.quote = None;
                } else {
                    self.current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    self.quote = None;
                } else if ch == '\\'
                    && let Some(next) = chars.next_if(|&c| matches!(c, '"' | '\\' | '$' | '`'))
                {
                    self.current.push(next);
                } else {
                    self.current.push(ch);
                }
            }
            None => self.consume_unquoted(ch, chars)?,
            Some(_) => {}
        }
        Ok(())
    }

    fn consume_unquoted(
        &mut self,
        ch: char,
        chars: &mut Peekable<Chars<'_>>,
    ) -> Result<(), TransportError> {
        match ch {
            '\'' | '"' => {
                self.in_token = true;
                self.quote = Some(ch);
            }
            '\\' => {
                self.in_token = true;
                if let Some(next) = chars.next() {
                    self.current.push(next);
                } else {
                    return Err(TransportError::InvalidConfig(
                        "dangling escape character in stdio command".to_string(),
                    ));
                }
            }
            c if c.is_whitespace() => {
                if self.in_token {
                    self.parts.push(std::mem::take(&mut self.current));
                    self.in_token = false;
                }
            }
            c => {
                self.in_token = true;
                self.current.push(c);
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<String>, TransportError> {
        if self.quote.is_some() {
            return Err(TransportError::InvalidConfig(
                "unterminated quote in stdio command".to_string(),
            ));
        }
        if self.in_token {
            self.parts.push(self.current);
        }
        Ok(self.parts)
    }
}
