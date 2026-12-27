//! Bounded `Content-Length` JSON-RPC framing for the `pactox` LSP server.

use std::io::{BufRead, Read, Write};

use anyhow::{Result, bail};
use serde_json::Value;

const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: u64 = 8 * 1024;
const MAX_HEADERS: usize = 64;

/// Decoded LSP frame returned by [`read_lsp_message`].
pub(crate) enum LspFrame {
    Eof,
    Message(Value),
    ParseError,
}

/// Reads a single bounded `Content-Length` framed JSON-RPC message.
pub(crate) fn read_lsp_message<R: BufRead>(reader: &mut R) -> Result<LspFrame> {
    let Some(len) = read_content_length(reader)? else {
        return Ok(LspFrame::Eof);
    };
    let mut body = Vec::with_capacity(len.min(64 * 1024));
    let copied = Read::by_ref(reader)
        .take(len as u64)
        .read_to_end(&mut body)?;
    if copied != len {
        bail!("unexpected EOF while reading LSP payload ({copied}/{len} bytes)");
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(msg) => Ok(LspFrame::Message(msg)),
        Err(_) => Ok(LspFrame::ParseError),
    }
}

/// Writes a JSON-RPC payload with its `Content-Length` header and flushes the stream.
pub(crate) fn write_lsp_message<W: Write>(writer: &mut W, payload: &Value) -> Result<()> {
    let body = serde_json::to_vec(payload)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

fn read_content_length<R: BufRead>(reader: &mut R) -> Result<Option<usize>> {
    let mut content_length: Option<usize> = None;
    let mut header_line = String::new();
    let mut header_count = 0usize;

    loop {
        header_line.clear();
        let read = Read::by_ref(reader)
            .take(MAX_HEADER_LINE_BYTES + 1)
            .read_line(&mut header_line)?;
        if read == 0 {
            if header_count == 0 {
                return Ok(None);
            }
            bail!("unexpected EOF while reading LSP headers");
        }
        if read as u64 > MAX_HEADER_LINE_BYTES {
            bail!("LSP header line exceeded size limit");
        }
        let trimmed = header_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            bail!("LSP header count exceeded limit of {MAX_HEADERS}");
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = val.trim().parse::<usize>()?;
            if parsed > MAX_FRAME_BYTES {
                bail!("LSP payload exceeded {MAX_FRAME_BYTES} bytes");
            }
            if let Some(prev) = content_length
                && prev != parsed
            {
                bail!("conflicting duplicate Content-Length headers");
            }
            content_length = Some(parsed);
        }
    }

    let Some(len) = content_length else {
        bail!("missing Content-Length header in LSP frame");
    };
    Ok(Some(len))
}
