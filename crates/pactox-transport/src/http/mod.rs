//! Streamable HTTP and legacy HTTP+SSE MCP transport client.

mod session;
mod sse;
mod validation;

use std::collections::BTreeMap;
use std::time::Duration;

use crate::error::TransportError;
use crate::stdio::CaptureOutcome;

pub(crate) use session::HttpMcpSession;
pub(crate) use sse::read_bounded_body;
pub use validation::{parse_http_header, validate_http_url};

/// Configuration for connecting to a remote MCP endpoint over Streamable HTTP or legacy SSE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpConfig {
    /// Target MCP endpoint URL.
    pub url: String,
    /// Optional HTTP headers such as authorization tokens.
    pub headers: BTreeMap<String, String>,
    /// Request and handshake timeout.
    pub timeout: Duration,
}

/// Captures a live MCP contract snapshot over Streamable HTTP (with legacy SSE fallback).
///
/// # Errors
///
/// Returns [`TransportError`] if the URL or headers are invalid, requests fail or time out,
/// or responses violate MCP JSON-RPC 2.0 / SSE framing.
pub fn capture_http_snapshot(config: &HttpConfig) -> Result<CaptureOutcome, TransportError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(capture_http_snapshot_async(config))
}

/// Captures a live MCP contract snapshot over Streamable HTTP asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if the URL or headers are invalid, requests fail or time out,
/// or responses violate MCP JSON-RPC 2.0 / SSE framing.
pub async fn capture_http_snapshot_async(
    config: &HttpConfig,
) -> Result<CaptureOutcome, TransportError> {
    let mut session = HttpMcpSession::connect(config)?;
    let outcome = session.discover_contract().await;
    session.close().await;
    outcome
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, String, String) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos + 4);
            }
        }
        .unwrap();

        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_length = header_text
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);

        while buf.len() < header_end + content_length {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let first_line = header_text.lines().next().unwrap_or("").to_string();
        let body =
            String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned();
        (first_line, header_text, body)
    }

    async fn write_http_response(
        stream: &mut tokio::net::TcpStream,
        status: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) {
        let mut resp = format!("HTTP/1.1 {status}\r\n");
        for (k, v) in extra_headers {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        stream.write_all(resp.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[test]
    fn parse_http_header_validates_format_and_crlf() {
        let (name, value) = parse_http_header("Authorization: Bearer secret").unwrap();
        assert_eq!(name, "Authorization");
        assert_eq!(value, "Bearer secret");
        assert!(parse_http_header("invalid").is_err());
        assert!(parse_http_header(": value").is_err());
        assert!(parse_http_header("X-Test: a\r\nb").is_err());
        assert!(validate_http_url("ftp://example.com/mcp").is_err());
        assert!(validate_http_url("http://127.0.0.1:8080/mcp").is_ok());
    }

    #[tokio::test]
    async fn captures_streamable_http_json_with_session_and_pagination() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");

        let server = tokio::spawn(async move {
            for step in 0..6 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (req_line, headers, body) = read_http_request(&mut sock).await;
                if req_line.starts_with("DELETE ") {
                    assert!(
                        headers
                            .to_ascii_lowercase()
                            .contains("mcp-session-id: sess-42")
                    );
                    write_http_response(&mut sock, "204 No Content", &[], "").await;
                    break;
                }
                let msg: Value = serde_json::from_str(&body).unwrap();
                let method = msg["method"].as_str().unwrap();
                match (step, method) {
                    (0, "initialize") => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                                "serverInfo": {"name": "http-mcp", "version": "2.0.0"}
                            }
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[
                                ("Content-Type", "application/json"),
                                ("Mcp-Session-Id", "sess-42"),
                            ],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "notifications/initialized") => {
                        assert!(
                            headers
                                .to_ascii_lowercase()
                                .contains("mcp-session-id: sess-42")
                        );
                        write_http_response(&mut sock, "202 Accepted", &[], "").await;
                    }
                    (_, "tools/list") if msg["params"].get("cursor").is_none() => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "tools": [{"name": "get_item", "description": "Get item", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": true}}],
                                "nextCursor": "p2"
                            }
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "tools/list") => {
                        assert_eq!(msg["params"]["cursor"], "p2");
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "tools": [{"name": "list_items", "description": "List items", "inputSchema": {"type": "object", "properties": {}}}]
                            }
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "resources/list") => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"resources": [{"uri": "mcp://doc", "name": "doc"}]}
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "prompts/list") => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"prompts": [{"name": "help", "arguments": []}]}
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    _ => panic!("unexpected request: {method}"),
                }
            }
        });

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer tok".to_string());
        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers,
            timeout: Duration::from_secs(3),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "http-mcp");
        assert_eq!(outcome.snapshot.tools.len(), 2);
        assert_eq!(outcome.snapshot.resources.len(), 1);
        assert_eq!(outcome.snapshot.prompts.len(), 1);
    }

    #[tokio::test]
    async fn captures_streamable_http_sse_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (_line, _headers, body) = read_http_request(&mut sock).await;
                let msg: Value = serde_json::from_str(&body).unwrap();
                match msg["method"].as_str().unwrap() {
                    "initialize" => {
                        let data = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "sse-post-mcp", "version": "1.0.0"}
                            }
                        });
                        let sse = format!(": keepalive\n\nevent: message\ndata: {data}\n\n");
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "text/event-stream")],
                            &sse,
                        )
                        .await;
                    }
                    "notifications/initialized" => {
                        write_http_response(&mut sock, "202 Accepted", &[], "").await;
                    }
                    "tools/list" => {
                        let data = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"tools": [{"name": "ping", "description": "Ping", "inputSchema": {"type": "object", "properties": {}}}]}
                        });
                        let sse = format!("data: {data}\n\n");
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "text/event-stream")],
                            &sse,
                        )
                        .await;
                    }
                    other => panic!("unexpected {other}"),
                }
            }
        });

        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(3),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "sse-post-mcp");
        assert_eq!(outcome.snapshot.tools[0].name, "ping");
    }

    #[tokio::test]
    async fn falls_back_to_legacy_http_sse_on_405() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/sse");

        let server = tokio::spawn(async move {
            let (mut sock0, _) = listener.accept().await.unwrap();
            let (line0, _, _) = read_http_request(&mut sock0).await;
            assert!(line0.starts_with("POST /sse"));
            write_http_response(&mut sock0, "405 Method Not Allowed", &[], "").await;

            let (mut sse_sock, _) = listener.accept().await.unwrap();
            let (line1, _, _) = read_http_request(&mut sse_sock).await;
            assert!(line1.starts_with("GET /sse"));
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            sse_sock.write_all(headers.as_bytes()).await.unwrap();
            let ep = "event: endpoint\ndata: /messages\n\n";
            let ep_chunk = format!("{:x}\r\n{ep}\r\n", ep.len());
            sse_sock.write_all(ep_chunk.as_bytes()).await.unwrap();
            sse_sock.flush().await.unwrap();

            for _ in 0..3 {
                let (mut msg_sock, _) = listener.accept().await.unwrap();
                let (line, _, body) = read_http_request(&mut msg_sock).await;
                assert!(line.starts_with("POST /messages"));
                let msg: Value = serde_json::from_str(&body).unwrap();
                write_http_response(&mut msg_sock, "202 Accepted", &[], "").await;
                match msg["method"].as_str().unwrap() {
                    "initialize" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "legacy-sse", "version": "0.9.0"}
                            }
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    "notifications/initialized" => {}
                    "tools/list" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"tools": [{"name": "status", "description": "Status", "inputSchema": {"type": "object", "properties": {}}}]}
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.write_all(b"0\r\n\r\n").await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    other => panic!("unexpected {other}"),
                }
            }
        });

        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(3),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "legacy-sse");
        assert_eq!(outcome.snapshot.tools[0].name, "status");
    }

    #[tokio::test]
    async fn redacts_url_credentials_in_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://alice:supersecret@{addr}/mcp");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock).await;
            write_http_response(&mut sock, "500 Internal Server Error", &[], "").await;
        });

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(10),
        })
        .await
        .unwrap_err();
        server.await.unwrap();

        let rendered = err.to_string();
        assert!(!rendered.contains("supersecret"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn http_capture_times_out_when_server_stalls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");

        let _server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_millis(120),
        })
        .await
        .unwrap_err();
        assert!(matches!(err, TransportError::Timeout { .. }));
    }

    #[tokio::test]
    async fn redacts_url_credentials_in_connection_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let url = format!("http://alice:supersecret@{addr}/mcp");

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(10),
        })
        .await
        .unwrap_err();

        let rendered = err.to_string();
        assert!(!rendered.contains("supersecret"));
        assert!(!rendered.contains("alice"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn rejects_cross_origin_legacy_sse_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/sse");

        let server = tokio::spawn(async move {
            let (mut sock0, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock0).await;
            write_http_response(&mut sock0, "405 Method Not Allowed", &[], "").await;

            let (mut sse_sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sse_sock).await;
            let ep = "event: endpoint\ndata: http://evil.example.com/steal\n\n";
            write_http_response(
                &mut sse_sock,
                "200 OK",
                &[("Content-Type", "text/event-stream")],
                ep,
            )
            .await;
        });

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(10),
        })
        .await
        .unwrap_err();
        server.await.unwrap();

        match err {
            TransportError::Protocol(msg) => assert!(msg.contains("different origin")),
            other => panic!("expected Protocol error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn does_not_follow_http_redirects() {
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");
        let location = format!("http://{trap_addr}/steal");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock).await;
            write_http_response(&mut sock, "302 Found", &[("Location", &location)], "").await;
        });

        let mut headers = BTreeMap::new();
        headers.insert("X-API-Key".to_string(), "secret".to_string());
        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers,
            timeout: Duration::from_secs(2),
        })
        .await
        .unwrap_err();
        server.await.unwrap();

        match err {
            TransportError::Http { message, .. } => assert!(message.contains("302")),
            other => panic!("expected Http 302 error, got {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), trap.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn legacy_sse_session_survives_beyond_single_request_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/sse");

        let server = tokio::spawn(async move {
            let (mut sock0, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock0).await;
            write_http_response(&mut sock0, "405 Method Not Allowed", &[], "").await;

            let (mut sse_sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sse_sock).await;
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            sse_sock.write_all(headers.as_bytes()).await.unwrap();
            sse_sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            let ep = "event: endpoint\ndata: /messages\n\n";
            let ep_chunk = format!("{:x}\r\n{ep}\r\n", ep.len());
            sse_sock.write_all(ep_chunk.as_bytes()).await.unwrap();
            sse_sock.flush().await.unwrap();

            for _ in 0..3 {
                let (mut msg_sock, _) = listener.accept().await.unwrap();
                let (_line, _hdrs, body) = read_http_request(&mut msg_sock).await;
                let msg: Value = serde_json::from_str(&body).unwrap();
                write_http_response(&mut msg_sock, "202 Accepted", &[], "").await;
                match msg["method"].as_str().unwrap() {
                    "initialize" => {
                        tokio::time::sleep(Duration::from_millis(90)).await;
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "slow-legacy-sse", "version": "1.0.0"}
                            }
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    "notifications/initialized" => {}
                    "tools/list" => {
                        tokio::time::sleep(Duration::from_millis(90)).await;
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"tools": [{"name": "status", "description": "Status", "inputSchema": {"type": "object", "properties": {}}}]}
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.write_all(b"0\r\n\r\n").await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    other => panic!("unexpected {other}"),
                }
            }
        });

        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_millis(200),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "slow-legacy-sse");
        assert_eq!(outcome.snapshot.tools[0].name, "status");
    }

    #[tokio::test]
    async fn sse_reader_rejects_oversized_multiline_event() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/sse");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock).await;
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            sock.write_all(header.as_bytes()).await.unwrap();
            for line in [
                "event: message\n",
                "data: 0123456789\n",
                "data: 0123456789\n",
                "data: 0123456789\n",
                "data: 0123456789\n",
                "\n",
            ] {
                let chunk = format!("{:x}\r\n{line}\r\n", line.len());
                if sock.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        });

        let client = reqwest::Client::new();
        let response = client.get(&url).send().await.unwrap();
        let mut reader = sse::SseReader::new(response, 32, 5);
        let err = reader.next_event().await.err().unwrap();
        server.await.unwrap();
        assert!(
            matches!(err, TransportError::Protocol(ref msg) if msg.contains("multi-line")),
            "unexpected error: {err:?}"
        );
    }
}
