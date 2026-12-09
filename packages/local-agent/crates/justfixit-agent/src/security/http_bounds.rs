//! Bounded streaming HTTP response readers for `justfixit-agent` (`BUG-057`).
//!
//! Responsibilities & security invariants:
//! - Eliminates unbounded `reqwest::Response::text().await` and `.json().await`
//!   buffering across LLM providers (`ollama.rs`, `openai_compatible.rs`),
//!   cloud API clients (`api_client.rs`), and MCP transports.
//! - Enforces a two-stage fail-closed byte ceiling on every read:
//!   1. **Pre-flight `Content-Length` check:** immediately rejects responses
//!      declaring `Content-Length > max_bytes` without reading body bytes.
//!   2. **Streaming chunk bound:** reads `response.chunk().await` in a loop,
//!      rejecting chunked/streaming bodies as soon as
//!      `buf.len().saturating_add(chunk.len()) > max_bytes` without buffering
//!      the oversized payload into memory.
//! - Sanitizes transport errors with `reqwest::Error::without_url()` so query
//!   parameters or embedded credentials never leak into logs or error strings.

use serde::de::DeserializeOwned;

/// Default maximum response body size (`4 MiB`) for LLM provider JSON responses.
pub const DEFAULT_MAX_LLM_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum response body size (`8 MiB`) for Repair API JSON responses.
pub const DEFAULT_MAX_API_JSON_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum response body size (`4 KiB`) retained for non-2xx HTTP error snippets.
pub const DEFAULT_MAX_ERROR_BODY_BYTES: usize = 4096;

/// Errors returned by bounded HTTP response body readers.
#[derive(Debug, thiserror::Error)]
pub enum HttpBodyError {
  /// Declared `Content-Length` or streamed bytes exceeded `limit`.
  #[error("HTTP response body exceeded maximum allowed size of {limit} bytes")]
  TooLarge {
    /// Configured hard byte ceiling.
    limit: usize,
    /// Declared `Content-Length` header value when rejected pre-flight.
    actual: Option<u64>,
  },

  /// Underlying HTTP transport/stream error (URL stripped).
  #[error("HTTP response read failed: {0}")]
  Transport(String),

  /// Response body bytes were not valid UTF-8.
  #[error("HTTP response body was not valid UTF-8: {0}")]
  Utf8(#[from] std::string::FromUtf8Error),

  /// Response body failed JSON deserialization.
  #[error("HTTP JSON parse failed: {0}")]
  Json(#[from] serde_json::Error),
}

/// Read an HTTP response body into memory with a strict `max_bytes` ceiling.
///
/// Checks `resp.content_length() > max_bytes` pre-flight and enforces
/// `buf.len() + chunk.len() <= max_bytes` across every streamed chunk so
/// chunked or untruthful servers can never trigger unbounded memory allocation.
pub async fn read_bytes_bounded(
  mut resp: reqwest::Response,
  max_bytes: usize,
) -> Result<Vec<u8>, HttpBodyError> {
  if let Some(len) = resp.content_length()
    && len > max_bytes as u64
  {
    return Err(HttpBodyError::TooLarge {
      limit: max_bytes,
      actual: Some(len),
    });
  }

  let initial_cap = resp
    .content_length()
    .and_then(|len| usize::try_from(len).ok())
    .map_or(0, |len| len.min(max_bytes).min(64 * 1024));
  let mut buf = Vec::with_capacity(initial_cap);

  while let Some(chunk) = resp
    .chunk()
    .await
    .map_err(|e| HttpBodyError::Transport(e.without_url().to_string()))?
  {
    if buf
      .len()
      .checked_add(chunk.len())
      .is_none_or(|n| n > max_bytes)
    {
      return Err(HttpBodyError::TooLarge {
        limit: max_bytes,
        actual: None,
      });
    }
    buf.extend_from_slice(&chunk);
  }

  Ok(buf)
}

/// Read a UTF-8 text HTTP response body enforcing a strict `max_bytes` ceiling.
pub async fn read_text_bounded(
  resp: reqwest::Response,
  max_bytes: usize,
) -> Result<String, HttpBodyError> {
  let bytes = read_bytes_bounded(resp, max_bytes).await?;
  Ok(String::from_utf8(bytes)?)
}

/// Read and deserialize a JSON HTTP response body enforcing a strict `max_bytes` ceiling.
pub async fn read_json_bounded<T: DeserializeOwned>(
  resp: reqwest::Response,
  max_bytes: usize,
) -> Result<T, HttpBodyError> {
  let bytes = read_bytes_bounded(resp, max_bytes).await?;
  Ok(serde_json::from_slice(&bytes)?)
}

/// Read at most `max_bytes` of a non-2xx HTTP error response as lossy UTF-8,
/// stopping immediately once `max_bytes` bytes have been collected so giant
/// error bodies are never buffered or drained completely.
pub async fn read_error_snippet_bounded(mut resp: reqwest::Response, max_bytes: usize) -> String {
  if max_bytes == 0 {
    return String::new();
  }
  let mut buf = Vec::with_capacity(max_bytes.min(4096));
  while buf.len() < max_bytes {
    match resp.chunk().await {
      Ok(Some(chunk)) => {
        let remaining = max_bytes - buf.len();
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
      }
      Ok(None) | Err(_) => break,
    }
  }
  String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  async fn read_http_request_headers(stream: &mut tokio::net::TcpStream) {
    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf).await;
  }

  #[tokio::test]
  async fn rejects_oversized_declared_content_length_preflight_without_buffering() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.unwrap();
      read_http_request_headers(&mut stream).await;
      let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n";
      let _ = stream.write_all(headers.as_bytes()).await;
      let _ = stream.flush().await;
      // Do not even need to send 1 MiB — client must reject immediately from Content-Length.
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
      .get(format!("http://{addr}/big"))
      .send()
      .await
      .unwrap();
    let err = read_bytes_bounded(resp, 512).await.unwrap_err();
    match err {
      HttpBodyError::TooLarge { limit, actual } => {
        assert_eq!(limit, 512);
        assert_eq!(actual, Some(1_048_576));
      }
      other => panic!("expected TooLarge preflight error, got {other:?}"),
    }
    let _ = server.await;
  }

  #[tokio::test]
  async fn rejects_oversized_chunked_response_mid_stream_without_buffering_full_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.unwrap();
      read_http_request_headers(&mut stream).await;
      let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      if stream.write_all(headers.as_bytes()).await.is_err() {
        return;
      }
      // Stream 200 x 1 KiB chunks (200 KiB total) without Content-Length.
      let chunk_payload = vec![b'A'; 1024];
      let chunk_frame = format!("{:x}\r\n", chunk_payload.len());
      for _ in 0..200 {
        if stream.write_all(chunk_frame.as_bytes()).await.is_err()
          || stream.write_all(&chunk_payload).await.is_err()
          || stream.write_all(b"\r\n").await.is_err()
          || stream.flush().await.is_err()
        {
          break;
        }
      }
      let _ = stream.write_all(b"0\r\n\r\n").await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
      .get(format!("http://{addr}/chunked-big"))
      .send()
      .await
      .unwrap();
    assert!(resp.content_length().is_none());
    let err = read_text_bounded(resp, 2048).await.unwrap_err();
    assert!(
      matches!(
        err,
        HttpBodyError::TooLarge {
          limit: 2048,
          actual: None
        }
      ),
      "expected streaming TooLarge error, got {err:?}"
    );
    let _ = server.await;
  }

  #[tokio::test]
  async fn accepts_exact_at_limit_declared_and_chunked_json_responses() {
    #[derive(Debug, serde::Deserialize, PartialEq, Eq)]
    struct Sample {
      msg: String,
    }

    let body = r#"{"msg":"exact-limit-ok"}"#;
    let exact_len = body.len();

    // 1. Declared Content-Length == max_bytes
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body_owned = body.to_string();
    let srv1 = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.unwrap();
      read_http_request_headers(&mut stream).await;
      let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_owned.len(),
        body_owned
      );
      let _ = stream.write_all(resp.as_bytes()).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
      .get(format!("http://{addr}/ok"))
      .send()
      .await
      .unwrap();
    let parsed: Sample = read_json_bounded(resp, exact_len).await.unwrap();
    assert_eq!(
      parsed,
      Sample {
        msg: "exact-limit-ok".into()
      }
    );
    srv1.await.unwrap();

    // 2. Chunked Transfer-Encoding with total bytes == max_bytes
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let (part1, part2) = body.split_at(10);
    let p1 = part1.to_string();
    let p2 = part2.to_string();
    let srv2 = tokio::spawn(async move {
      let (mut stream, _) = listener2.accept().await.unwrap();
      read_http_request_headers(&mut stream).await;
      let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        p1.len(),
        p1,
        p2.len(),
        p2
      );
      let _ = stream.write_all(resp.as_bytes()).await;
    });

    let resp2 = client
      .get(format!("http://{addr2}/ok-chunked"))
      .send()
      .await
      .unwrap();
    assert!(resp2.content_length().is_none());
    let parsed2: Sample = read_json_bounded(resp2, exact_len).await.unwrap();
    assert_eq!(
      parsed2,
      Sample {
        msg: "exact-limit-ok".into()
      }
    );
    srv2.await.unwrap();
  }

  #[tokio::test]
  async fn error_snippet_reader_truncates_oversized_error_body_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.unwrap();
      read_http_request_headers(&mut stream).await;
      let huge_err = "E".repeat(16_384);
      let resp = format!(
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge_err}",
        huge_err.len()
      );
      let _ = stream.write_all(resp.as_bytes()).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
      .get(format!("http://{addr}/err"))
      .send()
      .await
      .unwrap();
    let snippet = read_error_snippet_bounded(resp, 128).await;
    assert_eq!(snippet.len(), 128);
    assert!(snippet.bytes().all(|b| b == b'E'));
    let _ = srv.await;
  }
}
