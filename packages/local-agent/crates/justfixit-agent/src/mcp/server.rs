//! MCP server setup and lifecycle for justfixit-agent.
//!
//! Configures the rmcp `Router` with all 6 tools and provides
//! functions to start the server over stdio or HTTP transport.

use rmcp::{
  ServerHandler,
  handler::server::router::Router,
  handler::server::tool::ToolRouter,
  model::{Implementation, ServerCapabilities, ServerInfo},
  serve_server,
  transport::io::stdio,
};
use tracing::info;

use super::tools::*;

// ─── Server state shared across all tool invocations ─────────────────────────

#[derive(Debug, Clone)]
pub struct McpState {
  pub api_url: String,
  pub api_key: String,
  pub http: reqwest::Client,
  /// Cache: whether the API key has been validated against the repair-api.
  /// None = not yet checked, Some(true) = valid, Some(false) = invalid.
  api_key_validated: std::sync::Arc<std::sync::Mutex<Option<bool>>>,
}

impl McpState {
  pub fn new(api_url: String, api_key: String) -> Self {
    Self {
      api_url,
      api_key,
      http: reqwest::Client::new(),
      api_key_validated: std::sync::Arc::new(std::sync::Mutex::new(None)),
    }
  }

  pub fn from_env() -> Self {
    let api_url =
      std::env::var("JUSTFIXIT_API_URL").unwrap_or_else(|_| "https://api.justfixit.ai".into());
    let api_key = std::env::var("JUSTFIXIT_API_KEY").unwrap_or_default();
    Self::new(api_url, api_key)
  }

  /// Validate the API key against the repair-api on first use.
  /// Caches the result so subsequent calls skip the network round-trip.
  /// Returns Ok(()) if key is valid, Err with message if invalid or unreachable.
  pub async fn validate_api_key(&self) -> Result<(), String> {
    // Check cache
    {
      let cached = self
        .api_key_validated
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      if let Some(valid) = *cached {
        return if valid {
          Ok(())
        } else {
          Err("API key previously failed validation".into())
        };
      }
    }

    // First-use validation: call POST /api/v1/auth/verify with the key
    let resp = self
      .http
      .post(format!("{}/api/v1/auth/verify", self.api_url))
      .header("Content-Type", "application/json")
      .json(&serde_json::json!({ "token": self.api_key }))
      .send()
      .await
      .map_err(|e| format!("API key validation request failed: {e}"))?;

    let valid = resp.status().is_success();
    if valid {
      if let Ok(body) = resp.json::<serde_json::Value>().await {
        let is_valid = body.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut cached = self
          .api_key_validated
          .lock()
          .unwrap_or_else(|e| e.into_inner());
        *cached = Some(is_valid);
        return if is_valid {
          Ok(())
        } else {
          Err("API key rejected by repair-api".into())
        };
      }
    }

    let mut cached = self
      .api_key_validated
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    *cached = Some(false);
    Err("API key validation failed".into())
  }
}

impl ServerHandler for McpState {
  fn get_info(&self) -> ServerInfo {
    ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
      .with_server_info(Implementation::new("justfixit", env!("CARGO_PKG_VERSION")))
      .with_instructions(
        "justfixit.AI MCP server — diagnose system problems, search for fixes, \
         execute certified repairs, and report outcomes."
          .to_string(),
      )
  }
}

// ─── Build router with all 6 tools ──────────────────────────────────────────

pub fn build_tool_router() -> ToolRouter<McpState> {
  ToolRouter::new()
    .with_async_tool::<SearchTool>()
    .with_async_tool::<DiagnoseTool>()
    .with_async_tool::<GetFixTool>()
    .with_async_tool::<ExecuteFixTool>()
    .with_async_tool::<ReportOutcomeTool>()
    .with_async_tool::<HealthTool>()
}

pub fn build_router(state: McpState) -> Router<McpState> {
  Router::new(state).with_tools(build_tool_router())
}

// ─── Stdio transport ─────────────────────────────────────────────────────────

pub async fn start_stdio(state: McpState) -> Result<(), Box<dyn std::error::Error>> {
  info!(
    api_url = %state.api_url,
    "Starting justfixit MCP server (transport=stdio)"
  );

  let router = build_router(state);
  let transport = stdio();
  let service = serve_server(router, transport).await?;
  service.waiting().await?;
  Ok(())
}

// ─── HTTP transport (placeholder for future SSE/Streamable HTTP) ─────────────

pub async fn start_http(
  state: McpState,
  host: &str,
  port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
  info!(
    api_url = %state.api_url,
    host = %host,
    port = %port,
    "Starting justfixit MCP server (transport=http)"
  );

  let listener = tokio::net::TcpListener::bind(format!("{host}:{port}")).await?;
  info!("Listening on {host}:{port}");

  loop {
    let (stream, addr) = listener.accept().await?;
    info!(?addr, "Accepted connection");

    let router = build_router(state.clone());

    // TcpStream implements AsyncRead + AsyncWrite, so rmcp's
    // TransportAdapterAsyncCombinedRW handles the split internally.
    tokio::spawn(async move {
      match serve_server(router, stream).await {
        Ok(service) => {
          if let Err(e) = service.waiting().await {
            tracing::warn!(?addr, error = %e, "MCP session error");
          }
        }
        Err(e) => {
          tracing::warn!(?addr, error = %e, "MCP initialization error");
        }
      }
    });
  }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_state_new() {
    let state = McpState::new("http://localhost:8080".into(), "key-123".into());
    assert_eq!(state.api_url, "http://localhost:8080");
    assert_eq!(state.api_key, "key-123");
  }

  #[test]
  fn test_build_tool_router_has_all_tools() {
    let router = build_tool_router();
    let tools = router.list_all();
    assert_eq!(tools.len(), 6);

    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(names.contains(&"justfixit_search"));
    assert!(names.contains(&"justfixit_diagnose"));
    assert!(names.contains(&"justfixit_get_fix"));
    assert!(names.contains(&"justfixit_execute_fix"));
    assert!(names.contains(&"justfixit_report_outcome"));
    assert!(names.contains(&"justfixit_health"));
  }

  #[test]
  fn test_tool_descriptions_present() {
    let router = build_tool_router();
    for tool in router.list_all() {
      assert!(
        tool.description.is_some(),
        "Tool {} missing description",
        tool.name
      );
      assert!(
        !tool.description.as_ref().unwrap().is_empty(),
        "Tool {} has empty description",
        tool.name
      );
    }
  }

  #[test]
  fn test_tool_schemas_present() {
    let router = build_tool_router();
    for tool in router.list_all() {
      assert!(
        !tool.input_schema.is_empty(),
        "Tool {} missing input schema",
        tool.name
      );
    }
  }

  #[test]
  fn test_server_info() {
    let state = McpState::new("http://localhost".into(), "key".into());
    let info = state.get_info();
    assert_eq!(info.server_info.name, "justfixit");
    assert!(info.instructions.is_some());
  }

  #[test]
  fn test_build_router() {
    let state = McpState::new("http://localhost".into(), "key".into());
    let router = build_router(state);
    let tools = router.tool_router.list_all();
    assert_eq!(tools.len(), 6);
  }
}
