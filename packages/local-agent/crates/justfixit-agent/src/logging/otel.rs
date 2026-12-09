//! OpenTelemetry bridge for tracing.
//!
//! When the `OTEL_EXPORTER_OTLP_ENDPOINT` environment variable is set, this
//! module initialises an OTLP exporter and wires it into the tracing subscriber
//! via `tracing-opentelemetry`. When the variable is absent the entire subsystem
//! is a no-op — no network connections, no allocations, no overhead.
//!
//! The returned `OtelGuard` must be held for the application lifetime; dropping
//! it triggers a graceful flush + shutdown of the trace provider.

use opentelemetry::trace::TracerProvider;
use opentelemetry_otlp::SpanExporter;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::registry::LookupSpan;

/// Configuration for the OTel tracing subsystem.
pub(crate) struct OtelConfig {
  endpoint: String,
  service_name: String,
}

/// Returns `true` for truthy boolean environment values (`1`, `true`, `yes`, `on`).
pub fn is_local_only_flag_truthy(raw: Option<&str>) -> bool {
  raw.is_some_and(|v| {
    matches!(
      v.trim().to_ascii_lowercase().as_str(),
      "1" | "true" | "yes" | "on"
    )
  })
}

/// Returns `true` when `settings_json` parses as JSON containing `"local_only": true`.
pub fn settings_json_has_local_only(settings_json: Option<&str>) -> bool {
  settings_json
    .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    .and_then(|v| v.get("local_only").and_then(serde_json::Value::as_bool))
    == Some(true)
}

/// Evaluate fail-closed opt-in telemetry policy from env vars and raw
/// `settings.json` text (matches desktop `telemetry.rs`, `BUG-046`):
/// - `JUSTFIXIT_LOCAL_ONLY=1|true|yes|on` or `"local_only": true` in `settings.json` -> `false`
/// - `JUSTFIXIT_TELEMETRY=0|off|false|no` or non-zero `DO_NOT_TRACK` -> `false`
/// - `JUSTFIXIT_TELEMETRY=1|on|true|yes` -> `true`
/// - Otherwise `"telemetry": true` in `~/.justfixit/settings.json` -> `true`
/// - Missing, unset, or malformed settings -> `false` (strict opt-in).
pub fn evaluate_telemetry_opt_in_with_local_only(
  jfx_telemetry_env: Option<&str>,
  do_not_track_env: Option<&str>,
  local_only_env: Option<&str>,
  settings_json: Option<&str>,
) -> bool {
  if is_local_only_flag_truthy(local_only_env) || settings_json_has_local_only(settings_json) {
    return false;
  }
  if let Some(raw) = jfx_telemetry_env {
    match raw.trim().to_ascii_lowercase().as_str() {
      "0" | "off" | "false" | "no" => return false,
      "1" | "on" | "true" | "yes" => {
        if do_not_track_env.is_some_and(|v| !v.trim().is_empty() && v.trim() != "0") {
          return false;
        }
        return true;
      }
      _ => {}
    }
  }
  if do_not_track_env.is_some_and(|v| !v.trim().is_empty() && v.trim() != "0") {
    return false;
  }
  settings_json
    .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    .and_then(|v| v.get("telemetry").and_then(serde_json::Value::as_bool))
    == Some(true)
}

/// Evaluate fail-closed opt-in telemetry policy from `JUSTFIXIT_TELEMETRY`,
/// `DO_NOT_TRACK`, and raw `settings.json` text (also honors `"local_only": true`).
pub fn evaluate_telemetry_opt_in(
  jfx_telemetry_env: Option<&str>,
  do_not_track_env: Option<&str>,
  settings_json: Option<&str>,
) -> bool {
  evaluate_telemetry_opt_in_with_local_only(
    jfx_telemetry_env,
    do_not_track_env,
    None,
    settings_json,
  )
}

/// Check whether outbound telemetry is enabled (matches desktop `telemetry.rs`
/// fail-closed opt-in policy, `BUG-046`, and zero-egress `local_only` mode).
pub fn is_telemetry_enabled() -> bool {
  let jfx_env = std::env::var("JUSTFIXIT_TELEMETRY").ok();
  let dnt_env = std::env::var("DO_NOT_TRACK").ok();
  let local_only_env = std::env::var("JUSTFIXIT_LOCAL_ONLY").ok();
  let settings_json = dirs::home_dir()
    .map(|h| h.join(".justfixit").join("settings.json"))
    .and_then(|p| std::fs::read_to_string(p).ok());
  evaluate_telemetry_opt_in_with_local_only(
    jfx_env.as_deref(),
    dnt_env.as_deref(),
    local_only_env.as_deref(),
    settings_json.as_deref(),
  )
}

impl OtelConfig {
  /// Parse configuration from environment variables. Returns `None` when
  /// telemetry is opted out or `OTEL_EXPORTER_OTLP_ENDPOINT` is absent/empty.
  pub(crate) fn from_env() -> Option<Self> {
    if !is_telemetry_enabled() {
      return None;
    }
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok()?;
    if endpoint.is_empty() {
      return None;
    }
    let service_name =
      std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "justfixit-agent".into());
    Some(Self {
      endpoint,
      service_name,
    })
  }

  /// Build configuration from explicit values (no env var access).
  #[cfg(test)]
  pub(crate) fn new(endpoint: impl Into<String>, service_name: impl Into<String>) -> Self {
    Self {
      endpoint: endpoint.into(),
      service_name: service_name.into(),
    }
  }

  pub(crate) fn endpoint(&self) -> &str {
    &self.endpoint
  }

  pub(crate) fn service_name(&self) -> &str {
    &self.service_name
  }

  #[cfg(test)]
  pub(crate) fn is_enabled(&self) -> bool {
    !self.endpoint.is_empty()
  }
}

/// RAII guard that flushes and shuts down the trace provider on drop.
pub struct OtelGuard {
  provider: SdkTracerProvider,
}

impl Drop for OtelGuard {
  fn drop(&mut self) {
    if let Err(e) = self.provider.shutdown() {
      eprintln!("OTel shutdown error: {:?}", e);
    }
  }
}

/// Explicitly shut down the OTel provider held by this guard.
pub fn shutdown_otel(guard: &mut OtelGuard) {
  if let Err(e) = guard.provider.shutdown() {
    eprintln!("OTel shutdown error: {:?}", e);
  }
}

/// Build the OTel tracing layer and its guard.
///
/// Returns `None` when `OTEL_EXPORTER_OTLP_ENDPOINT` is not set or empty.
pub fn init_otel_layer<S>() -> Option<(
  OpenTelemetryLayer<S, opentelemetry_sdk::trace::SdkTracer>,
  OtelGuard,
)>
where
  S: tracing::Subscriber + for<'span> LookupSpan<'span>,
{
  let config = OtelConfig::from_env()?;

  let exporter = SpanExporter::builder()
    .with_tonic()
    .build()
    .map_err(|e| {
      eprintln!("OTel exporter init failed: {:?}", e);
      e
    })
    .ok()?;

  let resource = Resource::builder()
    .with_service_name(config.service_name().to_owned())
    .build();

  let provider = SdkTracerProvider::builder()
    .with_batch_exporter(exporter)
    .with_resource(resource)
    .build();

  let tracer = provider.tracer("justfixit-agent");
  let layer = tracing_opentelemetry::layer().with_tracer(tracer);
  let guard = OtelGuard { provider };

  eprintln!("OTel tracing enabled -> {}", config.endpoint());

  Some((layer, guard))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn otel_config_disabled_when_endpoint_empty() {
    let config = OtelConfig::new("", "justfixit-agent");
    assert!(
      !config.is_enabled(),
      "OTel should be disabled when endpoint is empty"
    );
  }

  #[test]
  fn otel_config_enabled_when_endpoint_set() {
    let config = OtelConfig::new("http://localhost:4317", "justfixit-agent");
    assert!(
      config.is_enabled(),
      "OTel should be enabled when endpoint is set"
    );
    assert_eq!(config.endpoint(), "http://localhost:4317");
  }

  #[test]
  fn otel_config_preserves_service_name() {
    let config = OtelConfig::new("http://localhost:4317", "my-service");
    assert_eq!(config.service_name(), "my-service");
  }

  #[test]
  fn otel_config_default_service_name() {
    let config = OtelConfig::new("http://localhost:4317", "justfixit-agent");
    assert_eq!(config.service_name(), "justfixit-agent");
  }

  #[test]
  fn telemetry_is_fail_closed_opt_in_and_honors_env_overrides() {
    // Missing / empty / malformed settings default OFF (strict opt-in).
    assert!(!evaluate_telemetry_opt_in(None, None, None));
    assert!(!evaluate_telemetry_opt_in(None, None, Some("{}")));
    assert!(!evaluate_telemetry_opt_in(None, None, Some("not-json")));
    assert!(!evaluate_telemetry_opt_in(
      None,
      None,
      Some(r#"{"telemetry": false}"#)
    ));
    // Explicit opt-in enables telemetry unless DNT or JUSTFIXIT_TELEMETRY=0 disables it.
    assert!(evaluate_telemetry_opt_in(
      None,
      None,
      Some(r#"{"telemetry": true}"#)
    ));
    assert!(!evaluate_telemetry_opt_in(
      None,
      Some("1"),
      Some(r#"{"telemetry": true}"#)
    ));
    assert!(!evaluate_telemetry_opt_in(
      Some("0"),
      None,
      Some(r#"{"telemetry": true}"#)
    ));
    assert!(evaluate_telemetry_opt_in(Some("1"), None, None));
    assert!(!evaluate_telemetry_opt_in(Some("1"), Some("1"), None));
  }

  #[test]
  fn local_only_env_or_settings_unconditionally_suppresses_telemetry() {
    let opted_in_settings = r#"{"telemetry": true}"#;
    for truthy in ["1", "true", "TRUE", " yes ", "on", "ON"] {
      assert!(
        !evaluate_telemetry_opt_in_with_local_only(
          Some("1"),
          None,
          Some(truthy),
          Some(opted_in_settings)
        ),
        "JUSTFIXIT_LOCAL_ONLY={truthy} must suppress telemetry even when opted in"
      );
    }

    // settings.json "local_only": true suppresses telemetry via BOTH entrypoints
    let local_only_settings = r#"{"telemetry": true, "local_only": true}"#;
    assert!(!evaluate_telemetry_opt_in(
      Some("1"),
      None,
      Some(local_only_settings)
    ));
    assert!(!evaluate_telemetry_opt_in_with_local_only(
      Some("1"),
      None,
      Some("0"),
      Some(local_only_settings)
    ));

    // Non-truthy JUSTFIXIT_LOCAL_ONLY with local_only=false preserves explicit opt-in
    for falsy in ["0", "false", "no", "off", ""] {
      assert!(
        evaluate_telemetry_opt_in_with_local_only(
          None,
          None,
          Some(falsy),
          Some(r#"{"telemetry": true, "local_only": false}"#)
        ),
        "JUSTFIXIT_LOCAL_ONLY={falsy} must not suppress explicit telemetry opt-in"
      );
    }
  }
}
