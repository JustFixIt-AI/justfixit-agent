//! Native Rust MCP server for justfixit-agent.
//!
//! Uses the official `rmcp` SDK (Model Context Protocol) to expose agent
//! capabilities as MCP tools that can be consumed by any MCP-compatible client.
//!
//! ## Tools exposed
//!
//! - `justfixit_search` — search JFX fix catalog by keyword, platform, tier
//! - `justfixit_diagnose` — AI diagnosis from system state + symptoms
//! - `justfixit_get_fix` — get JFX package by problem_id
//! - `justfixit_execute_fix` — execute fix with user consent
//! - `justfixit_report_outcome` — report fix results for self-learning
//! - `justfixit_health` — health check and system metrics
//!
//! ## Architecture
//!
//! The MCP server runs as a side-channel alongside the main agent loop. It can
//! be reached via stdio (for local IDE integration) or TCP (for network clients).
//! All tool invocations go through the same safety pipeline as the main agent —
//! no bypass possible via MCP.
//!
//! ## Transport
//!
//! - **stdio** — default, for subprocess/CLI/IDE usage
//! - **HTTP/TCP** — for remote clients, each connection gets its own server instance

pub mod server;
pub mod tools;

pub use server::{McpState, build_router, start_http, start_stdio};
