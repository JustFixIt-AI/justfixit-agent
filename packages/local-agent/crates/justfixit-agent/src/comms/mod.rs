//! Communication module.
//!
//! Handles all network communication between the local agent and the
//! justfixit.AI cloud Repair API via HTTPS REST calls (reqwest) and
//! IPC for the desktop frontend.

pub mod api_client;
pub mod ipc_server;
