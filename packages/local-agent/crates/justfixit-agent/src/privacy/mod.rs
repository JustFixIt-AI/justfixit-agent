//! Privacy module.
//!
//! Provides data egress filtering and privacy manifest enforcement.
//! Ensures no PII (hostname, MAC address, IP, full file paths) leaves
//! the local agent when communicating with the cloud API.

pub mod egress_filter;
pub mod manifest;
pub mod sensitive_detector;
