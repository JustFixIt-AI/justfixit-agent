//! JFX package cache — on-disk storage, catalog index, version resolution, and CDN sync.
//!
//! Implements the package storage layout specified in
//! `docs/architecture/PACKAGE_STORAGE_LAYOUT.md`. Packages are organized by
//! trust tier (vendor/community/experimental) using reverse-domain directory
//! hierarchies with semver-versioned files.
//!
//! # Modules
//!
//! - [`catalog`] — catalog.json parsing, serialization, and query
//! - [`package_cache`] — high-level cache operations (load, save, list)
//! - [`sync`] — CDN catalog sync with ETag-based conditional requests
//! - [`sync_service`] — sync→verify→cache→reindex orchestrator + poll loop (AGNT-01)
//! - [`version`] — semver parsing and constraint resolution

pub mod catalog;
pub mod package_cache;
pub mod sync;
pub mod sync_service;
pub mod version;

pub use catalog::{Catalog, CatalogEntry, VersionEntry};
pub use package_cache::PackageCache;
pub use sync::{CatalogSync, SyncReport};
pub use sync_service::{DEFAULT_POLL_INTERVAL, SyncService, resolve_catalog_url, run_sync_loop};
pub use version::{parse_semver, resolve_version, resolve_version_for_platform, satisfies};
