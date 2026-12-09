#![allow(clippy::unwrap_used, clippy::panic)]

use chrono::{Duration, Utc};
use justfixit_privacy_cleaner::inventory::{
  BrowserKind, count_browser_history_rows, enumerate_chromium_profiles,
};
use justfixit_privacy_cleaner::pipeline::{
  CleanupSelection, PipelineError, PrivacyCleaner, SnapshotHandle, SnapshotProvider,
};
use justfixit_privacy_cleaner::scanner::{
  EICAR_TEST_SIGNATURE, FindingSeverity, Scanner, diff_persistence_hashes, sha256_hex,
  snapshot_persistence_hashes,
};
use justfixit_privacy_cleaner::types::{
  ArtifactCategory, TelemetrySummary, TimeWindow, Trigger, contains_path_like_pattern,
};
use justfixit_privacy_cleaner::{
  AuditAction, AuditLog, BlockedReason, DeviceContext, InventoryEngine, QuarantineVault,
  RateLimiter, VaultKey,
};
use rusqlite::Connection;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

struct MockSnapshotProvider {
  should_fail: bool,
  created: AtomicUsize,
}

impl SnapshotProvider for MockSnapshotProvider {
  fn create_snapshot(&self, session_id: &str) -> Result<SnapshotHandle, String> {
    if self.should_fail {
      return Err("disk full: unable to create APFS local snapshot".to_string());
    }
    self.created.fetch_add(1, Ordering::SeqCst);
    Ok(SnapshotHandle {
      snapshot_id: format!("snap-{session_id}"),
      created_at: Utc::now(),
    })
  }

  fn rollback_snapshot(&self, _handle: &SnapshotHandle) -> Result<(), String> {
    Ok(())
  }
}

fn seed_file(path: &Path, content: &[u8]) {
  if let Some(parent) = path.parent() {
    std::fs::create_dir_all(parent).unwrap();
  }
  std::fs::write(path, content).unwrap();
}

#[test]
fn inventory_seeded_enumerates_multi_profile_and_respects_opt_in() {
  let home = tempfile::tempdir().unwrap();
  let chrome = home
    .path()
    .join("Library/Application Support/Google/Chrome");
  seed_file(
    &chrome.join("Local State"),
    br#"{"profile":{"info_cache":{"Default":{},"Profile 1":{},"Profile 2":{}}}}"#,
  );

  for profile in ["Default", "Profile 1", "Profile 2"] {
    let p = chrome.join(profile);
    seed_file(&p.join("History"), b"sqlite-history");
    seed_file(&p.join("Cookies"), b"sqlite-cookies");
    seed_file(&p.join("Cache/entry0"), b"cached-img");
  }

  // Safari, Screenshots, Downloads, Thumbnails, Recent Docs
  seed_file(&home.path().join("Library/Safari/History.db"), b"safari-db");
  seed_file(
    &home.path().join("Library/Safari/Downloads.plist"),
    b"dl-plist",
  );
  seed_file(
    &home.path().join("Pictures/Screenshots/shot-1.png"),
    b"png-bytes",
  );
  seed_file(&home.path().join("Downloads/invoice.pdf"), b"pdf-bytes");
  seed_file(
    &home
      .path()
      .join("Library/Caches/com.apple.QuickLook.thumbnailcache/thumb.db"),
    b"thumb",
  );

  // Opt-in only artifacts (OD-2 / OD-3): cache/history subdir is eligible,
  // while root app config (`claude_desktop_config.json`) MUST NEVER be targeted (BUG-030).
  seed_file(
    &home
      .path()
      .join("Library/Application Support/Anthropic/Claude/IndexedDB/chat.ldb"),
    b"{}",
  );
  seed_file(
    &home
      .path()
      .join("Library/Application Support/Anthropic/Claude/claude_desktop_config.json"),
    br#"{"mcpServers":{"justfixit":{}}}"#,
  );
  seed_file(&home.path().join(".zsh_history"), b": 1700000000:0;ls\n");

  let profiles = enumerate_chromium_profiles(&chrome);
  assert_eq!(
    profiles.len(),
    3,
    "must enumerate all 3 Chromium profiles via Local State"
  );

  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let now = Utc::now();

  let standard = engine.map(TimeWindow::LastHour, now, false);
  assert_eq!(
    standard.report.categories[&ArtifactCategory::BrowserHistory].item_count,
    4
  );
  assert_eq!(
    standard.report.categories[&ArtifactCategory::LlmChatHistory].item_count,
    0
  );
  assert_eq!(
    standard.report.categories[&ArtifactCategory::ShellHistory].item_count,
    0
  );

  let with_opt_in = engine.map(TimeWindow::LastHour, now, true);
  assert_eq!(
    with_opt_in.report.categories[&ArtifactCategory::LlmChatHistory].item_count,
    1
  );
  assert_eq!(
    with_opt_in.report.categories[&ArtifactCategory::ShellHistory].item_count,
    1
  );
}

#[test]
fn browser_db_locked_reads_without_mutating_source_hash() {
  let dir = tempfile::tempdir().unwrap();
  let db_path = dir.path().join("History");

  let writer = Connection::open(&db_path).unwrap();
  writer
    .execute_batch(
      "
      CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, last_visit_time INTEGER);
      INSERT INTO urls VALUES (1, 'https://old.example', 13000000000000000);
      INSERT INTO urls VALUES (2, 'https://recent.example', 13500000000000000);
      ",
    )
    .unwrap();

  let hash_before = sha256_hex(&std::fs::read(&db_path).unwrap());

  // Hold an EXCLUSIVE lock simulating a running browser process
  writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();

  let stats = count_browser_history_rows(&db_path, BrowserKind::Chromium, None).unwrap();
  assert_eq!(stats.matching_rows, 2);

  writer.execute_batch("ROLLBACK;").unwrap();
  drop(writer);

  let hash_after = sha256_hex(&std::fs::read(&db_path).unwrap());
  assert_eq!(
    hash_before, hash_after,
    "locked browser DB bytes must never be modified"
  );
}

#[test]
fn scan_eicar_and_50_hash_corpus_with_zero_false_positives() {
  let dir = tempfile::tempdir().unwrap();
  let mut scanner = Scanner::new();

  let eicar_path = dir.path().join("eicar.com");
  std::fs::write(&eicar_path, EICAR_TEST_SIGNATURE).unwrap();

  let mut paths = vec![eicar_path];

  // 50 synthetic known-bad hashes
  for i in 0..50 {
    let payload = format!("synthetic-malware-corpus-sample-{i:03}");
    let p = dir.path().join(format!("bad-{i:03}.bin"));
    std::fs::write(&p, payload.as_bytes()).unwrap();
    scanner.add_bad_hash(
      sha256_hex(payload.as_bytes()),
      format!("CORPUS-{i:03}"),
      FindingSeverity::Critical,
    );
    paths.push(p);
  }

  // 50 clean control files (must produce 0 false positives)
  for i in 0..50 {
    let p = dir.path().join(format!("clean-{i:03}.txt"));
    std::fs::write(&p, format!("harmless system data {i}")).unwrap();
    paths.push(p);
  }

  let report = scanner.scan_paths(&paths);
  assert_eq!(report.files_scanned, 101);
  assert_eq!(
    report.findings.len(),
    51,
    "1 EICAR + 50 corpus hits, 0 false positives"
  );

  // Persistence directory diff returns content hashes only
  let la_dir = dir.path().join("LaunchAgents");
  seed_file(&la_dir.join("com.legit.plist"), b"legit-plist-v1");
  let baseline = snapshot_persistence_hashes(&la_dir);
  seed_file(&la_dir.join("com.sneaky.plist"), b"sneaky-payload");
  let current = snapshot_persistence_hashes(&la_dir);
  let diff = diff_persistence_hashes(&baseline, &current);
  assert_eq!(diff.added_hashes.len(), 1);
  assert!(diff.removed_hashes.is_empty());
  assert!(!diff.added_hashes[0].contains("sneaky"));
}

#[test]
fn vault_roundtrip_across_restart_passphrase_and_30_day_ttl_purge() {
  let dir = tempfile::tempdir().unwrap();
  let vault_dir = dir.path().join("vault");
  let sample = dir.path().join("Downloads/suspicious-9942.dmg");
  let original_bytes = b"confidential-quarantined-payload-bytes-1234567890";
  seed_file(&sample, original_bytes);

  let base_key = VaultKey::generate();
  let salt = [0x42u8; 16];
  let wrapped_key =
    VaultKey::derive_with_passphrase(&base_key, b"correct-horse-battery", &salt).unwrap();

  let t0 = Utc::now();
  let token = {
    let vault = QuarantineVault::open(vault_dir.clone(), wrapped_key.clone(), 30).unwrap();
    let tok = vault
      .quarantine_file(
        &sample,
        ArtifactCategory::Downloads,
        Some("snap-1".into()),
        t0,
      )
      .unwrap();
    assert!(
      !sample.exists(),
      "plaintext file must be removed after vault write"
    );
    tok
  };

  // Simulate agent restart: reopen vault from disk with derived key
  let reopened = QuarantineVault::open(vault_dir.clone(), wrapped_key, 30).unwrap();
  let summary = reopened.counts_only_summary().unwrap();
  assert_eq!(summary.total_items, 1);
  assert_eq!(summary.counts_by_category[&ArtifactCategory::Downloads], 1);

  // Wrong key must fail decryption
  let wrong = QuarantineVault::open(vault_dir, VaultKey::generate(), 30).unwrap();
  assert!(wrong.counts_only_summary().is_err());

  // Restore roundtrip produces byte-equal file
  let restored_path = reopened.restore_file(&token, None).unwrap();
  assert_eq!(restored_path, sample);
  assert_eq!(std::fs::read(&sample).unwrap(), original_bytes);

  // Re-quarantine and verify 30-day TTL janitor purges at day 31
  let tok2 = reopened
    .quarantine_file(&sample, ArtifactCategory::Downloads, None, t0)
    .unwrap();
  assert_eq!(reopened.purge_expired(t0 + Duration::days(29)).unwrap(), 0);
  assert_eq!(reopened.purge_expired(t0 + Duration::days(31)).unwrap(), 1);
  assert!(reopened.restore_file(&tok2, None).is_err());
}

#[test]
fn anti_misuse_gates_block_mdm_parental_compliance_and_rate_limit() {
  let home = tempfile::tempdir().unwrap();
  let vault = QuarantineVault::open(home.path().join("vault"), VaultKey::generate(), 30).unwrap();
  let audit = AuditLog::open_in_memory().unwrap();
  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let scanner = Scanner::new();
  let snapshots = MockSnapshotProvider {
    should_fail: false,
    created: AtomicUsize::new(0),
  };
  let limiter = RateLimiter::new();
  let cleaner = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &snapshots, &limiter);
  let sel = CleanupSelection::standard(TimeWindow::LastHour);
  let now = Utc::now();

  let mdm_err = cleaner
    .execute(
      Trigger::LocalUserUi,
      &DeviceContext {
        mdm_enrolled: true,
        ..DeviceContext::default()
      },
      &sel,
      now,
    )
    .unwrap_err();
  assert!(matches!(
    mdm_err,
    PipelineError::Blocked(BlockedReason::MdmEnrolled)
  ));

  let parental_err = cleaner
    .execute(
      Trigger::LocalUserUi,
      &DeviceContext {
        parental_controls_active: true,
        ..DeviceContext::default()
      },
      &sel,
      now,
    )
    .unwrap_err();
  assert!(matches!(
    parental_err,
    PipelineError::Blocked(BlockedReason::ParentalControlsActive)
  ));

  let sku_err = cleaner
    .execute(
      Trigger::LocalUserUi,
      &DeviceContext {
        compliance_sku: true,
        ..DeviceContext::default()
      },
      &sel,
      now,
    )
    .unwrap_err();
  assert!(matches!(
    sku_err,
    PipelineError::Blocked(BlockedReason::ComplianceSkuDisabled)
  ));

  // Blocked attempts are recorded in audit.db with action=BLOCKED
  let entries = audit.list_entries().unwrap();
  assert_eq!(entries.len(), 3);
  assert!(entries.iter().all(|e| e.action == AuditAction::Blocked));
}

#[test]
fn counts_only_reports_never_leak_file_names_or_paths() {
  let home = tempfile::tempdir().unwrap();
  let secret_name = "secret-tax-return-9942.pdf";
  seed_file(
    &home.path().join("Downloads").join(secret_name),
    b"sensitive",
  );

  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let now = Utc::now();
  let plan = engine.map(TimeWindow::LastHour, now, false);

  let ui_json = serde_json::to_string(&plan.report).unwrap();
  assert!(!ui_json.contains(secret_name));
  assert!(!contains_path_like_pattern(&ui_json));

  let telemetry = TelemetrySummary::from_run(
    now,
    "macos",
    plan.report.populated_bitmask(),
    plan.report.total_items(),
    0,
    4,
  )
  .unwrap();
  let tel_json = serde_json::to_string(&telemetry).unwrap();
  assert!(!tel_json.contains(secret_name));
  assert!(!contains_path_like_pattern(&tel_json));
}

#[test]
fn pipeline_aborts_on_snapshot_failure_and_completes_clean_e2e_when_snapshot_succeeds() {
  let home = tempfile::tempdir().unwrap();
  let normal_dl = home.path().join("Downloads/recent-note.txt");
  let malware_dl = home.path().join("Downloads/bad-dropper.com");
  seed_file(&normal_dl, b"normal file");
  seed_file(&malware_dl, EICAR_TEST_SIGNATURE);

  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let scanner = Scanner::new();
  let vault = QuarantineVault::open(home.path().join("vault"), VaultKey::generate(), 30).unwrap();
  let audit = AuditLog::open_in_memory().unwrap();
  let sel = CleanupSelection::standard(TimeWindow::LastHour);
  let device = DeviceContext::default();
  let now = Utc::now();

  // 1. Snapshot failure MUST abort fail-closed and leave every file untouched
  let failing_snaps = MockSnapshotProvider {
    should_fail: true,
    created: AtomicUsize::new(0),
  };
  let limiter1 = RateLimiter::new();
  let failing_cleaner =
    PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &failing_snaps, &limiter1);
  let err = failing_cleaner
    .execute(Trigger::LocalUserUi, &device, &sel, now)
    .unwrap_err();
  assert!(matches!(err, PipelineError::SnapshotFailed(_)));
  assert!(
    normal_dl.exists(),
    "normal file must remain untouched on snapshot failure"
  );
  assert!(
    malware_dl.exists(),
    "flagged file must remain untouched on snapshot failure"
  );

  // 2. Successful snapshot runs full EXECUTE → quarantine EICAR → delete normal → VERIFY clean
  let ok_snaps = MockSnapshotProvider {
    should_fail: false,
    created: AtomicUsize::new(0),
  };
  let limiter2 = RateLimiter::new();
  let cleaner = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &ok_snaps, &limiter2);

  let result = cleaner
    .execute(Trigger::LocalUserUi, &device, &sel, now)
    .unwrap();
  assert_eq!(ok_snaps.created.load(Ordering::SeqCst), 1);
  assert_eq!(result.removed_count, 1);
  assert_eq!(result.quarantined_count, 1);
  assert_eq!(result.vault_tokens.len(), 1);
  assert!(result.verified_clean);
  assert_eq!(result.remaining_in_window, 0);
  assert!(!normal_dl.exists());
  assert!(!malware_dl.exists());
}

#[test]
fn empty_selection_fails_closed_and_persisted_audit_rate_limit_survives_restart() {
  let home = tempfile::tempdir().unwrap();
  seed_file(&home.path().join("Downloads/a.txt"), b"x");

  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let scanner = Scanner::new();
  let vault = QuarantineVault::open(home.path().join("vault"), VaultKey::generate(), 30).unwrap();
  let audit = AuditLog::open(&home.path().join("audit.db")).unwrap();
  let snaps = MockSnapshotProvider {
    should_fail: false,
    created: AtomicUsize::new(0),
  };
  let device = DeviceContext::default();
  let now = Utc::now();

  // 1. Empty category selection MUST fail closed without taking a snapshot or deleting anything.
  let empty_sel = CleanupSelection {
    window: TimeWindow::LastHour,
    enabled_categories: std::collections::BTreeSet::new(),
    include_opt_in_categories: false,
  };
  let limiter = RateLimiter::new();
  let cleaner = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &snaps, &limiter);
  assert!(matches!(
    cleaner.execute(Trigger::LocalUserUi, &device, &empty_sel, now),
    Err(PipelineError::EmptySelection)
  ));
  assert_eq!(snaps.created.load(Ordering::SeqCst), 0);

  // 2. Three executions fill the persisted hourly quota; a brand-new RateLimiter
  //    (simulating app restart) must STILL be blocked via audit.db!
  let sel = CleanupSelection::standard(TimeWindow::LastHour);
  for i in 0..3 {
    let fresh_limiter = RateLimiter::new();
    let c = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &snaps, &fresh_limiter);
    c.execute(
      Trigger::LocalUserUi,
      &device,
      &sel,
      now + Duration::minutes(i),
    )
    .unwrap();
  }
  let post_restart_limiter = RateLimiter::new();
  let c4 = PrivacyCleaner::new(
    &engine,
    &scanner,
    &vault,
    &audit,
    &snaps,
    &post_restart_limiter,
  );
  assert!(matches!(
    c4.execute(
      Trigger::LocalUserUi,
      &device,
      &sel,
      now + Duration::minutes(10)
    ),
    Err(PipelineError::Blocked(BlockedReason::RateLimited))
  ));
}

#[test]
fn browser_sqlite_history_prunes_only_in_window_rows_and_preserves_firefox_bookmarks() {
  let home = tempfile::tempdir().unwrap();
  let ff_profile = home.path().join(".mozilla/firefox/default.profile");
  std::fs::create_dir_all(&ff_profile).unwrap();
  let places_db = ff_profile.join("places.sqlite");

  let now = Utc::now();
  let recent_us = (now - Duration::minutes(15)).timestamp() * 1_000_000;
  let old_us = (now - Duration::hours(48)).timestamp() * 1_000_000;

  {
    let conn = Connection::open(&places_db).unwrap();
    conn
      .execute_batch(
        "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, visit_date INTEGER);
         CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, title TEXT);",
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO moz_historyvisits (visit_date) VALUES (?1), (?2)",
        [recent_us, old_us],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO moz_bookmarks (title) VALUES ('Important Bookmark')",
        [],
      )
      .unwrap();
  }

  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let scanner = Scanner::new();
  let vault = QuarantineVault::open(home.path().join("vault"), VaultKey::generate(), 30).unwrap();
  let audit = AuditLog::open_in_memory().unwrap();
  let snaps = MockSnapshotProvider {
    should_fail: false,
    created: AtomicUsize::new(0),
  };
  let limiter = RateLimiter::new();
  let cleaner = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &snaps, &limiter);

  let mut sel = CleanupSelection::standard(TimeWindow::LastHour);
  sel.enabled_categories.clear();
  sel
    .enabled_categories
    .insert(ArtifactCategory::BrowserHistory);

  let result = cleaner
    .execute(Trigger::LocalUserUi, &DeviceContext::default(), &sel, now)
    .unwrap();
  assert_eq!(
    result.removed_count, 1,
    "only 1 recent visit should be pruned"
  );
  assert!(result.verified_clean);
  assert!(
    places_db.exists(),
    "places.sqlite file must NEVER be unlinked"
  );

  let conn = Connection::open(&places_db).unwrap();
  let remaining_visits: i64 = conn
    .query_row("SELECT COUNT(*) FROM moz_historyvisits", [], |r| r.get(0))
    .unwrap();
  let remaining_bookmarks: i64 = conn
    .query_row("SELECT COUNT(*) FROM moz_bookmarks", [], |r| r.get(0))
    .unwrap();
  assert_eq!(remaining_visits, 1, "older history visit must be preserved");
  assert_eq!(
    remaining_bookmarks, 1,
    "Firefox bookmarks must be preserved"
  );
}

#[test]
fn llm_chat_history_preserves_claude_desktop_config_and_only_cleans_safe_subdirs() {
  let home = tempfile::tempdir().unwrap();
  let claude_root = home
    .path()
    .join("Library/Application Support/Anthropic/Claude");
  let config_file = claude_root.join("claude_desktop_config.json");
  let prefs_file = claude_root.join("Preferences");
  let local_state_file = claude_root.join("Local State");
  let cache_file = claude_root.join("Cache/entry.bin");
  let indexeddb_file = claude_root.join("IndexedDB/session.ldb");
  let local_storage_file = claude_root.join("Local Storage/leveldb/000003.log");

  seed_file(&config_file, br#"{"mcpServers":{"local":{}}}"#);
  seed_file(&prefs_file, br#"{"theme":"dark"}"#);
  seed_file(&local_state_file, br#"{"os_crypt":{}}"#);
  seed_file(&cache_file, b"cache-payload");
  seed_file(&indexeddb_file, b"indexeddb-payload");
  seed_file(&local_storage_file, b"local-storage-payload");

  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let scanner = Scanner::new();
  let vault = QuarantineVault::open(home.path().join("vault"), VaultKey::generate(), 30).unwrap();
  let audit = AuditLog::open_in_memory().unwrap();
  let snaps = MockSnapshotProvider {
    should_fail: false,
    created: AtomicUsize::new(0),
  };
  let limiter = RateLimiter::new();
  let cleaner = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &snaps, &limiter);
  let now = Utc::now();

  let mut sel = CleanupSelection::standard(TimeWindow::LastHour);
  sel.include_opt_in_categories = true;
  sel.enabled_categories.clear();
  sel
    .enabled_categories
    .insert(ArtifactCategory::LlmChatHistory);

  let result = cleaner
    .execute(Trigger::LocalUserUi, &DeviceContext::default(), &sel, now)
    .unwrap();
  assert_eq!(
    result.removed_count, 3,
    "only the 3 safe subdir files should be cleaned"
  );
  assert!(!cache_file.exists());
  assert!(!indexeddb_file.exists());
  assert!(!local_storage_file.exists());

  assert!(
    config_file.exists(),
    "claude_desktop_config.json MUST NEVER be deleted"
  );
  assert!(prefs_file.exists(), "Preferences MUST NEVER be deleted");
  assert!(
    local_state_file.exists(),
    "Local State MUST NEVER be deleted"
  );
}

#[cfg(unix)]
#[test]
fn directory_symlink_attacks_are_rejected_across_map_execute_and_sqlite_prune() {
  use justfixit_privacy_cleaner::inventory::{
    prune_browser_history_rows, prune_shell_history_file,
  };
  use std::os::unix::fs::symlink;

  let home = tempfile::tempdir().unwrap();
  let outside = tempfile::tempdir().unwrap();

  // 1. Symlinked Downloads directory pointing outside $HOME
  let ext_doc = outside.path().join("important.pdf");
  seed_file(&ext_doc, b"critical-user-file");
  symlink(outside.path(), home.path().join("Downloads")).unwrap();

  // 2. Symlinked Firefox profile pointing outside $HOME containing places.sqlite
  let ext_ff = outside.path().join("ext-ff-profile");
  std::fs::create_dir_all(&ext_ff).unwrap();
  let ext_places = ext_ff.join("places.sqlite");
  {
    let conn = Connection::open(&ext_places).unwrap();
    conn
      .execute_batch(
        "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, visit_date INTEGER);
         INSERT INTO moz_historyvisits (visit_date) VALUES (9999999999999999);",
      )
      .unwrap();
  }
  let ff_root = home.path().join(".mozilla/firefox");
  std::fs::create_dir_all(&ff_root).unwrap();
  symlink(&ext_ff, ff_root.join("linked.profile")).unwrap();

  // 3. Symlinked shell history file pointing outside $HOME
  let ext_hist = outside.path().join("real_zsh_history");
  seed_file(&ext_hist, b": 1700000000:0;secret\n");
  symlink(&ext_hist, home.path().join(".zsh_history")).unwrap();

  let engine = InventoryEngine::for_home(home.path().to_path_buf());
  let now = Utc::now();
  let plan = engine.map(TimeWindow::AllTime, now, true);
  assert_eq!(
    plan.report.total_items(),
    0,
    "symlinked directories and files must yield zero inventory items"
  );

  // Direct execute-time calls on symlinked ancestor SQLite / shell history MUST fail closed
  let linked_places = ff_root.join("linked.profile/places.sqlite");
  assert!(prune_browser_history_rows(&linked_places, BrowserKind::Firefox, None).is_err());
  assert!(prune_shell_history_file(&home.path().join(".zsh_history"), None).is_err());

  // Verify external targets remain completely intact
  assert!(ext_doc.exists());
  assert_eq!(
    std::fs::read(&ext_hist).unwrap(),
    b": 1700000000:0;secret\n"
  );
  let conn = Connection::open(&ext_places).unwrap();
  let count: i64 = conn
    .query_row("SELECT COUNT(*) FROM moz_historyvisits", [], |r| r.get(0))
    .unwrap();
  assert_eq!(count, 1, "external SQLite DB rows must remain untouched");
}
