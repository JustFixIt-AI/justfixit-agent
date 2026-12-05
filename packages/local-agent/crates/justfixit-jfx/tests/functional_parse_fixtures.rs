#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! FEATURE 1: JFX Parser actually parses real operations.
//!
//! Loads real JFX operation strings (the kind found in fixture packages)
//! and verifies the parser produces valid ParsedOperations with correct
//! operation types, arguments, ON_FAIL policies, and variable captures.

use justfixit_jfx::{JfxOperation, OnFailPolicy, ParseError, parse_operation};

// ---------------------------------------------------------------------------
// Every category of operation — real strings from JFX packages
// ---------------------------------------------------------------------------

#[test]
fn parse_restart_service() {
  let parsed = parse_operation("RESTART_SERVICE com.apple.mDNSResponder").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::RestartService { ref name } if name == "com.apple.mDNSResponder")
  );
  assert_eq!(parsed.on_fail, None);
  assert_eq!(parsed.variable_capture, None);
}

#[test]
fn parse_stop_service() {
  let parsed = parse_operation("STOP_SERVICE Spooler").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::StopService { ref name } if name == "Spooler"));
}

#[test]
fn parse_start_service() {
  let parsed = parse_operation("START_SERVICE Spooler").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::StartService { ref name } if name == "Spooler"));
}

#[test]
fn parse_enable_service() {
  let parsed = parse_operation("ENABLE_SERVICE sshd").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::EnableService { ref name } if name == "sshd"));
}

#[test]
fn parse_disable_service() {
  let parsed = parse_operation("DISABLE_SERVICE telnetd").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::DisableService { ref name } if name == "telnetd")
  );
}

#[test]
fn parse_kill_process() {
  let parsed = parse_operation("KILL_PROCESS Safari").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::KillProcess { ref name } if name == "Safari"));
}

#[test]
fn parse_check_service() {
  let parsed = parse_operation("CHECK_SERVICE httpd").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::CheckService { ref name } if name == "httpd"));
}

#[test]
fn parse_check_process() {
  let parsed = parse_operation("CHECK_PROCESS Finder").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::CheckProcess { ref name } if name == "Finder"));
}

#[test]
fn parse_check_file() {
  let parsed = parse_operation("CHECK_FILE /etc/hosts").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::CheckFile { ref path } if path == "/etc/hosts"));
}

#[test]
fn parse_check_disk() {
  let parsed = parse_operation("CHECK_DISK").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::CheckDisk { .. }));
}

#[test]
fn parse_check_network() {
  let parsed = parse_operation("CHECK_NETWORK 8.8.8.8").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::CheckNetwork { ref target } if target.as_deref() == Some("8.8.8.8"))
  );
}

#[test]
fn parse_check_dns() {
  let parsed = parse_operation("CHECK_DNS google.com").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::CheckDns { ref domain } if domain.as_deref() == Some("google.com"))
  );
}

#[test]
fn parse_check_port() {
  let parsed = parse_operation("CHECK_PORT 443").unwrap();
  assert!(matches!(
    parsed.operation,
    JfxOperation::CheckPort { port: 443 }
  ));
}

#[test]
fn parse_flush_dns() {
  let parsed = parse_operation("FLUSH_DNS").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::FlushDns));
}

#[test]
fn parse_delete_file() {
  let parsed = parse_operation("DELETE_FILE /tmp/old-cache.db").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::DeleteFile { ref path } if path == "/tmp/old-cache.db")
  );
}

#[test]
fn parse_copy_file() {
  let parsed = parse_operation("COPY_FILE /tmp/backup.conf /etc/app.conf").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::CopyFile { ref source, ref dest }
        if source == "/tmp/backup.conf" && dest == "/etc/app.conf")
  );
}

#[test]
fn parse_move_file() {
  let parsed = parse_operation("MOVE_FILE /tmp/new.conf /etc/app.conf").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::MoveFile { ref source, ref dest }
        if source == "/tmp/new.conf" && dest == "/etc/app.conf")
  );
}

#[test]
fn parse_create_directory() {
  let parsed = parse_operation("CREATE_DIRECTORY /tmp/justfixit-work").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::CreateDirectory { ref path } if path == "/tmp/justfixit-work")
  );
}

#[test]
fn parse_clear_temp_files() {
  let parsed = parse_operation("CLEAR_TEMP_FILES").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::ClearTempFiles));
}

#[test]
fn parse_clear_browser_cache() {
  let parsed = parse_operation("CLEAR_BROWSER_CACHE Chrome").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::ClearBrowserCache { ref browser } if browser == "Chrome")
  );
}

#[test]
fn parse_install_package() {
  let parsed = parse_operation("INSTALL_PACKAGE wget").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::InstallPackage { ref name, .. } if name == "wget")
  );
}

#[test]
fn parse_reboot() {
  let parsed = parse_operation("REBOOT").unwrap();
  assert!(matches!(parsed.operation, JfxOperation::Reboot));
}

#[test]
fn parse_log() {
  let parsed = parse_operation("LOG \"Starting DNS flush\"").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::Log { ref message } if message == "Starting DNS flush")
  );
}

#[test]
fn parse_wait() {
  let parsed = parse_operation("WAIT 5").unwrap();
  assert!(matches!(
    parsed.operation,
    JfxOperation::Wait { seconds: 5 }
  ));
}

#[test]
fn parse_verify() {
  let parsed = parse_operation("VERIFY \"DNS resolves correctly\"").unwrap();
  assert!(
    matches!(parsed.operation, JfxOperation::Verify { ref criteria } if criteria == "DNS resolves correctly")
  );
}

// ---------------------------------------------------------------------------
// ON_FAIL policies
// ---------------------------------------------------------------------------

#[test]
fn parse_on_fail_abort() {
  let parsed = parse_operation("RESTART_SERVICE nginx ON_FAIL ABORT").unwrap();
  assert_eq!(parsed.on_fail, Some(OnFailPolicy::Abort));
}

#[test]
fn parse_on_fail_rollback() {
  let parsed = parse_operation("DELETE_FILE /tmp/cache.db ON_FAIL ROLLBACK").unwrap();
  assert_eq!(parsed.on_fail, Some(OnFailPolicy::Rollback));
}

#[test]
fn parse_on_fail_continue() {
  let parsed = parse_operation("LOG \"info\" ON_FAIL CONTINUE").unwrap();
  assert_eq!(parsed.on_fail, Some(OnFailPolicy::Continue));
}

#[test]
fn parse_on_fail_skip() {
  let parsed = parse_operation("CHECK_NETWORK ON_FAIL SKIP").unwrap();
  assert_eq!(parsed.on_fail, Some(OnFailPolicy::Skip));
}

#[test]
fn parse_on_fail_retry() {
  let parsed = parse_operation("RESTART_SERVICE sshd ON_FAIL RETRY 3").unwrap();
  assert_eq!(
    parsed.on_fail,
    Some(OnFailPolicy::Retry { max_attempts: 3 })
  );
}

// ---------------------------------------------------------------------------
// Variable capture
// ---------------------------------------------------------------------------

#[test]
fn parse_variable_capture_arrow() {
  let parsed = parse_operation("CHECK_SERVICE httpd -> $svc_status").unwrap();
  assert_eq!(parsed.variable_capture, Some("svc_status".to_string()));
}

// ---------------------------------------------------------------------------
// Error cases
// ---------------------------------------------------------------------------

#[test]
fn parse_empty_string() {
  let err = parse_operation("").unwrap_err();
  assert!(matches!(err, ParseError::EmptyInput));
}

#[test]
fn parse_unknown_operation() {
  let err = parse_operation("DESTROY_EVERYTHING now").unwrap_err();
  assert!(matches!(err, ParseError::UnknownOperation(_)));
}

#[test]
fn parse_unterminated_quote() {
  let err = parse_operation("LOG \"unclosed string").unwrap_err();
  assert!(matches!(err, ParseError::UnterminatedQuote));
}

// ---------------------------------------------------------------------------
// All 52 operations are parseable (smoke test)
// ---------------------------------------------------------------------------

#[test]
fn all_52_operations_recognized() {
  use justfixit_jfx::ALL_OPERATION_NAMES;
  assert_eq!(ALL_OPERATION_NAMES.len(), 52);
  for op_name in ALL_OPERATION_NAMES {
    assert!(
      justfixit_jfx::is_known_operation(op_name),
      "operation {op_name} not recognized"
    );
  }
}
