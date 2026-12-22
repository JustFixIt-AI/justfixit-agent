//! Elevation classification, split-transaction planning, and anti-cherry-picking
//! slice validation for Wire JFX execution plans.

use justfixit_jfx::interpreter::JfxExecutionPlan;
use justfixit_jfx::operations::JfxOperation;
use justfixit_jfx::parser::parse_operation;

use crate::fix::privilege::PrivilegeEscalation;

/// Privilege and profile-scope classification for a parsed Wire JFX plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElevationProfile {
  /// Number of steps requiring administrator/root privileges.
  pub admin_steps: usize,
  /// `true` if any step targets per-user profile directories, `HKCU`, temp
  /// files, browser/thumbnail caches, macOS Homebrew, unparseable syntax, or
  /// dynamic `$var` paths that must stay inside the user's session.
  pub has_user_profile_paths: bool,
  /// `true` if the package uses native pure-Rust operations that require an
  /// elevated process token (`RESET_WINDOWS_UPDATE_CACHE`, `CLEAR_PRINT_QUEUE`).
  pub has_elevated_only_native_ops: bool,
}

impl ElevationProfile {
  /// Returns `true` iff this package is a pure-system repair that should be
  /// delegated to a single elevated `--execute-signed-package` invocation when
  /// the current agent process is not already elevated.
  pub const fn is_pure_system_elevatable(&self) -> bool {
    (self.admin_steps >= 1 || self.has_elevated_only_native_ops) && !self.has_user_profile_paths
  }
}

/// World- or per-user-writable POSIX temporary roots that must NEVER trigger
/// pure-system root elevation.
const WORLD_OR_USER_WRITABLE_POSIX_TMP_PREFIXES: &[&str] = &[
  "/var/tmp",
  "/private/var/tmp",
  "/var/folders",
  "/private/var/folders",
  "/tmp",
  "/private/tmp",
];

/// Returns `true` when `token` (case-insensitive) equals or lies beneath a
/// world- or per-user-writable POSIX temp root (`/tmp`, `/var/tmp`,
/// `/var/folders`, and their macOS `/private/...` aliases).
fn is_world_or_user_writable_posix_tmp(token: &str) -> bool {
  let lower = token.trim().to_ascii_lowercase();
  WORLD_OR_USER_WRITABLE_POSIX_TMP_PREFIXES.iter().any(|dir| {
    lower == *dir
      || lower
        .strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
  })
}

/// Inspect a raw path, registry key, or multi-token argument string for
/// per-user profile markers (env vars, `HKCU`/`HKCR`, `/Users/`, `/home/`,
/// world/user-writable POSIX temp roots, tilde paths, or runtime `$var`
/// interpolation).
fn references_user_profile(raw: &str) -> bool {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return false;
  }

  // Token-aware checks for leading `~` (e.g. `~/Desktop`, `folder=~/foo`, `'~/bar'`)
  // and world/user-writable POSIX temp roots (`/tmp`, `/var/tmp`, `/var/folders`, `/private/...`).
  if is_world_or_user_writable_posix_tmp(trimmed) {
    return true;
  }
  for token in trimmed.split(|c: char| c.is_whitespace() || matches!(c, '=' | '\'' | '"')) {
    if token == "~"
      || token.starts_with("~/")
      || token.starts_with("~\\")
      || is_world_or_user_writable_posix_tmp(token)
    {
      return true;
    }
  }

  let upper = trimmed.to_ascii_uppercase();
  upper.contains("%TEMP%")
    || upper.contains("%TMP%")
    || upper.contains("%APPDATA%")
    || upper.contains("%LOCALAPPDATA%")
    || upper.contains("%USERPROFILE%")
    || upper.contains("%USERNAME%")
    || upper.contains("%HOMEPATH%")
    || upper.contains("%HOMEDRIVE%")
    || upper.contains("%ONEDRIVE%")
    || upper.contains("$HOME")
    || upper.contains("${HOME}")
    || upper.contains("$TMPDIR")
    || upper.contains("${TMPDIR}")
    || upper.contains("HKCU\\")
    || upper.contains("HKCU/")
    || upper.contains("HKEY_CURRENT_USER\\")
    || upper.contains("HKEY_CURRENT_USER/")
    || upper.contains("HKCR\\")
    || upper.contains("HKCR/")
    || upper.contains("HKEY_CLASSES_ROOT\\")
    || upper.contains("HKEY_CLASSES_ROOT/")
    || upper.contains("\\USERS\\")
    || upper.contains("/USERS/")
    || upper.contains("/HOME/")
}

/// Returns `true` if a path/registry/tool arg uses a runtime `$var` reference
/// whose resolved target cannot be proven system-only at pre-elevation time.
fn contains_runtime_variable(raw: &str) -> bool {
  raw.contains('$')
}

/// True when `path` targets a system-owned location outside the user's home
/// directory that requires administrator / root privileges to mutate.
///
/// Explicitly excludes world- or user-writable POSIX temp roots (`/var/tmp`,
/// `/private/var/tmp`, `/var/folders`, `/private/var/folders`, `/tmp`,
/// `/private/tmp`) so they never trigger root elevation.
fn references_system_path(path: &str) -> bool {
  let trimmed = path.trim();
  if trimmed.is_empty()
    || references_user_profile(trimmed)
    || contains_runtime_variable(trimmed)
    || is_world_or_user_writable_posix_tmp(trimmed)
  {
    return false;
  }
  let lower = trimmed.to_ascii_lowercase();
  lower.starts_with("/library/")
    || lower == "/library"
    || lower.starts_with("/system/")
    || lower == "/system"
    || lower.starts_with("/applications/")
    || lower == "/applications"
    || lower.starts_with("/etc/")
    || lower == "/etc"
    || lower.starts_with("/private/etc/")
    || lower == "/private/etc"
    || lower.starts_with("/var/")
    || lower == "/var"
    || lower.starts_with("/private/var/")
    || lower == "/private/var"
    || lower.starts_with("/usr/")
    || lower == "/usr"
    || lower.starts_with("/opt/")
    || lower == "/opt"
    || lower.starts_with("c:\\windows\\")
    || lower.starts_with("c:/windows/")
    || lower.starts_with("c:\\programdata\\")
    || lower.starts_with("c:/programdata/")
    || lower.starts_with("c:\\program files")
    || lower.starts_with("c:/program files")
    || lower.starts_with("%systemroot%")
    || lower.starts_with("%windir%")
    || lower.starts_with("%programdata%")
    || lower.starts_with("%programfiles%")
    || lower.starts_with("%programfiles(x86)%")
}

/// Classify a single JFX operation expression, updating `profile` fail-closed.
fn classify_operation_expr(raw_expr: &str, profile: &mut ElevationProfile) {
  let trimmed = raw_expr.trim();
  if trimmed.is_empty() {
    return;
  }

  let head = trimmed.split_whitespace().next().unwrap_or("");
  if head.eq_ignore_ascii_case("LOG") || head.eq_ignore_ascii_case("END_IF") {
    return;
  }

  // `IF <expr>` and `VERIFY <expr>` evaluate live predicates (e.g.
  // `CHECK_REGISTRY 'HKCU\...'` or `CHECK_FILE '%APPDATA%\...'`); inspect
  // their raw expression fail-closed for user-profile markers or `$var`.
  if head.eq_ignore_ascii_case("IF") || head.eq_ignore_ascii_case("VERIFY") {
    let rest = trimmed.strip_prefix(head).unwrap_or("").trim();
    if references_user_profile(rest) || contains_runtime_variable(rest) {
      profile.has_user_profile_paths = true;
    }
    return;
  }

  // Strip trailing `-> $var` / `→ $var` capture syntax before parsing the operation.
  let core_expr = trimmed
    .rsplit_once("->")
    .or_else(|| trimmed.rsplit_once('→'))
    .map(|(left, _)| left.trim())
    .unwrap_or(trimmed);

  // Fail closed on unparseable step syntax so unknown operations never elevate.
  let Ok(parsed) = parse_operation(core_expr) else {
    profile.has_user_profile_paths = true;
    return;
  };

  match &parsed.operation {
    // Pure-user cache ops must always stay in the user's profile session.
    JfxOperation::ClearTempFiles
    | JfxOperation::ClearBrowserCache { .. }
    | JfxOperation::ClearThumbnailCache => {
      profile.has_user_profile_paths = true;
    }

    // Native elevated-only Windows cache/spooler ops.
    JfxOperation::ResetWindowsUpdateCache | JfxOperation::ClearPrintQueue => {
      profile.admin_steps += 1;
      profile.has_elevated_only_native_ops = true;
    }

    // Service control, network reset, DNS server config, reboot.
    JfxOperation::StartService { .. }
    | JfxOperation::StopService { .. }
    | JfxOperation::RestartService { .. }
    | JfxOperation::EnableService { .. }
    | JfxOperation::DisableService { .. }
    | JfxOperation::ResetNetworkAdapter { .. }
    | JfxOperation::SetDnsServer { .. }
    | JfxOperation::Reboot => {
      profile.admin_steps += 1;
    }

    // Package managers: on macOS these invoke Homebrew (`brew`), which refuses
    // to run as root, so keep them in the user session on macOS.
    JfxOperation::InstallPackage { .. }
    | JfxOperation::UninstallPackage { .. }
    | JfxOperation::UpdatePackage { .. }
    | JfxOperation::RepairPackage { .. } => {
      #[cfg(target_os = "macos")]
      {
        profile.has_user_profile_paths = true;
      }
      #[cfg(not(target_os = "macos"))]
      {
        profile.admin_steps += 1;
      }
    }

    // Registry mutations: HKCU/HKCR/$var stay in user session; HKLM needs admin.
    JfxOperation::SetRegistry { path, .. } | JfxOperation::DeleteRegistry { path } => {
      if references_user_profile(path) || contains_runtime_variable(path) {
        profile.has_user_profile_paths = true;
      } else {
        let upper = path.trim().to_ascii_uppercase();
        if upper.starts_with("HKLM\\") || upper.starts_with("HKEY_LOCAL_MACHINE\\") {
          profile.admin_steps += 1;
        }
      }
    }

    // Read-only registry/file/disk diagnostics: inspect for user-profile scope.
    JfxOperation::CheckRegistry { path }
    | JfxOperation::ReadRegistry { path }
    | JfxOperation::CheckFile { path }
    | JfxOperation::ReadFileContent { path }
    | JfxOperation::CheckPermission { path, .. } => {
      if references_user_profile(path) || contains_runtime_variable(path) {
        profile.has_user_profile_paths = true;
      }
    }
    JfxOperation::CheckDisk { path, .. } => {
      if path
        .as_deref()
        .is_some_and(|p| references_user_profile(p) || contains_runtime_variable(p))
      {
        profile.has_user_profile_paths = true;
      }
    }

    // Permission mutations: inspect for user profile vs system path.
    JfxOperation::SetPermission { path, .. } | JfxOperation::SetPermissions { path, .. } => {
      if references_user_profile(path) || contains_runtime_variable(path) {
        profile.has_user_profile_paths = true;
      } else if references_system_path(path) {
        profile.admin_steps += 1;
      } else {
        #[cfg(windows)]
        {
          profile.admin_steps += 1;
        }
      }
    }

    // File/config mutations: inspect target paths fail-closed (user profile vs system).
    JfxOperation::DeleteFile { path }
    | JfxOperation::CreateDirectory { path }
    | JfxOperation::ModifyConfig { path, .. } => {
      if references_user_profile(path) || contains_runtime_variable(path) {
        profile.has_user_profile_paths = true;
      } else if references_system_path(path) {
        profile.admin_steps += 1;
      }
    }
    JfxOperation::CopyFile { source, dest } | JfxOperation::MoveFile { source, dest } => {
      if references_user_profile(source)
        || references_user_profile(dest)
        || contains_runtime_variable(source)
        || contains_runtime_variable(dest)
      {
        profile.has_user_profile_paths = true;
      } else if references_system_path(source) || references_system_path(dest) {
        profile.admin_steps += 1;
      }
    }
    JfxOperation::BackupFile { path, dest } | JfxOperation::RestoreFile { path, dest } => {
      if references_user_profile(path)
        || contains_runtime_variable(path)
        || dest
          .as_deref()
          .is_some_and(|d| references_user_profile(d) || contains_runtime_variable(d))
      {
        profile.has_user_profile_paths = true;
      } else if references_system_path(path) || dest.as_deref().is_some_and(references_system_path)
      {
        profile.admin_steps += 1;
      }
    }

    // Whitelisted system tools: check whether PrivilegeEscalation requires admin
    // and inspect all args for embedded user-profile markers or `$var`.
    // Per-user `defaults` (any domain not under `/Library`) writes/reads the
    // logged-in user's `~/Library/Preferences/` and must never run inside a
    // root `SystemBatch`.
    JfxOperation::RunSystemTool { tool, args } => {
      let probe = if args.is_empty() {
        tool.clone()
      } else {
        format!("{tool} {}", args.join(" "))
      };
      if PrivilegeEscalation::requires_admin(&probe) {
        profile.admin_steps += 1;
      }
      let is_per_user_defaults =
        tool.eq_ignore_ascii_case("defaults") && !args.iter().any(|a| a.starts_with("/Library"));
      if is_per_user_defaults
        || args
          .iter()
          .any(|a| references_user_profile(a) || contains_runtime_variable(a))
      {
        profile.has_user_profile_paths = true;
      }
    }

    // FLUSH_DNS runs unprivileged on Windows 10/11 (ipconfig /flushdns),
    // while macOS/Linux require root for mDNSResponder / systemd-resolve.
    JfxOperation::FlushDns => {
      #[cfg(not(windows))]
      {
        profile.admin_steps += 1;
      }
    }

    _ => {}
  }
}

/// Classify all execution steps, rollback steps, and post-execution verification
/// criteria in a Wire JFX plan into an [`ElevationProfile`].
pub fn analyze_elevation_profile(plan: &JfxExecutionPlan) -> ElevationProfile {
  let mut profile = ElevationProfile {
    admin_steps: 0,
    has_user_profile_paths: false,
    has_elevated_only_native_ops: false,
  };

  for step in plan
    .pre_flight
    .iter()
    .chain(plan.steps.iter())
    .chain(plan.rollback_steps.iter())
  {
    classify_operation_expr(&step.op, &mut profile);
  }
  for criterion in &plan.verify_criteria {
    if references_user_profile(criterion) || contains_runtime_variable(criterion) {
      profile.has_user_profile_paths = true;
    }
  }

  profile
}

/// Segment of a mixed user-profile + system Wire JFX package for Phase 1B
/// split-transaction execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionSegment {
  /// 1-based step indices that execute locally in the per-user agent session.
  UserLocal(Vec<usize>),
  /// 1-based step indices that are guaranteed pure-system (with >= 1 admin step)
  /// and execute in a single Privileged Helper / elevated batch.
  SystemBatch(Vec<usize>),
}

/// Helper: returns `true` if a parsed step performs a filesystem mutation on a
/// non-user-profile path (must NEVER fold into a `UserLocal` segment!).
fn is_system_filesystem_mutation(raw_expr: &str) -> bool {
  let trimmed = raw_expr.trim();
  let core_expr = trimmed
    .rsplit_once("->")
    .or_else(|| trimmed.rsplit_once('→'))
    .map(|(left, _)| left.trim())
    .unwrap_or(trimmed);
  let Ok(parsed) = parse_operation(core_expr) else {
    return false;
  };
  match &parsed.operation {
    JfxOperation::DeleteFile { path }
    | JfxOperation::CreateDirectory { path }
    | JfxOperation::ModifyConfig { path, .. }
    | JfxOperation::SetPermission { path, .. }
    | JfxOperation::SetPermissions { path, .. } => {
      !references_user_profile(path) && !contains_runtime_variable(path)
    }
    JfxOperation::CopyFile { source, dest } | JfxOperation::MoveFile { source, dest } => {
      !references_user_profile(source)
        && !references_user_profile(dest)
        && !contains_runtime_variable(source)
        && !contains_runtime_variable(dest)
    }
    JfxOperation::BackupFile { path, dest } | JfxOperation::RestoreFile { path, dest } => {
      !references_user_profile(path)
        && !contains_runtime_variable(path)
        && !dest
          .as_deref()
          .is_some_and(|d| references_user_profile(d) || contains_runtime_variable(d))
    }
    _ => false,
  }
}

/// Validate a caller-supplied 1-based `step_indices` slice against a parsed,
/// already-Ed25519-verified [`JfxExecutionPlan`] and return a pure-system
/// sub-plan containing ONLY that exact authorized segment.
///
/// **Anti-cherry-picking invariant:** `step_indices` MUST **exactly equal** a
/// `TransactionSegment::SystemBatch(batch)` computed deterministically from
/// `plan_split_transactions(plan)`. Pure-system packages MUST execute atomically
/// with `step_indices = None` — callers can never isolate individual stop/delete
/// steps or omit `IF` guards / `VERIFY` checks / paired restart steps.
pub fn validate_and_slice_signed_plan(
  plan: &JfxExecutionPlan,
  step_indices: &[usize],
) -> Result<JfxExecutionPlan, String> {
  if step_indices.is_empty() || step_indices.len() > 64 {
    return Err("step_indices must contain between 1 and 64 steps".into());
  }

  let segments = plan_split_transactions(plan).ok_or_else(|| {
    "refusing elevated step slice: package is not a valid split-transaction mixed package (pure-system packages must run atomically with step_indices = None)"
      .to_string()
  })?;

  let matches_exact_batch = segments.iter().any(|seg| match seg {
    TransactionSegment::SystemBatch(batch) => batch.as_slice() == step_indices,
    TransactionSegment::UserLocal(_) => false,
  });
  if !matches_exact_batch {
    return Err(
      "refusing elevated step slice: step_indices does not match an exact SystemBatch segment from the signed package"
        .into(),
    );
  }

  let mut selected = Vec::with_capacity(step_indices.len());
  let mut slice_profile = ElevationProfile {
    admin_steps: 0,
    has_user_profile_paths: false,
    has_elevated_only_native_ops: false,
  };
  for &idx in step_indices {
    let step = &plan.steps[idx - 1];
    classify_operation_expr(&step.op, &mut slice_profile);
    if slice_profile.has_user_profile_paths {
      return Err(format!(
        "refusing elevated step slice: step {idx} is not pure-system"
      ));
    }
    selected.push(step.clone());
  }
  if !slice_profile.is_pure_system_elevatable() {
    return Err("refusing elevated step slice: slice has no system admin steps".into());
  }

  // Only include rollback steps in the elevated slice if every rollback step is
  // itself pure-system and contains no dynamic `$var` or unbalanced IF blocks.
  let mut rb_profile = ElevationProfile {
    admin_steps: 0,
    has_user_profile_paths: false,
    has_elevated_only_native_ops: false,
  };
  let mut rb_depth: isize = 0;
  let mut rb_valid = true;
  for rb in &plan.rollback_steps {
    if contains_runtime_variable(&rb.op) {
      rb_valid = false;
      break;
    }
    let head = rb.op.split_whitespace().next().unwrap_or("");
    if head.eq_ignore_ascii_case("IF") {
      rb_depth += 1;
    } else if head.eq_ignore_ascii_case("END_IF") {
      rb_depth -= 1;
      if rb_depth < 0 {
        rb_valid = false;
        break;
      }
    }
    classify_operation_expr(&rb.op, &mut rb_profile);
    if rb_profile.has_user_profile_paths {
      rb_valid = false;
      break;
    }
  }
  let rollback_steps = if rb_valid && rb_depth == 0 {
    plan.rollback_steps.clone()
  } else {
    Vec::new()
  };

  Ok(JfxExecutionPlan {
    package_id: plan.package_id.clone(),
    pre_flight: Vec::new(),
    steps: selected,
    rollback_steps,
    verify_criteria: Vec::new(),
  })
}

/// Partition a mixed user-profile + system Wire JFX package into ordered
/// [`TransactionSegment`]s so user-profile steps stay in the user session while
/// contiguous pure-system admin steps run in a single helper / elevated batch.
///
/// Fails closed (returns `None`) if:
/// - the package is not mixed;
/// - any step uses `$var` interpolation/capture (`->`);
/// - an `IF..END_IF` block mixes user and system steps or has unbalanced nesting;
/// - more than one `SystemBatch` segment would be produced (prevents splitting a
///   paired stop/restart sequence or dropping persisted undo handles).
pub fn plan_split_transactions(plan: &JfxExecutionPlan) -> Option<Vec<TransactionSegment>> {
  if !plan.pre_flight.is_empty() {
    return None;
  }
  let overall = analyze_elevation_profile(plan);
  if !(overall.has_user_profile_paths
    && (overall.admin_steps >= 1 || overall.has_elevated_only_native_ops))
  {
    return None;
  }
  if plan.steps.len() > 64 {
    return None;
  }
  // Never split across variable capture or `$var` substitution boundaries.
  if plan
    .steps
    .iter()
    .any(|s| contains_runtime_variable(&s.op) || s.op.contains("->") || s.op.contains('→'))
  {
    return None;
  }

  #[derive(Clone, Copy, PartialEq, Eq)]
  enum UnitKind {
    User,
    System,
    Neutral,
  }
  let mut units: Vec<(UnitKind, Vec<usize>)> = Vec::new();
  let mut i = 0usize;
  while i < plan.steps.len() {
    let head = plan.steps[i].op.split_whitespace().next().unwrap_or("");
    let end = if head.eq_ignore_ascii_case("IF") {
      let mut depth = 1usize;
      let mut j = i + 1;
      while j < plan.steps.len() && depth > 0 {
        let h = plan.steps[j].op.split_whitespace().next().unwrap_or("");
        if h.eq_ignore_ascii_case("IF") {
          depth += 1;
        } else if h.eq_ignore_ascii_case("END_IF") {
          depth -= 1;
        }
        j += 1;
      }
      if depth != 0 {
        return None;
      }
      j
    } else if head.eq_ignore_ascii_case("END_IF") {
      return None;
    } else {
      i + 1
    };

    let mut unit_profile = ElevationProfile {
      admin_steps: 0,
      has_user_profile_paths: false,
      has_elevated_only_native_ops: false,
    };
    let mut has_sys_fs_mutation = false;
    let mut indices = Vec::with_capacity(end - i);
    for (pos, step) in plan.steps.iter().enumerate().take(end).skip(i) {
      classify_operation_expr(&step.op, &mut unit_profile);
      if is_system_filesystem_mutation(&step.op) {
        has_sys_fs_mutation = true;
      }
      indices.push(pos + 1);
    }

    let is_sys_unit = unit_profile.admin_steps >= 1
      || unit_profile.has_elevated_only_native_ops
      || has_sys_fs_mutation;
    let kind = if unit_profile.has_user_profile_paths && is_sys_unit {
      // A single atomic IF block mixes user and system steps — cannot split safely.
      return None;
    } else if unit_profile.has_user_profile_paths {
      UnitKind::User
    } else if is_sys_unit {
      UnitKind::System
    } else {
      UnitKind::Neutral
    };

    units.push((kind, indices));
    i = end;
  }

  let mut segments: Vec<TransactionSegment> = Vec::new();
  for (kind, mut indices) in units {
    match kind {
      UnitKind::User => match segments.last_mut() {
        Some(TransactionSegment::UserLocal(existing)) => existing.append(&mut indices),
        _ => segments.push(TransactionSegment::UserLocal(indices)),
      },
      UnitKind::System => match segments.last_mut() {
        Some(TransactionSegment::SystemBatch(existing)) => existing.append(&mut indices),
        _ => segments.push(TransactionSegment::SystemBatch(indices)),
      },
      UnitKind::Neutral => match segments.last_mut() {
        Some(TransactionSegment::UserLocal(existing)) => existing.append(&mut indices),
        Some(TransactionSegment::SystemBatch(existing)) => existing.append(&mut indices),
        None => segments.push(TransactionSegment::UserLocal(indices)),
      },
    }
  }

  let user_count = segments
    .iter()
    .filter(|s| matches!(s, TransactionSegment::UserLocal(_)))
    .count();
  let sys_batches: Vec<&Vec<usize>> = segments
    .iter()
    .filter_map(|s| match s {
      TransactionSegment::SystemBatch(b) => Some(b),
      TransactionSegment::UserLocal(_) => None,
    })
    .collect();

  // Require at least one UserLocal segment and EXACTLY one contiguous SystemBatch
  // containing >= 1 true admin/elevated step (so paired stop/start service ops
  // stay atomic in one system batch and manual Undo never drops a second system handle).
  if user_count == 0 || sys_batches.len() != 1 {
    return None;
  }
  let mut sys_check = ElevationProfile {
    admin_steps: 0,
    has_user_profile_paths: false,
    has_elevated_only_native_ops: false,
  };
  for &idx in sys_batches[0] {
    classify_operation_expr(&plan.steps[idx - 1].op, &mut sys_check);
  }
  if !sys_check.is_pure_system_elevatable() {
    return None;
  }
  Some(segments)
}
