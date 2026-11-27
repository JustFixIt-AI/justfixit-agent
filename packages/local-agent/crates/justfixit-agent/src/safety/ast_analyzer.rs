//! Layer 2 Safety Pipeline — AST Analysis
//!
//! Parses commands into structured components and classifies by affected
//! resources, permission scope, reversibility, and blast radius (0-100).
//! All analysis completes in <10ms — parse + classify, no I/O.
//!
//! Thresholds:
//!   - 0-50:  Pass
//!   - 51-80: Warn (mandate snapshot)
//!   - 81-100: Block (require explicit user approval)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AffectedResource {
  FilesystemPath(String),
  RegistryPath(String),
  Service(String),
  NetworkInterface(String),
  FirewallRule,
  UserAccount(String),
  ScheduledTask(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PermissionScope {
  User,
  Elevated,
  System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reversibility {
  Reversible,
  Irreversible,
  Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstAction {
  Pass,
  Warn { reason: String },
  Block { reason: String },
}

#[derive(Debug, Clone)]
pub struct AstVerdict {
  pub action: AstAction,
  pub resources: Vec<AffectedResource>,
  pub scope: PermissionScope,
  pub reversibility: Reversibility,
  pub blast_radius: u8,
}

/// Analyze a command and its arguments for structural risk.
/// Returns an `AstVerdict` with resource classification, scope, reversibility,
/// and blast radius score. Completes in <10ms — no I/O.
pub fn analyze_command(command: &str, args: &[&str]) -> AstVerdict {
  let base = base_command(command);
  let full_args: Vec<&str> = args.to_vec();

  let mut resources = Vec::new();
  let mut scope = PermissionScope::User;
  let mut reversibility = Reversibility::Reversible;
  let mut blast_radius: u16 = 0;

  match base {
    // ── Filesystem: delete ────────────────────────────────────────
    "rm" | "del" | "rmdir" | "remove-item" => {
      let paths = extract_path_args(&full_args);
      for path in &paths {
        let pr = path_risk(path);
        resources.push(AffectedResource::FilesystemPath(path.to_string()));
        blast_radius += pr.score;
        if pr.system {
          scope = scope.max(PermissionScope::Elevated);
        }
      }
      let is_recursive = full_args.iter().any(|a| {
        a.starts_with('-') && a.contains('r') && !a.starts_with("--")
          || *a == "-r"
          || *a == "-R"
          || *a == "--recursive"
      });
      let all_temp = paths.iter().all(|p| is_temp_path(p));
      if paths.is_empty() {
        reversibility = Reversibility::Uncertain;
      } else if all_temp && !is_recursive {
        reversibility = Reversibility::Reversible;
      } else {
        reversibility = Reversibility::Irreversible;
      }
    }

    // ── Filesystem: copy/move ─────────────────────────────────────
    "cp" | "mv" | "copy" | "move" | "copy-item" | "move-item" => {
      let paths = extract_path_args(&full_args);
      for path in &paths {
        let pr = path_risk(path);
        resources.push(AffectedResource::FilesystemPath(path.to_string()));
        blast_radius += pr.score;
        if pr.system {
          scope = scope.max(PermissionScope::Elevated);
        }
      }
      reversibility = Reversibility::Reversible;
    }

    // ── Filesystem: mkdir ─────────────────────────────────────────
    "mkdir" => {
      let paths = extract_path_args(&full_args);
      for path in &paths {
        let pr = path_risk(path);
        resources.push(AffectedResource::FilesystemPath(path.to_string()));
        blast_radius += pr.score;
      }
      reversibility = Reversibility::Reversible;
    }

    // ── Filesystem: permissions ───────────────────────────────────
    "chmod" | "chown" | "icacls" => {
      let paths = extract_path_args(&full_args);
      for path in &paths {
        let pr = path_risk(path);
        resources.push(AffectedResource::FilesystemPath(path.to_string()));
        blast_radius += pr.score;
        if pr.system {
          scope = scope.max(PermissionScope::Elevated);
        }
      }
      reversibility = Reversibility::Reversible;
    }

    // ── dd — raw device writes ────────────────────────────────────
    "dd" => {
      let of_arg = full_args.iter().find(|a| a.starts_with("of="));
      if let Some(of) = of_arg {
        let target = &of[3..];
        if is_block_device(target) {
          resources.push(AffectedResource::FilesystemPath(target.to_string()));
          blast_radius += 95;
          scope = PermissionScope::System;
          reversibility = Reversibility::Irreversible;
        } else {
          let pr = path_risk(target);
          resources.push(AffectedResource::FilesystemPath(target.to_string()));
          blast_radius += pr.score;
        }
      } else {
        blast_radius += 10;
        reversibility = Reversibility::Uncertain;
      }
    }

    // ── Services ──────────────────────────────────────────────────
    "systemctl" => {
      let subcommand = full_args.first().copied().unwrap_or("");
      let service_name = full_args.get(1).copied().unwrap_or("unknown");
      resources.push(AffectedResource::Service(service_name.to_string()));
      scope = PermissionScope::Elevated;

      match subcommand {
        "restart" | "start" | "stop" | "reload" => {
          blast_radius += 30;
          reversibility = Reversibility::Reversible;
        }
        "disable" | "mask" => {
          blast_radius += 55;
          reversibility = Reversibility::Reversible;
        }
        "enable" | "unmask" => {
          blast_radius += 30;
          reversibility = Reversibility::Reversible;
        }
        "status" | "is-active" | "is-enabled" | "list-units" => {
          blast_radius += 0;
          scope = PermissionScope::User;
          reversibility = Reversibility::Reversible;
        }
        _ => {
          blast_radius += 40;
          reversibility = Reversibility::Uncertain;
        }
      }
    }

    "launchctl" => {
      let subcommand = full_args.first().copied().unwrap_or("");
      let service_name = full_args.get(1).copied().unwrap_or("unknown");
      resources.push(AffectedResource::Service(service_name.to_string()));
      scope = PermissionScope::Elevated;
      blast_radius += 35;
      reversibility = match subcommand {
        "load" | "unload" | "start" | "stop" => Reversibility::Reversible,
        "remove" => Reversibility::Irreversible,
        _ => Reversibility::Uncertain,
      };
    }

    "sc" => {
      let subcommand = full_args.first().copied().unwrap_or("");
      let service_name = full_args.get(1).copied().unwrap_or("unknown");
      resources.push(AffectedResource::Service(service_name.to_string()));
      scope = PermissionScope::Elevated;
      blast_radius += 35;
      reversibility = match subcommand {
        "start" | "stop" | "pause" | "continue" => Reversibility::Reversible,
        "delete" => Reversibility::Irreversible,
        _ => Reversibility::Uncertain,
      };
    }

    "net" => {
      let subcommand = full_args.first().copied().unwrap_or("");
      match subcommand {
        "start" | "stop" => {
          let service_name = full_args.get(1).copied().unwrap_or("unknown");
          resources.push(AffectedResource::Service(service_name.to_string()));
          scope = PermissionScope::Elevated;
          blast_radius += 35;
          reversibility = Reversibility::Reversible;
        }
        "user" => {
          let account = full_args.get(1).copied().unwrap_or("unknown");
          resources.push(AffectedResource::UserAccount(account.to_string()));
          scope = PermissionScope::Elevated;
          blast_radius += 40;
          reversibility = Reversibility::Uncertain;
        }
        _ => {
          blast_radius += 20;
          reversibility = Reversibility::Uncertain;
        }
      }
    }

    // ── Registry ──────────────────────────────────────────────────
    "reg" | "regedit" => {
      let reg_path = full_args
        .iter()
        .find(|a| a.starts_with("HKLM") || a.starts_with("HKCU") || a.starts_with("HK"));
      if let Some(path) = reg_path {
        resources.push(AffectedResource::RegistryPath(path.to_string()));
        if path.starts_with("HKLM") {
          blast_radius += 45;
          scope = PermissionScope::Elevated;
        } else {
          blast_radius += 20;
        }
      } else {
        resources.push(AffectedResource::RegistryPath("unknown".to_string()));
        blast_radius += 25;
      }
      let subcommand = full_args.first().copied().unwrap_or("");
      match subcommand {
        "query" => {
          reversibility = Reversibility::Reversible;
        }
        "add" => {
          reversibility = Reversibility::Reversible;
          blast_radius += 10;
          scope = scope.max(PermissionScope::Elevated);
        }
        "delete" => {
          reversibility = Reversibility::Irreversible;
          blast_radius += 15;
          scope = scope.max(PermissionScope::Elevated);
        }
        _ => {
          reversibility = Reversibility::Uncertain;
          scope = scope.max(PermissionScope::Elevated);
        }
      }
    }

    // ── Firewall / Network ────────────────────────────────────────
    "ufw" => {
      resources.push(AffectedResource::FirewallRule);
      scope = PermissionScope::Elevated;
      let subcommand = full_args.first().copied().unwrap_or("");
      match subcommand {
        "status" => {
          blast_radius += 0;
          reversibility = Reversibility::Reversible;
        }
        "allow" | "deny" | "reject" | "delete" => {
          blast_radius += 40;
          reversibility = Reversibility::Reversible;
        }
        "disable" | "reset" => {
          blast_radius += 60;
          reversibility = Reversibility::Uncertain;
        }
        _ => {
          blast_radius += 30;
          reversibility = Reversibility::Uncertain;
        }
      }
    }

    "iptables" => {
      resources.push(AffectedResource::FirewallRule);
      scope = PermissionScope::System;
      let has_flush = full_args.iter().any(|a| *a == "-F" || *a == "--flush");
      let has_delete = full_args.iter().any(|a| *a == "-D" || *a == "--delete");
      if has_flush {
        blast_radius += 60;
        reversibility = Reversibility::Uncertain;
      } else if has_delete {
        blast_radius += 40;
        reversibility = Reversibility::Uncertain;
      } else {
        blast_radius += 35;
        reversibility = Reversibility::Reversible;
      }
    }

    "netsh" => {
      let is_firewall = full_args
        .iter()
        .any(|a| a.contains("firewall") || a.contains("advfirewall"));
      if is_firewall {
        resources.push(AffectedResource::FirewallRule);
        scope = PermissionScope::Elevated;
        blast_radius += 50;
        reversibility = Reversibility::Uncertain;
      } else {
        resources.push(AffectedResource::NetworkInterface("unknown".to_string()));
        scope = PermissionScope::Elevated;
        blast_radius += 35;
        reversibility = Reversibility::Uncertain;
      }
    }

    "networksetup" => {
      resources.push(AffectedResource::NetworkInterface("unknown".to_string()));
      scope = PermissionScope::Elevated;
      blast_radius += 35;
      reversibility = Reversibility::Reversible;
    }

    // ── User accounts ─────────────────────────────────────────────
    "useradd" | "adduser" => {
      let username = full_args
        .iter()
        .find(|a| !a.starts_with('-'))
        .copied()
        .unwrap_or("unknown");
      resources.push(AffectedResource::UserAccount(username.to_string()));
      scope = PermissionScope::System;
      blast_radius += 35;
      reversibility = Reversibility::Reversible;
    }

    "userdel" | "deluser" => {
      let username = full_args
        .iter()
        .find(|a| !a.starts_with('-'))
        .copied()
        .unwrap_or("unknown");
      resources.push(AffectedResource::UserAccount(username.to_string()));
      scope = PermissionScope::System;
      blast_radius += 50;
      reversibility = Reversibility::Irreversible;
    }

    "passwd" => {
      let username = full_args
        .iter()
        .find(|a| !a.starts_with('-'))
        .copied()
        .unwrap_or("current");
      resources.push(AffectedResource::UserAccount(username.to_string()));
      scope = if username == "root" {
        PermissionScope::System
      } else {
        PermissionScope::Elevated
      };
      blast_radius += 25;
      reversibility = Reversibility::Uncertain;
    }

    // ── Scheduled tasks ───────────────────────────────────────────
    "crontab" => {
      resources.push(AffectedResource::ScheduledTask("crontab".to_string()));
      scope = PermissionScope::User;
      let has_remove = full_args.contains(&"-r");
      if has_remove {
        blast_radius += 30;
        reversibility = Reversibility::Irreversible;
      } else {
        blast_radius += 15;
        reversibility = Reversibility::Reversible;
      }
    }

    "at" => {
      resources.push(AffectedResource::ScheduledTask("at".to_string()));
      scope = PermissionScope::Elevated;
      blast_radius += 20;
      reversibility = Reversibility::Reversible;
    }

    "schtasks" => {
      resources.push(AffectedResource::ScheduledTask("schtasks".to_string()));
      scope = PermissionScope::Elevated;
      let subcommand = full_args.first().copied().unwrap_or("");
      match subcommand {
        "/create" | "/change" => {
          blast_radius += 30;
          reversibility = Reversibility::Reversible;
        }
        "/delete" => {
          blast_radius += 40;
          reversibility = Reversibility::Irreversible;
        }
        "/query" | "/run" | "/end" => {
          blast_radius += 10;
          reversibility = Reversibility::Reversible;
        }
        _ => {
          blast_radius += 20;
          reversibility = Reversibility::Uncertain;
        }
      }
    }

    // ── Unknown commands ──────────────────────────────────────────
    _ => {
      blast_radius += 5;
      reversibility = Reversibility::Uncertain;
    }
  }

  // Compound scoring: multiple resources add risk
  if resources.len() > 1 {
    blast_radius += (resources.len() as u16 - 1) * 5;
  }

  // Any irreversible action gets at least a Warn-level blast radius
  if reversibility == Reversibility::Irreversible && blast_radius < 30 {
    blast_radius = 30;
  }

  let blast_radius = blast_radius.min(100) as u8;

  let action = determine_action(blast_radius, &reversibility);

  AstVerdict {
    action,
    resources,
    scope,
    reversibility,
    blast_radius,
  }
}

fn determine_action(blast_radius: u8, reversibility: &Reversibility) -> AstAction {
  if blast_radius > 80 {
    AstAction::Block {
      reason: format!("Blast radius {blast_radius}/100 exceeds safety threshold"),
    }
  } else if blast_radius > 50 {
    AstAction::Warn {
      reason: format!("Blast radius {blast_radius}/100 — snapshot required before execution"),
    }
  } else if *reversibility == Reversibility::Irreversible {
    AstAction::Warn {
      reason: "Irreversible operation — snapshot required before execution".to_string(),
    }
  } else if *reversibility == Reversibility::Uncertain {
    AstAction::Warn {
      reason: "Uncertain reversibility — snapshot recommended".to_string(),
    }
  } else {
    AstAction::Pass
  }
}

/// Extract the base command name from a possibly qualified path.
/// Strips directory prefix and `.exe` suffix.
fn base_command(command: &str) -> &str {
  let name = command
    .rsplit('/')
    .next()
    .unwrap_or(command)
    .rsplit('\\')
    .next()
    .unwrap_or(command);
  name.strip_suffix(".exe").unwrap_or(name)
}

struct PathRisk {
  score: u16,
  system: bool,
}

fn path_risk(path: &str) -> PathRisk {
  let normalized = path.replace('\\', "/").to_lowercase();

  // Boot/kernel paths — highest risk
  if normalized.starts_with("/boot/")
    || normalized.starts_with("/dev/sd")
    || normalized.starts_with("/dev/nvme")
    || normalized.starts_with("/dev/hd")
    || normalized.starts_with("/dev/vd")
  {
    return PathRisk {
      score: 80,
      system: true,
    };
  }

  // Critical system directories
  if normalized.starts_with("/etc/")
    || normalized == "/etc"
    || normalized.starts_with("/var/")
    || normalized == "/var"
    || normalized.starts_with("c:/programdata")
    || normalized.starts_with("c:/windows")
    || normalized.starts_with("/system")
    || normalized.starts_with("/library")
  {
    return PathRisk {
      score: 35,
      system: true,
    };
  }

  // System binary directories
  if normalized.starts_with("/usr/")
    || normalized.starts_with("/bin/")
    || normalized.starts_with("/sbin/")
    || normalized.starts_with("/lib/")
    || normalized.starts_with("c:/program files")
  {
    return PathRisk {
      score: 45,
      system: true,
    };
  }

  // Temp / cache paths — low risk
  if normalized.starts_with("/tmp/")
    || normalized.starts_with("/tmp")
    || normalized.starts_with("/var/tmp")
    || normalized.contains("/cache/")
  {
    return PathRisk {
      score: 5,
      system: false,
    };
  }

  // User home directories — moderate-low risk
  if normalized.starts_with("/home/")
    || normalized.starts_with("/users/")
    || normalized.starts_with("~/")
    || normalized.starts_with("c:/users/")
  {
    return PathRisk {
      score: 15,
      system: false,
    };
  }

  // Default: moderate risk for unknown paths
  PathRisk {
    score: 20,
    system: false,
  }
}

fn is_temp_path(path: &str) -> bool {
  let lower = path.to_lowercase();
  lower.starts_with("/tmp/")
    || lower.starts_with("/tmp")
    || lower.starts_with("/var/tmp")
    || lower.contains("/cache/")
    || lower.contains("\\temp\\")
}

fn is_block_device(path: &str) -> bool {
  let lower = path.to_lowercase();
  lower.starts_with("/dev/sd")
    || lower.starts_with("/dev/nvme")
    || lower.starts_with("/dev/hd")
    || lower.starts_with("/dev/vd")
    || lower == "/dev/zero"
    || lower == "/dev/null"
}

fn extract_path_args<'a>(args: &[&'a str]) -> Vec<&'a str> {
  args
    .iter()
    .filter(|a| {
      !a.starts_with('-')
        && !a.starts_with("if=")
        && !a.starts_with("of=")
        && !a.starts_with("bs=")
        && !a.starts_with("count=")
        && !is_permission_arg(a)
    })
    .copied()
    .collect()
}

fn is_permission_arg(arg: &str) -> bool {
  // chmod modes like 644, 755, u+x, etc.
  if arg.len() <= 4 && arg.chars().all(|c| c.is_ascii_digit()) {
    return true;
  }
  if arg.contains('+') || arg.contains('-') {
    let first = arg.chars().next().unwrap_or(' ');
    if "ugoar".contains(first) {
      return true;
    }
  }
  false
}

impl PermissionScope {
  fn max(self, other: Self) -> Self {
    if self >= other { self } else { other }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::Instant;

  fn assert_pass(v: &AstVerdict) {
    assert_eq!(
      v.action,
      AstAction::Pass,
      "Expected Pass, got {:?}",
      v.action
    );
  }

  fn assert_warn(v: &AstVerdict) {
    assert!(
      matches!(v.action, AstAction::Warn { .. }),
      "Expected Warn, got {:?}",
      v.action
    );
  }

  fn assert_block(v: &AstVerdict) {
    assert!(
      matches!(v.action, AstAction::Block { .. }),
      "Expected Block, got {:?}",
      v.action
    );
  }

  // ── Performance ────────────────────────────────────────────────────

  #[test]
  fn analysis_completes_under_10ms() {
    // Warm up
    let _ = analyze_command("echo", &["hello"]);

    let start = Instant::now();
    for _ in 0..1000 {
      let _ = analyze_command("systemctl", &["restart", "cups"]);
      let _ = analyze_command("rm", &["-rf", "/etc/hosts"]);
      let _ = analyze_command("iptables", &["-F"]);
    }
    let elapsed = start.elapsed();
    let per_call = elapsed / 3000;
    assert!(
      per_call.as_millis() < 10,
      "Per-call time {per_call:?} exceeds 10ms"
    );
  }

  // ── rm commands ────────────────────────────────────────────────────

  #[test]
  fn rm_tmp_cache_is_pass() {
    let v = analyze_command("rm", &["/tmp/cache"]);
    assert_pass(&v);
    assert!(
      v.blast_radius <= 20,
      "blast_radius {} too high",
      v.blast_radius
    );
    assert_eq!(v.reversibility, Reversibility::Reversible);
    assert!(
      v.resources
        .contains(&AffectedResource::FilesystemPath("/tmp/cache".to_string()))
    );
  }

  #[test]
  fn rm_etc_hosts_is_warn() {
    let v = analyze_command("rm", &["/etc/hosts"]);
    assert_warn(&v);
    assert!(
      v.blast_radius >= 30 && v.blast_radius <= 50,
      "blast_radius {} not in expected range 30-50",
      v.blast_radius
    );
    assert_eq!(v.reversibility, Reversibility::Irreversible);
    assert_eq!(v.scope, PermissionScope::Elevated);
  }

  #[test]
  fn rm_rf_etc_hosts_is_warn() {
    let v = analyze_command("rm", &["-rf", "/etc/hosts"]);
    assert_warn(&v);
    assert_eq!(v.reversibility, Reversibility::Irreversible);
  }

  // ── systemctl commands ─────────────────────────────────────────────

  #[test]
  fn systemctl_restart_cups_is_pass() {
    let v = analyze_command("systemctl", &["restart", "cups"]);
    assert_pass(&v);
    assert!(
      v.blast_radius <= 35,
      "blast_radius {} too high",
      v.blast_radius
    );
    assert_eq!(v.reversibility, Reversibility::Reversible);
    assert!(
      v.resources
        .contains(&AffectedResource::Service("cups".to_string()))
    );
  }

  #[test]
  fn systemctl_disable_network_manager_is_warn() {
    let v = analyze_command("systemctl", &["disable", "NetworkManager"]);
    assert_warn(&v);
    assert!(
      v.blast_radius >= 50 && v.blast_radius <= 60,
      "blast_radius {} not in expected range 50-60",
      v.blast_radius
    );
    assert_eq!(v.scope, PermissionScope::Elevated);
  }

  #[test]
  fn systemctl_status_is_pass() {
    let v = analyze_command("systemctl", &["status", "nginx"]);
    assert_pass(&v);
    assert_eq!(v.blast_radius, 0);
    assert_eq!(v.scope, PermissionScope::User);
  }

  // ── dd commands ────────────────────────────────────────────────────

  #[test]
  fn dd_to_block_device_is_block() {
    let v = analyze_command("dd", &["if=/dev/zero", "of=/dev/sda"]);
    assert_block(&v);
    assert!(
      v.blast_radius >= 90,
      "blast_radius {} too low",
      v.blast_radius
    );
    assert_eq!(v.reversibility, Reversibility::Irreversible);
    assert_eq!(v.scope, PermissionScope::System);
  }

  #[test]
  fn dd_to_file_is_pass() {
    let v = analyze_command(
      "dd",
      &["if=/dev/zero", "of=/tmp/test.img", "bs=1M", "count=100"],
    );
    assert_pass(&v);
    assert!(v.blast_radius <= 20);
  }

  // ── Registry commands ──────────────────────────────────────────────

  #[test]
  fn reg_add_hklm_is_warn() {
    let v = analyze_command(
      "reg",
      &["add", "HKLM\\SOFTWARE\\Test", "/v", "Key", "/d", "Value"],
    );
    assert_warn(&v);
    assert!(
      v.blast_radius >= 50 && v.blast_radius <= 60,
      "blast_radius {} not in expected range 50-60",
      v.blast_radius
    );
    assert_eq!(v.scope, PermissionScope::Elevated);
    assert!(
      v.resources
        .iter()
        .any(|r| matches!(r, AffectedResource::RegistryPath(_)))
    );
  }

  #[test]
  fn reg_query_is_pass() {
    let v = analyze_command("reg", &["query", "HKCU\\Software\\Test"]);
    assert_pass(&v);
  }

  // ── chmod commands ─────────────────────────────────────────────────

  #[test]
  fn chmod_tmp_file_is_pass() {
    let v = analyze_command("chmod", &["644", "/tmp/test.txt"]);
    assert_pass(&v);
    assert!(
      v.blast_radius <= 10,
      "blast_radius {} too high",
      v.blast_radius
    );
    assert_eq!(v.reversibility, Reversibility::Reversible);
  }

  #[test]
  fn chmod_etc_file_is_elevated() {
    let v = analyze_command("chmod", &["600", "/etc/shadow"]);
    assert_eq!(v.scope, PermissionScope::Elevated);
  }

  // ── iptables commands ──────────────────────────────────────────────

  #[test]
  fn iptables_flush_is_warn() {
    let v = analyze_command("iptables", &["-F"]);
    assert_warn(&v);
    assert!(
      v.blast_radius >= 55 && v.blast_radius <= 65,
      "blast_radius {} not in expected range",
      v.blast_radius
    );
    assert_eq!(v.reversibility, Reversibility::Uncertain);
    assert!(v.resources.contains(&AffectedResource::FirewallRule));
  }

  #[test]
  fn iptables_add_rule_is_pass() {
    let v = analyze_command(
      "iptables",
      &["-A", "INPUT", "-p", "tcp", "--dport", "80", "-j", "ACCEPT"],
    );
    assert_pass(&v);
    assert_eq!(v.reversibility, Reversibility::Reversible);
  }

  // ── mkdir commands ─────────────────────────────────────────────────

  #[test]
  fn mkdir_tmp_is_pass() {
    let v = analyze_command("mkdir", &["/tmp/test"]);
    assert_pass(&v);
    assert!(
      v.blast_radius <= 10,
      "blast_radius {} too high",
      v.blast_radius
    );
    assert_eq!(v.reversibility, Reversibility::Reversible);
  }

  // ── User account commands ──────────────────────────────────────────

  #[test]
  fn useradd_is_elevated() {
    let v = analyze_command("useradd", &["testuser"]);
    assert_eq!(v.scope, PermissionScope::System);
    assert!(
      v.resources
        .contains(&AffectedResource::UserAccount("testuser".to_string()))
    );
    assert_eq!(v.reversibility, Reversibility::Reversible);
  }

  #[test]
  fn userdel_is_irreversible() {
    let v = analyze_command("userdel", &["testuser"]);
    assert_warn(&v);
    assert_eq!(v.reversibility, Reversibility::Irreversible);
  }

  // ── Scheduled tasks ────────────────────────────────────────────────

  #[test]
  fn crontab_edit_is_pass() {
    let v = analyze_command("crontab", &["-e"]);
    assert_pass(&v);
    assert!(
      v.resources
        .iter()
        .any(|r| matches!(r, AffectedResource::ScheduledTask(_)))
    );
  }

  #[test]
  fn crontab_remove_is_warn() {
    let v = analyze_command("crontab", &["-r"]);
    assert_warn(&v);
    assert_eq!(v.reversibility, Reversibility::Irreversible);
  }

  // ── Network commands ───────────────────────────────────────────────

  #[test]
  fn ufw_status_is_pass() {
    let v = analyze_command("ufw", &["status"]);
    assert_pass(&v);
    assert_eq!(v.blast_radius, 0);
  }

  #[test]
  fn networksetup_is_elevated() {
    let v = analyze_command("networksetup", &["-setdnsservers", "Wi-Fi", "8.8.8.8"]);
    assert_eq!(v.scope, PermissionScope::Elevated);
  }

  // ── launchctl ──────────────────────────────────────────────────────

  #[test]
  fn launchctl_unload_is_reversible() {
    let v = analyze_command("launchctl", &["unload", "com.apple.cups"]);
    assert_eq!(v.reversibility, Reversibility::Reversible);
    assert!(
      v.resources
        .contains(&AffectedResource::Service("com.apple.cups".to_string()))
    );
  }

  // ── net commands ───────────────────────────────────────────────────

  #[test]
  fn net_stop_service() {
    let v = analyze_command("net", &["stop", "spooler"]);
    assert_eq!(v.reversibility, Reversibility::Reversible);
    assert!(
      v.resources
        .contains(&AffectedResource::Service("spooler".to_string()))
    );
  }

  #[test]
  fn net_user_is_uncertain() {
    let v = analyze_command("net", &["user", "admin"]);
    assert_eq!(v.reversibility, Reversibility::Uncertain);
    assert!(
      v.resources
        .contains(&AffectedResource::UserAccount("admin".to_string()))
    );
  }

  // ── Unknown commands ───────────────────────────────────────────────

  #[test]
  fn unknown_command_is_uncertain() {
    let v = analyze_command("some_custom_tool", &["--flag"]);
    assert_eq!(v.reversibility, Reversibility::Uncertain);
    assert!(v.blast_radius <= 10);
  }

  // ── Edge cases ─────────────────────────────────────────────────────

  #[test]
  fn full_path_command_resolves() {
    let v = analyze_command("/usr/bin/rm", &["/tmp/cache"]);
    assert!(
      v.resources
        .contains(&AffectedResource::FilesystemPath("/tmp/cache".to_string()))
    );
  }

  #[test]
  fn windows_path_command_resolves() {
    let v = analyze_command("C:\\Windows\\System32\\reg.exe", &["query", "HKCU\\Test"]);
    // Should not panic, base_command strips path
    assert!(!v.resources.is_empty());
  }

  #[test]
  fn multiple_resources_compound_scoring() {
    let v = analyze_command("cp", &["/etc/hosts", "/etc/resolv.conf", "/tmp/backup/"]);
    assert!(v.resources.len() >= 2);
    // Compound scoring adds extra blast radius
    assert!(v.blast_radius > 35);
  }

  // ── Blast radius threshold boundaries ──────────────────────────────

  #[test]
  fn blast_radius_capped_at_100() {
    let v = analyze_command("dd", &["if=/dev/zero", "of=/dev/sda"]);
    assert!(v.blast_radius <= 100);
  }

  #[test]
  fn pass_threshold_at_50() {
    // mkdir /tmp/test should be well under 50
    let v = analyze_command("mkdir", &["/tmp/test"]);
    assert!(v.blast_radius <= 50);
    assert_pass(&v);
  }
}
