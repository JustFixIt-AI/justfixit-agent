#!/bin/bash
# macOS uninstall script for the JustFixIt Privileged Helper LaunchDaemon
# (`ai.justfixit.helper`).
#
# Responsibility:
#   Idempotently stops, unloads, and disables `system/ai.justfixit.helper`, then
#   removes the LaunchDaemon plist, privileged helper binary, and Unix socket
#   runtime file/directory without following symlinks.
#
# Usage:
#   sudo ./uninstall-helper.sh [--purge-logs]
#
# Test-only staging overrides (STRICTLY REFUSED when targeting real `/`):
#   JFX_PKG_ROOT              — Isolated absolute non-root staging directory (no `.` or `..`).
#   JFX_LAUNCHCTL_BIN         — Stub `launchctl` binary path (test staging only).
#   JFX_ALLOW_NON_ROOT_TEST=1 — Permitted ONLY when `JFX_PKG_ROOT` is NOT `/`.
#
# Exit codes:
#   0 — Helper cleanly unloaded and removed (idempotent if already absent).
#   1 — Validation, permission, unknown flag, or symlink error (fail-closed).

set -euo pipefail
umask 022

export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

readonly LABEL="ai.justfixit.helper"

PKG_ROOT="${JFX_PKG_ROOT:-/}"
ALLOW_NON_ROOT_TEST="${JFX_ALLOW_NON_ROOT_TEST:-0}"
ROOT_PREFIX=""
LAUNCHCTL_BIN="/bin/launchctl"
PURGE_LOGS=0

die() {
  echo "justfixit-uninstall: ERROR: $*" >&2
  exit 1
}

validate_root() {
  local root="$1"
  [[ "$root" == /* ]] || die "JFX_PKG_ROOT must be an absolute path: $root"
  case "/$root/" in
    *"/../"*|*"/./"*) die "JFX_PKG_ROOT must not contain '.' or '..' segments: $root" ;;
  esac
}

normalize_root_prefix() {
  local root="$1"
  while [[ "$root" != "/" && "$root" == */ ]]; do
    root="${root%/}"
  done
  if [[ "$root" == "/" ]]; then
    printf '%s' ""
  else
    printf '%s' "$root"
  fi
}

refuse_symlink_ancestors() {
  local path="$1"
  local cur
  cur="$(dirname "$path")"
  while [[ -n "$cur" && "$cur" != "/" && "$cur" != "$ROOT_PREFIX" ]]; do
    if [[ -L "$cur" ]]; then
      die "refusing symlink ancestor at '$cur'"
    fi
    cur="$(dirname "$cur")"
  done
}

# Match `postinstall` and macOS `/var -> private/var` OS symlink handling while
# failing closed on any hostile `var -> <other>` symlink.
resolve_run_dir() {
  local var_path="${ROOT_PREFIX}/var"
  local private_var="${ROOT_PREFIX}/private/var"
  if [[ -L "$var_path" ]]; then
    local target
    target="$(readlink "$var_path")"
    if [[ "$target" == "private/var" && -d "$private_var" && ! -L "$private_var" ]]; then
      printf '%s' "${private_var}/run/justfixit"
      return 0
    fi
  fi
  printf '%s' "${var_path}/run/justfixit"
}

remove_regular_or_socket() {
  local path="$1"
  refuse_symlink_ancestors "$path"
  if [[ -L "$path" ]]; then
    die "refusing to delete symlink at '$path'"
  fi
  if [[ -d "$path" ]]; then
    die "refusing to remove directory as file at '$path'"
  fi
  if [[ -e "$path" || -S "$path" ]]; then
    rm -f "$path"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --purge-logs)
        PURGE_LOGS=1
        shift
        ;;
      *)
        die "unknown argument: $1"
        ;;
    esac
  done
}

main() {
  parse_args "$@"
  validate_root "$PKG_ROOT"
  ROOT_PREFIX="$(normalize_root_prefix "$PKG_ROOT")"

  if [[ -z "$ROOT_PREFIX" ]]; then
    if [[ -n "${JFX_LAUNCHCTL_BIN:-}" ]]; then
      die "JFX_LAUNCHCTL_BIN override is forbidden when targeting real '/'"
    fi
    [[ "$(id -u)" -eq 0 ]] || die "uninstall-helper.sh must run as root (uid 0)"
    LAUNCHCTL_BIN="/bin/launchctl"
  else
    if [[ "$(id -u)" -ne 0 && "$ALLOW_NON_ROOT_TEST" != "1" ]]; then
      die "uninstall-helper.sh must run as root (uid 0)"
    fi
    LAUNCHCTL_BIN="${JFX_LAUNCHCTL_BIN:-/bin/launchctl}"
  fi

  [[ -x "$LAUNCHCTL_BIN" ]] || die "launchctl binary not executable: $LAUNCHCTL_BIN"

  local helper_dst="${ROOT_PREFIX}/Library/PrivilegedHelperTools/${LABEL}"
  local plist_dst="${ROOT_PREFIX}/Library/LaunchDaemons/${LABEL}.plist"
  local run_dir
  run_dir="$(resolve_run_dir)"
  local sock_path="${run_dir}/helper.sock"
  local log_dir="${ROOT_PREFIX}/Library/Logs/JustFixIt"

  "$LAUNCHCTL_BIN" bootout "system/${LABEL}" >/dev/null 2>&1 || true
  "$LAUNCHCTL_BIN" disable "system/${LABEL}" >/dev/null 2>&1 || true

  remove_regular_or_socket "$plist_dst"
  remove_regular_or_socket "$helper_dst"
  remove_regular_or_socket "$sock_path"

  if [[ -L "$run_dir" ]]; then
    die "refusing symlink at runtime dir '$run_dir'"
  fi
  if [[ -d "$run_dir" ]]; then
    refuse_symlink_ancestors "$run_dir"
    rmdir "$run_dir" 2>/dev/null || true
  fi

  if [[ "$PURGE_LOGS" -eq 1 ]]; then
    if [[ -L "$log_dir" ]]; then
      die "refusing symlink at log dir '$log_dir'"
    fi
    if [[ -d "$log_dir" ]]; then
      refuse_symlink_ancestors "$log_dir"
      remove_regular_or_socket "${log_dir}/helper.log"
      remove_regular_or_socket "${log_dir}/helper.err"
      rmdir "$log_dir" 2>/dev/null || true
    fi
  fi
}

main "$@"
