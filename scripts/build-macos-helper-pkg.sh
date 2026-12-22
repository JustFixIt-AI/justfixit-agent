#!/usr/bin/env bash
# Build and verify the macOS Privileged Helper installer (.pkg) for
# `ai.justfixit.helper` LaunchDaemon.
#
# Responsibility:
#   Stages the compiled `justfixit-agent` binary, LaunchDaemon plist
#   (`packages/local-agent/resources/ai.justfixit.helper.plist`), and
#   `packages/local-agent/resources/macos-pkg/postinstall` script into isolated
#   temporary directories, builds a component `.pkg` via `pkgbuild` and a
#   product archive `.pkg` via `productbuild`, then expands the product archive
#   with `pkgutil --expand-full` and verifies every required artifact, mode,
#   plist syntax, signature (when signed), and `PackageInfo` attribute fail-closed.
#
# Signing & build profile policy (fail-closed):
#   - By default, builds a release binary (`cargo build --release --locked`)
#     and requires `MACOS_INSTALLER_SIGN_IDENTITY` (Developer ID Installer
#     certificate identity), signing both component and product `.pkg` and
#     verifying the product signature via `pkgutil --check-signature`.
#   - Pass `--unsigned` explicitly for local CI / QA staging verification
#     (always builds unsigned even if `MACOS_INSTALLER_SIGN_IDENTITY` is set
#     in the ambient environment).
#   - Pass `--debug` ONLY alongside `--unsigned` to build/stage a debug
#     `justfixit-agent` binary; signed builds NEVER package debug artifacts.
#
# Usage:
#   scripts/build-macos-helper-pkg.sh [--unsigned] [--debug] [--verify-only]
#     [--notarize] [--keychain-profile <name>]
#     [--binary <path>] [--output <path>] [--version <ver>]
#
# Exit codes:
#   0 — Build and `pkgutil --expand-full` verification succeeded.
#   1 — Validation, build, signing, or verification failure (fail-closed).

set -euo pipefail
umask 022

readonly IDENTIFIER="ai.justfixit.helper"
readonly INSTALL_LOCATION="/Applications/JustFixIt.app"
readonly EXPECTED_PROGRAM_PATH="/Library/PrivilegedHelperTools/${IDENTIFIER}"
readonly VERSION_REGEX='^[0-9]+(\.[0-9]+){1,3}(-[0-9A-Za-z._-]+)?$'

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PLIST_SRC="${REPO_ROOT}/packages/local-agent/resources/${IDENTIFIER}.plist"
POSTINSTALL_SRC="${REPO_ROOT}/packages/local-agent/resources/macos-pkg/postinstall"
AGENT_CARGO_TOML="${REPO_ROOT}/packages/local-agent/crates/justfixit-agent/Cargo.toml"

UNSIGNED=0
USE_DEBUG_BUILD=0
VERIFY_ONLY=0
NOTARIZE=0
NOTARY_KEYCHAIN_PROFILE="justfixit-notarytool"
NOTARY_AUTH=()
BINARY_PATH=""
OUTPUT_PATH=""
PKG_VERSION=""
WORK_DIR=""

cleanup() {
  if [[ -n "${WORK_DIR:-}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

die() {
  echo "build-macos-helper-pkg: ERROR: $*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: scripts/build-macos-helper-pkg.sh [OPTIONS]

Options:
  --unsigned         Build an unsigned staging .pkg (required when
                     MACOS_INSTALLER_SIGN_IDENTITY is unset; also ignores
                     any ambient MACOS_INSTALLER_SIGN_IDENTITY).
  --debug            Build/stage a debug justfixit-agent binary instead of
                     release (STRICTLY requires --unsigned).
  --verify-only      Build in a temp directory, run pkgutil --expand-full
                     verification, and discard the temporary .pkg artifact.
  --notarize         Submit the signed product .pkg to Apple notarytool,
                     staple the ticket, validate via stapler, and assess with
                     spctl -a -vv -t install (requires Developer ID Installer
                     signature; uses JFX_NOTARY_KEY_PATH/KEY_ID/ISSUER or
                     --keychain-profile).
  --keychain-profile <name>
                     notarytool keychain profile name (default:
                     justfixit-notarytool) when JFX_NOTARY_KEY_PATH is unset.
  --binary <path>    Path to a prebuilt justfixit-agent binary. If omitted,
                     builds release via `cargo build --release --locked -p justfixit-agent --no-default-features`
                     (or debug when `--unsigned --debug` is explicitly set).
  --output <path>    Destination path for the product archive .pkg
                     (ignored with --verify-only).
  --version <ver>    Override package version (must match strict SemVer/CFBundleVersion
                     allowlist; defaults to Cargo.toml version).
  -h, --help         Show this help text.
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --unsigned)
        UNSIGNED=1
        shift
        ;;
      --debug)
        USE_DEBUG_BUILD=1
        shift
        ;;
      --verify-only)
        VERIFY_ONLY=1
        shift
        ;;
      --notarize)
        NOTARIZE=1
        shift
        ;;
      --keychain-profile)
        [[ $# -ge 2 && -n "$2" ]] || die "--keychain-profile requires a non-empty profile name"
        NOTARY_KEYCHAIN_PROFILE="$2"
        shift 2
        ;;
      --binary)
        [[ $# -ge 2 ]] || die "--binary requires a path argument"
        BINARY_PATH="$2"
        shift 2
        ;;
      --output)
        [[ $# -ge 2 ]] || die "--output requires a path argument"
        OUTPUT_PATH="$2"
        shift 2
        ;;
      --version)
        [[ $# -ge 2 ]] || die "--version requires a version argument"
        PKG_VERSION="$2"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown argument: $1"
        ;;
    esac
  done
}

require_macos_tools() {
  [[ "$(uname -s)" == "Darwin" ]] || die "macOS (Darwin) is required to build and verify .pkg installers"
  for tool in pkgbuild productbuild pkgutil plutil stat cmp bash; do
    command -v "$tool" >/dev/null 2>&1 || die "required macOS tool not found in PATH: $tool"
  done
  if [[ "$NOTARIZE" -eq 1 ]]; then
    for tool in xcrun spctl; do
      command -v "$tool" >/dev/null 2>&1 || die "required notarization tool not found in PATH: $tool"
    done
  fi
}

resolve_notary_auth() {
  if [[ "$NOTARIZE" -eq 0 ]]; then
    return 0
  fi
  if [[ -n "${JFX_NOTARY_KEY_PATH:-}" ]]; then
    [[ ! -L "$JFX_NOTARY_KEY_PATH" && -f "$JFX_NOTARY_KEY_PATH" && -s "$JFX_NOTARY_KEY_PATH" ]] \
      || die "JFX_NOTARY_KEY_PATH is missing, empty, or a symlink: $JFX_NOTARY_KEY_PATH"
    [[ -n "${JFX_NOTARY_KEY_ID:-}" ]] \
      || die "JFX_NOTARY_KEY_ID is required when JFX_NOTARY_KEY_PATH is set"
    [[ -n "${JFX_NOTARY_ISSUER:-}" ]] \
      || die "JFX_NOTARY_ISSUER is required when JFX_NOTARY_KEY_PATH is set"
    NOTARY_AUTH=(--key "$JFX_NOTARY_KEY_PATH" --key-id "$JFX_NOTARY_KEY_ID" --issuer "$JFX_NOTARY_ISSUER")
  else
    [[ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ]] || die "--keychain-profile must not be empty"
    NOTARY_AUTH=(--keychain-profile "$NOTARY_KEYCHAIN_PROFILE")
  fi
}

resolve_and_validate_version() {
  if [[ -z "$PKG_VERSION" && -f "$AGENT_CARGO_TOML" ]]; then
    PKG_VERSION="$(awk -F'"' '/^version[[:space:]]*=/{print $2; exit}' "$AGENT_CARGO_TOML")"
  fi
  if [[ -z "$PKG_VERSION" ]]; then
    PKG_VERSION="0.1.0"
  fi
  if [[ ! "$PKG_VERSION" =~ $VERSION_REGEX ]]; then
    die "invalid --version '${PKG_VERSION}': must match ${VERSION_REGEX}"
  fi
}

resolve_agent_binary() {
  if [[ -n "$BINARY_PATH" ]]; then
    [[ ! -L "$BINARY_PATH" ]] || die "refusing symlinked binary: $BINARY_PATH"
    [[ -f "$BINARY_PATH" && -s "$BINARY_PATH" ]] || die "binary not found or empty: $BINARY_PATH"
    return 0
  fi

  command -v cargo >/dev/null 2>&1 || die "cargo not found and --binary was not provided"

  if [[ "$USE_DEBUG_BUILD" -eq 1 ]]; then
    local debug_bin="${REPO_ROOT}/packages/local-agent/target/debug/justfixit-agent"
    echo "build-macos-helper-pkg: building debug justfixit-agent (--unsigned --debug --no-default-features --locked)..."
    (
      cd "${REPO_ROOT}/packages/local-agent"
      cargo build --locked -p justfixit-agent --no-default-features
    )
    [[ -f "$debug_bin" && ! -L "$debug_bin" && -s "$debug_bin" ]] \
      || die "compiled debug justfixit-agent binary not found at expected path: $debug_bin"
    BINARY_PATH="$debug_bin"
    return 0
  fi

  local release_bin="${REPO_ROOT}/packages/local-agent/target/release/justfixit-agent"
  echo "build-macos-helper-pkg: building release justfixit-agent (--release --no-default-features --locked)..."
  (
    cd "${REPO_ROOT}/packages/local-agent"
    cargo build --release --locked -p justfixit-agent --no-default-features
  )
  [[ -f "$release_bin" && ! -L "$release_bin" && -s "$release_bin" ]] \
    || die "compiled release justfixit-agent binary not found at expected path: $release_bin"
  BINARY_PATH="$release_bin"
}

validate_inputs() {
  [[ ! -L "$PLIST_SRC" && -f "$PLIST_SRC" && -s "$PLIST_SRC" ]] \
    || die "LaunchDaemon plist missing or invalid: $PLIST_SRC"
  [[ ! -L "$POSTINSTALL_SRC" && -f "$POSTINSTALL_SRC" && -s "$POSTINSTALL_SRC" ]] \
    || die "postinstall script missing or invalid: $POSTINSTALL_SRC"

  plutil -lint "$PLIST_SRC" >/dev/null || die "source plist failed plutil -lint: $PLIST_SRC"
  bash -n "$POSTINSTALL_SRC" || die "source postinstall failed bash -n: $POSTINSTALL_SRC"

  if [[ "$USE_DEBUG_BUILD" -eq 1 && "$UNSIGNED" -eq 0 ]]; then
    die "--debug is only permitted alongside --unsigned; signed builds must package a release binary"
  fi

  if [[ "$NOTARIZE" -eq 1 && "$UNSIGNED" -eq 1 ]]; then
    die "--notarize requires a Developer ID signed .pkg (cannot combine with --unsigned)"
  fi

  if [[ "$NOTARIZE" -eq 1 && "$VERIFY_ONLY" -eq 1 ]]; then
    die "--notarize cannot be combined with --verify-only"
  fi

  if [[ "$UNSIGNED" -eq 0 && -z "${MACOS_INSTALLER_SIGN_IDENTITY:-}" ]]; then
    die "MACOS_INSTALLER_SIGN_IDENTITY is not set; set it for signed builds or pass --unsigned for local staging verification"
  fi
}

notarize_pkg() {
  local dest="$1"
  echo "build-macos-helper-pkg: notarizing ${dest}..."
  xcrun notarytool submit "$dest" "${NOTARY_AUTH[@]}" --wait \
    || die "xcrun notarytool submit failed for ${dest}"
  xcrun stapler staple "$dest" \
    || die "xcrun stapler staple failed for ${dest}"
  xcrun stapler validate "$dest" \
    || die "xcrun stapler validate failed for ${dest}"
  local spctl_out
  spctl_out="$(spctl -a -vv -t install "$dest" 2>&1)" \
    || die "spctl -a -vv -t install rejected ${dest}: ${spctl_out}"
  echo "  notarized:   stapled + validated + spctl accepted"
}

verify_expanded_pkg() {
  local product_pkg="$1"
  local expand_dir="$2"
  local staged_binary="$3"

  if [[ "$UNSIGNED" -eq 0 ]]; then
    pkgutil --check-signature "$product_pkg" >/dev/null \
      || die "pkgutil --check-signature failed on signed product archive: $product_pkg"
  fi

  pkgutil --expand-full "$product_pkg" "$expand_dir" \
    || die "pkgutil --expand-full failed on $product_pkg"

  [[ -f "${expand_dir}/Distribution" ]] \
    || die "expanded product archive missing Distribution manifest"

  # Verify the exact expected component package directory exists and no extra
  # unexpected *.pkg directories were bundled into the product archive.
  local expected_comp_dir="${expand_dir}/${IDENTIFIER}-component.pkg"
  [[ -d "$expected_comp_dir" && ! -L "$expected_comp_dir" ]] \
    || die "expected component directory missing: ${expected_comp_dir}"

  local found_pkg_count=0
  for candidate in "${expand_dir}"/*.pkg; do
    if [[ -e "$candidate" ]]; then
      if [[ "$candidate" != "$expected_comp_dir" ]]; then
        die "unexpected extra component package found in expanded archive: $(basename "$candidate")"
      fi
      found_pkg_count=$((found_pkg_count + 1))
    fi
  done
  [[ "$found_pkg_count" -eq 1 ]] \
    || die "expected exactly 1 component package in expanded archive, found ${found_pkg_count}"

  local comp_dir="$expected_comp_dir"

  # 1. Verify postinstall exists, is non-symlink regular file, mode 0755, valid bash.
  local exp_postinstall="${comp_dir}/Scripts/postinstall"
  [[ ! -L "$exp_postinstall" && -f "$exp_postinstall" && -s "$exp_postinstall" ]] \
    || die "expanded package missing Scripts/postinstall"
  local post_mode
  post_mode="$(stat -f '%Lp' "$exp_postinstall")"
  [[ "$post_mode" == "755" ]] \
    || die "expanded postinstall mode expected 755, got ${post_mode}"
  bash -n "$exp_postinstall" || die "expanded postinstall failed bash -n"

  # 2. Verify LaunchDaemon plist in Payload passes plutil -lint and markers.
  local exp_plist="${comp_dir}/Payload/Contents/Resources/${IDENTIFIER}.plist"
  [[ ! -L "$exp_plist" && -f "$exp_plist" && -s "$exp_plist" ]] \
    || die "expanded payload missing Contents/Resources/${IDENTIFIER}.plist"
  plutil -lint "$exp_plist" >/dev/null \
    || die "expanded plist failed plutil -lint"
  grep -Fq "<string>${IDENTIFIER}</string>" "$exp_plist" \
    || die "expanded plist missing Label ${IDENTIFIER}"
  grep -Fq "<string>${EXPECTED_PROGRAM_PATH}</string>" "$exp_plist" \
    || die "expanded plist missing ProgramArguments ${EXPECTED_PROGRAM_PATH}"

  # 3. Verify staged helper payload binary is present, non-empty, executable, and intact.
  local exp_bin="${comp_dir}/Payload/Contents/Helpers/justfixit-agent"
  [[ ! -L "$exp_bin" && -f "$exp_bin" && -s "$exp_bin" ]] \
    || die "expanded payload missing Contents/Helpers/justfixit-agent"
  [[ -x "$exp_bin" ]] \
    || die "expanded payload binary is not executable"
  cmp -s "$staged_binary" "$exp_bin" \
    || die "expanded payload binary differs from staged justfixit-agent binary"

  # 4. Verify PackageInfo declares expected identifier and auth="root".
  local pkg_info="${comp_dir}/PackageInfo"
  [[ ! -L "$pkg_info" && -f "$pkg_info" && -s "$pkg_info" ]] \
    || die "expanded component missing PackageInfo"
  grep -Fq "identifier=\"${IDENTIFIER}\"" "$pkg_info" \
    || die "PackageInfo missing identifier=\"${IDENTIFIER}\""
  grep -Fq 'auth="root"' "$pkg_info" \
    || die "PackageInfo missing auth=\"root\""

  local bin_size
  bin_size="$(stat -f '%z' "$exp_bin")"
  echo "build-macos-helper-pkg: VERIFIED"
  echo "  identifier:  ${IDENTIFIER}"
  echo "  version:     ${PKG_VERSION}"
  echo "  auth:        root"
  echo "  postinstall: mode ${post_mode} (bash -n OK)"
  echo "  plist:       plutil -lint OK (${IDENTIFIER}.plist)"
  echo "  payload:     justfixit-agent (${bin_size} bytes, exact match)"
  if [[ "$UNSIGNED" -eq 1 ]]; then
    echo "  signature:   unsigned staging (--unsigned)"
  else
    echo "  signature:   signed (${MACOS_INSTALLER_SIGN_IDENTITY}; pkgutil --check-signature OK)"
  fi
}

main() {
  parse_args "$@"
  resolve_and_validate_version
  validate_inputs
  resolve_notary_auth
  require_macos_tools
  resolve_agent_binary

  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/justfixit-helper-pkg.XXXXXX")"
  local stage_root="${WORK_DIR}/root"
  local stage_scripts="${WORK_DIR}/scripts"
  local component_pkg="${WORK_DIR}/${IDENTIFIER}-component.pkg"
  local product_pkg="${WORK_DIR}/${IDENTIFIER}-product.pkg"
  local dist_xml="${WORK_DIR}/distribution.xml"
  local expand_dir="${WORK_DIR}/expanded"

  mkdir -p "${stage_root}/Contents/Helpers" "${stage_root}/Contents/Resources" "${stage_scripts}"

  install -m 0755 "$BINARY_PATH" "${stage_root}/Contents/Helpers/justfixit-agent"
  install -m 0644 "$PLIST_SRC" "${stage_root}/Contents/Resources/${IDENTIFIER}.plist"
  install -m 0755 "$POSTINSTALL_SRC" "${stage_scripts}/postinstall"

  local pkgbuild_args=(
    --root "$stage_root"
    --scripts "$stage_scripts"
    --identifier "$IDENTIFIER"
    --version "$PKG_VERSION"
    --install-location "$INSTALL_LOCATION"
    --ownership recommended
  )
  if [[ "$UNSIGNED" -eq 0 ]]; then
    pkgbuild_args+=(--sign "$MACOS_INSTALLER_SIGN_IDENTITY")
  fi

  pkgbuild "${pkgbuild_args[@]}" "$component_pkg" >/dev/null

  cat >"$dist_xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>JustFixIt Privileged Helper</title>
  <options customize="never" require-scripts="false" rootVolumeOnly="true" hostArchitectures="arm64,x86_64"/>
  <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
  <choices-outline>
    <line choice="${IDENTIFIER}"/>
  </choices-outline>
  <choice id="${IDENTIFIER}" title="JustFixIt Privileged Helper">
    <pkg-ref id="${IDENTIFIER}"/>
  </choice>
  <pkg-ref id="${IDENTIFIER}" version="${PKG_VERSION}" auth="root">${IDENTIFIER}-component.pkg</pkg-ref>
</installer-gui-script>
EOF

  local productbuild_args=(
    --distribution "$dist_xml"
    --package-path "$WORK_DIR"
  )
  if [[ "$UNSIGNED" -eq 0 ]]; then
    productbuild_args+=(--sign "$MACOS_INSTALLER_SIGN_IDENTITY")
  fi

  productbuild "${productbuild_args[@]}" "$product_pkg" >/dev/null

  verify_expanded_pkg "$product_pkg" "$expand_dir" "${stage_root}/Contents/Helpers/justfixit-agent"

  if [[ "$VERIFY_ONLY" -eq 0 ]]; then
    local dest="${OUTPUT_PATH:-${REPO_ROOT}/dist/JustFixIt-Helper-${PKG_VERSION}.pkg}"
    mkdir -p "$(dirname "$dest")"
    cp -f "$product_pkg" "$dest"
    if [[ "$NOTARIZE" -eq 1 ]]; then
      notarize_pkg "$dest"
    fi
    echo "  artifact:    ${dest}"
  fi
}

main "$@"
