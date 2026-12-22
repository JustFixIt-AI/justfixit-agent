#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]
//! Cross-component TS -> Rust interop test:
//! `cloud-ce-catalog` (`keygen` + `build` + `verify` on `examples/sample-fixes`)
//! -> live `createCloudCeServer` on `127.0.0.1`
//! -> `justfixit-agent` `SyncService::new_self_hosted(...).sync_and_reindex()`
//!    and `seed_from_local_dir(...)`
//! -> `justfixit-agent --fix-file <cached-pkg> --dry-run --trusted-key <hex>`
//!    (passes with matching key, fails closed on mismatched key or unsigned pkg).

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use justfixit_agent::cache::{PackageCache, SyncService};

struct ChildGuard(Child);

impl Drop for ChildGuard {
  fn drop(&mut self) {
    let _ = self.0.kill();
    let _ = self.0.wait();
  }
}

fn find_cloud_ce_dir() -> Option<PathBuf> {
  let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent()?.parent()?.parent()?.parent()?;
  let cloud_ce_dir = repo_root.join("packages").join("cloud-ce");
  if cloud_ce_dir.exists() {
    Some(cloud_ce_dir)
  } else {
    None
  }
}

fn run_node_cli(cli_js: &Path, args: &[&str]) -> (String, String, i32) {
  let output = Command::new("node")
    .arg(cli_js)
    .args(args)
    .output()
    .expect("node must be available on PATH to run cloud-ce-catalog");
  (
    String::from_utf8_lossy(&output.stdout).to_string(),
    String::from_utf8_lossy(&output.stderr).to_string(),
    output.status.code().unwrap_or(-1),
  )
}

fn run_agent_bin(args: &[&str]) -> (String, String, i32) {
  let fake_home = tempfile::tempdir().expect("create isolated fake home for interop test");
  let bin = env!("CARGO_BIN_EXE_justfixit-agent");
  let output = Command::new(bin)
    .args(args)
    .env("HOME", fake_home.path())
    .env("USERPROFILE", fake_home.path())
    .env("RUST_LOG", "warn")
    .output()
    .expect("failed to execute justfixit-agent binary");
  (
    String::from_utf8_lossy(&output.stdout).to_string(),
    String::from_utf8_lossy(&output.stderr).to_string(),
    output.status.code().unwrap_or(-1),
  )
}

fn start_cloud_ce_server(
  index_js: &Path,
  catalog_dir: &Path,
  public_key_hex: &str,
) -> (ChildGuard, String) {
  let script = r#"
import { randomBytes } from "node:crypto";
import { pathToFileURL } from "node:url";
const { createCloudCeServer } = await import(pathToFileURL(process.env.CLOUD_CE_INDEX_JS).href);
const server = createCloudCeServer({
  catalogDir: process.env.CLOUD_CE_CATALOG_DIR,
  catalogPublicKeyHex: process.env.CLOUD_CE_CATALOG_PUBLIC_KEY_HEX,
  apiKey: `jfx_${randomBytes(16).toString("hex")}`,
  confirmationSecret: randomBytes(32).toString("hex"),
});
server.listen(0, "127.0.0.1", () => {
  const addr = server.address();
  console.log(`READY http://127.0.0.1:${addr.port}`);
});
process.stdin.resume();
process.stdin.on("end", () => server.close(() => process.exit(0)));
"#;

  let mut child = Command::new("node")
    .args(["--input-type=module", "-e", script])
    .env("CLOUD_CE_INDEX_JS", index_js)
    .env("CLOUD_CE_CATALOG_DIR", catalog_dir)
    .env("CLOUD_CE_CATALOG_PUBLIC_KEY_HEX", public_key_hex)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("failed to spawn node Cloud CE server");

  let stdout = child.stdout.take().expect("piped stdout");
  let mut reader = BufReader::new(stdout);
  let mut ready_line = String::new();
  reader
    .read_line(&mut ready_line)
    .expect("failed to read READY line from Cloud CE server");
  let base_url = ready_line
    .trim()
    .strip_prefix("READY ")
    .unwrap_or_else(|| {
      panic!("unexpected Cloud CE server startup output: {ready_line:?}");
    })
    .to_string();

  (ChildGuard(child), base_url)
}

fn generate_keypair(cli_js: &Path, keys_dir: &Path) -> (PathBuf, PathBuf, String) {
  let (_out, err, code) =
    run_node_cli(cli_js, &["keygen", "--out-dir", keys_dir.to_str().unwrap()]);
  assert_eq!(code, 0, "keygen failed: {err}");
  let priv_pem = keys_dir.join("catalog-private.pem");
  let pub_hex_path = keys_dir.join("catalog-public.hex");
  let pub_hex = std::fs::read_to_string(&pub_hex_path)
    .expect("read catalog-public.hex")
    .trim()
    .to_string();
  (priv_pem, pub_hex_path, pub_hex)
}

fn build_cli_catalog(
  cli_js: &Path,
  sample_fixes_dir: &Path,
  out_dir: &Path,
  priv_pem: &Path,
  extra_args: &[&str],
) -> String {
  let mut args = vec![
    "build",
    "--source",
    sample_fixes_dir.to_str().unwrap(),
    "--out",
    out_dir.to_str().unwrap(),
    "--private-key",
    priv_pem.to_str().unwrap(),
    "--sequence",
    "1",
    "--expires-in-days",
    "30",
  ];
  args.extend_from_slice(extra_args);
  let (build_out, build_err, code) = run_node_cli(cli_js, &args);
  assert_eq!(code, 0, "catalog build failed: {build_err}");
  build_out
}

async fn assert_http_sync_and_dry_run(
  tmp: &Path,
  base_url: &str,
  pub_hex: &str,
  wrong_pub_hex: &str,
) {
  let http_agent_dir = tmp.join("agent-http");
  std::fs::create_dir_all(&http_agent_dir).unwrap();
  let sh_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
    Some(base_url),
    Some(pub_hex),
    true,
    false,
  )
  .unwrap()
  .unwrap();
  let svc = SyncService::new_self_hosted(
    &http_agent_dir,
    &http_agent_dir.join("jfx-index.db"),
    sh_cfg,
  );
  let report = svc.sync_and_reindex().await.unwrap();
  assert!(
    report.skipped_reason.is_none(),
    "expected clean HTTP sync, got skipped_reason={:?}",
    report.skipped_reason
  );
  assert_eq!(
    report.packages_added,
    vec!["com.example.dns.flush".to_string()]
  );

  // Load cached package and verify `justfixit-agent --fix-file --dry-run` exits 0 with
  // matching key and fails closed with mismatched key.
  let active_cache = PackageCache::open_active(svc.cache_base_dir()).unwrap();
  let cached_pkg_bytes = active_cache
    .load_by_id("com.example.dns.flush", Some("1.0.0"))
    .expect("cached package must load from active slot");
  assert_ne!(
    cached_pkg_bytes.len(),
    0,
    "expected non-empty cached package bytes"
  );
  let cached_pkg_path = active_cache
    .package_path("com.example.dns.flush", "1.0.0", 2)
    .unwrap();
  assert!(
    cached_pkg_path.exists(),
    "cached package file missing at {}",
    cached_pkg_path.display()
  );

  let (dry_out, dry_err, dry_code) = run_agent_bin(&[
    "--fix-file",
    cached_pkg_path.to_str().unwrap(),
    "--dry-run",
    "--trusted-key",
    pub_hex,
  ]);
  assert_eq!(
    dry_code, 0,
    "justfixit-agent --fix-file --dry-run failed ({dry_code}):\nstderr: {dry_err}\nstdout: {dry_out}"
  );
  let dry_json: serde_json::Value = serde_json::from_str(&dry_out)
    .unwrap_or_else(|e| panic!("invalid dry-run JSON ({e}):\n{dry_out}"));
  assert_eq!(dry_json["mode"], "dry_run");
  assert_eq!(dry_json["package_id"], "com.example.dns.flush");
  assert_eq!(dry_json["signature_verified"], true);
  assert_eq!(dry_json["valid"], true);

  let (_bad_dry_out, bad_dry_err, bad_dry_code) = run_agent_bin(&[
    "--fix-file",
    cached_pkg_path.to_str().unwrap(),
    "--dry-run",
    "--trusted-key",
    wrong_pub_hex,
  ]);
  assert_ne!(
    bad_dry_code, 0,
    "mismatched --trusted-key must fail closed on --fix-file --dry-run; stderr={bad_dry_err}"
  );

  // Mismatched key on HTTP SyncService fails closed.
  let bad_http_dir = tmp.join("agent-http-wrong-key");
  std::fs::create_dir_all(&bad_http_dir).unwrap();
  let wrong_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
    Some(base_url),
    Some(wrong_pub_hex),
    true,
    false,
  )
  .unwrap()
  .unwrap();
  let bad_svc =
    SyncService::new_self_hosted(&bad_http_dir, &bad_http_dir.join("jfx-index.db"), wrong_cfg);
  let bad_report = bad_svc.sync_and_reindex().await.unwrap();
  assert_eq!(bad_report.packages_added.len(), 0);
  assert_eq!(
    bad_report.skipped_reason.as_deref(),
    Some("invalid_catalog_signature")
  );
}

fn assert_seed_from_local_dir_interop(
  tmp: &Path,
  base_url: &str,
  pub_hex: &str,
  wrong_pub_hex: &str,
  catalog_dir: &Path,
  unsigned_pkg_catalog_dir: &Path,
) {
  let sh_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
    Some(base_url),
    Some(pub_hex),
    true,
    false,
  )
  .unwrap()
  .unwrap();
  let wrong_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
    Some(base_url),
    Some(wrong_pub_hex),
    true,
    false,
  )
  .unwrap()
  .unwrap();

  let seed_ok_dir = tmp.join("agent-seed-ok");
  std::fs::create_dir_all(&seed_ok_dir).unwrap();
  let seed_ok_svc = SyncService::new_self_hosted(
    &seed_ok_dir,
    &seed_ok_dir.join("jfx-index.db"),
    sh_cfg.clone(),
  );
  let seed_ok_rep = seed_ok_svc.seed_from_local_dir(catalog_dir).unwrap();
  assert!(
    seed_ok_rep.skipped_reason.is_none(),
    "expected clean seed_from_local_dir, got {:?}",
    seed_ok_rep.skipped_reason
  );
  assert_eq!(
    seed_ok_rep.packages_added,
    vec!["com.example.dns.flush".to_string()]
  );

  let seed_bad_dir = tmp.join("agent-seed-wrong-key");
  std::fs::create_dir_all(&seed_bad_dir).unwrap();
  let seed_bad_svc =
    SyncService::new_self_hosted(&seed_bad_dir, &seed_bad_dir.join("jfx-index.db"), wrong_cfg);
  let seed_bad_rep = seed_bad_svc.seed_from_local_dir(catalog_dir).unwrap();
  assert_eq!(seed_bad_rep.packages_added.len(), 0);
  assert_eq!(
    seed_bad_rep.skipped_reason.as_deref(),
    Some("invalid_catalog_signature")
  );

  let seed_nosign_dir = tmp.join("agent-seed-nosign-pkgs");
  std::fs::create_dir_all(&seed_nosign_dir).unwrap();
  let seed_nosign_svc = SyncService::new_self_hosted(
    &seed_nosign_dir,
    &seed_nosign_dir.join("jfx-index.db"),
    sh_cfg,
  );
  let seed_nosign_rep = seed_nosign_svc
    .seed_from_local_dir(unsigned_pkg_catalog_dir)
    .unwrap();
  assert_eq!(seed_nosign_rep.packages_added.len(), 0);
  assert_eq!(
    seed_nosign_rep.skipped_reason.as_deref(),
    Some("local_catalog_verification_failed")
  );
}

#[tokio::test]
async fn cloud_ce_catalog_to_agent_http_sync_local_seed_and_dry_run_interop() {
  let Some(cloud_ce_dir) = find_cloud_ce_dir() else {
    eprintln!("skipping cloud_ce_interop: packages/cloud-ce is absent in standalone export");
    return;
  };

  let cli_js = cloud_ce_dir.join("dist").join("catalog-cli.js");
  let index_js = cloud_ce_dir.join("dist").join("index.js");
  let sample_fixes_dir = cloud_ce_dir.join("examples").join("sample-fixes");
  if !cli_js.exists() || !index_js.exists() {
    if std::env::var_os("JUSTFIXIT_REQUIRE_CLOUD_CE_INTEROP").as_deref()
      == Some(std::ffi::OsStr::new("1"))
    {
      panic!(
        "packages/cloud-ce must be built before running cloud_ce_interop (missing {} or {})",
        cli_js.display(),
        index_js.display()
      );
    }
    eprintln!(
      "skipping cloud_ce_interop: build packages/cloud-ce first ({} or {} missing)",
      cli_js.display(),
      index_js.display()
    );
    return;
  }
  assert!(
    sample_fixes_dir.exists(),
    "missing sample-fixes directory at {}",
    sample_fixes_dir.display()
  );

  let tmp = tempfile::tempdir().expect("create tempdir");
  let (priv_pem, pub_hex_path, pub_hex) = generate_keypair(&cli_js, &tmp.path().join("keys"));
  let (_, _, wrong_pub_hex) = generate_keypair(&cli_js, &tmp.path().join("wrong-keys"));

  let catalog_dir = tmp.path().join("catalog");
  let build_out = build_cli_catalog(&cli_js, &sample_fixes_dir, &catalog_dir, &priv_pem, &[]);
  assert!(
    build_out.contains("packages_signed: 1"),
    "got:\n{build_out}"
  );

  let (_ver_out, ver_err, code) = run_node_cli(
    &cli_js,
    &[
      "verify",
      "--catalog",
      catalog_dir.to_str().unwrap(),
      "--public-key",
      pub_hex_path.to_str().unwrap(),
    ],
  );
  assert_eq!(code, 0, "catalog verify failed: {ver_err}");

  let unsigned_pkg_catalog_dir = tmp.path().join("catalog-unsigned-pkgs");
  build_cli_catalog(
    &cli_js,
    &sample_fixes_dir,
    &unsigned_pkg_catalog_dir,
    &priv_pem,
    &["--no-sign-packages"],
  );

  let (_server_guard, base_url) = start_cloud_ce_server(&index_js, &catalog_dir, &pub_hex);
  assert_http_sync_and_dry_run(tmp.path(), &base_url, &pub_hex, &wrong_pub_hex).await;
  assert_seed_from_local_dir_interop(
    tmp.path(),
    &base_url,
    &pub_hex,
    &wrong_pub_hex,
    &catalog_dir,
    &unsigned_pkg_catalog_dir,
  );
}
