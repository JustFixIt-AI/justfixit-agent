//! Validates every Minecraft JFX fixture package against the real executor's
//! `pre_validate`: known ops only, exact required args, capture legality, and
//! rollback presence when modifying ops exist.

use justfixit_minecraft_core::jfx_executor::JfxExecutor;
use justfixit_minecraft_native::repair::parse_jfx_package;
use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("../../../../fixtures/minecraft-dsl/experimental/com.minecraft")
    .canonicalize()
    .expect("fixtures dir exists")
}

#[test]
fn all_minecraft_fixture_packages_pass_pre_validate() {
  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;
  let dir = fixtures_dir();

  let mut checked = 0usize;
  let mut failures: Vec<String> = Vec::new();

  for entry in std::fs::read_dir(&dir).expect("read fixtures dir") {
    let entry = entry.expect("dir entry");
    if !entry.path().is_dir() {
      continue;
    }
    for pkg_file in std::fs::read_dir(entry.path()).expect("read package dir") {
      let pkg_file = pkg_file.expect("pkg entry");
      let path = pkg_file.path();
      if path.extension().and_then(|e| e.to_str()) != Some("jfx") {
        continue;
      }

      let json = std::fs::read_to_string(&path).expect("read jfx file");
      let package = match parse_jfx_package(&json) {
        Ok(p) => p,
        Err(e) => {
          failures.push(format!("{}: parse error: {e}", path.display()));
          continue;
        }
      };

      let executor = JfxExecutor::new(
        &fs,
        &ar,
        "/tmp/jfx-validate-instance",
        8 * 1024 * 1024 * 1024,
      );
      let result = executor.pre_validate(&package);
      if !result.valid {
        failures.push(format!("{}: {}", path.display(), result.errors.join("; ")));
      }
      checked += 1;
    }
  }

  assert!(
    checked >= 15,
    "expected at least 15 fixture packages, found {checked}"
  );
  assert!(
    failures.is_empty(),
    "fixture packages failed pre_validate:\n{}",
    failures.join("\n")
  );
}

/// Every shipped package must verify against the trust anchor the binary
/// actually carries.
///
/// The existing signature tests all use synthetic keys, so they prove the
/// verifier works — not that the packages on disk were signed by the key this
/// build trusts. Those are different claims, and only the second one decides
/// whether a user's fix runs. A package signed with a key the binary does not
/// trust looks completely installable and is refused at execution: it would
/// appear on the shelf and silently never run.
///
/// This is also the gate for a key rotation. Rotating the anchor without
/// re-signing, or re-signing without rotating, produces exactly that silent
/// failure, and nothing else in the suite would notice.
#[test]
fn every_shipped_package_verifies_against_the_compiled_in_trust_anchor() {
  let anchor = justfixit_jfx::resolve_trusted_key()
    .expect("a trust anchor must be compiled in, or nothing can ever be verified");

  let dir = fixtures_dir();
  let mut checked = 0usize;
  let mut unverified: Vec<String> = Vec::new();

  for entry in std::fs::read_dir(&dir).expect("read fixtures dir") {
    let entry = entry.expect("dir entry");
    if !entry.path().is_dir() {
      continue;
    }
    for file in std::fs::read_dir(entry.path()).expect("read package dir") {
      let path = file.expect("file entry").path();
      if path.extension().and_then(|e| e.to_str()) != Some("jfx") {
        continue;
      }
      let raw = std::fs::read_to_string(&path).expect("read package");
      let pkg = match parse_jfx_package(&raw) {
        Ok(p) => p,
        Err(e) => {
          unverified.push(format!("{}: unparseable: {e}", path.display()));
          continue;
        }
      };
      checked += 1;
      if !justfixit_minecraft_native::repair::verify_signatures_with_key(&pkg, Some(&anchor)) {
        unverified.push(format!("{}: signature does not verify", path.display()));
      }
    }
  }

  assert!(checked > 0, "no packages found to verify");
  assert!(
    unverified.is_empty(),
    "{} of {checked} shipped packages do not verify against the compiled-in anchor \
     — they would be refused at execution:\n{}",
    unverified.len(),
    unverified.join("\n")
  );
}
