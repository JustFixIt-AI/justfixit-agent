fn main() {
  // option_env!("JUSTFIXIT_SENTRY_DSN") in main.rs isn't tracked by Cargo's
  // fingerprinting by default — without this, a build where only that env
  // var changes (e.g. it's newly set) can silently reuse a stale cached
  // compile that never saw the new value baked in.
  println!("cargo::rerun-if-env-changed=JUSTFIXIT_SENTRY_DSN");
  tauri_build::build();
}
