//! Testing whether a fix actually worked, instead of asking the user.
//!
//! Everything else in the repair path verifies the CHANGE: `CHECK_FILE` proves
//! a file moved, `COUNT_MODS` proves jars were quarantined. None of that proves
//! the thing the user cares about — that the game starts. So the loop has ended
//! with a person launching the game and reporting back, which makes every fix
//! provisional until a human confirms it.
//!
//! Games are the tractable case: "does it start" is directly observable. Launch
//! it, wait, and see whether the process is still alive. That converts "we
//! changed a setting" into "the game now starts", which is the claim worth
//! making.
//!
//! **This never runs on its own.** Launching a game is visible and disruptive —
//! it takes over the screen — so it is an explicitly requested verification,
//! never a silent step appended to a fix.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// What happened when we tried to start the game.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchResult {
  /// The process was alive when the observation window closed. This is the
  /// success signal — not proof the game is *playable*, but proof it no longer
  /// fails at start-up, which is what "won't start" means.
  StillRunning,
  /// It appeared and then exited inside the window: the classic crash-on-launch.
  ExitedEarly { after_seconds: u64 },
  /// It never appeared at all — Steam refused, the launch option is invalid, or
  /// something upstream of the game blocked it.
  NeverStarted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchObservation {
  pub app_id: String,
  pub result: LaunchResult,
  pub observed_seconds: u64,
  /// Written for the person who asked, not for a log reader.
  pub summary: String,
}

/// Steam app ids are numeric. This is enforced rather than assumed because the
/// id is interpolated into a `steam://rungameid/<id>` URL handed to the OS — a
/// non-numeric id is either a bug or an injection attempt, and there is no
/// legitimate case for one.
pub fn is_valid_app_id(app_id: &str) -> bool {
  !app_id.is_empty() && app_id.len() <= 12 && app_id.chars().all(|c| c.is_ascii_digit())
}

/// Decide the result from an observation trace.
///
/// Split out from the launching so the judgement is testable without starting
/// anything: `samples` is a series of "was the process alive" readings taken one
/// second apart.
pub fn interpret(samples: &[bool], window_seconds: u64) -> LaunchResult {
  let first_seen = samples.iter().position(|alive| *alive);

  match first_seen {
    None => LaunchResult::NeverStarted,
    Some(start) => {
      if samples.last().copied().unwrap_or(false) {
        LaunchResult::StillRunning
      } else {
        // It was seen and is now gone. Report when it died relative to when it
        // appeared, which is what tells a crash-on-launch apart from a user
        // closing it.
        let died = samples
          .iter()
          .skip(start)
          .position(|alive| !*alive)
          .map_or(window_seconds, |offset| (start + offset) as u64);
        LaunchResult::ExitedEarly {
          after_seconds: died,
        }
      }
    }
  }
}

fn summarise(app_id: &str, result: &LaunchResult) -> String {
  match result {
    LaunchResult::StillRunning => {
      format!("Game {app_id} started and was still running — the fix worked.")
    }
    LaunchResult::ExitedEarly { after_seconds } => format!(
      "Game {app_id} opened and then closed after {after_seconds}s. It still crashes on launch, so \
       this fix was not the cause — try the next suggestion."
    ),
    LaunchResult::NeverStarted => format!(
      "Game {app_id} never opened. Steam may have refused to launch it, or a launch option may be \
       invalid."
    ),
  }
}

/// Is a process matching `needle` currently running?
fn process_alive(needle: &str) -> bool {
  use sysinfo::System;
  let mut sys = System::new();
  sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
  let needle = needle.to_lowercase();
  sys
    .processes()
    .values()
    .any(|p| p.name().to_string_lossy().to_lowercase().contains(&needle))
}

/// Launch a game through Steam and watch it for `window_seconds`.
///
/// `process_hint` is the executable name to watch for; the caller supplies it
/// from the detected install directory, because Steam does not tell us what the
/// game's process is called.
///
/// Returns an error rather than launching anything if the app id is not numeric.
pub async fn launch_and_observe(
  app_id: &str,
  process_hint: &str,
  window_seconds: u64,
) -> Result<LaunchObservation, String> {
  if !is_valid_app_id(app_id) {
    return Err(format!(
      "refusing to launch: {app_id:?} is not a numeric Steam app id"
    ));
  }
  if process_hint.trim().is_empty() {
    return Err("refusing to launch: no process name to watch for".to_string());
  }

  let url = format!("steam://rungameid/{app_id}");
  info!(app_id, %url, window_seconds, "launching game to verify a fix");

  let spawned = if cfg!(target_os = "windows") {
    // `cmd /c start "" <url>` is the standard way to hand a protocol URL to the
    // shell. The url is safe to interpolate because app_id is digits-only,
    // checked above.
    tokio::process::Command::new("cmd")
      .args(["/c", "start", "", &url])
      .spawn()
  } else if cfg!(target_os = "macos") {
    tokio::process::Command::new("open").arg(&url).spawn()
  } else {
    tokio::process::Command::new("xdg-open").arg(&url).spawn()
  };

  if let Err(e) = spawned {
    return Err(format!("could not ask Steam to launch the game: {e}"));
  }

  let started = Instant::now();
  let mut samples = Vec::with_capacity(window_seconds as usize);
  while started.elapsed() < Duration::from_secs(window_seconds) {
    tokio::time::sleep(Duration::from_secs(1)).await;
    samples.push(process_alive(process_hint));
  }

  let result = interpret(&samples, window_seconds);
  if matches!(result, LaunchResult::NeverStarted) {
    warn!(
      app_id,
      process_hint, "game never appeared during the observation window"
    );
  }

  Ok(LaunchObservation {
    app_id: app_id.to_string(),
    summary: summarise(app_id, &result),
    result,
    observed_seconds: started.elapsed().as_secs(),
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn app_ids_must_be_numeric() {
    assert!(is_valid_app_id("359550"));
    assert!(!is_valid_app_id(""));
    // The id is interpolated into a URL handed to the shell, so anything
    // non-numeric is refused rather than escaped.
    assert!(!is_valid_app_id("359550 & calc"));
    assert!(!is_valid_app_id("../../etc"));
    assert!(!is_valid_app_id("359550; rm -rf /"));
    assert!(!is_valid_app_id("99999999999999999999"));
  }

  #[tokio::test]
  async fn a_non_numeric_app_id_never_reaches_the_shell() {
    let err = launch_and_observe("359550 && calc", "game.exe", 1)
      .await
      .expect_err("must refuse");
    assert!(err.contains("numeric"), "got: {err}");
  }

  #[tokio::test]
  async fn an_empty_process_hint_is_refused() {
    // Without something to watch for, every launch would look like NeverStarted.
    let err = launch_and_observe("359550", "  ", 1)
      .await
      .expect_err("must refuse");
    assert!(err.contains("process name"), "got: {err}");
  }

  #[test]
  fn a_game_still_alive_at_the_end_is_success() {
    assert_eq!(
      interpret(&[false, true, true, true], 4),
      LaunchResult::StillRunning
    );
  }

  #[test]
  fn a_game_that_opens_then_dies_is_a_crash_on_launch() {
    // The distinction that matters: it DID start, so the fix addressed the
    // wrong cause — different advice than "it never opened".
    assert_eq!(
      interpret(&[false, true, true, false, false], 5),
      LaunchResult::ExitedEarly { after_seconds: 3 }
    );
  }

  #[test]
  fn a_game_that_never_appears_is_distinct_from_one_that_crashes() {
    assert_eq!(
      interpret(&[false, false, false], 3),
      LaunchResult::NeverStarted
    );
  }

  #[test]
  fn summaries_tell_the_user_what_to_do_next() {
    let crashed = summarise("359550", &LaunchResult::ExitedEarly { after_seconds: 4 });
    assert!(
      crashed.contains("try the next suggestion"),
      "got: {crashed}"
    );
    let ok = summarise("359550", &LaunchResult::StillRunning);
    assert!(ok.contains("fix worked"), "got: {ok}");
  }
}
